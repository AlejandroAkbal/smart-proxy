import asyncio
import concurrent.futures
import contextlib
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import test_smart_proxy_pool_capacity as capacity  # noqa: F401 - installs mitmproxy stubs

import smart_proxy


def _find_mitmdump_cmd() -> list[str] | None:
    mitmdump = shutil.which("mitmdump")
    if mitmdump:
        return [mitmdump]
    uvx = shutil.which("uvx")
    if uvx:
        probe = subprocess.run(
            [uvx, "--from", "mitmproxy", "mitmdump", "--version"],
            check=False,
            capture_output=True,
            timeout=20,
        )
        if probe.returncode == 0:
            return [uvx, "--offline", "--from", "mitmproxy", "mitmdump"]
    return None


def _run_openssl(args: list[str]) -> None:
    subprocess.run(
        ["openssl", *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _create_ca_and_leaf_certs(tmpdir: str) -> dict[str, tuple[str, str]]:
    """Create a test CA, valid CA-signed leaf certs, a wrong-host CA-signed cert, and a self-signed rogue cert."""
    ca_key = os.path.join(tmpdir, "ca.key")
    ca_cert = os.path.join(tmpdir, "ca.crt")
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Test Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            ca_key,
            "-out",
            ca_cert,
        ]
    )

    def sign_leaf(name: str, dns_name: str) -> tuple[str, str]:
        key = os.path.join(tmpdir, f"{name}.key")
        csr = os.path.join(tmpdir, f"{name}.csr")
        cert = os.path.join(tmpdir, f"{name}.crt")
        ext = os.path.join(tmpdir, f"{name}.ext")
        with open(ext, "w") as f:
            f.write(
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\n"
                f"subjectAltName=DNS:{dns_name}\n"
            )
        _run_openssl(
            [
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                f"/CN={dns_name}",
                "-keyout",
                key,
                "-out",
                csr,
            ]
        )
        _run_openssl(
            [
                "x509",
                "-req",
                "-in",
                csr,
                "-CA",
                ca_cert,
                "-CAkey",
                ca_key,
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                ext,
                "-out",
                cert,
            ]
        )
        return cert, key

    # Self-signed untrusted cert claiming the exact valid hostname
    untrusted_key = os.path.join(tmpdir, "untrusted.key")
    untrusted_cert = os.path.join(tmpdir, "untrusted.crt")
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=good.test",
            "-addext",
            "subjectAltName=DNS:good.test,DNS:www.gstatic.com,DNS:badcert.test",
            "-keyout",
            untrusted_key,
            "-out",
            untrusted_cert,
        ]
    )

    return {
        "ca": (ca_cert, ca_key),
        "good": sign_leaf("good", "good.test"),
        "probe": sign_leaf("probe", "www.gstatic.com"),
        "wrong_host": sign_leaf("wrong_host", "wrong.test"),
        "untrusted": (untrusted_cert, untrusted_key),
    }


def _make_server_ssl_context(cert_pair: tuple[str, str]) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_pair[0], keyfile=cert_pair[1])
    return ctx


class _FakeConnectTLSExit:
    """Minimal local HTTP CONNECT exit that terminates TLS with a chosen certificate."""

    def __init__(
        self,
        ssl_context: ssl.SSLContext,
        response_bytes: bytes,
        response_delay_s: float = 0.0,
    ):
        self.ssl_context = ssl_context
        self.response_bytes = response_bytes
        self.response_delay_s = response_delay_s
        self.connects = 0
        self.http_requests = 0
        self.received: list[bytes] = []
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _select_ssl_context(self) -> ssl.SSLContext:
        return self.ssl_context

    def _respond(self, http_req: bytes) -> bytes:
        return self.response_bytes

    def _handle_client(self, client: socket.socket) -> None:
        try:
            client.settimeout(5.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = client.recv(4096)
                if not chunk:
                    return
                req += chunk
            self.connects += 1
            self.received.append(req)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            with self._select_ssl_context().wrap_socket(client, server_side=True) as tls_sock:
                tls_sock.settimeout(5.0)
                http_req = b""
                while b"\r\n\r\n" not in http_req:
                    chunk = tls_sock.recv(4096)
                    if not chunk:
                        return
                    http_req += chunk
                self.http_requests += 1
                self.received.append(http_req)
                if self.response_delay_s > 0:
                    time.sleep(self.response_delay_s)
                tls_sock.sendall(self._respond(http_req))
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                client.close()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self.sock.close()
        self._thread.join(timeout=2)


def _response(status_line: str, body: bytes = b"", extra: str = "") -> bytes:
    head = f"HTTP/1.1 {status_line}\r\n{extra}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    return head.encode("ascii") + body


class _HeaderOrderCheckingExit(_FakeConnectTLSExit):
    """Shows a robot check unless Host is the first header, where stock clients put it."""

    def _respond(self, http_req: bytes) -> bytes:
        if http_req.split(b"\r\n")[1].lower().startswith(b"host:"):
            return self.response_bytes
        return _response("403 Forbidden", b"<title>Just a moment...</title>")


class _FakePlainHTTPExit:
    """Minimal local plain HTTP proxy exit that connects immediately and answers after a configurable delay."""

    def __init__(self, status: int = 200, body: bytes = b"OK", response_delay_s: float = 0.0):
        self.status = status
        self.body = body
        self.response_delay_s = response_delay_s
        self.requests = 0
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _handle_client(self, client: socket.socket) -> None:
        try:
            client.settimeout(5.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = client.recv(4096)
                if not chunk:
                    return
                req += chunk
            self.requests += 1
            if self.response_delay_s > 0:
                time.sleep(self.response_delay_s)
            reason = "OK" if self.status == 200 else "Service Unavailable"
            resp = (
                f"HTTP/1.1 {self.status} {reason}\r\n"
                f"Content-Length: {len(self.body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + self.body
            client.sendall(resp)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                client.close()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self.sock.close()
        self._thread.join(timeout=2)


def _make_flow(url: str, method: str = "GET", client_id: str = "tls-blame-client"):
    parsed = smart_proxy.urllib.parse.urlsplit(url)
    flow = MagicMock()
    flow.request.method = method
    flow.request.scheme = parsed.scheme
    flow.request.host = parsed.hostname
    flow.request.pretty_host = parsed.hostname
    flow.request.url = url
    flow.request.headers = {}
    flow.request.content = b""
    flow.metadata = {}
    flow.response = None
    flow.client_conn = MagicMock(connected=True, id=client_id)
    return flow


class TestUpstreamTLSVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl binary is required for TLS verification tests")
        cls.tmpdir = tempfile.mkdtemp(prefix="smart-proxy-tls-verify-")
        cls.certs = _create_ca_and_leaf_certs(cls.tmpdir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self):
        self.pool = smart_proxy.StickyLatencyPool()
        p = patch.object(smart_proxy, "pool", self.pool)
        p.start()
        self.addCleanup(p.stop)

    def test_item1_probe_rejects_untrusted_and_wrong_host_certs_and_accepts_valid(self):
        """Item 1: _probe_node must check both certificate trust and hostname."""
        ok_204 = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        untrusted_exit = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["untrusted"]), ok_204)
        wrong_host_exit = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["wrong_host"]), ok_204)
        valid_exit = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["probe"]), ok_204)
        self.addCleanup(untrusted_exit.close)
        self.addCleanup(wrong_host_exit.close)
        self.addCleanup(valid_exit.close)

        ca_cert = self.certs["ca"][0]
        with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}):
            n_untrusted = smart_proxy.ProxyNode("http", "127.0.0.1", untrusted_exit.port)
            n_wrong_host = smart_proxy.ProxyNode("http", "127.0.0.1", wrong_host_exit.port)
            n_valid = smart_proxy.ProxyNode("http", "127.0.0.1", valid_exit.port)

            self.assertIsNone(
                smart_proxy._probe_node(n_untrusted, timeout=2.0),
                "probe accepted an exit presenting an untrusted self-signed certificate",
            )
            self.assertIsNone(
                smart_proxy._probe_node(n_wrong_host, timeout=2.0),
                "probe accepted an exit presenting a certificate for the wrong hostname",
            )
            self.assertIs(
                smart_proxy._probe_node(n_valid, timeout=2.0),
                n_valid,
                "probe rejected an exit presenting a valid trusted certificate",
            )

    def _start_exit(self, response: bytes, cls=_FakeConnectTLSExit, **kwargs):
        exit_ = cls(_make_server_ssl_context(self.certs["probe"]), response, **kwargs)
        self.addCleanup(exit_.close)
        return exit_

    def _probe(self, exit_, auth=None, timeout=2.0):
        node = smart_proxy.ProxyNode("http", "127.0.0.1", exit_.port, auth=auth)
        with patch.dict(os.environ, {"SSL_CERT_FILE": self.certs["ca"][0]}):
            return node, smart_proxy._probe_node(node, timeout=timeout)

    def test_probe_is_not_mistaken_for_a_robot(self):
        for auth in (None, "user:secret"):
            with self.subTest(auth=auth):
                exit_ = self._start_exit(_response("204 No Content"), cls=_HeaderOrderCheckingExit)
                node, result = self._probe(exit_, auth=auth)
                self.assertIs(result, node)
                self.assertEqual(
                    b"Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=" in exit_.received[0], bool(auth)
                )

    def test_probe_rejects_anything_but_the_expected_page(self):
        cases = {
            "robot check": _response("403 Forbidden", b"<title>Just a moment...</title>"),
            "login page": _response("200 OK", b"<form>Sign in</form>"),
            "redirect": _response("302 Found", extra="Location: https://login.test/\r\n"),
            "wrong status": _response("503 Service Unavailable"),
        }
        for name, response in cases.items():
            with self.subTest(name):
                exit_ = self._start_exit(response)
                self.assertIsNone(self._probe(exit_)[1])
                self.assertEqual(exit_.http_requests, 1, "rejected before the page was asked for")

    def test_probe_rejects_an_exit_that_does_not_answer_in_time(self):
        exit_ = self._start_exit(_response("204 No Content"), response_delay_s=1.0)
        self.assertIsNone(self._probe(exit_, timeout=0.3)[1])

    def test_normal_request_bytes_sent_upstream(self):
        exit_ = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["good"]), _response("200 OK", b"ok"))
        self.addCleanup(exit_.close)
        node = smart_proxy.ProxyNode("http", "127.0.0.1", exit_.port, auth="user:secret")
        flow = _make_flow("https://good.test/page?q=1")
        flow.request.headers = {"User-Agent": "test-client", "Host": "good.test"}

        with patch.dict(os.environ, {"SSL_CERT_FILE": self.certs["ca"][0]}):
            self.assertEqual(smart_proxy._fetch_upstream_sync(flow, node, 5.0).status_code, 200)

        self.assertEqual(
            exit_.received,
            [
                b"CONNECT good.test:443 HTTP/1.0\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"
                b"Host: good.test:443\r\n\r\n",
                b"GET /page?q=1 HTTP/1.1\r\nAccept-Encoding: identity\r\nUser-Agent: test-client\r\n"
                b"Host: good.test\r\nConnection: close\r\n\r\n",
            ],
        )

    def test_item2_rogue_exit_wrong_cert_fails_over_and_blames_rogue_on_normal_and_retry(self):
        """Item 2: Rogue exit cert failure counts against that exit and fails over to an honest exit."""
        mitm_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nMITM-STOLEN"
        real_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nREAL-ORIGIN"
        flaky_resp = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nRETRY"

        rogue_untrusted = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["untrusted"]), mitm_resp)
        rogue_wrong_host = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["wrong_host"]), mitm_resp)
        flaky_honest = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["good"]), flaky_resp)
        honest = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["good"]), real_resp)
        for srv in (rogue_untrusted, rogue_wrong_host, flaky_honest, honest):
            self.addCleanup(srv.close)

        ca_cert = self.certs["ca"][0]
        addon = smart_proxy.SmartProxyAddon()

        # Normal request path: attempt 1 hits untrusted overflow rogue exit -> fails over to honest exit.
        rogue_node = smart_proxy.ProxyNode(
            "http",
            "127.0.0.1",
            rogue_untrusted.port,
            ema_latency_ms=10.0,
            tier=smart_proxy.ADAPTER_NODE_TIER,
        )
        honest_node = smart_proxy.ProxyNode(
            "http",
            "127.0.0.1",
            honest.port,
            ema_latency_ms=50.0,
            tier=smart_proxy.ADAPTER_NODE_TIER,
        )
        self.pool.update_nodes([rogue_node, honest_node])

        flow = _make_flow("https://good.test/secret", client_id="normal-path")
        with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}):
            asyncio.run(addon.request(flow))

        self.assertEqual(flow.response.status_code, 200)
        self.assertEqual(flow.response.content, b"REAL-ORIGIN")
        self.assertEqual(rogue_untrusted.http_requests, 0, "HTTP request must not be sent over unverified TLS")
        self.assertEqual(rogue_node.failure_count, 1)
        self.assertGreater(rogue_node.global_cooldown_until, time.time())
        self.assertFalse(rogue_node.is_available_for("unrelated.test", time.time()))
        self.assertEqual(honest_node.failure_count, 0)
        self.assertEqual(self.pool.current_nodes.get("good.test"), honest_node)

        # Retry path: attempt 1 returns 503 -> retry hits wrong-host overflow rogue exit -> attempt 3 hits honest exit.
        self.pool.nodes = []
        self.pool.current_nodes.clear()
        flaky_node = smart_proxy.ProxyNode(
            "http",
            "127.0.0.1",
            flaky_honest.port,
            ema_latency_ms=5.0,
            tier=smart_proxy.PRIMARY_NODE_TIER,
        )
        wrong_host_node = smart_proxy.ProxyNode(
            "http",
            "127.0.0.1",
            rogue_wrong_host.port,
            ema_latency_ms=10.0,
            tier=smart_proxy.ADAPTER_NODE_TIER,
        )
        honest_node_2 = smart_proxy.ProxyNode(
            "http",
            "127.0.0.1",
            honest.port,
            ema_latency_ms=50.0,
            tier=smart_proxy.ADAPTER_NODE_TIER,
        )
        self.pool.update_nodes([flaky_node, wrong_host_node, honest_node_2])

        retry_flow = _make_flow("https://good.test/retry-secret", client_id="retry-path")
        with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}):
            asyncio.run(addon.request(retry_flow))

        self.assertEqual(retry_flow.response.status_code, 200)
        self.assertEqual(retry_flow.response.content, b"REAL-ORIGIN")
        self.assertEqual(rogue_wrong_host.http_requests, 0)
        self.assertEqual(wrong_host_node.failure_count, 1)
        self.assertGreater(wrong_host_node.global_cooldown_until, time.time())
        self.assertFalse(wrong_host_node.is_available_for("unrelated.test", time.time()))

    def test_primary_cert_failure_is_site_only_while_overflow_cert_failure_is_global(self):
        """Primary-tier cert failures must only cool the affected site; overflow-tier cert failures stay global."""
        ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nREAL-ORIGIN"
        flaky_resp = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nRETRY"
        good_ctx = _make_server_ssl_context(self.certs["good"])
        bad_ctx = _make_server_ssl_context(self.certs["untrusted"])

        shared_state = {"n": 0, "lock": threading.Lock()}

        class _AlternatingCertExit(_FakeConnectTLSExit):
            def _select_ssl_context(self) -> ssl.SSLContext:
                with shared_state["lock"]:
                    use_bad = (shared_state["n"] % 2) == 0
                    shared_state["n"] += 1
                return bad_ctx if use_bad else good_ctx

        primary_exits = [_AlternatingCertExit(good_ctx, ok_resp) for _ in range(6)]
        overflow_exit = _FakeConnectTLSExit(good_ctx, ok_resp)
        for srv in (*primary_exits, overflow_exit):
            self.addCleanup(srv.close)

        primaries = [
            smart_proxy.ProxyNode(
                "http",
                "127.0.0.1",
                srv.port,
                tier=smart_proxy.PRIMARY_NODE_TIER,
                ema_latency_ms=10.0 + idx,
            )
            for idx, srv in enumerate(primary_exits)
        ]
        overflow = smart_proxy.ProxyNode(
            "http",
            "127.0.0.1",
            overflow_exit.port,
            tier=smart_proxy.ADAPTER_NODE_TIER,
            ema_latency_ms=200.0,
        )
        self.pool.update_nodes([*primaries, overflow])

        addon = smart_proxy.SmartProxyAddon()
        ca_cert = self.certs["ca"][0]
        with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}):
            for idx in range(6):
                flow = _make_flow("https://good.test/inconsistent", client_id=f"inconsistent-{idx}")
                asyncio.run(addon.request(flow))
                self.assertEqual(flow.response.status_code, 200)
                self.assertEqual(flow.response.content, b"REAL-ORIGIN")

        now = time.time()
        for node in primaries:
            self.assertEqual(node.global_cooldown_until, 0.0, "primary exit must not receive global ban")
            self.assertEqual(node.failure_count, 0)
            self.assertGreater(
                node.host_cooldowns.get("good.test", 0.0),
                now,
                "primary exit that failed cert must be cooled for good.test",
            )
            self.assertTrue(
                node.is_available_for("unrelated.test", now),
                "primary exit must remain available for unrelated sites",
            )

        picked_unrelated = self.pool.get_current_or_best("unrelated.test")
        self.assertIsNotNone(picked_unrelated)
        self.assertEqual(
            picked_unrelated.tier,
            smart_proxy.PRIMARY_NODE_TIER,
            "unrelated site must stay on primary tier instead of moving to overflow",
        )

        # Verify immediate quarantine path (after another exit already verified TLS via 503):
        # primary cert failure stays site-only, overflow cert failure is global.
        verified_503_srv = _FakeConnectTLSExit(good_ctx, flaky_resp)
        bad_primary_srv = _FakeConnectTLSExit(bad_ctx, ok_resp)
        bad_overflow_srv = _FakeConnectTLSExit(bad_ctx, ok_resp)
        honest_overflow_srv = _FakeConnectTLSExit(good_ctx, ok_resp)
        for srv in (verified_503_srv, bad_primary_srv, bad_overflow_srv, honest_overflow_srv):
            self.addCleanup(srv.close)

        self.pool.nodes = []
        self.pool.current_nodes.clear()
        n_verified = smart_proxy.ProxyNode(
            "http", "127.0.0.1", verified_503_srv.port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=5.0
        )
        n_bad_primary = smart_proxy.ProxyNode(
            "http", "127.0.0.1", bad_primary_srv.port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=10.0
        )
        n_bad_overflow = smart_proxy.ProxyNode(
            "http", "127.0.0.1", bad_overflow_srv.port, tier=smart_proxy.ADAPTER_NODE_TIER, ema_latency_ms=15.0
        )
        n_honest_overflow = smart_proxy.ProxyNode(
            "http", "127.0.0.1", honest_overflow_srv.port, tier=smart_proxy.ADAPTER_NODE_TIER, ema_latency_ms=50.0
        )
        self.pool.update_nodes([n_verified, n_bad_primary, n_bad_overflow, n_honest_overflow])

        flow_split = _make_flow("https://good.test/split-check", client_id="split-check")
        with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}):
            asyncio.run(addon.request(flow_split))

        now2 = time.time()
        self.assertEqual(flow_split.response.status_code, 200)
        self.assertEqual(bad_primary_srv.http_requests, 0)
        self.assertEqual(bad_overflow_srv.http_requests, 0)
        # Primary bad exit: site-only cooldown, healthy for unrelated sites.
        self.assertEqual(n_bad_primary.global_cooldown_until, 0.0)
        self.assertGreater(n_bad_primary.host_cooldowns.get("good.test", 0.0), now2)
        self.assertTrue(n_bad_primary.is_available_for("unrelated.test", now2))
        # Overflow bad exit: global ban, blocked for unrelated sites too.
        self.assertGreater(n_bad_overflow.global_cooldown_until, now2)
        self.assertEqual(n_bad_overflow.failure_count, 1)
        self.assertFalse(n_bad_overflow.is_available_for("unrelated.test", now2))

    def test_mixed_cert_and_connect_failures_use_normal_504_error_path(self):
        """Mixed failures (cert error + connect failure) must return normal 504 without false 'every exit' log."""
        bad_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBAD-SITE"
        bad_cert_exit = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["untrusted"]), bad_resp)
        self.addCleanup(bad_cert_exit.close)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]

        ca_cert = self.certs["ca"][0]
        addon = smart_proxy.SmartProxyAddon()

        for order_name, cert_ema, dead_ema in (("cert_then_refused", 10.0, 20.0), ("refused_then_cert", 20.0, 10.0)):
            with self.subTest(order=order_name):
                self.pool.nodes = []
                self.pool.current_nodes.clear()
                cert_node = smart_proxy.ProxyNode(
                    "http", "127.0.0.1", bad_cert_exit.port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=cert_ema
                )
                dead_node = smart_proxy.ProxyNode(
                    "http", "127.0.0.1", closed_port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=dead_ema
                )
                self.pool.update_nodes([cert_node, dead_node])

                flow = _make_flow("https://badcert.test/mixed", client_id=f"mixed-{order_name}")
                with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}), patch.object(
                    smart_proxy.logger, "warning"
                ) as warn_mock:
                    asyncio.run(addon.request(flow))
                    warnings = [str(call.args[0]) for call in warn_mock.call_args_list if call.args]

                self.assertIsNotNone(flow.response)
                self.assertEqual(flow.response.status_code, 504)
                body_lower = flow.response.content.decode("utf-8", errors="replace").lower()
                self.assertNotIn("certificate", body_lower)
                self.assertFalse(
                    any("every attempted exit" in msg for msg in warnings),
                    f"False 'every attempted exit' warning logged on mixed failure: {warnings}",
                )
                # Dead exit was globally quarantined; cert exit was not banned because no exit verified the site.
                self.assertGreater(dead_node.global_cooldown_until, time.time())
                self.assertEqual(cert_node.global_cooldown_until, 0.0)
                self.assertEqual(cert_node.host_cooldowns, {})

    def test_item2_bad_site_cert_on_every_exit_returns_clear_error_without_banning_exits(self):
        """Item 2: When every exit fails cert checks, return a clear error and do not ban all exits."""
        bad_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nBAD-SITE"
        exit_a = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["untrusted"]), bad_resp)
        exit_b = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["untrusted"]), bad_resp)
        self.addCleanup(exit_a.close)
        self.addCleanup(exit_b.close)

        node_a = smart_proxy.ProxyNode("http", "127.0.0.1", exit_a.port, ema_latency_ms=10.0)
        node_b = smart_proxy.ProxyNode("http", "127.0.0.1", exit_b.port, ema_latency_ms=20.0)
        self.pool.update_nodes([node_a, node_b])

        flow = _make_flow("https://badcert.test/page", client_id="bad-site-client")
        ca_cert = self.certs["ca"][0]
        with patch.dict(os.environ, {"SSL_CERT_FILE": ca_cert}), patch.object(
            smart_proxy.logger, "warning"
        ) as warn_mock:
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
            warnings = [str(call.args[0]) for call in warn_mock.call_args_list if call.args]

        self.assertIsNotNone(flow.response)
        self.assertEqual(flow.response.status_code, 502)
        body_lower = flow.response.content.decode("utf-8", errors="replace").lower()
        self.assertIn("certificate", body_lower)
        self.assertTrue(
            any("every attempted exit" in msg for msg in warnings),
            f"Expected 'every attempted exit' warning when all exits failed cert check: {warnings}",
        )
        self.assertEqual(exit_a.connects, 1)
        self.assertEqual(exit_b.connects, 1)
        self.assertEqual(exit_a.http_requests, 0)
        self.assertEqual(exit_b.http_requests, 0)
        # Neither exit may be banned globally or per-host for the site's bad certificate.
        for node in (node_a, node_b):
            self.assertEqual(node.failure_count, 0)
            self.assertEqual(node.global_cooldown_until, 0.0)
            self.assertEqual(node.host_cooldowns, {})
            self.assertTrue(node.is_available_for("good.test", time.time()))
            self.assertTrue(node.is_available_for("badcert.test", time.time()))

    def test_item2_mitmdump_client_keeps_proxy_ca_while_upstream_checks_site_cert(self):
        """Item 2 wire check: Client trusts mitmproxy's own CA while mitmdump rejects rogue exit cert."""
        mitmdump_cmd = _find_mitmdump_cmd()
        if mitmdump_cmd is None:
            self.skipTest("mitmdump (or uvx mitmproxy) is not available")

        mitm_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nMITM-STOLEN"
        real_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nREAL-ORIGIN"
        rogue_exit = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["untrusted"]), mitm_resp)
        honest_exit = _FakeConnectTLSExit(_make_server_ssl_context(self.certs["good"]), real_resp)
        self.addCleanup(rogue_exit.close)
        self.addCleanup(honest_exit.close)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            proxy_port = s.getsockname()[1]

        confdir = tempfile.mkdtemp(prefix="mitm-tls-wire-")
        self.addCleanup(shutil.rmtree, confdir, True)
        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smart_proxy.py")

        env = os.environ.copy()
        env.update(
            {
                "UPSTREAM_PROXIES": f"http://127.0.0.1:{rogue_exit.port},http://127.0.0.1:{honest_exit.port}",
                "ADAPTER_URL": "",
                "PROXY_AUTH": "",
                "SSL_CERT_FILE": self.certs["ca"][0],
            }
        )
        cmd = [
            *mitmdump_cmd,
            "--mode", f"regular@{proxy_port}",
            "-s", script_path,
            "--set", f"confdir={confdir}",
            "--set", "connection_strategy=lazy",
            "--set", "upstream_cert=false",
            "--set", "block_global=false",
            "--set", "rawtcp=false",
            "--set", "websocket=false",
            "--set", "flow_detail=0",
        ]
        log_path = os.path.join(confdir, "mitmdump.log")
        with open(log_path, "w") as log_f:
            proc = subprocess.Popen(cmd, env=env, stdout=log_f, stderr=subprocess.STDOUT)
            try:
                ca_path = os.path.join(confdir, "mitmproxy-ca-cert.pem")
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    if os.path.exists(ca_path):
                        try:
                            with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.5):
                                break
                        except OSError:
                            pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("mitmdump did not start in time")

                client_ctx = ssl.create_default_context(cafile=ca_path)
                raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
                raw.settimeout(5.0)
                try:
                    raw.sendall(b"CONNECT good.test:443 HTTP/1.1\r\nHost: good.test:443\r\n\r\n")
                    connect_reply = b""
                    while b"\r\n\r\n" not in connect_reply:
                        chunk = raw.recv(4096)
                        if not chunk:
                            break
                        connect_reply += chunk
                    self.assertIn(b"200", connect_reply)
                    with client_ctx.wrap_socket(raw, server_hostname="good.test") as tls_client:
                        tls_client.settimeout(5.0)
                        tls_client.sendall(b"GET /secret HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n")
                        data = b""
                        while True:
                            chunk = tls_client.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                    self.assertTrue(data.startswith(b"HTTP/1.1 200 "), f"unexpected reply: {data!r}")
                    self.assertIn(b"REAL-ORIGIN", data)
                    self.assertNotIn(b"MITM-STOLEN", data)
                finally:
                    with contextlib.suppress(OSError):
                        raw.close()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


class TestBlameClockAndWaveDedup(unittest.TestCase):
    def setUp(self):
        self.pool = smart_proxy.StickyLatencyPool()
        p = patch.object(smart_proxy, "pool", self.pool)
        p.start()
        self.addCleanup(p.stop)

    def test_item3_queue_delay_is_not_blamed_on_healthy_exit_after_connect(self):
        """Item 3: Queue wait before worker start must not eat the attempt clock or blame a healthy exit."""
        healthy_exit = _FakePlainHTTPExit(status=200, body=b"HEALTHY", response_delay_s=0.20)
        self.addCleanup(healthy_exit.close)
        node = smart_proxy.ProxyNode("http", "127.0.0.1", healthy_exit.port, tier=smart_proxy.PRIMARY_NODE_TIER)
        self.pool.update_nodes([node])
        addon = smart_proxy.SmartProxyAddon()

        gate = threading.Event()
        single_exec = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.addCleanup(single_exec.shutdown, wait=False)
        blocker = single_exec.submit(gate.wait, 5.0)

        async def run():
            flow = _make_flow("http://healthy.test/data", client_id="item3-normal")

            async def release_after_queue_delay():
                await asyncio.sleep(0.35)
                gate.set()

            with patch.object(smart_proxy, "_WORKER_EXECUTOR", single_exec), patch.object(
                smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.45
            ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 3.0), patch.object(
                smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 1
            ):
                releaser = asyncio.create_task(release_after_queue_delay())
                await addon.request(flow)
                await releaser
            return flow

        try:
            flow = asyncio.run(run())
        finally:
            gate.set()
            blocker.result(timeout=2.0)

        self.assertEqual(flow.response.status_code, 200)
        self.assertEqual(flow.response.content, b"HEALTHY")
        self.assertEqual(node.failure_count, 0)
        self.assertEqual(node.global_cooldown_until, 0.0)
        self.assertEqual(node.host_cooldowns, {})

        # Tight global budget subcase: queue delay leaves less than nominal window after connect ->
        # request times out on global budget, still zero blame on healthy exit.
        gate2 = threading.Event()
        blocker2 = single_exec.submit(gate2.wait, 5.0)
        slow_reply_exit = _FakePlainHTTPExit(status=200, body=b"LATE", response_delay_s=0.40)
        self.addCleanup(slow_reply_exit.close)
        tight_node = smart_proxy.ProxyNode("http", "127.0.0.1", slow_reply_exit.port, tier=smart_proxy.PRIMARY_NODE_TIER)
        self.pool.nodes = [tight_node]
        self.pool.current_nodes.clear()

        async def run_tight_budget():
            flow2 = _make_flow("http://healthy-tight.test/data", client_id="item3-tight")

            async def release_late():
                await asyncio.sleep(0.90)
                gate2.set()

            with patch.object(smart_proxy, "_WORKER_EXECUTOR", single_exec), patch.object(
                smart_proxy, "INITIAL_REQUEST_TIMEOUT", 1.0
            ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 1.15), patch.object(
                smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 1
            ):
                releaser = asyncio.create_task(release_late())
                await addon.request(flow2)
                await releaser
            return flow2

        try:
            flow2 = asyncio.run(run_tight_budget())
        finally:
            gate2.set()
            blocker2.result(timeout=2.0)

        self.assertEqual(slow_reply_exit.requests, 1, "worker must have connected and sent request before budget expired")
        self.assertEqual(flow2.response.status_code, 504)
        self.assertEqual(tight_node.failure_count, 0)
        self.assertEqual(tight_node.global_cooldown_until, 0.0)
        self.assertNotIn("healthy-tight.test", tight_node.host_cooldowns)

    def test_item4_dead_exit_is_still_blamed_on_retry_window_after_queue_delay(self):
        """Item 4: A dead exit on a retry window must get its full connect window after queue delay and be blamed."""
        flaky_exit = _FakePlainHTTPExit(status=503, body=b"RETRY", response_delay_s=0.0)
        self.addCleanup(flaky_exit.close)

        flaky_node = smart_proxy.ProxyNode(
            "http", "127.0.0.1", flaky_exit.port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=10.0
        )
        dead_node = smart_proxy.ProxyNode(
            "http", "127.0.0.1", 8099, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=50.0
        )
        self.pool.update_nodes([flaky_node, dead_node])
        addon = smart_proxy.SmartProxyAddon()

        single_exec = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.addCleanup(single_exec.shutdown, wait=False)
        real_create_connection = socket.create_connection
        dead_connect_entered = threading.Event()
        stop_dead_connect = threading.Event()
        self.addCleanup(stop_dead_connect.set)

        def create_conn_with_dead_node(address, *args, **kwargs):
            if address == ("127.0.0.1", dead_node.port):
                dead_connect_entered.set()
                timeout = args[0] if args else kwargs.get("timeout", 2.0)
                stop_dead_connect.wait(timeout if timeout is not None else 2.0)
                raise TimeoutError("dead exit never accepted")
            return real_create_connection(address, *args, **kwargs)

        # Hold the single executor thread briefly right before attempt 2 (the retry window) runs.
        orig_run = smart_proxy._run_attempt_sync
        blocker_holder = []

        def intercept_run(flow, node, *args, **kwargs):
            result = orig_run(flow, node, *args, **kwargs)
            if node.key == flaky_node.key:
                # Queue a 0.15s blocker directly behind attempt 1 so attempt 2 waits in the executor queue.
                blocker_holder.append(single_exec.submit(time.sleep, 0.15))
            return result

        flow = _make_flow("http://retry-dead.test/item", client_id="item4-dead-retry")
        with patch.object(smart_proxy, "_WORKER_EXECUTOR", single_exec), patch.object(
            smart_proxy, "_run_attempt_sync", side_effect=intercept_run
        ), patch.object(socket, "create_connection", side_effect=create_conn_with_dead_node), patch.object(
            smart_proxy, "INITIAL_REQUEST_TIMEOUT", 2.0
        ), patch.object(smart_proxy, "REPLAY_TIMEOUT", 0.45), patch.object(
            smart_proxy, "UPSTREAM_CONNECT_TIMEOUT", 10.0
        ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 5.0), patch.object(
            smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 2
        ), patch.object(smart_proxy, "COOLDOWN_SECONDS", 600):
            asyncio.run(addon.request(flow))

        for fut in blocker_holder:
            fut.result(timeout=2.0)

        self.assertTrue(dead_connect_entered.is_set(), "retry attempt never reached dead exit connect()")
        self.assertEqual(flow.response.status_code, 504)
        self.assertEqual(dead_node.failure_count, 1, "dead exit escaped blame after queue delay on retry window")
        self.assertGreater(dead_node.global_cooldown_until, time.time())
        self.assertEqual(dead_node.global_failure_streak, 1)

    def test_item5_inflight_connect_timeouts_after_first_cooldown_expires_count_as_one_stall(self):
        """Item 5: In-flight requests from one long stall must not escalate 5s -> 15s when timing out after 5s."""
        node = smart_proxy.ProxyNode("http", "127.0.0.1", 8085, tier=smart_proxy.PRIMARY_NODE_TIER)
        self.pool.update_nodes([node])

        # Simulate steady traffic: 6 requests all started between t=1000..1008 before the first timeout at t=1010.
        # Every one of them captured generation=0 and global_failure_wave=0 at start.
        start_gen = node.health_generation
        start_wave = node.global_failure_wave

        with patch.object(smart_proxy, "COOLDOWN_SECONDS", 600):
            # Request 0 times out at t=1010.0 -> 5s cooldown until 1015.0, streak=1.
            with patch.object(smart_proxy.time, "time", return_value=1010.0):
                first = self.pool.mark_global_failed(
                    node,
                    expected_generation=start_gen,
                    connect_timeout=True,
                    expected_failure_wave=start_wave,
                )
            self.assertTrue(first)
            self.assertEqual(node.global_failure_streak, 1)
            self.assertAlmostEqual(node.global_cooldown_until, 1015.0, delta=0.01)

            # Requests 1..3 time out during the 5s cooldown (t=1011, 1013, 1014.5) -> ignored.
            for ts in (1011.0, 1013.0, 1014.5):
                with patch.object(smart_proxy.time, "time", return_value=ts):
                    applied = self.pool.mark_global_failed(
                        node,
                        expected_generation=start_gen,
                        connect_timeout=True,
                        expected_failure_wave=start_wave,
                    )
                self.assertFalse(applied)

            # Requests 4..5 were ALREADY in flight before t=1010 and time out AFTER 1015.0 (t=1015.5, 1018.0).
            # They belong to the same stall wave (start_wave=0) and MUST NOT escalate cooldown to 15s.
            for ts in (1015.5, 1018.0):
                with patch.object(smart_proxy.time, "time", return_value=ts):
                    applied = self.pool.mark_global_failed(
                        node,
                        expected_generation=start_gen,
                        connect_timeout=True,
                        expected_failure_wave=start_wave,
                    )
                self.assertFalse(
                    applied,
                    f"in-flight straggler at t={ts} wrongly escalated the same stall into a new wave",
                )

            self.assertEqual(node.failure_count, 1)
            self.assertEqual(node.global_failure_streak, 1)
            self.assertAlmostEqual(node.global_cooldown_until, 1015.0, delta=0.01)

            # A brand-new probe started AFTER the 5s cooldown captured the new wave (1) and DOES escalate to 15s.
            new_wave = node.global_failure_wave
            self.assertNotEqual(new_wave, start_wave)
            with patch.object(smart_proxy.time, "time", return_value=1025.5):
                second_wave = self.pool.mark_global_failed(
                    node,
                    expected_generation=start_gen,
                    connect_timeout=True,
                    expected_failure_wave=new_wave,
                )
            self.assertTrue(second_wave)
            self.assertEqual(node.global_failure_streak, 2)
            self.assertAlmostEqual(node.global_cooldown_until - 1025.5, 15.0, delta=0.01)


if __name__ == "__main__":
    unittest.main()
