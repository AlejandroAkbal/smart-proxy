import asyncio
import contextlib
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

# Reuse the repository's mitmproxy compatibility bootstrap before importing smart_proxy.
import test_smart_proxy_resilience_v2  # noqa: F401

import smart_proxy


def _pick_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _find_mitmdump() -> str | None:
    candidate = Path(sys.executable).parent / "mitmdump"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return shutil.which("mitmdump")


def _read_rss_kib(pid: int) -> int:
    status_path = Path(f"/proc/{pid}/status")
    for line in status_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise RuntimeError(f"VmRSS not found for pid {pid}")


def _recv_until(sock: socket.socket, marker: bytes, limit: int = 65536) -> bytes:
    buf = bytearray()
    while marker not in buf and len(buf) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _create_temp_cert(tmpdir: str, cn: str = "destination.test") -> tuple[str, str]:
    cert = os.path.join(tmpdir, f"{cn}.crt")
    key = os.path.join(tmpdir, f"{cn}.key")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN={cn}",
            "-addext",
            f"subjectAltName=DNS:{cn},IP:127.0.0.1",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


class _RawHTTPUpstream:
    """Minimal TCP proxy server responding to plain HTTP requests (fixed bytes or handler)."""

    def __init__(self, response):
        self.response = response
        self.requests_seen = 0
        self._stop = threading.Event()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.requests_seen += 1
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket):
        try:
            conn.settimeout(2.0)
            req = _recv_until(conn, b"\r\n\r\n")
            if callable(self.response):
                self.response(conn, req, self._stop)
            else:
                conn.sendall(self.response)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def close(self):
        self._stop.set()
        with contextlib.suppress(OSError):
            self.sock.close()
        self.thread.join(timeout=2)


class _ConnectTLSUpstream:
    """Local HTTP proxy supporting plain HTTP and real CONNECT+TLS tunnels."""

    def __init__(self, response, tls_context: ssl.SSLContext):
        self.response = response
        self.tls_context = tls_context
        self.connects_seen = 0
        self.requests_seen = 0
        self._stop = threading.Event()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket):
        active = conn
        try:
            conn.settimeout(3.0)
            head = _recv_until(conn, b"\r\n\r\n")
            if not head:
                return
            if head.startswith(b"CONNECT "):
                self.connects_seen += 1
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                active = self.tls_context.wrap_socket(conn, server_side=True)
                active.settimeout(3.0)
                req = _recv_until(active, b"\r\n\r\n")
            else:
                req = head
            self.requests_seen += 1
            if callable(self.response):
                self.response(active, req, self._stop)
            else:
                active.sendall(self.response)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                active.close()
            if active is not conn:
                with contextlib.suppress(OSError):
                    conn.close()

    def close(self):
        self._stop.set()
        with contextlib.suppress(OSError):
            self.sock.close()
        self.thread.join(timeout=2)


def _make_flow(url: str = "http://destination.test/resource", method: str = "GET"):
    flow = MagicMock()
    flow.request.method = method
    flow.request.pretty_host = "destination.test"
    flow.request.scheme = "https" if url.startswith("https://") else "http"
    flow.request.url = url
    flow.request.headers = {}
    flow.request.content = b""
    flow.metadata = {}
    flow.response = None
    flow.client_conn = MagicMock(connected=True, id="client-1xx-test")
    return flow


class TestUpstream1xxHandling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl binary is required for CONNECT+TLS tests")
        cls._cert_dir = tempfile.mkdtemp(prefix="smart-proxy-tls-unit-")
        cert, key = _create_temp_cert(cls._cert_dir, cn="destination.test")
        cls._cert_path = cert
        cls._old_ssl_cert_file = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = cert
        cls.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls_context.load_cert_chain(cert, key)

    @classmethod
    def tearDownClass(cls):
        if cls._old_ssl_cert_file is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = cls._old_ssl_cert_file
        shutil.rmtree(cls._cert_dir, ignore_errors=True)

    def setUp(self):
        self.old_nodes = smart_proxy.pool.nodes
        self.old_current = smart_proxy.pool.current_nodes
        smart_proxy.pool.nodes = []
        smart_proxy.pool.current_nodes = {}

    def tearDown(self):
        smart_proxy.pool.nodes = self.old_nodes
        smart_proxy.pool.current_nodes = self.old_current

    def test_plain_http_101_cools_down_site_only_and_retries_healthy_node(self):
        rogue = _RawHTTPUpstream(b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n")
        healthy = _RawHTTPUpstream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        )
        try:
            rogue_node = smart_proxy.ProxyNode("http", "127.0.0.1", rogue.port, ema_latency_ms=10.0)
            healthy_node = smart_proxy.ProxyNode("http", "127.0.0.1", healthy.port, ema_latency_ms=50.0)
            smart_proxy.pool.nodes = [rogue_node, healthy_node]

            flow = _make_flow("http://destination.test/item")
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertIsNotNone(flow.response)
            self.assertEqual(flow.response.status_code, 200)
            self.assertEqual(flow.response.content, b"OK")
            self.assertEqual(rogue_node.failure_count, 0)
            self.assertEqual(rogue_node.global_cooldown_until, 0.0)
            self.assertGreater(rogue_node.host_cooldowns.get("destination.test", 0.0), time.time())
            self.assertEqual(smart_proxy.pool.current_nodes.get("destination.test"), healthy_node)
        finally:
            rogue.close()
            healthy.close()

    def test_all_upstreams_returning_101_returns_504_never_101(self):
        rogue = _RawHTTPUpstream(b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n")
        try:
            rogue_node = smart_proxy.ProxyNode("http", "127.0.0.1", rogue.port, ema_latency_ms=10.0)
            smart_proxy.pool.nodes = [rogue_node]

            flow = _make_flow("http://destination.test/item")
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertIsNotNone(flow.response)
            self.assertEqual(flow.response.status_code, 504)
            self.assertNotEqual(flow.response.status_code, 101)
            self.assertEqual(rogue_node.global_cooldown_until, 0.0)
            self.assertGreater(rogue_node.host_cooldowns.get("destination.test", 0.0), time.time())
        finally:
            rogue.close()

    def test_hop_by_hop_headers_are_not_forwarded_in_any_casing(self):
        seen = []

        def capture(conn, req, _stop):
            seen.append(req.lower())
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")

        upstream = _RawHTTPUpstream(capture)
        try:
            smart_proxy.pool.nodes = [smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port)]
            for upgrade, auth in (("Upgrade", "Proxy-Authorization"), ("upgrade", "proxy-authorization")):
                with self.subTest(upgrade=upgrade):
                    seen.clear()
                    flow = _make_flow("http://destination.test/item")
                    flow.request.headers[upgrade] = "websocket"
                    flow.request.headers[auth] = "Basic dGVzdDp0ZXN0"
                    flow.request.headers["X-Keep"] = "yes"
                    asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
                    self.assertEqual(flow.response.status_code, 200)
                    self.assertEqual(len(seen), 1)
                    self.assertNotIn(b"\r\nupgrade:", seen[0])
                    self.assertNotIn(b"proxy-authorization:", seen[0])
                    self.assertIn(b"\r\nx-keep: yes", seen[0])
                    self.assertEqual(seen[0].count(b"\r\nhost:"), 1)
        finally:
            upstream.close()

    def test_https_connect_tls_101_is_rejected_with_domain_scoped_quarantine(self):
        rogue = _ConnectTLSUpstream(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            self.tls_context,
        )
        try:
            node = smart_proxy.ProxyNode("http", "127.0.0.1", rogue.port, ema_latency_ms=10.0)
            smart_proxy.pool.nodes = [node]
            flow = _make_flow("https://destination.test/ws")

            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertEqual(rogue.connects_seen, 1)
            self.assertEqual(rogue.requests_seen, 1)
            self.assertIsNotNone(flow.response)
            self.assertEqual(flow.response.status_code, 504)
            self.assertEqual(node.failure_count, 0)
            self.assertEqual(node.global_cooldown_until, 0.0)
            self.assertGreater(node.host_cooldowns.get("destination.test", 0.0), time.time())
        finally:
            rogue.close()

    def test_http_103_then_200_returns_200_without_cooldown(self):
        def split_103_then_200(conn, _req, _stop):
            conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n")
            time.sleep(0.02)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")

        combined_payload = (
            b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        )
        for label, handler in (("combined", combined_payload), ("split", split_103_then_200)):
            with self.subTest(framing=label):
                upstream = _RawHTTPUpstream(handler)
                try:
                    node = smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port, ema_latency_ms=10.0)
                    smart_proxy.pool.nodes = [node]
                    smart_proxy.pool.current_nodes = {}

                    flow = _make_flow("http://destination.test/hints")
                    asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

                    self.assertIsNotNone(flow.response)
                    self.assertEqual(flow.response.status_code, 200)
                    self.assertEqual(flow.response.content, b"OK")
                    self.assertIsNone(flow.response.headers.get("link"))
                    self.assertEqual(node.failure_count, 0)
                    self.assertEqual(node.global_cooldown_until, 0.0)
                    self.assertEqual(node.host_cooldowns, {})
                    self.assertEqual(smart_proxy.pool.current_nodes.get("destination.test"), node)
                finally:
                    upstream.close()

    def test_https_connect_tls_103_then_200_returns_200_without_cooldown(self):
        payload = (
            b"HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload; as=script\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        )
        upstream = _ConnectTLSUpstream(payload, self.tls_context)
        try:
            node = smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port, ema_latency_ms=10.0)
            smart_proxy.pool.nodes = [node]

            flow = _make_flow("https://destination.test/hints")
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertEqual(upstream.connects_seen, 1)
            self.assertIsNotNone(flow.response)
            self.assertEqual(flow.response.status_code, 200)
            self.assertEqual(flow.response.content, b"OK")
            self.assertIsNone(flow.response.headers.get("link"))
            self.assertEqual(node.failure_count, 0)
            self.assertEqual(node.global_cooldown_until, 0.0)
            self.assertEqual(node.host_cooldowns, {})
            self.assertEqual(smart_proxy.pool.current_nodes.get("destination.test"), node)
        finally:
            upstream.close()

    def test_multiple_interim_100_102_103_then_200_succeeds_without_cooldown(self):
        payload = (
            b"HTTP/1.1 100 Continue\r\n\r\n"
            b"HTTP/1.1 102 Processing\r\n\r\n"
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDONE"
        )
        upstream = _RawHTTPUpstream(payload)
        try:
            node = smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port, ema_latency_ms=10.0)
            smart_proxy.pool.nodes = [node]

            flow = _make_flow("http://destination.test/multi-1xx")
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertEqual(flow.response.status_code, 200)
            self.assertEqual(flow.response.content, b"DONE")
            self.assertIsNone(flow.response.headers.get("link"))
            self.assertEqual(node.failure_count, 0)
            self.assertEqual(node.global_cooldown_until, 0.0)
            self.assertEqual(node.host_cooldowns, {})
        finally:
            upstream.close()

    def test_bare_103_followed_by_eof_returns_504(self):
        upstream = _RawHTTPUpstream(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
        try:
            node = smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port, ema_latency_ms=10.0)
            smart_proxy.pool.nodes = [node]

            flow = _make_flow("http://destination.test/bare-103")
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertEqual(flow.response.status_code, 504)
        finally:
            upstream.close()

    def test_endless_fast_103_stream_hits_interim_bound_within_deadline(self):
        def flood_103(conn, _req, stop):
            chunk = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
            for _ in range(500):
                if stop.is_set():
                    break
                try:
                    conn.sendall(chunk)
                except OSError:
                    break

        upstream = _RawHTTPUpstream(flood_103)
        try:
            node = smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port, ema_latency_ms=10.0)
            flow = _make_flow("http://destination.test/flood-103")
            started = time.monotonic()
            with self.assertRaises(smart_proxy.UpstreamFetchError) as ctx:
                smart_proxy._fetch_upstream_sync(flow, node, timeout=2.0)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 1.0)
            self.assertIn("Too many interim 1xx responses", str(ctx.exception))
        finally:
            upstream.close()

    def test_endless_slow_1xx_streams_end_within_deadline(self):
        for status_line in (b"HTTP/1.1 100 Continue\r\n\r\n", b"HTTP/1.1 103 Early Hints\r\n\r\n"):
            with self.subTest(status_line=status_line):
                def slow_stream(conn, _req, stop, line=status_line):
                    for _ in range(25):
                        if stop.is_set():
                            break
                        try:
                            conn.sendall(line)
                        except OSError:
                            break
                        time.sleep(0.15)

                upstream = _RawHTTPUpstream(slow_stream)
                try:
                    node = smart_proxy.ProxyNode("http", "127.0.0.1", upstream.port, ema_latency_ms=10.0)
                    flow = _make_flow("http://destination.test/slow-1xx")
                    started = time.monotonic()
                    with self.assertRaises(smart_proxy.UpstreamFetchError):
                        smart_proxy._fetch_upstream_sync(flow, node, timeout=0.7)
                    elapsed = time.monotonic() - started
                    self.assertLess(elapsed, 1.3, f"Slow 1xx stream exceeded deadline ({elapsed:.2f}s)")
                finally:
                    upstream.close()

    def test_dockerfile_disables_rawtcp_and_websocket(self):
        dockerfile = (Path(__file__).resolve().parent / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("rawtcp=false", dockerfile)
        self.assertIn("websocket=false", dockerfile)


class _MitmdumpHarness:
    """Runs real mitmdump with the Dockerfile entrypoint flags and a direct-connect trap."""

    def __init__(self, mitmdump: str, upstream_port: int, ssl_cert_file: str | None = None):
        self.mitmdump = mitmdump
        self.upstream_port = upstream_port
        self.ssl_cert_file = ssl_cert_file
        self.http_port = _pick_port()
        self.socks_port = _pick_port()
        self.tmpdir = tempfile.mkdtemp(prefix="smart-proxy-wire-test-")
        self.log_path = os.path.join(self.tmpdir, "mitmdump.log")
        self.ca_path = os.path.join(self.tmpdir, "mitmproxy-ca-cert.pem")
        self.dest_conns: list[tuple[str, int]] = []
        self._stop_dest = threading.Event()
        self._dest_srv = socket.socket()
        self._dest_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._dest_srv.bind(("127.0.0.1", 0))
        self._dest_srv.listen(8)
        self._dest_srv.settimeout(0.2)
        self.dest_port = self._dest_srv.getsockname()[1]
        self._dest_thread = threading.Thread(target=self._serve_dest, daemon=True)
        self.proc: subprocess.Popen | None = None
        self._log_f = None
        self.log_bytes = b""

    def _serve_dest(self):
        while not self._stop_dest.is_set():
            try:
                c, addr = self._dest_srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.dest_conns.append(addr)
            try:
                c.settimeout(2.0)
                c.recv(4096)
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    c.close()

    def __enter__(self):
        self._dest_thread.start()
        script_path = str(Path(__file__).resolve().parent / "smart_proxy.py")
        env = os.environ.copy()
        env["UPSTREAM_PROXIES"] = f"http://127.0.0.1:{self.upstream_port}"
        env["ADAPTER_URL"] = ""
        env["PROXY_AUTH"] = ""
        if self.ssl_cert_file:
            env["SSL_CERT_FILE"] = self.ssl_cert_file

        self._log_f = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [
                self.mitmdump,
                "--mode", f"regular@{self.http_port}",
                "--mode", f"socks5@{self.socks_port}",
                "-s", script_path,
                "--set", f"confdir={self.tmpdir}",
                "--set", "connection_strategy=lazy",
                "--set", "upstream_cert=false",
                "--set", "block_global=false",
                "--set", "tcp_timeout=35",
                "--set", "rawtcp=false",
                "--set", "websocket=false",
            ],
            env=env,
            stdout=self._log_f,
            stderr=subprocess.STDOUT,
        )

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            ready = True
            for port in (self.http_port, self.socks_port):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        pass
                except OSError:
                    ready = False
                    break
            if ready and os.path.exists(self.ca_path):
                return self
            time.sleep(0.1)
        raise RuntimeError("mitmdump did not become ready in time")

    def __exit__(self, exc_type, exc, tb):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self._log_f is not None:
            self._log_f.close()
        self._stop_dest.set()
        with contextlib.suppress(OSError):
            self._dest_srv.close()
        self._dest_thread.join(timeout=2)
        self.log_bytes = Path(self.log_path).read_bytes() if os.path.exists(self.log_path) else b""
        shutil.rmtree(self.tmpdir, ignore_errors=True)


class TestMitmdumpWireRegressions(unittest.TestCase):
    """End-to-end wire regressions against real mitmdump with Dockerfile flags."""

    @classmethod
    def setUpClass(cls):
        cls.mitmdump = _find_mitmdump()
        if not cls.mitmdump:
            raise unittest.SkipTest("mitmdump binary is not installed in this environment")
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl binary is required for CONNECT+TLS wire tests")
        cls._cert_dir = tempfile.mkdtemp(prefix="smart-proxy-tls-wire-")
        cert, key = _create_temp_cert(cls._cert_dir, cn="destination.test")
        cls.cert_path = cert
        cls.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls_context.load_cert_chain(cert, key)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._cert_dir, ignore_errors=True)

    def _assert_no_loop_and_flat_memory(self, harness: _MitmdumpHarness, rss_before: int, rss_after: int):
        self.assertEqual(len(harness.dest_conns), 0, "Proxy leaked a direct connection to destination")
        self.assertEqual(harness.log_bytes.count(b"-> tcp ->"), 0, "Proxy entered TCPLayer infinite loop")
        self.assertEqual(harness.log_bytes.count(b"server connect"), 0, "Proxy opened direct server connect")
        self.assertLess(
            rss_after - rss_before,
            4096,
            f"Proxy RSS grew unexpectedly: {rss_before} KiB -> {rss_after} KiB",
        )

    def test_http_101_no_loop_no_direct_connect_flat_memory(self):
        rogue = _RawHTTPUpstream(b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n")
        try:
            with (
                _MitmdumpHarness(self.mitmdump, rogue.port) as harness,
                socket.create_connection(("127.0.0.1", harness.http_port), timeout=5.0) as client,
            ):
                client.settimeout(5.0)
                client.sendall(
                    f"GET http://127.0.0.1:{harness.dest_port}/probe HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{harness.dest_port}\r\n\r\n".encode()
                )
                resp = client.recv(4096)
                self.assertTrue(resp.startswith(b"HTTP/1.1 504 "), f"Expected 504, got {resp!r}")
                self.assertNotIn(b"101 Switching Protocols", resp)
                rss_before = _read_rss_kib(harness.proc.pid)
                with contextlib.suppress(OSError):
                    client.sendall(b"GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                time.sleep(1.5)
                rss_after = _read_rss_kib(harness.proc.pid)
            self._assert_no_loop_and_flat_memory(harness, rss_before, rss_after)
        finally:
            rogue.close()

    def test_connect_tls_101_no_loop_no_direct_connect_flat_memory(self):
        rogue = _ConnectTLSUpstream(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n",
            self.tls_context,
        )
        try:
            with _MitmdumpHarness(self.mitmdump, rogue.port, ssl_cert_file=self.cert_path) as harness:
                raw_sock = socket.create_connection(("127.0.0.1", harness.http_port), timeout=5.0)
                raw_sock.settimeout(5.0)
                try:
                    raw_sock.sendall(
                        f"CONNECT 127.0.0.1:{harness.dest_port} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{harness.dest_port}\r\n\r\n".encode()
                    )
                    connect_reply = _recv_until(raw_sock, b"\r\n\r\n")
                    self.assertIn(b"200", connect_reply)

                    client_ctx = ssl.create_default_context(cafile=harness.ca_path)
                    with client_ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_client:
                        tls_client.settimeout(5.0)
                        tls_client.sendall(
                            f"GET /probe HTTP/1.1\r\nHost: 127.0.0.1:{harness.dest_port}\r\n\r\n".encode()
                        )
                        resp = tls_client.recv(4096)
                        self.assertTrue(resp.startswith(b"HTTP/1.1 504 "), f"Expected 504, got {resp!r}")
                        self.assertNotIn(b"101 Switching Protocols", resp)
                        rss_before = _read_rss_kib(harness.proc.pid)
                        with contextlib.suppress(OSError):
                            tls_client.sendall(b"GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                        time.sleep(1.5)
                        rss_after = _read_rss_kib(harness.proc.pid)
                finally:
                    with contextlib.suppress(OSError):
                        raw_sock.close()
            self._assert_no_loop_and_flat_memory(harness, rss_before, rss_after)
        finally:
            rogue.close()

    def test_socks5_101_no_loop_no_direct_connect_flat_memory(self):
        rogue = _RawHTTPUpstream(b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n")
        try:
            with (
                _MitmdumpHarness(self.mitmdump, rogue.port) as harness,
                socket.create_connection(("127.0.0.1", harness.socks_port), timeout=5.0) as client,
            ):
                client.settimeout(5.0)
                client.sendall(b"\x05\x01\x00")
                self.assertEqual(client.recv(2), b"\x05\x00")
                client.sendall(
                    b"\x05\x01\x00\x01"
                    + socket.inet_aton("127.0.0.1")
                    + struct.pack("!H", harness.dest_port)
                )
                reply = client.recv(10)
                self.assertEqual(reply[:2], b"\x05\x00")

                client.sendall(
                    f"GET /probe HTTP/1.1\r\nHost: 127.0.0.1:{harness.dest_port}\r\n\r\n".encode()
                )
                resp = client.recv(4096)
                self.assertTrue(resp.startswith(b"HTTP/1.1 504 "), f"Expected 504, got {resp!r}")
                self.assertNotIn(b"101 Switching Protocols", resp)
                rss_before = _read_rss_kib(harness.proc.pid)
                with contextlib.suppress(OSError):
                    client.sendall(b"GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                time.sleep(1.5)
                rss_after = _read_rss_kib(harness.proc.pid)
            self._assert_no_loop_and_flat_memory(harness, rss_before, rss_after)
        finally:
            rogue.close()

    def test_supported_client_paths_and_103_with_rawtcp_websocket_disabled(self):
        def route_response(conn, req, _stop):
            first_line = req.split(b"\r\n", 1)[0]
            if b"/early-hints" in first_line:
                conn.sendall(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n"
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHINTS"
                )
            elif b"/ws" in first_line:
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                )
            else:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                )

        upstream = _ConnectTLSUpstream(route_response, self.tls_context)
        try:
            with _MitmdumpHarness(self.mitmdump, upstream.port, ssl_cert_file=self.cert_path) as harness:
                client_ctx = ssl.create_default_context(cafile=harness.ca_path)

                # 1. Plain HTTP 200 and 103-then-200
                for path, expected_body in (("/ok", b"OK"), ("/early-hints", b"HINTS")):
                    with socket.create_connection(("127.0.0.1", harness.http_port), timeout=5.0) as sock:
                        sock.settimeout(5.0)
                        sock.sendall(
                            f"GET http://127.0.0.1:{harness.dest_port}{path} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{harness.dest_port}\r\nConnection: close\r\n\r\n".encode()
                        )
                        data = _recv_until(sock, expected_body)
                        self.assertTrue(data.startswith(b"HTTP/1.1 200 "), f"HTTP {path}: {data!r}")
                        self.assertIn(expected_body, data)

                # 2. HTTP CONNECT + TLS 200 and 103-then-200
                for path, expected_body in (("/ok", b"OK"), ("/early-hints", b"HINTS")):
                    raw_sock = socket.create_connection(("127.0.0.1", harness.http_port), timeout=5.0)
                    raw_sock.settimeout(5.0)
                    try:
                        raw_sock.sendall(
                            f"CONNECT 127.0.0.1:{harness.dest_port} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{harness.dest_port}\r\n\r\n".encode()
                        )
                        self.assertIn(b"200", _recv_until(raw_sock, b"\r\n\r\n"))
                        with client_ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock:
                            tls_sock.settimeout(5.0)
                            tls_sock.sendall(
                                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{harness.dest_port}\r\n"
                                f"Connection: close\r\n\r\n".encode()
                            )
                            data = _recv_until(tls_sock, expected_body)
                            self.assertTrue(data.startswith(b"HTTP/1.1 200 "), f"HTTPS {path}: {data!r}")
                            self.assertIn(expected_body, data)
                    finally:
                        with contextlib.suppress(OSError):
                            raw_sock.close()

                # 3. SOCKS5 plain HTTP and intercepted HTTPS
                with socket.create_connection(("127.0.0.1", harness.socks_port), timeout=5.0) as sock:
                    sock.settimeout(5.0)
                    sock.sendall(b"\x05\x01\x00")
                    self.assertEqual(sock.recv(2), b"\x05\x00")
                    sock.sendall(
                        b"\x05\x01\x00\x01"
                        + socket.inet_aton("127.0.0.1")
                        + struct.pack("!H", harness.dest_port)
                    )
                    self.assertEqual(sock.recv(10)[:2], b"\x05\x00")
                    sock.sendall(
                        f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{harness.dest_port}\r\nConnection: close\r\n\r\n".encode()
                    )
                    data = _recv_until(sock, b"OK")
                    self.assertTrue(data.startswith(b"HTTP/1.1 200 "), f"SOCKS5 HTTP: {data!r}")

                raw_sock = socket.create_connection(("127.0.0.1", harness.socks_port), timeout=5.0)
                raw_sock.settimeout(5.0)
                try:
                    raw_sock.sendall(b"\x05\x01\x00")
                    self.assertEqual(raw_sock.recv(2), b"\x05\x00")
                    raw_sock.sendall(
                        b"\x05\x01\x00\x01"
                        + socket.inet_aton("127.0.0.1")
                        + struct.pack("!H", harness.dest_port)
                    )
                    self.assertEqual(raw_sock.recv(10)[:2], b"\x05\x00")
                    with client_ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock:
                        tls_sock.settimeout(5.0)
                        tls_sock.sendall(
                            f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{harness.dest_port}\r\n"
                            f"Connection: close\r\n\r\n".encode()
                        )
                        data = _recv_until(tls_sock, b"OK")
                        self.assertTrue(data.startswith(b"HTTP/1.1 200 "), f"SOCKS5 HTTPS: {data!r}")
                finally:
                    with contextlib.suppress(OSError):
                        raw_sock.close()

                # 4. Non-HTTP protocol over SOCKS5 is rejected without direct connect
                with socket.create_connection(("127.0.0.1", harness.socks_port), timeout=5.0) as sock:
                    sock.settimeout(5.0)
                    sock.sendall(b"\x05\x01\x00")
                    self.assertEqual(sock.recv(2), b"\x05\x00")
                    sock.sendall(
                        b"\x05\x01\x00\x01"
                        + socket.inet_aton("127.0.0.1")
                        + struct.pack("!H", harness.dest_port)
                    )
                    self.assertEqual(sock.recv(10)[:2], b"\x05\x00")
                    sock.sendall(b"SSH-2.0-test\r\n")
                    self.assertEqual(sock.recv(16), b"")

                # 5. WebSocket upgrade request returns 504 (never supported by upstream relay)
                with socket.create_connection(("127.0.0.1", harness.http_port), timeout=5.0) as sock:
                    sock.settimeout(5.0)
                    sock.sendall(
                        f"GET http://127.0.0.1:{harness.dest_port}/ws HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{harness.dest_port}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        f"Sec-WebSocket-Version: 13\r\n\r\n".encode()
                    )
                    resp = sock.recv(4096)
                    self.assertTrue(resp.startswith(b"HTTP/1.1 504 "), f"WS upgrade: {resp!r}")

            self.assertEqual(len(harness.dest_conns), 0, "Supported path test leaked direct connect")
            self.assertEqual(harness.log_bytes.count(b"-> tcp ->"), 0)
            self.assertEqual(harness.log_bytes.count(b"server connect"), 0)
        finally:
            upstream.close()


if __name__ == "__main__":
    unittest.main()
