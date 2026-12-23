import asyncio
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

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


class _RawHTTPUpstream:
    """Minimal TCP server returning a fixed raw HTTP response per accepted connection."""

    def __init__(self, raw_response: bytes):
        self.raw_response = raw_response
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
            try:
                conn.settimeout(1.0)
                conn.recv(4096)
                conn.sendall(self.raw_response)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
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


class TestReject1xxUpstreamResponses(unittest.TestCase):
    def setUp(self):
        self.old_nodes = smart_proxy.pool.nodes
        self.old_current = smart_proxy.pool.current_nodes
        smart_proxy.pool.nodes = []
        smart_proxy.pool.current_nodes = {}

    def tearDown(self):
        smart_proxy.pool.nodes = self.old_nodes
        smart_proxy.pool.current_nodes = self.old_current

    def test_plain_http_101_quarantines_proxy_globally_and_retries_healthy_node(self):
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
            self.assertGreater(rogue_node.failure_count, 0)
            self.assertGreater(rogue_node.global_cooldown_until, time.time())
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
            self.assertGreater(rogue_node.global_cooldown_until, time.time())
        finally:
            rogue.close()

    def test_interim_103_from_upstream_is_also_rejected(self):
        rogue = _RawHTTPUpstream(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
        try:
            rogue_node = smart_proxy.ProxyNode("http", "127.0.0.1", rogue.port, ema_latency_ms=10.0)
            smart_proxy.pool.nodes = [rogue_node]

            flow = _make_flow("http://destination.test/item")
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

            self.assertEqual(flow.response.status_code, 504)
        finally:
            rogue.close()

    def test_https_101_is_rejected_with_domain_scoped_quarantine(self):
        node = smart_proxy.ProxyNode("http", "127.0.0.1", 8080, ema_latency_ms=10.0)
        smart_proxy.pool.nodes = [node]
        flow = _make_flow("https://destination.test/ws")

        mock_resp = MagicMock()
        mock_resp.status_code = 101
        mock_resp.content = b""
        mock_resp.headers = {"upgrade": "websocket"}

        with patch.object(smart_proxy, "_fetch_upstream_sync", return_value=mock_resp):
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

        self.assertIsNotNone(flow.response)
        self.assertEqual(flow.response.status_code, 504)
        self.assertEqual(node.failure_count, 0)
        self.assertEqual(node.global_cooldown_until, 0.0)
        self.assertGreater(node.host_cooldowns.get("destination.test", 0.0), time.time())

    def test_dockerfile_disables_rawtcp_and_websocket(self):
        dockerfile = (Path(__file__).resolve().parent / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("rawtcp=false", dockerfile)
        self.assertIn("websocket=false", dockerfile)


class TestMitmdumpSocks5101Regression(unittest.TestCase):
    """End-to-end wire regression against real mitmdump verifying no TCP loop or direct connect."""

    def test_socks5_upstream_101_does_not_open_direct_tcp_or_loop(self):
        mitmdump = _find_mitmdump()
        if not mitmdump:
            self.skipTest("mitmdump binary is not installed in this environment")

        rogue = _RawHTTPUpstream(b"HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n")
        dest_conns: list[tuple[str, int]] = []
        stop_dest = threading.Event()
        dest_srv = socket.socket()
        dest_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        dest_srv.bind(("127.0.0.1", 0))
        dest_srv.listen(8)
        dest_srv.settimeout(0.2)
        dest_port = dest_srv.getsockname()[1]

        def serve_dest():
            while not stop_dest.is_set():
                try:
                    c, addr = dest_srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                dest_conns.append(addr)
                try:
                    c.settimeout(2.0)
                    c.recv(4096)
                except OSError:
                    pass
                finally:
                    c.close()

        dest_thread = threading.Thread(target=serve_dest, daemon=True)
        dest_thread.start()

        http_port = _pick_port()
        socks_port = _pick_port()
        tmpdir = tempfile.mkdtemp(prefix="smart-proxy-101-test-")
        log_path = os.path.join(tmpdir, "mitmdump.log")
        script_path = str(Path(__file__).resolve().parent / "smart_proxy.py")

        env = os.environ.copy()
        env["UPSTREAM_PROXIES"] = f"http://127.0.0.1:{rogue.port}"
        env["ADAPTER_URL"] = ""
        env["PROXY_AUTH"] = ""

        proc = None
        try:
            with open(log_path, "wb") as log_f:
                proc = subprocess.Popen(
                    [
                        mitmdump,
                        "--mode", f"regular@{http_port}",
                        "--mode", f"socks5@{socks_port}",
                        "-s", script_path,
                        "--set", f"confdir={tmpdir}",
                        "--set", "connection_strategy=lazy",
                        "--set", "upstream_cert=false",
                        "--set", "block_global=false",
                        "--set", "tcp_timeout=35",
                        "--set", "rawtcp=false",
                        "--set", "websocket=false",
                    ],
                    env=env,
                    stdout=log_f,
                    stderr=subprocess.STDOUT,
                )

                for _ in range(60):
                    try:
                        with socket.create_connection(("127.0.0.1", socks_port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    self.fail("mitmdump did not listen on SOCKS5 port in time")

                with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as client:
                    client.settimeout(5.0)
                    client.sendall(b"\x05\x01\x00")
                    self.assertEqual(client.recv(2), b"\x05\x00")
                    client.sendall(
                        b"\x05\x01\x00\x01"
                        + socket.inet_aton("127.0.0.1")
                        + struct.pack("!H", dest_port)
                    )
                    reply = client.recv(10)
                    self.assertEqual(reply[:2], b"\x05\x00")

                    client.sendall(
                        f"GET /probe HTTP/1.1\r\nHost: 127.0.0.1:{dest_port}\r\n\r\n".encode()
                    )
                    resp = client.recv(4096)
                    self.assertTrue(
                        resp.startswith(b"HTTP/1.1 504 "),
                        f"Expected HTTP 504 response, got {resp!r}",
                    )
                    self.assertNotIn(b"101 Switching Protocols", resp)

                    # Send follow-up bytes (ignore broken pipe if connection already closed cleanly).
                    try:
                        client.sendall(b"GET /next HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    except OSError:
                        pass
                    time.sleep(1.0)
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            stop_dest.set()
            try:
                dest_srv.close()
            except OSError:
                pass
            dest_thread.join(timeout=2)
            rogue.close()
            log_bytes = Path(log_path).read_bytes() if os.path.exists(log_path) else b""
            shutil.rmtree(tmpdir, ignore_errors=True)

        self.assertEqual(len(dest_conns), 0, "Proxy leaked a direct connection to the destination")
        self.assertEqual(log_bytes.count(b"-> tcp ->"), 0, "Proxy entered TCPLayer infinite loop")
        self.assertEqual(log_bytes.count(b"server connect"), 0, "Proxy opened direct server connect")


if __name__ == "__main__":
    unittest.main()
