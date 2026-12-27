"""No log output of a real mitmdump may contain query values or address logins."""

import asyncio
import base64
import contextlib
import logging
import os
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from test_smart_proxy_tls_and_blame import _find_mitmdump_cmd

import smart_proxy

QUERY = "user_id=made-up-id&api_key=made-up-key&login=made-up-login&password_hash=made-up-hash"
LOGIN = "made-up-user:made-up-password"
SECRETS = [pair.split("=")[1] for pair in QUERY.split("&")] + LOGIN.split(":")


class _Exit(socketserver.ThreadingTCPServer):
    """Upstream exit that records each request line and answers in one fixed way."""

    daemon_threads = True

    def __init__(self, reply):
        self.request_lines = []
        self.reply = reply
        super().__init__(("127.0.0.1", 0), _ExitHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class _ExitHandler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().decode().strip()
        while self.rfile.readline().strip():
            pass
        self.server.request_lines.append(line)
        if self.server.reply == "garbage":
            # The client library quotes a bad status line in its exception text.
            self.wfile.write(f"{line}\r\n\r\n".encode())
        elif self.server.reply == "hang":
            time.sleep(4)
        else:
            target = line.split()[1]
            self.wfile.write(
                f"HTTP/1.1 302 Found\r\nLocation: {target}\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n".encode()
            )


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def _mitmdump(command, args, env, port):
    """Run a real mitmdump with the addon. The yielded list receives all its output on exit."""
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smart_proxy.py")
    output = []
    with tempfile.TemporaryDirectory() as tmp, open(os.path.join(tmp, "log"), "w+") as log:
        process = subprocess.Popen(
            [
                *command, "--listen-host", "127.0.0.1", "-s", script,
                "--set", f"confdir={tmp}", "--set", "connection_strategy=lazy", *args,
            ],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 30
            while True:
                with contextlib.suppress(OSError):
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                assert time.monotonic() < deadline, "mitmdump did not start"
                time.sleep(0.1)
            yield output
        finally:
            process.terminate()
            process.wait(timeout=10)
            log.seek(0)
            output.append(log.read())


def _leave_early(port, data):
    """Send an unfinished message and disconnect."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(data)
        time.sleep(0.3)


def _socks5_sign_in(port, data):
    """Offer user/password sign-in, send `data` for it, and disconnect."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"\x05\x01\x02")
        assert sock.recv(2) == b"\x05\x02"
        sock.sendall(data)
        time.sleep(0.3)


def _send_bad_client_hello(port, login, payload):
    """Open a tunnel, then send a TLS handshake record that is not a ClientHello."""
    hello = b"\x01\x00\x00" + bytes([len(payload)]) + payload
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(
            f"CONNECT origin.test:443 HTTP/1.1\r\nProxy-Authorization: Basic {login}\r\n\r\n".encode()
        )
        assert b" 200 " in sock.recv(4096)
        sock.sendall(b"\x16\x03\x01" + len(hello).to_bytes(2) + hello)
        time.sleep(0.3)


def _send(port, request_line):
    with socket.create_connection(("127.0.0.1", port), timeout=20) as sock:
        sock.sendall(f"{request_line}\r\nHost: origin.test\r\nConnection: close\r\n\r\n".encode())
        response = b""
        with contextlib.suppress(ConnectionResetError):
            while chunk := sock.recv(4096):
                response += chunk
    return response.decode()


class TestLogRedaction(unittest.TestCase):
    def test_no_secret_reaches_any_log_output(self):
        mitmdump = _find_mitmdump_cmd()
        if not mitmdump:
            self.skipTest("mitmdump is not installed")
        exits = [_Exit("garbage"), _Exit("hang"), _Exit("redirect")]
        for server in exits:
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        port = _free_port()
        env = {
            **os.environ,
            "UPSTREAM_PROXIES": ",".join(f"http://{LOGIN}@127.0.0.1:{e.server_address[1]}" for e in exits),
            "ADAPTER_URL": "",
            "PROXY_AUTH": "",
            "INITIAL_REQUEST_TIMEOUT": "2",
            "REPLAY_TIMEOUT": "2",
        }
        args = ["-p", str(port), "--set", "termlog_verbosity=debug", "--set", "flow_detail=4"]

        with _mitmdump(mitmdump, args, env, port) as output:
            response = _send(port, f"GET http://origin.test/some/path?{QUERY} HTTP/1.1")
            # mitmproxy rejects these, and logs the line it rejected.
            _send(port, f"GET http://{LOGIN}@origin.test/some/path?{QUERY} HTTP/1.1")
            _send(port, f"CONNECT {LOGIN}@origin.test:443 HTTP/1.1")
            for target in (
                f"http://origin.test/some/path?broken {QUERY}",
                f"http://origin.test/some/path? {QUERY}",
                f"?{QUERY}",
                f"http://origin.test/some/path?a=1 via {QUERY}",
                f"http://origin.test/some/path?a=1 HTTP/1.1&{QUERY}",
                f"http://made-up-user:made-up?password@origin.test/?{QUERY}",
                f"http://made-up-user:made-up /password@origin.test/?{QUERY}",
            ):
                _send(port, f"GET {target} HTTP/1.1")
            # A client that leaves early gets its raw bytes quoted too.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(f"GET http://{LOGIN}@origin.test/?{QUERY} HTTP/1.1\r\n".encode())
                time.sleep(0.3)
            time.sleep(0.3)
        output = output[0]

        # Upstream traffic and the client response are unchanged.
        for server in exits:
            self.assertEqual(server.request_lines, [f"GET http://origin.test/some/path?{QUERY} HTTP/1.1"])
        self.assertIn(f"Location: http://origin.test/some/path?{QUERY}", response)

        self.assertEqual([s for s in SECRETS if s in output], [], output)

        # What is needed to find faults is still there.
        for expected in (
            f"Attempt 1 for GET http://origin.test/some/path via http://127.0.0.1:{exits[0].server_address[1]} (timeout 2.0s, budget left ",
            "destination failure via",
            "BadStatusLine",
            "Attempt 2 for GET http://origin.test/some/path via",
            "Attempt 3 for GET http://origin.test/some/path via",
            "hit asyncio timeout (2.0s)",
            "302 Found",
            "Bad HTTP request line",
            "CONNECT origin.test:443",
            "before completing request headers: b'GET http://origin.test/",
        ):
            self.assertIn(expected, output)

    def test_early_disconnect_logs_no_header_or_socks5_login(self):
        mitmdump = _find_mitmdump_cmd()
        if not mitmdump:
            self.skipTest("mitmdump is not installed")
        http_port, socks_port = _free_port(), _free_port()
        env = {**os.environ, "UPSTREAM_PROXIES": "", "ADAPTER_URL": "", "PROXY_AUTH": "user:made-up-pass"}
        args = ["--mode", f"regular@{http_port}", "--mode", f"socks5@{socks_port}"]
        basic = base64.b64encode(LOGIN.encode()).decode()

        # Default log level.
        with _mitmdump(mitmdump, args, env, http_port) as output:
            _leave_early(
                http_port,
                f"CONNECT origin.test:443 HTTP/1.1\r\nProxy-Authorization: Basic {basic}\r\n".encode(),
            )
            _leave_early(
                http_port,
                b"GET http://origin.test/p HTTP/1.1\r\nAuthorization: Bearer made-up-token\r\n"
                b"Cookie: session=made-up-cookie\r\n",
            )
            # A request line cut inside the login has no "@" to find it by.
            _leave_early(http_port, b"GET http://made-up-user:made-up-password")
            _socks5_sign_in(socks_port, b"\x01\x04user\x20made-up-socks-pass")
            _socks5_sign_in(
                socks_port,
                # Signed in, then an unsupported BIND request with bytes after it.
                b"\x01\x04user\x0cmade-up-pass\x05\x02\x00\x03made-up-payload",
            )
            _send_bad_client_hello(
                http_port, base64.b64encode(b"user:made-up-pass").decode(), b"made-up-tls-secret"
            )
            time.sleep(0.3)
        output = output[0]

        secrets = [b"made-up-tls-secret".hex(), basic, "made-up-token", "made-up-cookie", "made-up-user", "made-up-password",
                   "made-up-socks-pass", "made-up-payload", "made-up-pass"]
        self.assertEqual([s for s in secrets if s in output], [], output)
        for expected in (
            "before completing request headers: b'CONNECT origin.test:443 ...'",
            "before completing request headers: b'GET http://origin.test/p ...'",
            "before completing request headers: b'...'",
            "before completing SOCKS5 handshake: b'...'",
            "Unsupported SOCKS5 request: b'...'",
            "Cannot parse ClientHello: ...",
        ):
            self.assertIn(expected, output)

    def test_path_with_a_space_is_not_logged_past_the_query(self):
        # HTTP/2 lets a raw space into the path, and the HTTP client then quotes it in its error.
        server = _Exit("redirect")
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for url in (
            "http://origin.test/p?a=1 api_key=made-up-key",
            "http://origin.test/p a#api_key=made-up-key",
            "http://origin.test/p#a api_key=made-up-key",
        ):
            with self.subTest(url=url):
                pool = smart_proxy.StickyLatencyPool()
                pool.update_nodes([smart_proxy.ProxyNode("http", "127.0.0.1", server.server_address[1])])
                flow = MagicMock(metadata={}, response=None)
                flow.request.method = "GET"
                flow.request.pretty_host = "origin.test"
                flow.request.url = url
                flow.request.headers = {}
                flow.request.content = b""
                flow.client_conn = MagicMock(connected=True, id="space-client")
                with patch.object(smart_proxy, "pool", pool), patch.object(smart_proxy, "PROXY_AUTH", ""):
                    with self.assertLogs("smart_proxy") as logs:
                        asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
                output = "\n".join(logs.output)
                self.assertNotIn("made-up-key", output)
                self.assertIn("Attempt 1 for GET http://origin.test/p", output)
                self.assertIn("InvalidURL", output)

    def test_only_the_secret_part_of_a_message_is_removed(self):
        for message, logged in (
            (
                "failed fetching 'http://origin.test/p?api_key=a'b)c' (status 502)",
                "failed fetching 'http://origin.test/p' (status 502)",
            ),
            ("GET /p?k=made-up via exit (timeout 2.0s)", "GET /p via exit (timeout 2.0s)"),
            ("GET http://origin.test/p?k=made\u00a0up", "GET http://origin.test/p"),
            ("\x1b[1mhttp://origin.test/p?k=made-up\x1b[0m 200", "\x1b[1mhttp://origin.test/p\x1b[0m 200"),
            ("    location: next?token=made-up", "    location: next"),
            ("Error#123: connection reset, retry? no", "Error#123: connection reset, retry? no"),
            ("Item foo#bar failed with TimeoutError", "Item foo#bar failed with TimeoutError"),
            ("cannot reach http://user:made/up@origin.test/p", "cannot reach http://origin.test/p"),
            ("cannot reach user:made/up@origin.test:8080", "cannot reach origin.test:8080"),
            ("upstream=user:made/up@origin.test:8080", "upstream=origin.test:8080"),
            ("failed (user:made/up@origin.test:8080)", "failed (origin.test:8080)"),
            ("proxy <user:made/up@origin.test:8080>", "proxy <origin.test:8080>"),
            ("cannot reach //user:made/up@origin.test/p", "cannot reach //origin.test/p"),
            ("b'GET //user:made/up@origin.test/p HTTP/1.1\\r\\n'", "b'GET //origin.test/p ...'"),
            ("b'GET //user:made?up@origin.test/p HTTP/1.1\\r\\n'", "b'GET  ...'"),
            # Ordinary text with a "b" next to a quote stays whole.
            *(
                (kept, kept)
                for kept in (
                    "Attempt 1 for GET http://origin.test/a/b'c via exit (timeout 2.0s)",
                    "Attempt 1 for GET http://origin.test/a-b'c via exit (timeout 2.0s)",
                    "Error: option 'b' failed with TimeoutError",
                    'Item "b" failed with 503',
                    "State: {'a': 'b', 'status': 502}",
                    "metadata:1234abcd ok (20261227) Cannot parse ClientHello: bad record",
                )
            ),
            (
                f"Log({'Client closed: ' + repr(b'a' + bytes([39, 34]) + b'made-up')!r}, info)",
                "Log('Client closed: b\\'...",
            ),
            ("GET https://origin.test/@name (timeout 2.0s)", "GET https://origin.test/@name (timeout 2.0s)"),
            (
                "Received invalid header name: b'made-up\\' \"' from client, refusing",
                "Received invalid header name: b'...' from client, refusing",
            ),
            (
                'Bad HTTP request line: b"GET /p?k=a\'made-up HTTP/1.1"',
                'Bad HTTP request line: b"GET /p ..."',
            ),
            ("Unexpected data from server: b'made-up", "Unexpected data from server: b'..."),
            ("DataReceived(client, b'made-up')", "DataReceived(client, b'...')"),
            ("Log('rejected: b\\'made-up\\'', info)", "Log('rejected: b\\'..."),
            ("error_code:0, additional_data:6d616465>", "error_code:0, additional_data:...>"),
            ("not enough data: '6d616465'", "not enough data: '...'"),
            ("Cannot parse QUIC header: Malformed head (6d6164652d757021)", "Cannot parse QUIC header: Malformed head (...)"),
            ("Cannot parse QUIC header: short (6d6164652d757021)", "Cannot parse QUIC header: short (...)"),
            ("Cannot parse ClientHello: short (6d6164652d757021)", "Cannot parse ClientHello: short (...)"),
            ("roaming not supported. (6d6164652d757021)", "roaming not supported. (...)"),
            ("Cannot parse ClientHello: 160301006d616465", "Cannot parse ClientHello: ..."),
        ):
            with self.subTest(message=message), self.assertLogs("redaction") as logs:
                logging.getLogger("redaction").warning(message)
            self.assertEqual(logs.records[0].getMessage(), logged)


if __name__ == "__main__":
    unittest.main()
