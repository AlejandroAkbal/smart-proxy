"""No log output of a real mitmdump may contain query values or address logins."""

import asyncio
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
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smart_proxy.py")

        with tempfile.TemporaryDirectory() as tmp, open(os.path.join(tmp, "log"), "w+") as log:
            process = subprocess.Popen(
                [
                    *mitmdump, "--listen-host", "127.0.0.1", "-p", str(port), "-s", script,
                    "--set", f"confdir={tmp}", "--set", "connection_strategy=lazy",
                    "--set", "termlog_verbosity=debug", "--set", "flow_detail=4",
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
                    self.assertLess(time.monotonic(), deadline, "mitmdump did not start")
                    time.sleep(0.1)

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
            finally:
                process.terminate()
                process.wait(timeout=10)
            log.seek(0)
            output = log.read()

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

    def test_path_with_a_space_is_not_logged_past_the_query(self):
        # HTTP/2 lets a raw space into the path, and the HTTP client then quotes it in its error.
        server = _Exit("redirect")
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        pool = smart_proxy.StickyLatencyPool()
        pool.update_nodes([smart_proxy.ProxyNode("http", "127.0.0.1", server.server_address[1])])
        flow = MagicMock(metadata={}, response=None)
        flow.request.method = "GET"
        flow.request.pretty_host = "origin.test"
        flow.request.url = "http://origin.test/p?a=1 api_key=made-up-key"
        flow.request.headers = {}
        flow.request.content = b""
        flow.client_conn = MagicMock(connected=True, id="space-client")
        with patch.object(smart_proxy, "pool", pool), patch.object(smart_proxy, "PROXY_AUTH", ""):
            with self.assertLogs("smart_proxy") as logs:
                asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        output = "\n".join(logs.output)
        self.assertNotIn("made-up-key", output)
        self.assertIn("Attempt 1 for GET http://origin.test/p via", output)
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
        ):
            with self.subTest(message=message), self.assertLogs("redaction") as logs:
                logging.getLogger("redaction").warning(message)
            self.assertEqual(logs.records[0].getMessage(), logged)


if __name__ == "__main__":
    unittest.main()
