"""Image build self-test: compressed pages go through the live fetch path and must stay readable."""

import gzip
import threading
from compression import zstd
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import brotli
from mitmproxy import http

import smart_proxy

PAGE = b"<html>self-test page</html>" * 100
COMPRESS = {"gzip": gzip.compress, "br": brotli.compress, "zstd": zstd.compress}


def fetch(status: int, encoding: str, body: bytes) -> http.Response:
    """Fetches `body` from a local stand-in for an upstream proxy."""

    class Upstream(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Encoding", encoding)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class Flow:
        request = http.Request.make("GET", "http://selftest.invalid/")

    with ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            node = smart_proxy.ProxyNode("http", *server.server_address)
            return smart_proxy._fetch_upstream_sync(Flow(), node, timeout=5)
        finally:
            server.shutdown()


if __name__ == "__main__":
    for encoding, compress in COMPRESS.items():
        for status in (200, 403):
            # .content is one decompression by mitmproxy, as a client does it.
            if fetch(status, encoding, compress(PAGE)).content != PAGE:
                raise SystemExit(f"self-test failed: {status} {encoding} page is unreadable")
    print("self-test passed: gzip, br, zstd for 200 and 403")
