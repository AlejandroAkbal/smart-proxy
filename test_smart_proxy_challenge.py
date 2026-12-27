"""Which answers count as a block, checked through the request hook with two local exits."""

import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from mitmproxy import http

import smart_proxy
from selftest import COMPRESS

DOMAIN = "selftest.invalid"
FILLER = b"<p>Ordinary text.</p>" * 2500
WIDGET_PAGE = (
    b"<html><head><title>Sign up</title>"
    b'<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
    b'<script src="https://www.google.com/recaptcha/api.js"></script>'
    b'<script src="https://js.hcaptcha.com/1/api.js"></script>'
    b'<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>'
    b'<script src="/cdn-cgi/scripts/x/cloudflare-static/email-decode.min.js"></script>'
    b"</head><body>" + FILLER + b"</body></html>"
)
ARTICLE_PAGE = b"<html><body><h1>How a captcha works as a security check</h1>" + FILLER + b"</body></html>"
GOOD_PAGE = b"<html><body>The page of the second exit.</body></html>"


class Exit:
    """A local stand-in for an upstream proxy that always gives the same answer."""

    def __init__(self, test, status, body, headers=()):
        self.hits = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits += 1
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        self.node = smart_proxy.ProxyNode("http", *server.server_address)


class ChallengeTests(unittest.TestCase):
    def request(self, first, second):
        pool = smart_proxy.StickyLatencyPool()
        pool.update_nodes([first.node, second.node])
        pool.set_current_node(DOMAIN, first.node)
        flow = mock.Mock(response=None, metadata={})
        flow.request = http.Request.make("GET", f"http://{DOMAIN}/")
        with mock.patch.object(smart_proxy, "pool", pool):
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
            current = pool.get_current_or_best(DOMAIN)
        return flow.response, current

    def assert_delivered_by_first_exit(self, page):
        for encoding in (None, *COMPRESS):
            with self.subTest(encoding):
                body = COMPRESS[encoding](page) if encoding else page
                headers = [("Content-Encoding", encoding)] if encoding else []
                first, second = Exit(self, 200, body, headers), Exit(self, 200, GOOD_PAGE)
                response, current = self.request(first, second)
                self.assertEqual(response.content, page)
                self.assertEqual((first.hits, second.hits), (1, 0))
                self.assertIs(current, first.node)
                self.assertNotIn(DOMAIN, first.node.host_cooldowns)

    def assert_moved_to_second_exit(self, status, body, headers=()):
        first, second = Exit(self, status, body, headers), Exit(self, 200, GOOD_PAGE)
        response, current = self.request(first, second)
        self.assertEqual(response.content, GOOD_PAGE)
        self.assertEqual((first.hits, second.hits), (1, 1))
        self.assertIs(current, second.node)
        self.assertIn(DOMAIN, first.node.host_cooldowns)

    def test_page_with_captcha_widgets_is_delivered(self):
        self.assert_delivered_by_first_exit(WIDGET_PAGE)

    def test_article_about_captchas_is_delivered(self):
        self.assert_delivered_by_first_exit(ARTICLE_PAGE)

    def test_robot_check_page_with_status_200_moves_on(self):
        for text in (b"<title>Just a moment...</title>", b"unusual traffic", b"You are temporarily blocked"):
            with self.subTest(text):
                self.assert_moved_to_second_exit(200, b"<html>" + text + b"</html>")

    def test_challenge_header_moves_on_with_any_status(self):
        for status in (200, 401, 403):
            with self.subTest(status):
                self.assert_moved_to_second_exit(status, b"<html></html>", [("cf-mitigated", "challenge")])


if __name__ == "__main__":
    unittest.main()
