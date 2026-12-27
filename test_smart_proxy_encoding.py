"""Compressed upstream bodies, checked on the real mitmproxy response object."""

import asyncio
import unittest
from compression import zstd
from unittest import mock

from mitmproxy import http

import smart_proxy
from selftest import COMPRESS, PAGE, fetch


class EncodingTests(unittest.TestCase):
    def assert_original_kept(self, response, encoding, body):
        self.assertEqual(response.headers["content-encoding"], encoding)
        self.assertEqual(response.raw_content, body)
        self.assertEqual(response.headers["content-length"], str(len(body)))

    def test_success_page_arrives_decompressed(self):
        for encoding, compress in COMPRESS.items():
            with self.subTest(encoding):
                response = fetch(200, encoding, compress(PAGE))
                self.assertNotIn("content-encoding", response.headers)
                self.assertEqual(response.raw_content, PAGE)

    def test_error_page_is_compressed_once(self):
        for encoding, compress in COMPRESS.items():
            with self.subTest(encoding):
                response = fetch(403, encoding, compress(PAGE))
                self.assert_original_kept(response, encoding, compress(PAGE))
                self.assertEqual(response.content, PAGE)

    def test_multi_frame_zstd_is_read_completely(self):
        response = fetch(200, "zstd", zstd.compress(PAGE) + zstd.compress(PAGE))
        self.assertEqual(response.raw_content, PAGE + PAGE)

    def test_body_that_cannot_be_decompressed_keeps_original_bytes(self):
        bomb = zstd.compress(b"0" * (smart_proxy.MAX_DECOMPRESSED_BYTES + 1))
        for name, body in {
            "bomb": bomb,
            "truncated": zstd.compress(PAGE)[:-4],
            "damaged": b"not zstd",
        }.items():
            with self.subTest(name):
                self.assert_original_kept(fetch(200, "zstd", body), "zstd", body)

    def test_request_hook_delivers_a_damaged_body(self):
        response = fetch(200, "zstd", b"not zstd")
        flow = mock.Mock(response=None, metadata={})
        flow.request = http.Request.make("GET", "http://selftest.invalid/")
        node = smart_proxy.ProxyNode("http", "127.0.0.1", 9)
        with (
            mock.patch.object(smart_proxy, "pool", smart_proxy.StickyLatencyPool()),
            mock.patch.object(smart_proxy, "_run_attempt_sync", return_value=response),
        ):
            smart_proxy.pool.update_nodes([node])
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        self.assertIs(flow.response, response)


if __name__ == "__main__":
    unittest.main()
