import unittest

# Reuse the repository's mitmproxy compatibility bootstrap before importing smart_proxy.
import test_smart_proxy_resilience_v2  # noqa: F401

from smart_proxy import _redact_url


class RedactUrlTests(unittest.TestCase):
    def test_secret_params_redacted_others_untouched(self):
        url = "https://example.test/index.php?page=dapi&tags=cat&user_id=U123&api_key=K456&limit=12"
        self.assertEqual(
            _redact_url(url),
            "https://example.test/index.php?page=dapi&tags=cat&user_id=REDACTED&api_key=REDACTED&limit=12",
        )

    def test_first_param_and_case_insensitive(self):
        self.assertEqual(_redact_url("http://h/p?Token=abc&x=1"), "http://h/p?Token=REDACTED&x=1")
        self.assertEqual(_redact_url("http://h/p?x=1&API_KEY=abc#frag"), "http://h/p?x=1&API_KEY=REDACTED#frag")

    def test_no_query_unchanged(self):
        self.assertEqual(_redact_url("https://example.test/a/b"), "https://example.test/a/b")
        self.assertEqual(_redact_url("https://example.test/key=1"), "https://example.test/key=1")

    def test_similar_names_not_redacted(self):
        self.assertEqual(
            _redact_url("http://h/p?tags=cat&page=2&limit=5&q=abc"),
            "http://h/p?tags=cat&page=2&limit=5&q=abc",
        )

    def test_html_escaped_separator(self):
        self.assertEqual(_redact_url("http://h/p?a=1&amp;api_key=zzz&amp;b=2"), "http://h/p?a=1&amp;api_key=REDACTED&amp;b=2")

    def test_non_string_input(self):
        self.assertEqual(_redact_url(ValueError("failed https://h/p?token=zzz")), "failed https://h/p?token=REDACTED")

    def test_percent_encoded_names(self):
        for name in ("api%5Fkey", "user%5Fid", "%61pi_key", "%41PI_KEY", "api%5fkey"):
            with self.subTest(name=name):
                self.assertEqual(_redact_url(f"http://h/p?a=1&{name}=FAKE123&b=2"), f"http://h/p?a=1&{name}=REDACTED&b=2")

    def test_array_names(self):
        self.assertEqual(_redact_url("http://h/p?api_key[]=FAKE1&b=2"), "http://h/p?api_key[]=REDACTED&b=2")
        self.assertEqual(_redact_url("http://h/p?api_key%5B%5D=FAKE1&b=2"), "http://h/p?api_key%5B%5D=REDACTED&b=2")
        self.assertEqual(_redact_url("http://h/p?x=1&token%5b%5d=FAKE1"), "http://h/p?x=1&token%5b%5d=REDACTED")

    def test_nested_url_in_param(self):
        self.assertEqual(
            _redact_url("http://h/p?redirect=http%3A%2F%2Fx.test%2Fa%3Fapi_key%3DFAKE9%26b%3D1&z=2"),
            "http://h/p?redirect=http%3A%2F%2Fx.test%2Fa%3Fapi_key%3DREDACTED%26b%3D1&z=2",
        )
        self.assertEqual(
            _redact_url("http://h/p?next=%2Fa%3fx%3d1%26Token%3dFAKE9"),
            "http://h/p?next=%2Fa%3fx%3d1%26Token%3dREDACTED",
        )

    def test_name_variants(self):
        for name in ("api-key", "apikey", "API_KEY", "access_token", "x-auth-token", "client_secret", "passwd",
                     "password", "pwd", "signature", "sig", "sessionid", "session_id", "auth", "user_id",
                     "userid", "uid", "login", "private-key"):
            with self.subTest(name=name):
                self.assertEqual(_redact_url(f"http://h/p?{name}=FAKE&o=1"), f"http://h/p?{name}=REDACTED&o=1")

    def test_userinfo(self):
        self.assertEqual(_redact_url("http://user:pw123@host.test/p?a=1"), "http://REDACTED@host.test/p?a=1")
        self.assertEqual(_redact_url("socks5://tok@10.0.0.1:1080"), "socks5://REDACTED@10.0.0.1:1080")
        self.assertEqual(_redact_url("https://host.test/a@b?e=x@y"), "https://host.test/a@b?e=x@y")


class AccessLogTests(unittest.TestCase):
    def test_response_hook_logs_redacted_url(self):
        import asyncio
        import time
        from types import SimpleNamespace
        import smart_proxy

        flow = SimpleNamespace(
            request=SimpleNamespace(method="GET", url="http://h/p?api_key=FAKESECRET&tags=cat"),
            response=SimpleNamespace(status_code=200),
            metadata={"start_time": time.monotonic()},
            error=None,
        )
        with self.assertLogs("smart_proxy", level="INFO") as cm:
            asyncio.run(smart_proxy.SmartProxyAddon.response(smart_proxy.SmartProxyAddon.__new__(smart_proxy.SmartProxyAddon), flow))
            flow.response = None
            flow.error = SimpleNamespace(msg="boom http://h/p?token=FAKESECRET")
            asyncio.run(smart_proxy.SmartProxyAddon.error(smart_proxy.SmartProxyAddon.__new__(smart_proxy.SmartProxyAddon), flow))
        out = "\n".join(cm.output)
        self.assertNotIn("FAKESECRET", out)
        self.assertIn("GET http://h/p?api_key=REDACTED&tags=cat -> 200", out)
        self.assertIn("ERR boom http://h/p?token=REDACTED", out)


if __name__ == "__main__":
    unittest.main()
