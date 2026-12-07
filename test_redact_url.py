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
        self.assertEqual(_redact_url("http://h/p?monkey=1&keyword=2"), "http://h/p?monkey=1&keyword=2")

    def test_html_escaped_separator(self):
        self.assertEqual(_redact_url("http://h/p?a=1&amp;api_key=zzz&amp;b=2"), "http://h/p?a=1&amp;api_key=REDACTED&amp;b=2")

    def test_non_string_input(self):
        self.assertEqual(_redact_url(ValueError("failed https://h/p?token=zzz")), "failed https://h/p?token=REDACTED")


if __name__ == "__main__":
    unittest.main()
