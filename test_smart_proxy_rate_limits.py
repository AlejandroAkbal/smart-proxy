import asyncio
import time
import unittest
from unittest.mock import patch

import test_smart_proxy_pool_capacity as capacity  # installs mitmproxy stubs

import smart_proxy

LIMITED = "destination.test"


class TestRateLimitParsing(unittest.TestCase):
    def test_valid_rules_and_warnings(self):
        raw = (" E621.net=1.5:1, e926.net=2 ,e621.net=9,static1.e621.net=1,net=1,"
               "slow.com=0.001,bad.com=fast,inf.com=inf,=1,noequals,e621.net/=1")
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            limits = smart_proxy._parse_rate_limits(raw)
        self.assertEqual(limits, {"e621.net": (1.5, 1.0), "e926.net": (2.0, 1.0)})
        text = "\n".join(logs.output)
        self.assertEqual(len(logs.records), 9)
        for needle in ("duplicate rule", "TLD-only", "use 'e621.net'", "rps >= 0.01"):
            self.assertIn(needle, text)
        self.assertEqual(smart_proxy._parse_rate_limits(""), {})


class TestRateLimitBuckets(unittest.TestCase):
    def test_listed_domain_has_own_bucket_and_others_share_the_legacy_one(self):
        node = smart_proxy.ProxyNode("http", "10.0.0.1", 8080, rate_limit_rps=1.0, tokens=1.0)
        with patch.object(smart_proxy, "RATE_LIMITS", {"e621.net": (1.0, 2.0)}):
            self.assertTrue(node.try_consume_token("e621.net"))
            self.assertTrue(node.try_consume_token("e621.net"))
            self.assertFalse(node.try_consume_token("e621.net"))
            self.assertAlmostEqual(node.seconds_to_token(time.time(), "e621.net"), 1.0, delta=0.05)
            # e621 never touched the shared bucket; gelbooru and paheal still share it.
            self.assertTrue(node.try_consume_token("gelbooru.com"))
            self.assertFalse(node.try_consume_token("paheal.net"))

    def test_each_node_has_its_own_budget(self):
        nodes = [smart_proxy.ProxyNode("http", f"10.0.0.{i}", 8080) for i in range(3)]
        with patch.object(smart_proxy, "RATE_LIMITS", {"e621.net": (1.5, 1.0)}):
            grants = [n.try_consume_token("e621.net") for n in nodes for _ in range(2)]
        self.assertEqual(grants, [True, False] * 3)


class TestRateLimitRequests(unittest.TestCase):
    setUp = capacity.TestPoolCapacity.setUp
    node = capacity.TestPoolCapacity.node
    flow = capacity.TestPoolCapacity.flow

    def limited(self, rps, max_wait):
        for name, value in (("RATE_LIMITS", {LIMITED: (rps, 1.0)}), ("RATE_LIMIT_MAX_WAIT", max_wait)):
            p = patch.object(smart_proxy, name, value)
            p.start()
            self.addCleanup(p.stop)
        node = self.node()
        node.domain_buckets[LIMITED] = (0.0, time.time())
        self.pool.update_nodes([node])
        return node

    def run_request(self):
        flow = self.flow()
        start = time.monotonic()
        asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        return flow, time.monotonic() - start

    def test_reject_is_503_with_retry_after_and_does_not_bench_node(self):
        node = self.limited(rps=0.25, max_wait=2.0)
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            flow, _ = self.run_request()
        self.assertEqual(flow.response.status_code, 503)
        self.assertEqual(flow.response.headers["Retry-After"], "4")
        self.assertEqual(self.server.requests, [])
        self.assertEqual(node.failure_count, 0)
        self.assertIn(f"Rate-limit reject domain={LIMITED} waited=0.00s", "\n".join(logs.output))

    def test_short_wait_is_served_and_logged(self):
        self.limited(rps=2.0, max_wait=2.0)  # the next token is 0.5s away
        with self.assertLogs("smart_proxy", level="INFO") as logs:
            flow, elapsed = self.run_request()
        self.assertEqual(flow.response.status_code, 200)
        self.assertGreater(elapsed, 0.2)
        self.assertIn(f"Rate-limit wait domain={LIMITED}", "\n".join(logs.output))

    def test_wait_beyond_max_wait_fails_fast(self):
        self.limited(rps=1.0, max_wait=0.5)  # the next token is 1s away
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            flow, _ = self.run_request()
        self.assertEqual(flow.response.status_code, 503)
        self.assertIn("waited=0.00s", "\n".join(logs.output))  # rejected without sleeping


if __name__ == "__main__":
    unittest.main()
