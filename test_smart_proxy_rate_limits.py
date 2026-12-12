import asyncio
import http.server
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from test_smart_proxy_pool_capacity import LocalProxy  # installs mitmproxy stubs

import smart_proxy

RateLimit = smart_proxy.RateLimit
RateLimitConfig = smart_proxy.RateLimitConfig


class TestRateLimitConfigParsing(unittest.TestCase):
    def test_parses_rules_with_optional_burst_and_wildcard_prefix(self):
        rules = RateLimitConfig.parse_rules(" e621.net=1.5:5, *.donmai.us=2 ,E926.NET=1.5:3,")
        self.assertEqual(rules, {
            "e621.net": RateLimit(1.5, 5.0),
            "donmai.us": RateLimit(2.0, smart_proxy.DEFAULT_RATE_LIMIT_BURST),
            "e926.net": RateLimit(1.5, 3.0),
        })

    def test_invalid_entries_are_logged_and_ignored(self):
        bad = (
            "e621.net=1.5:5,noequals,gelbooru.com=fast,=1,x y.com=1,neg.com=-1,"
            "tiny.com=1:0.5,inf.com=inf,slow.com=1e-320:1"
        )
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            rules = RateLimitConfig.parse_rules(bad)
        self.assertEqual(rules, {"e621.net": RateLimit(1.5, 5.0)})
        self.assertEqual(len(logs.records), 8)
        self.assertTrue(all("Ignoring invalid RATE_LIMITS entry" in r.getMessage() for r in logs.records))

    def test_suffix_matching_prefers_longest_pattern(self):
        config = RateLimitConfig(
            {"donmai.us": RateLimit(2.0), "safe.donmai.us": RateLimit(0.5), "e621.net": RateLimit(1.5)},
            default=RateLimit(9.0),
        )
        self.assertEqual(config.for_domain("e621.net"), RateLimit(1.5))
        self.assertEqual(config.for_domain("E621.NET."), RateLimit(1.5))
        self.assertEqual(config.for_domain("danbooru.donmai.us"), RateLimit(2.0))
        self.assertEqual(config.for_domain("x.safe.donmai.us"), RateLimit(0.5))
        self.assertEqual(config.for_domain("note621.net"), RateLimit(9.0))
        self.assertEqual(config.for_domain("gelbooru.com"), RateLimit(9.0))

    def test_zero_rate_rule_exempts_domain_from_default(self):
        config = RateLimitConfig.from_env({"RATE_LIMIT_DEFAULT": "1:1", "RATE_LIMITS": "paheal.net=0"})
        self.assertTrue(config.for_domain("paheal.net").unlimited)
        self.assertEqual(config.for_domain("other.com"), RateLimit(1.0, 1.0))

    def test_default_is_unlimited_without_env(self):
        config = RateLimitConfig.from_env({})
        self.assertTrue(config.for_domain("e621.net").unlimited)
        self.assertEqual(config.rules, {})

    def test_legacy_rate_limit_rps_is_the_default(self):
        config = RateLimitConfig.from_env({"RATE_LIMIT_RPS": "1.5"})
        self.assertEqual(config.default, RateLimit(1.5, smart_proxy.DEFAULT_RATE_LIMIT_BURST))

    def test_rate_limit_default_overrides_legacy(self):
        config = RateLimitConfig.from_env({
            "RATE_LIMIT_RPS": "1.5",
            "RATE_LIMIT_DEFAULT": "0",
            "RATE_LIMITS": "e621.net=1.5:5,e926.net=1.5:5",
        })
        self.assertTrue(config.for_domain("gelbooru.com").unlimited)
        self.assertEqual(config.for_domain("e926.net"), RateLimit(1.5, 5.0))

    def test_invalid_default_logs_and_keeps_previous_value(self):
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            config = RateLimitConfig.from_env({"RATE_LIMIT_RPS": "1.5", "RATE_LIMIT_DEFAULT": "lots"})
        self.assertEqual(config.default, RateLimit(1.5))
        self.assertIn("RATE_LIMIT_DEFAULT", logs.output[0])
        with self.assertLogs("smart_proxy", level="WARNING"):
            config = RateLimitConfig.from_env({"RATE_LIMIT_RPS": "abc"})
        self.assertTrue(config.default.unlimited)

    def test_max_wait_parsing(self):
        self.assertEqual(smart_proxy._parse_max_wait(None), 2.0)
        self.assertEqual(smart_proxy._parse_max_wait(""), 2.0)
        self.assertEqual(smart_proxy._parse_max_wait("0.5"), 0.5)
        self.assertEqual(smart_proxy._parse_max_wait("-3"), 0.0)
        with self.assertLogs("smart_proxy", level="WARNING"):
            self.assertEqual(smart_proxy._parse_max_wait("soon"), 2.0)
        with self.assertLogs("smart_proxy", level="WARNING"):
            self.assertEqual(smart_proxy._parse_max_wait("nan"), 2.0)


class TestPerDomainBuckets(unittest.TestCase):
    def setUp(self):
        limits = RateLimitConfig({"e621.net": RateLimit(1.5, 5.0)})
        limits_patch = patch.object(smart_proxy, "RATE_LIMITS", limits)
        limits_patch.start()
        self.addCleanup(limits_patch.stop)
        self.pool = smart_proxy.StickyLatencyPool()

    def test_burst_on_unlimited_domain_is_not_capped_while_e621_is(self):
        node = smart_proxy.ProxyNode("http", "10.0.0.1", 8080)
        self.pool.update_nodes([node])
        e621 = sum(self.pool.select_candidate_for("e621.net") is not None for _ in range(20))
        gelbooru = sum(self.pool.select_candidate_for("gelbooru.com") is not None for _ in range(200))
        self.assertEqual(e621, 5)
        self.assertEqual(gelbooru, 200)
        # gelbooru traffic never spends e621 tokens and never creates a bucket.
        self.assertEqual(set(node.token_buckets), {"e621.net"})

    def test_buckets_are_per_node_and_domain(self):
        a = smart_proxy.ProxyNode("http", "10.0.0.1", 8080, ema_latency_ms=10.0)
        b = smart_proxy.ProxyNode("http", "10.0.0.2", 8080, ema_latency_ms=20.0)
        self.pool.update_nodes([a, b])
        picked = [self.pool.select_candidate_for("e621.net") for _ in range(11)]
        self.assertEqual([n.key for n in picked[:5]], [a.key] * 5)
        self.assertEqual([n.key for n in picked[5:10]], [b.key] * 5)
        self.assertIsNone(picked[10])
        self.assertGreater(self.pool.next_token("e621.net")[0], 0.0)

    def test_default_rate_applies_per_domain_not_shared(self):
        with patch.object(smart_proxy, "RATE_LIMITS", RateLimitConfig(default=RateLimit(1.0, 2.0))):
            node = smart_proxy.ProxyNode("http", "10.0.0.1", 8080)
            self.assertEqual(sum(node.try_consume_token("paheal.net") for _ in range(10)), 2)
            self.assertEqual(sum(node.try_consume_token("gelbooru.com") for _ in range(10)), 2)

    def test_token_buckets_stay_bounded_and_drop_only_refilled_buckets(self):
        limit = smart_proxy.MAX_TOKEN_BUCKETS_PER_NODE
        with patch.object(smart_proxy, "RATE_LIMITS", RateLimitConfig(default=RateLimit(0.001, 1.0))):
            node = smart_proxy.ProxyNode("http", "10.0.0.1", 8080)
            for i in range(limit):
                self.assertTrue(node.try_consume_token(f"d{i}.test"))
            # Every bucket still owes tokens: a new domain is denied, nothing is evicted.
            self.assertFalse(node.try_consume_token("new.test"))
            self.assertGreater(node.seconds_to_token("new.test", time.time()), 0.0)
            self.assertEqual(len(node.token_buckets), limit)
            self.assertFalse(node.try_consume_token("d0.test"))
            # Once a bucket has refilled it can be dropped to make room.
            node.token_buckets["d0.test"] = smart_proxy.TokenBucket(1.0, time.time())
            self.assertTrue(node.try_consume_token("new.test"))
            self.assertLessEqual(len(node.token_buckets), limit)
            self.assertNotIn("d0.test", node.token_buckets)


class TestRateLimitFailFast(unittest.TestCase):
    """Runs end-to-end through SmartProxyAddon.request with a local upstream proxy."""

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LocalProxy)
        self.server.requests = []
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.pool = smart_proxy.StickyLatencyPool()
        pool_patch = patch.object(smart_proxy, "pool", self.pool)
        pool_patch.start()
        self.addCleanup(pool_patch.stop)

    def limit_destination(self, rps, max_wait, burst=1.0):
        limits = RateLimitConfig({"destination.test": RateLimit(rps, burst)})
        for name, value in (("RATE_LIMITS", limits), ("RATE_LIMIT_MAX_WAIT", max_wait)):
            p = patch.object(smart_proxy, name, value)
            p.start()
            self.addCleanup(p.stop)

    def drained_node(self, port=None):
        node = smart_proxy.ProxyNode("http", "127.0.0.1", port or self.server.server_port)
        node.token_buckets["destination.test"] = smart_proxy.TokenBucket(0.0, time.time())
        return node

    def flow(self, domain="destination.test"):
        flow = MagicMock()
        flow.request.method = "GET"
        flow.request.pretty_host = domain
        flow.request.url = f"http://{domain}/resource"
        flow.request.headers = {}
        flow.request.content = b""
        flow.metadata = {}
        flow.response = None
        flow.client_conn = MagicMock(connected=True, id="rate-limit-client")
        return flow

    def test_saturated_domain_returns_429_fast_with_retry_after(self):
        self.limit_destination(0.2, max_wait=2.0)
        a = self.drained_node()
        b = self.drained_node(port=self.server.server_port + 1)
        self.pool.update_nodes([a, b])
        flow = self.flow()
        start = time.monotonic()
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        elapsed = time.monotonic() - start
        self.assertEqual(flow.response.status_code, 429)
        self.assertEqual(flow.response.headers["Retry-After"], "5")
        self.assertEqual(flow.response.headers["X-Smart-Proxy-Rate-Limited"], "destination.test")
        self.assertLess(elapsed, 0.5)
        self.assertEqual(self.server.requests, [])
        reject = [line for line in logs.output if "Rate-limit reject" in line]
        self.assertEqual(len(reject), 1)
        self.assertIn("domain=destination.test", reject[0])
        self.assertIn("node=http://127.0.0.1:", reject[0])

    def test_short_wait_within_max_wait_succeeds_and_is_logged(self):
        self.limit_destination(4.0, max_wait=2.0)  # next token in 0.25s
        node = self.drained_node()
        self.pool.update_nodes([node])
        flow = self.flow()
        start = time.monotonic()
        with self.assertLogs("smart_proxy", level="INFO") as logs:
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        elapsed = time.monotonic() - start
        self.assertEqual(flow.response.status_code, 200)
        self.assertGreaterEqual(elapsed, 0.2)
        waits = [line for line in logs.output if "Rate-limit wait" in line]
        self.assertEqual(len(waits), 1)
        self.assertIn(f"domain=destination.test node={node.key} waited=", waits[0])

    def test_total_queueing_never_exceeds_max_wait(self):
        # Each token takes 0.4s; a competitor steals every refill so this request never gets one.
        self.limit_destination(2.5, max_wait=1.0)
        node = self.drained_node()
        self.pool.update_nodes([node])
        real_sleep = asyncio.sleep

        async def stealing_sleep(delay):
            await real_sleep(delay)
            node.try_consume_token("destination.test")

        flow = self.flow()
        start = time.monotonic()
        with patch.object(smart_proxy.asyncio, "sleep", stealing_sleep):
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        elapsed = time.monotonic() - start
        self.assertEqual(flow.response.status_code, 429)
        self.assertLess(elapsed, 1.3)
        self.assertEqual(self.server.requests, [])

    def test_unlimited_domain_ignores_saturated_limited_domain(self):
        self.limit_destination(0.01, max_wait=0.0)
        node = self.drained_node()
        self.pool.update_nodes([node])
        flow = self.flow(domain="other.test")
        asyncio.run(smart_proxy.SmartProxyAddon().request(flow))
        self.assertEqual(flow.response.status_code, 200)
        self.assertEqual(self.server.requests, ["http://other.test/resource"])


if __name__ == "__main__":
    unittest.main()
