import asyncio
import concurrent.futures
import contextlib
import os
import shutil
import socket
import ssl
import statistics
import subprocess
import tempfile
import threading
import time
import tracemalloc
import unittest
from collections import Counter, defaultdict
from unittest.mock import MagicMock, patch

import test_smart_proxy_pool_capacity as capacity  # noqa: F401 - installs mitmproxy stubs

import smart_proxy


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _find_mitmdump_cmd() -> list[str] | None:
    mitmdump = shutil.which("mitmdump")
    if mitmdump:
        return [mitmdump]
    uvx = shutil.which("uvx")
    if uvx:
        probe = subprocess.run(
            [uvx, "--from", "mitmproxy", "mitmdump", "--version"],
            check=False,
            capture_output=True,
            timeout=20,
        )
        if probe.returncode == 0:
            return [uvx, "--offline", "--from", "mitmproxy", "mitmdump"]
    return None


def _create_temp_cert(tmpdir: str, cn: str = "alpha.test", sans: list[str] | None = None) -> tuple[str, str]:
    cert = os.path.join(tmpdir, f"{cn}.crt")
    key = os.path.join(tmpdir, f"{cn}.key")
    dns_names = list(dict.fromkeys([cn, *(sans or [])]))
    san_ext = ",".join([*(f"DNS:{name}" for name in dns_names), "IP:127.0.0.1"])
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN={cn}",
            "-addext",
            f"subjectAltName={san_ext}",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


class _AsyncServerThread:
    def __init__(self, ssl_context: ssl.SSLContext | None = None):
        self.port = _free_port()
        self.ssl_context = ssl_context
        self._loop = None
        self._server = None
        self._stop_evt = None
        self._thread = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        raise NotImplementedError

    def start(self):
        ready = threading.Event()

        def runner():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)

            async def _main():
                self._stop_evt = asyncio.Event()
                self._server = await asyncio.start_server(
                    self._handle, "127.0.0.1", self.port, backlog=1024, ssl=self.ssl_context
                )
                ready.set()
                await self._stop_evt.wait()
                self._server.close()
                await self._server.wait_closed()
                pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
                for t in pending:
                    t.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)

            self._loop.run_until_complete(_main())
            self._loop.close()

        self._thread = threading.Thread(target=runner, daemon=True)
        self._thread.start()
        if not ready.wait(timeout=5):
            raise RuntimeError("Fake server failed to start")

    def stop(self):
        if self._loop and self._stop_evt:
            self._loop.call_soon_threadsafe(self._stop_evt.set)
        if self._thread:
            self._thread.join(timeout=5)


class _FakeOriginServer(_AsyncServerThread):
    def __init__(self, latency_s: float = 0.01, ssl_context: ssl.SSLContext | None = None):
        super().__init__(ssl_context=ssl_context)
        self.latency_s = latency_s
        self.counts: Counter[tuple[str, str]] = Counter()
        self.timestamps: dict[tuple[str, str], list[float]] = defaultdict(list)
        self.lock = threading.Lock()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = data.decode("latin-1", errors="replace").split("\r\n")
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            host = headers.get("host", "unknown").split(":")[0].lower()
            node_id = headers.get("x-fake-node", "unknown")
            with self.lock:
                self.counts[(node_id, host)] += 1
                self.timestamps[(node_id, host)].append(time.monotonic())
            if self.latency_s > 0:
                await asyncio.sleep(self.latency_s)
            body = b"ok:" + host.encode()
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + body
            )
            writer.write(resp)
            await writer.drain()
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.CancelledError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError, asyncio.CancelledError):
                await writer.wait_closed()


class _FakeUpstreamProxy(_AsyncServerThread):
    def __init__(self, node_id: str, origin_port: int, hang_seconds: float = 0.0):
        super().__init__()
        self.node_id = node_id
        self.origin_port = origin_port
        self.hang_seconds = hang_seconds
        self.accepted = 0
        self.connect_counts: Counter[str] = Counter()

    async def _relay(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except OSError:
            pass
        finally:
            if writer.can_write_eof():
                with contextlib.suppress(OSError):
                    writer.write_eof()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.accepted += 1
        try:
            if self.hang_seconds > 0:
                await asyncio.sleep(self.hang_seconds)
                return
            header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = header_bytes.decode("latin-1", errors="replace").split("\r\n")
            if lines[0].upper().startswith("CONNECT "):
                target = lines[0].split()[1].split(":")[0].lower() if len(lines[0].split()) > 1 else "unknown"
                self.connect_counts[target] += 1
                oreader, owriter = await asyncio.open_connection("127.0.0.1", self.origin_port)
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                t1 = asyncio.create_task(self._relay(reader, owriter))
                t2 = asyncio.create_task(self._relay(oreader, writer))
                try:
                    await asyncio.gather(t1, t2)
                finally:
                    for t in (t1, t2):
                        if not t.done():
                            t.cancel()
                    owriter.close()
                return

            out_lines = [lines[0], f"X-Fake-Node: {self.node_id}"]
            for line in lines[1:]:
                if line:
                    out_lines.append(line)
            out_raw = ("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1")

            oreader, owriter = await asyncio.open_connection("127.0.0.1", self.origin_port)
            try:
                owriter.write(out_raw)
                await owriter.drain()
                resp = await asyncio.wait_for(oreader.read(65536), timeout=15.0)
                writer.write(resp)
                await writer.drain()
            finally:
                owriter.close()
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()


def _wait_port(port: int, timeout: float = 45.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"mitmdump did not bind port {port}")


def _parse_http_response(raw: bytes, domain: str, elapsed: float):
    if not raw:
        return (0, domain, elapsed, {})
    head, _, _ = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", errors="replace").split("\r\n")
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return (status, domain, elapsed, headers)


async def _send_proxy_http(proxy_port: int, domain: str, req_id: int, timeout: float = 30.0):
    t0 = time.monotonic()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", proxy_port), timeout=10.0
    )
    try:
        req = (
            f"GET http://{domain}/item/{req_id} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        writer.write(req)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65536), timeout=timeout)
        return _parse_http_response(raw, domain, time.monotonic() - t0)
    finally:
        writer.close()
        with contextlib.suppress(OSError, asyncio.CancelledError):
            await writer.wait_closed()


async def _send_proxy_https(
    proxy_port: int,
    domain: str,
    req_id: int,
    client_ssl_ctx: ssl.SSLContext,
    timeout: float = 30.0,
):
    t0 = time.monotonic()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", proxy_port), timeout=10.0
    )
    try:
        connect_req = (
            f"CONNECT {domain}:443 HTTP/1.1\r\n"
            f"Host: {domain}:443\r\n\r\n"
        ).encode()
        writer.write(connect_req)
        await writer.drain()
        connect_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        first_line = connect_head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split()
        if len(parts) < 2 or parts[1] != "200":
            code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            return (code, domain, time.monotonic() - t0, {})
        await asyncio.wait_for(
            writer.start_tls(client_ssl_ctx, server_hostname=domain), timeout=timeout
        )
        req = (
            f"GET /item/{req_id} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        writer.write(req)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65536), timeout=timeout)
        return _parse_http_response(raw, domain, time.monotonic() - t0)
    finally:
        writer.close()
        with contextlib.suppress(OSError, asyncio.CancelledError):
            await writer.wait_closed()


async def _drive_load(
    proxy_port: int,
    domain_rates: dict[str, float],
    duration_s: float,
    client_ssl_ctx: ssl.SSLContext | None = None,
):
    tasks = []
    t_start = time.monotonic()
    req_id = 0

    async def drive_domain(domain: str, rps: float):
        nonlocal req_id
        interval = 1.0 / rps
        count = round(rps * duration_s)
        for i in range(count):
            target = t_start + i * interval
            delay = target - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            req_id += 1
            if client_ssl_ctx is not None:
                tasks.append(
                    asyncio.create_task(_send_proxy_https(proxy_port, domain, req_id, client_ssl_ctx))
                )
            else:
                tasks.append(asyncio.create_task(_send_proxy_http(proxy_port, domain, req_id)))

    await asyncio.gather(*(drive_domain(d, r) for d, r in domain_rates.items()))
    return await asyncio.gather(*tasks)


def _max_1s_hits(ts_list: list[float]) -> int:
    ts_list = sorted(ts_list)
    best = 0
    left = 0
    for right, ts in enumerate(ts_list):
        while ts_list[left] < ts - 1.0:
            left += 1
        best = max(best, right - left + 1)
    return best


class TestPerDomainBucketsAndIsolation(unittest.TestCase):
    def setUp(self):
        self.pool = smart_proxy.StickyLatencyPool()
        p = patch.object(smart_proxy, "pool", self.pool)
        p.start()
        self.addCleanup(p.stop)

    def _flow(self, method="GET", domain="alpha.test", client_id="client-1"):
        flow = MagicMock()
        flow.request.method = method
        flow.request.pretty_host = domain
        flow.request.url = f"http://{domain}/resource"
        flow.request.headers = {}
        flow.request.content = b""
        flow.metadata = {}
        flow.response = None
        flow.client_conn = MagicMock(connected=True, id=client_id)
        return flow

    def test_rate_limits_parser_valid_and_invalid_entries(self):
        raw = (
            " ALPHA.test=1.5:1, beta.test=2 ,alpha.test=9,sub.alpha.test=1,test=1,"
            "slow.test=0.001,bad.test=fast,inf.test=inf,=1,noequals,alpha.test/=1"
        )
        with self.assertLogs("smart_proxy", level="WARNING") as logs:
            limits = smart_proxy._parse_rate_limits(raw)
        self.assertEqual(limits, {"alpha.test": (1.5, 1.0), "beta.test": (2.0, 1.0)})
        self.assertEqual(len(logs.records), 9)
        text = "\n".join(logs.output)
        for needle in ("duplicate rule", "TLD-only", "use 'alpha.test'", "rps >= 0.01"):
            self.assertIn(needle, text)
        self.assertEqual(smart_proxy._parse_rate_limits(""), {})

    def test_default_rate_limit_rps_is_isolated_per_domain_per_node(self):
        node = smart_proxy.ProxyNode(
            "http", "127.0.0.1", 8080, rate_limit_rps=1.5, tokens=1.0, bucket_capacity=1.0
        )
        # Exhausting alpha.test must not starve beta.test or gamma.test on the same node.
        self.assertTrue(node.try_consume_token("alpha.test"))
        self.assertFalse(node.try_consume_token("alpha.test"))
        self.assertTrue(node.try_consume_token("beta.test"))
        self.assertTrue(node.try_consume_token("gamma.test"))

    def test_one_site_flooding_does_not_starve_quiet_site(self):
        origin = _FakeOriginServer(latency_s=0.005)
        origin.start()
        self.addCleanup(origin.stop)
        proxy = _FakeUpstreamProxy("fast1", origin.port)
        proxy.start()
        self.addCleanup(proxy.stop)

        node = smart_proxy.ProxyNode(
            "http", "127.0.0.1", proxy.port, rate_limit_rps=1.5, tokens=1.0, bucket_capacity=1.0
        )
        self.pool.update_nodes([node])
        addon = smart_proxy.SmartProxyAddon()

        async def run():
            # Flood alpha.test with 12 concurrent requests while beta.test sends 1 quiet request.
            with patch.object(smart_proxy, "RATE_LIMIT_MAX_WAIT", 0.5):
                flood_flows = [self._flow(domain="flood.test", client_id=f"f-{i}") for i in range(12)]
                quiet_flow = self._flow(domain="quiet.test", client_id="q-1")
                t0 = time.monotonic()
                await asyncio.gather(*(addon.request(f) for f in flood_flows), addon.request(quiet_flow))
                return flood_flows, quiet_flow, time.monotonic() - t0

        flood_flows, quiet_flow, _ = asyncio.run(run())
        self.assertEqual(quiet_flow.response.status_code, 200)
        flood_codes = Counter(f.response.status_code for f in flood_flows)
        self.assertGreaterEqual(flood_codes[200], 1)
        self.assertGreaterEqual(flood_codes[503], 1)
        self.assertEqual(flood_codes[504], 0)

    def test_client_disconnect_during_token_wait_aborts_without_consuming_token(self):
        origin = _FakeOriginServer(latency_s=0.005)
        origin.start()
        self.addCleanup(origin.stop)
        proxy = _FakeUpstreamProxy("fast1", origin.port)
        proxy.start()
        self.addCleanup(proxy.stop)

        node = smart_proxy.ProxyNode(
            "http", "127.0.0.1", proxy.port, rate_limit_rps=0.5, tokens=0.0, bucket_capacity=1.0
        )
        self.pool.update_nodes([node])
        addon = smart_proxy.SmartProxyAddon()
        flow = self._flow(domain="wait.test", client_id="disc-waiter")

        async def run():
            task = asyncio.create_task(addon.request(flow))
            await asyncio.sleep(0.05)
            flow.client_conn.connected = False
            addon.client_disconnected(flow.client_conn)
            t0 = time.monotonic()
            await task
            return time.monotonic() - t0

        abort_delay = asyncio.run(run())
        self.assertLess(abort_delay, 0.5)
        self.assertEqual(sum(origin.counts.values()), 0)

    def test_unsafe_post_never_replays_on_timeout_or_503(self):
        origin = _FakeOriginServer(latency_s=0.005)
        origin.start()
        self.addCleanup(origin.stop)
        slow_proxy = _FakeUpstreamProxy("slow1", origin.port, hang_seconds=5.0)
        fast_proxy = _FakeUpstreamProxy("fast2", origin.port, hang_seconds=0.0)
        slow_proxy.start()
        fast_proxy.start()
        self.addCleanup(slow_proxy.stop)
        self.addCleanup(fast_proxy.stop)

        slow_node = smart_proxy.ProxyNode("http", "127.0.0.1", slow_proxy.port, ema_latency_ms=10.0)
        fast_node = smart_proxy.ProxyNode("http", "127.0.0.1", fast_proxy.port, ema_latency_ms=100.0)
        self.pool.update_nodes([slow_node, fast_node])

        flow = self._flow(method="POST", domain="unsafe.test", client_id="post-1")
        with patch.object(smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.3), patch.object(
            smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 5.0
        ):
            asyncio.run(smart_proxy.SmartProxyAddon().request(flow))

        self.assertEqual(flow.response.status_code, 504)
        self.assertEqual(slow_proxy.accepted, 1)
        self.assertEqual(fast_proxy.accepted, 0)
        self.assertEqual(sum(origin.counts.values()), 0)

    def test_retry_after_never_shortened_and_503_honors_token_wait(self):
        node = smart_proxy.ProxyNode(
            "http", "127.0.0.1", 8080, rate_limit_rps=0.25, tokens=0.0, bucket_capacity=1.0
        )
        self.pool.update_nodes([node])
        addon = smart_proxy.SmartProxyAddon()

        # 503 reject computes Retry-After >= ceil(token_wait) (4s for 0.25 rps empty bucket).
        with patch.object(smart_proxy, "RATE_LIMIT_MAX_WAIT", 1.0):
            flow = self._flow(domain="limited.test", client_id="rl-1")
            asyncio.run(addon.request(flow))
        self.assertEqual(flow.response.status_code, 503)
        self.assertGreaterEqual(int(flow.response.headers["Retry-After"]), 4)
        self.assertEqual(node.failure_count, 0)

        # Upstream Retry-After deadline is never shortened by subsequent shorter limits or host failures.
        self.pool.mark_host_rate_limit(node, "limited.test", retry_after_s=900.0)
        deadline = node.rate_limit_until["limited.test"]
        self.pool.mark_host_rate_limit(node, "limited.test", retry_after_s=5.0)
        self.pool.mark_host_failed(node, "limited.test")
        self.assertEqual(node.rate_limit_until["limited.test"], deadline)
        self.assertGreaterEqual(node.host_cooldowns["limited.test"], deadline)

    def test_all_nodes_slow_cancels_sockets_and_recovers_executor_threads(self):
        origin = _FakeOriginServer(latency_s=0.01)
        origin.start()
        self.addCleanup(origin.stop)
        slow_proxies = [_FakeUpstreamProxy(f"slow{i}", origin.port, hang_seconds=20.0) for i in range(4)]
        for p in slow_proxies:
            p.start()
            self.addCleanup(p.stop)

        nodes = [smart_proxy.ProxyNode("http", "127.0.0.1", p.port) for p in slow_proxies]
        self.pool.update_nodes(nodes)
        addon = smart_proxy.SmartProxyAddon()

        # Use a tiny 4-thread executor: if timed-out sockets were NOT cancelled, the 2nd wave would
        # deadlock for 20s! With socket cancellation, both waves complete rapidly.
        small_exec = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="test-slow")
        self.addCleanup(small_exec.shutdown, wait=False)

        async def run():
            t0 = time.monotonic()
            with patch.object(smart_proxy, "_WORKER_EXECUTOR", small_exec), patch.object(
                smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.3
            ), patch.object(smart_proxy, "REPLAY_TIMEOUT", 0.2), patch.object(
                smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 2.0
            ), patch.object(smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 2):
                # Wave 1: 4 concurrent requests hit all 4 slow nodes and time out.
                wave1 = [self._flow(domain="slow.test", client_id=f"s1-{i}") for i in range(4)]
                await asyncio.gather(*(addon.request(f) for f in wave1))

                # Swap in a fast node and verify threads are immediately free to serve Wave 2.
                fast_proxy = _FakeUpstreamProxy("fast-recover", origin.port, hang_seconds=0.0)
                fast_proxy.start()
                self.addCleanup(fast_proxy.stop)
                self.pool.update_nodes([smart_proxy.ProxyNode("http", "127.0.0.1", fast_proxy.port)])

                wave2 = [self._flow(domain="slow.test", client_id=f"s2-{i}") for i in range(4)]
                await asyncio.gather(*(addon.request(f) for f in wave2))
                return wave1, wave2, time.monotonic() - t0

        wave1, wave2, elapsed = asyncio.run(run())
        self.assertTrue(all(f.response.status_code == 504 for f in wave1))
        self.assertTrue(all(f.response.status_code == 200 for f in wave2))
        self.assertLess(elapsed, 4.0)

    def test_half_nodes_dead_or_hanging_does_not_starve_or_banish_healthy_half(self):
        origin = _FakeOriginServer(latency_s=0.005)
        origin.start()
        self.addCleanup(origin.stop)
        fast_proxies = [_FakeUpstreamProxy(f"fast{i}", origin.port, hang_seconds=0.0) for i in range(3)]
        hang_proxies = [_FakeUpstreamProxy(f"hang{i}", origin.port, hang_seconds=20.0) for i in range(2)]
        for p in fast_proxies + hang_proxies:
            p.start()
            self.addCleanup(p.stop)
        dead_port = _free_port()  # closed port -> TCP connection refused

        nodes = [
            *(smart_proxy.ProxyNode("http", "127.0.0.1", p.port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=100.0) for p in fast_proxies),
            *(smart_proxy.ProxyNode("http", "127.0.0.1", p.port, tier=smart_proxy.ADAPTER_NODE_TIER, ema_latency_ms=10.0) for p in hang_proxies),
            smart_proxy.ProxyNode("http", "127.0.0.1", dead_port, tier=smart_proxy.PRIMARY_NODE_TIER, ema_latency_ms=5.0),
        ]
        self.pool.update_nodes(nodes)
        addon = smart_proxy.SmartProxyAddon()

        async def run():
            flows = [self._flow(domain="mixed.test", client_id=f"m-{i}") for i in range(18)]
            with patch.object(smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.5), patch.object(
                smart_proxy, "REPLAY_TIMEOUT", 0.5
            ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 5.0):
                await asyncio.gather(*(addon.request(f) for f in flows))
            return flows

        flows = asyncio.run(run())
        self.assertTrue(all(f.response.status_code == 200 for f in flows))
        # Dead TCP-refused node must be globally quarantined.
        dead_node = nodes[-1]
        self.assertGreater(dead_node.global_cooldown_until, time.time())
        # All 3 healthy primary nodes must remain unquarantined.
        for healthy in nodes[:3]:
            self.assertEqual(healthy.failure_count, 0)
            self.assertEqual(healthy.global_cooldown_until, 0.0)

    def test_same_wave_concurrent_failures_do_not_escalate_to_full_cooldown(self):
        node = smart_proxy.ProxyNode("http", "127.0.0.1", 8080)
        self.pool.update_nodes([node])
        gen = node.host_health_generations.get("alpha.test", 0)
        wave = node.host_failure_waves.get("alpha.test", 0)

        with patch.object(smart_proxy, "COOLDOWN_SECONDS", 600), patch.object(
            smart_proxy.time, "time", return_value=1000.0
        ):
            applied = [
                self.pool.mark_host_failed(
                    node, "alpha.test", expected_generation=gen, expected_failure_wave=wave
                )
                for _ in range(6)
            ]
            self.assertEqual(applied, [True, False, False, False, False, False])
            self.assertAlmostEqual(node.host_cooldowns["alpha.test"] - 1000.0, 5.0, delta=0.01)

            # A subsequent probe started AFTER the first failure captures the new wave and DOES escalate.
            next_wave = node.host_failure_waves["alpha.test"]
            self.assertTrue(
                self.pool.mark_host_failed(
                    node, "alpha.test", expected_generation=gen, expected_failure_wave=next_wave
                )
            )
            self.assertAlmostEqual(node.host_cooldowns["alpha.test"] - 1000.0, 15.0, delta=0.01)

    def test_executor_queue_timeout_does_not_quarantine_healthy_node(self):
        node = smart_proxy.ProxyNode("http", "127.0.0.1", 8080)
        self.pool.update_nodes([node])
        addon = smart_proxy.SmartProxyAddon()
        gate = threading.Event()
        single_exec = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.addCleanup(single_exec.shutdown, wait=False)
        # Saturate the single worker thread so the queued request never starts before timing out.
        blocker = single_exec.submit(gate.wait, 5.0)
        try:
            flow = self._flow(domain="queued.test", client_id="q-timeout")
            with patch.object(smart_proxy, "_WORKER_EXECUTOR", single_exec), patch.object(
                smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.15
            ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 2.0), patch.object(
                smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 1
            ):
                asyncio.run(addon.request(flow))
        finally:
            gate.set()
            blocker.result(timeout=2.0)

        self.assertEqual(flow.response.status_code, 504)
        self.assertEqual(node.failure_count, 0)
        self.assertEqual(node.global_cooldown_until, 0.0)
        self.assertNotIn("queued.test", node.host_cooldowns)

    def test_queue_delay_before_connect_completes_does_not_penalize_exit(self):
        """A worker that waited in the queue and timed out before getting a full connect
        window must be treated as a queue timeout with zero penalty on the exit.
        """
        node = smart_proxy.ProxyNode("http", "127.0.0.1", 8080, tier=smart_proxy.PRIMARY_NODE_TIER)
        self.pool.update_nodes([node])
        addon = smart_proxy.SmartProxyAddon()
        gate = threading.Event()
        connect_entered = threading.Event()
        stop_connect = threading.Event()
        single_exec = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.addCleanup(single_exec.shutdown, wait=False)
        self.addCleanup(stop_connect.set)
        blocker = single_exec.submit(gate.wait, 5.0)

        def slow_connect(*_args, **_kwargs):
            connect_entered.set()
            stop_connect.wait(1.0)
            raise TimeoutError("connect interrupted after queue delay")

        async def run():
            flow = self._flow(domain="queued-connect.test", client_id="q-conn-1")

            async def release_blocker():
                await asyncio.sleep(0.65)
                gate.set()

            with patch.object(smart_proxy, "_WORKER_EXECUTOR", single_exec), patch.object(
                smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.90
            ), patch.object(smart_proxy, "UPSTREAM_CONNECT_TIMEOUT", 10.0), patch.object(
                smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 1.15
            ), patch.object(smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 1), patch.object(
                smart_proxy, "COOLDOWN_SECONDS", 600
            ), patch.object(socket, "create_connection", side_effect=slow_connect):
                releaser = asyncio.create_task(release_blocker())
                await addon.request(flow)
                await releaser
            return flow

        try:
            flow = asyncio.run(run())
        finally:
            gate.set()
            stop_connect.set()
            blocker.result(timeout=2.0)

        now = time.time()
        self.assertTrue(connect_entered.is_set(), "worker never reached connect()")
        self.assertEqual(flow.response.status_code, 504)
        self.assertEqual(node.failure_count, 0)
        self.assertEqual(node.global_cooldown_until, 0.0)
        self.assertEqual(node.host_cooldowns, {})
        self.assertTrue(node.is_available_for("other.test", now))

    def test_primary_connect_timeout_uses_progressive_backoff_and_adapter_quarantines_immediately(self):
        """A first connect timeout on a configured (primary) exit must use the short progressive
        backoff steps and escalate on repeated failures, while a dead adapter exit leaves immediately.
        """
        primary = smart_proxy.ProxyNode("http", "127.0.0.1", 8081, tier=smart_proxy.PRIMARY_NODE_TIER)
        adapter = smart_proxy.ProxyNode("http", "127.0.0.1", 8082, tier=smart_proxy.ADAPTER_NODE_TIER)
        addon = smart_proxy.SmartProxyAddon()

        def stall_connect(*_args, **_kwargs):
            time.sleep(0.4)
            raise TimeoutError("connect stalled")

        # 1. Single slow connect on primary exit gets 5s backoff (not 600s).
        self.pool.update_nodes([primary])
        with patch.object(smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.20), patch.object(
            smart_proxy, "UPSTREAM_CONNECT_TIMEOUT", 10.0
        ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 2.0), patch.object(
            smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 1
        ), patch.object(smart_proxy, "COOLDOWN_SECONDS", 600), patch.object(
            socket, "create_connection", side_effect=stall_connect
        ):
            flow = self._flow(domain="site-a.test", client_id="slow-conn-1")
            asyncio.run(addon.request(flow))

        remaining = primary.global_cooldown_until - time.time()
        self.assertEqual(flow.response.status_code, 504)
        self.assertGreater(remaining, 0.0)
        self.assertLessEqual(remaining, 6.0, f"expected ~5s backoff, got {remaining:.1f}s")
        self.assertEqual(primary.global_failure_streak, 1)

        # 2. Repeated failures on a truly dead primary exit escalate 5 -> 15 -> 30 -> 60 -> 600s,
        #    same-wave duplicates do not escalate, and a clean success resets the streak.
        dead_primary = smart_proxy.ProxyNode("http", "127.0.0.1", 8083, tier=smart_proxy.PRIMARY_NODE_TIER)
        self.pool.update_nodes([dead_primary])
        now = 1000.0
        with patch.object(smart_proxy, "COOLDOWN_SECONDS", 600):
            # Same-wave concurrent timeouts stay at 5s.
            with patch.object(smart_proxy.time, "time", return_value=now):
                applied = [
                    self.pool.mark_global_failed(
                        dead_primary,
                        expected_generation=0,
                        connect_timeout=True,
                        expected_failure_wave=0,
                    )
                    for _ in range(4)
                ]
            self.assertEqual(applied, [True, False, False, False])
            self.assertAlmostEqual(dead_primary.global_cooldown_until - now, 5.0, delta=0.01)

            # Sequential probes after each backoff expires escalate through the remaining steps.
            for expected in (15.0, 30.0, 60.0, 600.0):
                now = dead_primary.global_cooldown_until + 1.0
                wave = dead_primary.global_failure_wave
                with patch.object(smart_proxy.time, "time", return_value=now):
                    self.assertTrue(
                        self.pool.mark_global_failed(
                            dead_primary,
                            expected_generation=0,
                            connect_timeout=True,
                            expected_failure_wave=wave,
                        )
                    )
                self.assertAlmostEqual(dead_primary.global_cooldown_until - now, expected, delta=0.01)

            # Success resets the streak back to the first 5s step.
            dead_primary.record_success(25.0, domain="site-a.test")
            now += 700.0
            with patch.object(smart_proxy.time, "time", return_value=now):
                self.assertTrue(
                    self.pool.mark_global_failed(
                        dead_primary,
                        expected_generation=dead_primary.health_generation,
                        connect_timeout=True,
                        expected_failure_wave=dead_primary.global_failure_wave,
                    )
                )
            self.assertAlmostEqual(dead_primary.global_cooldown_until - now, 5.0, delta=0.01)

        # 3. Adapter-tier exit still leaves rotation immediately for full COOLDOWN_SECONDS.
        self.pool.update_nodes([adapter])
        with patch.object(smart_proxy, "INITIAL_REQUEST_TIMEOUT", 0.20), patch.object(
            smart_proxy, "UPSTREAM_CONNECT_TIMEOUT", 10.0
        ), patch.object(smart_proxy, "GLOBAL_REQUEST_TIMEOUT", 2.0), patch.object(
            smart_proxy, "MAX_ATTEMPTS_PER_REQUEST", 1
        ), patch.object(smart_proxy, "COOLDOWN_SECONDS", 600), patch.object(
            socket, "create_connection", side_effect=stall_connect
        ):
            asyncio.run(addon.request(self._flow(domain="site-a.test", client_id="slow-conn-adapter")))
        self.assertGreater(adapter.global_cooldown_until - time.time(), 590.0)

    def test_same_wave_blocked_statuses_and_429_do_not_escalate_or_shorten_retry_after(self):
        """Concurrent same-wave 502/503/403 replies must stay at the first 5s step, concurrent
        429s must stay at 10s (count=1), and real Retry-After deadlines must never be shortened.
        """
        addon = smart_proxy.SmartProxyAddon()

        async def run_wave(responses):
            self.pool.nodes = []
            self.pool.retained_nodes.clear()
            self.pool.current_nodes.clear()
            node = smart_proxy.ProxyNode("http", "127.0.0.1", 8084, tier=smart_proxy.PRIMARY_NODE_TIER)
            self.pool.update_nodes([node])
            barrier = threading.Barrier(len(responses))
            idx_lock = threading.Lock()
            next_idx = [0]

            def fetch_blocked(_flow, _node, _timeout):
                with idx_lock:
                    my_idx = next_idx[0]
                    next_idx[0] += 1
                barrier.wait(timeout=2.0)
                status, headers = responses[my_idx]
                return smart_proxy.mitm_http.Response.make(status, b"blocked", headers)

            flows = [self._flow(domain="wave.test", client_id=f"w-{i}") for i in range(len(responses))]
            with patch.object(smart_proxy, "COOLDOWN_SECONDS", 600), patch.object(
                smart_proxy, "_fetch_upstream_sync", side_effect=fetch_blocked
            ):
                await asyncio.gather(*(addon.request(f) for f in flows))
            return node

        # 6 concurrent 502, 503, and 403 replies each stay at the first 5s backoff.
        for status in (502, 503, 403):
            node = asyncio.run(run_wave([(status, {}) for _ in range(6)]))
            cd = node.host_cooldowns["wave.test"] - time.time()
            self.assertEqual(node.host_failure_counts.get("wave.test"), 1, f"status {status}")
            self.assertGreater(cd, 2.0, f"status {status}")
            self.assertLessEqual(cd, 6.0, f"status {status} escalated to {cd:.1f}s")

        # 6 concurrent 429s without Retry-After stay at 10s (count=1, not 300s).
        node_429 = asyncio.run(run_wave([(429, {}) for _ in range(6)]))
        cd_429 = node_429.rate_limit_until["wave.test"] - time.time()
        self.assertEqual(node_429.consecutive_rate_limits.get("wave.test"), 1)
        self.assertGreater(cd_429, 7.0)
        self.assertLessEqual(cd_429, 11.0, f"429 wave escalated to {cd_429:.1f}s")

        # A subsequent sequential 429 started in the next wave DOES escalate to 20s (count=2).
        next_wave = node_429.rate_limit_waves["wave.test"]
        with patch.object(smart_proxy.time, "time", return_value=node_429.rate_limit_until["wave.test"] + 1.0):
            self.assertTrue(
                self.pool.mark_host_rate_limit(
                    node_429, "wave.test", expected_rate_limit_wave=next_wave
                )
            )
            self.assertEqual(node_429.consecutive_rate_limits.get("wave.test"), 2)
            self.assertAlmostEqual(
                node_429.rate_limit_until["wave.test"] - smart_proxy.time.time(), 20.0, delta=0.1
            )

        # Concurrent 429s with real Retry-After values keep count=1 and never shorten the longest deadline.
        node_ra = asyncio.run(
            run_wave(
                [
                    (429, {"Retry-After": "45"}),
                    (429, {"Retry-After": "120"}),
                    (429, {"Retry-After": "10"}),
                    (429, {}),
                    (429, {}),
                    (429, {}),
                ]
            )
        )
        cd_ra = node_ra.rate_limit_until["wave.test"] - time.time()
        self.assertEqual(node_ra.consecutive_rate_limits.get("wave.test"), 1)
        self.assertGreater(cd_ra, 115.0, f"real Retry-After shortened to {cd_ra:.1f}s")
        self.assertGreaterEqual(node_ra.host_cooldowns["wave.test"], node_ra.rate_limit_until["wave.test"])

    def test_long_steady_load_has_flat_bounded_memory(self):
        nodes = [
            smart_proxy.ProxyNode("http", "127.0.0.1", 9000 + i, rate_limit_rps=100.0, bucket_capacity=5.0)
            for i in range(6)
        ]
        self.pool.update_nodes(nodes)

        tracemalloc.start()
        try:
            # Warm up structures
            for i in range(600):
                dom = f"warmup-{i}.test"
                n = self.pool.get_current_or_best(dom)
                if n:
                    self.pool.record_latency(n, 15.0, domain=dom)
            base_current, _ = tracemalloc.get_traced_memory()

            # Sustained traffic across 3,000 distinct domains + failure churn
            for i in range(3000):
                dom = f"steady-{i}.test"
                n = self.pool.get_current_or_best(dom)
                if n:
                    if i % 10 == 0:
                        self.pool.mark_host_failed(n, dom)
                    else:
                        self.pool.record_latency(n, 12.0, domain=dom)
            end_current, _ = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertLessEqual(len(self.pool.current_nodes), smart_proxy.MAX_STICKY_DOMAINS)
        for n in nodes:
            self.assertLessEqual(len(n.domain_buckets), smart_proxy.MAX_DOMAIN_BUCKETS)
            self.assertLessEqual(len(n.host_health_generations), smart_proxy.MAX_STICKY_DOMAINS)
            self.assertLessEqual(len(n.host_cooldowns), 500)
            self.assertLessEqual(len(n.host_failure_counts), 500)
            self.assertLessEqual(len(n.host_failure_waves), 500)
            self.assertLessEqual(len(n.rate_limit_waves), 500)
            self.assertLessEqual(len(n.rate_limit_until), 500)
        self.assertLess(end_current - base_current, 2 * 1024 * 1024)


class TestMitmdumpBurstLoad(unittest.TestCase):
    """Real mitmdump wire-level load tests reproducing the production burst."""

    mitmdump_cmd: list[str] | None = None

    @classmethod
    def setUpClass(cls):
        cls.mitmdump_cmd = _find_mitmdump_cmd()
        if cls.mitmdump_cmd is None:
            raise unittest.SkipTest("mitmdump (or uvx mitmproxy) is not available")

    def _run_mitmdump_load(
        self,
        num_fast: int,
        num_hanging: int,
        domain_rates: dict[str, float],
        duration_s: float,
        env_extra: dict[str, str] | None = None,
        use_https: bool = False,
    ):
        confdir = tempfile.mkdtemp(prefix="mitm-load-")
        origin_ssl_ctx = None
        origin_cert_path = None
        if use_https:
            cert, key = _create_temp_cert(confdir, cn="alpha.test", sans=list(domain_rates))
            origin_cert_path = cert
            origin_ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            origin_ssl_ctx.load_cert_chain(certfile=cert, keyfile=key)

        origin = _FakeOriginServer(latency_s=0.015, ssl_context=origin_ssl_ctx)
        origin.start()
        proxies = [_FakeUpstreamProxy(f"fast{i+1}", origin.port) for i in range(num_fast)]
        proxies += [_FakeUpstreamProxy(f"hang{i+1}", origin.port, hang_seconds=20.0) for i in range(num_hanging)]
        for p in proxies:
            p.start()

        proxy_port = _free_port()
        log_path = os.path.join(confdir, "mitmdump.log")
        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smart_proxy.py")

        env = os.environ.copy()
        env.update({
            "UPSTREAM_PROXIES": ",".join(f"http://127.0.0.1:{p.port}" for p in proxies),
            "RATE_LIMIT_RPS": "1.5",
            "COOLDOWN_SECONDS": "600",
            "MAX_RETRIES": "2",
            "GLOBAL_REQUEST_TIMEOUT": "10.0",
            "INITIAL_REQUEST_TIMEOUT": "4.0",
            "REPLAY_TIMEOUT": "2.0",
        })
        if origin_cert_path:
            env["SSL_CERT_FILE"] = origin_cert_path
        if env_extra:
            env.update(env_extra)

        cmd = [
            *self.mitmdump_cmd,
            "--mode", f"regular@{proxy_port}",
            "-s", script_path,
            "--set", f"confdir={confdir}",
            "--set", "connection_strategy=lazy",
            "--set", "upstream_cert=false",
            "--set", "block_global=false",
            "--set", "rawtcp=false",
            "--set", "websocket=false",
            "--set", "flow_detail=0",
        ]
        try:
            with open(log_path, "w") as log_file:
                proc = subprocess.Popen(cmd, env=env, stdout=log_file, stderr=subprocess.STDOUT)
                try:
                    _wait_port(proxy_port, timeout=45.0)
                    client_ssl_ctx = None
                    if use_https:
                        ca_path = os.path.join(confdir, "mitmproxy-ca-cert.pem")
                        deadline = time.monotonic() + 10.0
                        while not os.path.exists(ca_path) and time.monotonic() < deadline:
                            time.sleep(0.05)
                        client_ssl_ctx = ssl.create_default_context(cafile=ca_path)
                        # Warm up MITM leaf certs for each domain before timing the burst.
                        async def _warmup():
                            for idx, dom in enumerate(domain_rates):
                                await _send_proxy_https(proxy_port, dom, -(idx + 1), client_ssl_ctx)
                        asyncio.run(_warmup())
                    results = asyncio.run(
                        _drive_load(proxy_port, domain_rates, duration_s, client_ssl_ctx=client_ssl_ctx)
                    )
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    for p in proxies:
                        p.stop()
                    origin.stop()

            with open(log_path) as f:
                logs = f.read()
        finally:
            shutil.rmtree(confdir, ignore_errors=True)
        return results, origin, logs

    def test_https_multi_domain_burst_zero_504s_and_low_latency(self):
        """Real HTTPS (CONNECT + TLS MITM + upstream CONNECT+TLS) multi-domain burst."""
        if not shutil.which("openssl"):
            self.skipTest("openssl binary is required for HTTPS load test")
        domain_rates = {"alpha.test": 6.0, "beta.test": 4.0}
        results, origin, logs = self._run_mitmdump_load(
            num_fast=6,
            num_hanging=0,
            domain_rates=domain_rates,
            duration_s=12.0,
            use_https=True,
        )
        statuses = Counter(r[0] for r in results)
        all_lats = sorted(r[2] for r in results)
        med = statistics.median(all_lats)
        by_dom = defaultdict(list)
        for st, dom, lat, _ in results:
            by_dom[dom].append((st, lat))
        self.assertEqual(statuses[504], 0, f"Unexpected HTTPS 504s: {statuses}")
        self.assertEqual(statuses[200], len(results), f"Not all HTTPS 200: {statuses}")
        self.assertEqual(logs.count("exceeded global budget"), 0)
        self.assertEqual(logs.count("hit asyncio timeout"), 0)
        self.assertLess(med, 1.25, f"HTTPS median latency too high: {med:.3f}s")
        self.assertEqual(sum(origin.counts.values()), len(results) + len(domain_rates))
        alpha_lats = sorted(lat for _, lat in by_dom["alpha.test"])
        alpha_p95 = alpha_lats[int(0.95 * len(alpha_lats))]
        alpha_med = statistics.median(alpha_lats)
        beta_med = statistics.median(lat for _, lat in by_dom["beta.test"])
        self.assertLessEqual(
            beta_med,
            max(alpha_p95, alpha_med * 2.0),
            f"beta.test starved behind alpha.test: beta_med={beta_med:.3f}s alpha_p95={alpha_p95:.3f}s",
        )

    def test_multi_domain_burst_zero_504s_and_low_latency(self):
        """Reproduces the 6-exit multi-domain burst (14 req/s across 3 sites, RATE_LIMIT_RPS=1.5).

        Fails on main (4b21918) with dozens of 504 budget aborts and multi-second p95 latency
        because all domains share one 9.0 req/s token bucket. Passes with per-domain buckets.
        """
        results, origin, logs = self._run_mitmdump_load(
            num_fast=6,
            num_hanging=0,
            domain_rates={"alpha.test": 7.5, "beta.test": 4.0, "gamma.test": 2.5},
            duration_s=22.0,
        )
        statuses = Counter(r[0] for r in results)
        all_lats = sorted(r[2] for r in results)
        p95 = all_lats[int(0.95 * len(all_lats))]
        by_dom = defaultdict(list)
        for st, dom, lat, _ in results:
            by_dom[dom].append((st, lat))
        self.assertEqual(statuses[504], 0, f"Unexpected 504s: {statuses}")
        self.assertEqual(statuses[200], len(results), f"Not all 200: {statuses}")
        self.assertEqual(logs.count("exceeded global budget"), 0)
        self.assertEqual(logs.count("hit asyncio timeout"), 0)
        self.assertLess(p95, 1.4, f"p95 latency too high: {p95:.3f}s")
        self.assertEqual(sum(origin.counts.values()), len(results))
        alpha_lats = sorted(lat for _, lat in by_dom["alpha.test"])
        alpha_p95 = alpha_lats[int(0.95 * len(alpha_lats))]
        alpha_med = statistics.median(alpha_lats)
        for quiet in ("beta.test", "gamma.test"):
            quiet_med = statistics.median(lat for _, lat in by_dom[quiet])
            self.assertLessEqual(
                quiet_med,
                max(alpha_p95, alpha_med * 2.0),
                f"{quiet} median ({quiet_med:.3f}s) exceeded alpha.test p95 ({alpha_p95:.3f}s)",
            )

    def test_flooding_site_with_max_wait_leaves_quiet_sites_unaffected(self):
        """Flooding one domain above 6-exit capacity sheds fast 503 with Retry-After while
        quiet domains keep 100% 200 OK and the flooded site stays within its per-node rate cap.
        """
        results, origin, logs = self._run_mitmdump_load(
            num_fast=6,
            num_hanging=0,
            domain_rates={"flood.test": 14.0, "quiet1.test": 2.5, "quiet2.test": 1.5},
            duration_s=12.0,
            env_extra={"RATE_LIMITS": "flood.test=1.5:1", "RATE_LIMIT_MAX_WAIT": "1.5"},
        )
        by_dom = defaultdict(list)
        for st, dom, lat, hdrs in results:
            by_dom[dom].append((st, lat, hdrs))

        # Flooded domain must produce zero 504s, shed 503s with Retry-After, and <=2 req/1s per node.
        flood_codes = Counter(r[0] for r in by_dom["flood.test"])
        self.assertEqual(flood_codes[504], 0, f"flood.test 504s: {flood_codes}")
        self.assertGreater(flood_codes[200], 50)
        self.assertGreater(flood_codes[503], 0)
        flood_503_lats = []
        for st, lat, hdrs in by_dom["flood.test"]:
            if st == 503:
                self.assertIn("retry-after", hdrs)
                self.assertGreaterEqual(int(hdrs["retry-after"]), 1)
                self.assertLess(lat, 3.0, f"flood 503 latency too high: {lat:.3f}s")
                flood_503_lats.append(lat)
        self.assertEqual(logs.count("exceeded global budget"), 0)
        self.assertEqual(logs.count("hit asyncio timeout"), 0)

        # Quiet domains must remain 100% 200 OK, stay under the latency ceiling,
        # and complete strictly faster than flooded 503 shedding.
        flood_503_med = statistics.median(flood_503_lats)
        for quiet in ("quiet1.test", "quiet2.test"):
            codes = Counter(r[0] for r in by_dom[quiet])
            self.assertEqual(codes[200], len(by_dom[quiet]), f"{quiet} codes: {codes}")
            quiet_med = statistics.median(r[1] for r in by_dom[quiet])
            self.assertLess(quiet_med, 1.0, f"{quiet} median latency too high: {quiet_med:.3f}s")
            self.assertLess(
                quiet_med,
                flood_503_med,
                f"{quiet} median ({quiet_med:.3f}s) was not faster than flooded 503 median ({flood_503_med:.3f}s)",
            )

        for (node_id, dom), ts_list in origin.timestamps.items():
            if dom == "flood.test":
                self.assertLessEqual(
                    _max_1s_hits(ts_list), 2, f"{node_id} exceeded 2 req/1s on flood.test"
                )


if __name__ == "__main__":
    unittest.main()
