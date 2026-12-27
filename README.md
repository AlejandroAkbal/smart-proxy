# Smart Proxy

A universal, high-performance, self-hosted forward proxy with TLS MITM interception, per-destination sticky exit pools, dynamic latency ranking, and automatic fail-fast rotation across upstream proxies.

---

## Key Features

- **Universal RFC 9110 Forward Proxy**: Standard `HTTP_PROXY` / `HTTPS_PROXY` interface compatible with any HTTP client (Node.js, Python, curl, Playwright, Go, Rust).
- **TLS MITM Interception**: Dynamically generates origin certificates signed by a persistent private CA (`/ca/mitmproxy-ca-cert.pem`).
- **Per-Destination Sticky Pools**: Preserves sticky exit node affinity per root domain (`e621.net`, `danbooru.donmai.us`, `gelbooru.com`) so errors on one target never evict healthy sessions on another.
- **Domain-Scoped Cooldowns**: HTTP 403, 429, 503, and WAF challenges trigger host-specific cooldowns; socket drops trigger global cooldowns.
- **Dynamic Upstream Aggregation**: Ingests and latency-sorts concrete proxy feeds from `worldpool-adapter` (180s refresh cycle) with real HTTPS CONNECT pre-flight probing.
- **In-Flight Replay Engine**: Automatically replays failed safe requests (`GET`, `HEAD`) across alternative healthy exits in milliseconds before returning to the client.
- **Zero Destination-Specific Logic**: Remains pure, generic network infrastructure with no hardcoded destination headers or custom API routing.

---

## Architecture & Learnings

For the complete architectural design records, protocol implementation details, booru upstream quirks, and fleet operations guidelines, see:

📖 **[KNOWLEDGE_BASE.md](./KNOWLEDGE_BASE.md)**

---

## Client Configuration

### Node.js (Rule 34 API, OmniRoute)
```bash
export HTTP_PROXY="http://user:password@100.101.155.30:8088"
export HTTPS_PROXY="http://user:password@100.101.155.30:8088"
export NODE_EXTRA_CA_CERTS="/path/to/smart-proxy-ca.crt"
```

### Python (Requests, httpx, ChangeDetection)
```bash
export HTTP_PROXY="http://user:password@100.101.155.30:8088"
export HTTPS_PROXY="http://user:password@100.101.155.30:8088"
export REQUESTS_CA_BUNDLE="/path/to/smart-proxy-ca.crt"
export SSL_CERT_FILE="/path/to/smart-proxy-ca.crt"
```

### cURL
```bash
curl --cacert /path/to/smart-proxy-ca.crt \
     -x "http://user:password@smart-proxy.akbal.dev:24000" \
     "https://example.com"
```

### SOCKS5
```bash
curl --proxy "socks5h://user:password@smart-proxy.example:1080" \
     --cacert /path/to/smart-proxy-ca.crt \
     "https://example.com"
```

The container runs one mitmdump process with native listeners on HTTP `8080` and
SOCKS5 `1080`. Both use `PROXY_AUTH`, the same routing pool, TLS interception,
retry, and cooldown logic. SOCKS5 is limited to HTTP and intercepted HTTPS;
raw TCP and UDP tunneling are intentionally unsupported.

---

## Testing & Quality Assurance

All changes to `smart_proxy.py` or proxy routing must pass the automated test suites. They need Python 3.14 or later with `mitmproxy`, as in the image:

```bash
# Core Acceptance Suite
python3 test_smart_proxy_suite.py

# Stress & Concurrency Suite
python3 test_smart_proxy_stress_fuzz.py
```

---

## Operational Parameters

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXY_AUTH` | `""` | `username:password` for forward proxy basic auth |
| `ADAPTER_URL` | `""` | Base URL to `worldpool-adapter` feeds |
| `ADAPTER_REFRESH_INTERVAL`| `300` | Background adapter refresh interval (seconds) |
| `COOLDOWN_SECONDS` | `60` | Duration to quarantine an exit on 429/403/503 |
| `MAX_RETRIES` | `3` | Maximum in-flight replay attempts per request |
| `REPLAY_TIMEOUT` | `20.0` | Upstream socket timeout for in-flight replay (seconds) |
| `UPSTREAM_CONNECT_TIMEOUT`| `10.0` | Upstream TCP/CONNECT handshake timeout (seconds) |
| `RATE_LIMIT_RPS` | `0` | Per-node, per-root-domain token bucket refill rate (burst 5). `0` means unlimited. |
| `RATE_LIMITS` | `""` | Per-root-domain overrides: `domain=rps[:burst],...` (burst defaults to 1), e.g. `example.test=1.5:1`. Subdomain, TLD-only, duplicate, and malformed entries (or `rps < 0.01`) are logged at startup and ignored. |
| `RATE_LIMIT_MAX_WAIT` | unset | Longest a request may wait for rate-limit tokens (seconds) before answering `503` with `Retry-After`. Unset: wait until `GLOBAL_REQUEST_TIMEOUT`. |
| `WORKER_MAX_THREADS` | `128` | Size of the upstream worker thread pool (minimum 32). |
| `ADAPTER_MAX_INFLIGHT` | `4` | Maximum simultaneous in-flight attempts per adapter-tier (overflow) node. |
