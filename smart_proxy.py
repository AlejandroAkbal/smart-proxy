import asyncio
import base64
import concurrent.futures
import contextlib
import datetime
import email.utils
import enum
import gzip
import io
import logging
import math
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
import zlib
from compression import zstd
from dataclasses import dataclass, field
from typing import Any, List, Optional, Set, Union

import brotli

# Reasonable default timeout on socket operations for slow booru backends
socket.setdefaulttimeout(15.0)

from mitmproxy import http as mitm_http
from mitmproxy import ctx
from mitmproxy.connection import Client, Server
from mitmproxy.net.server_spec import parse
from mitmproxy.proxy import commands, events, layer, mode_specs
from mitmproxy.proxy.layers import modes

logger = logging.getLogger("smart_proxy")

# A login before "@": in a URL, a CONNECT target or "user:password@host". A password may hold "/",
# except right after a "/", where "name:…@" is a part of a path.
_LOGIN_RE = re.compile(
    r"""(?:(?<=://)|(?<=CONNECT )|(?<=//)(?<![^\s'"=(<]//))(?:[^\s/?#:]*:[^\s?#]*@|[^\s/?#]*@)"""
    r"""|(?<![^\s'"=(<])[^\s/'"=(<:]*:(?!//)[^\s?#]*@"""
    r"""|(?<=/)[^\s/'"=(<:]*:[^\s/?#]*@""",
    re.ASCII,
)
# Only a run that ends in "@" is searched for a login. Without one, the search would run to the end
# of the word from every "=" or "(", and a long path would stall the proxy.
_AT_RUN_RE = re.compile(r"(?<![^\s?#])(?:CONNECT )?[^\s?#]*@", re.ASCII)
# The query or fragment of a URL, a path or a redirect header, up to the end of that word.
# Quotes and brackets are legal inside a value, so only trailing ones are kept.
_QUERY_RE = re.compile(
    r"""((?:(?<!\S)(?>[^\s?#]*?(?:://|(?<![\w.%~-])/))|(?i:location|referer)(?:\x1b\[0m)?: )[^\s?#]*+)"""
    r"""[?#]\S*?(?=(?:['">)\]}.,:;]|\x1b\[[\d;]*m){0,8}(?!\S))""",
    re.ASCII,
)
# Raw input quoted in a message: any bytes literal, and the path in http.client's InvalidURL.
# It can hold headers, passwords or payload, so only what is known to be safe is kept.
# A "b" after "/", "-" or the same quote is ordinary text. In a repr inside a repr ("b\'") the end
# of the literal cannot be told for sure, so everything after it is dropped.
_QUOTED_INPUT_RE = re.compile(
    r"""((?<![\w/-])b(?=\\|(?<!'b)'|(?<!"b)")|control characters\. )"""
    r"""(?:(\\+['"])(?s:.*)|(['"])((?:(?!\3)(?:\\.|[^\\]))*+)(\3|$))"""
)
# The one safe shape: a complete HTTP request line, inside the quotes of a repr.
_REQUEST_LINE_RE = re.compile(r"([A-Z]+) ([^\s\\]+) HTTP/\d(?:\.\d)?(?=\\[rn]|$)")
# Raw input that mitmproxy and h2 quote as hex.
_HEX_INPUT_RE = re.compile(
    r"(?:(?<=additional_data:)|(?<=not enough data: ')|(?<=ClientHello: ))[0-9a-f]{8,}"
    r"|(?<=\()(?:[0-9a-f]{2}){8,}(?=\))"
)


def _redact_quoted_input(match: re.Match) -> str:
    prefix, nested_quote, quote, quoted, end = match.groups()
    if nested_quote:
        return f"{prefix}{nested_quote}..."
    kept = ""
    if request_line := _REQUEST_LINE_RE.match(quoted):
        method, target = request_line.groups()
        address, *query = re.split(r"[?#]", target, maxsplit=1)
        if not re.match(r"/(?!/)", address):  # anything but a path can hold a login
            if query and "@" in query[0]:
                address = ""  # the "?" may be inside a password, so the address is not safe either
            address = re.sub(r"^((?:[\w+.-]+:)?//)?.*@", r"\1", address)
        kept = f"{method} {address} "
    return f"{prefix}{quote}{kept}...{end}"


def _without_query(url: str) -> str:
    # Cut before logging: HTTP/2 allows spaces in a path, which _redact reads as the end.
    return re.split(r"[?#]", url, maxsplit=1)[0]


def _redact(text: str) -> str:
    """The one place that prepares addresses for the log."""
    text = _HEX_INPUT_RE.sub("...", _QUOTED_INPUT_RE.sub(_redact_quoted_input, text))
    return _QUERY_RE.sub(r"\1", _AT_RUN_RE.sub(lambda run: _LOGIN_RE.sub("", run[0]), text))


_make_log_record = logging.getLogRecordFactory()


def _make_redacted_log_record(*args, **kwargs) -> logging.LogRecord:
    # Covers every logger: ours, mitmproxy's and the libraries', tracebacks included.
    record = _make_log_record(*args, **kwargs)
    text = record.getMessage()
    if record.exc_info:
        text += "\n" + logging.Formatter().formatException(record.exc_info)
    record.msg, record.args, record.exc_info = _redact(text), None, None
    return record


logging.setLogRecordFactory(_make_redacted_log_record)


class _RedactedStream:
    """For mitmproxy's flow dumper, which prints without going through logging."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write(_redact(text))

    def flush(self) -> None:
        self._stream.flush()


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# Words of a robot-check page. Normal pages load captcha widgets and write about them, so widget
# and script names do not belong here.
CHALLENGE_RE = re.compile(rb"cf-chl|unusual traffic|temporarily blocked|just a moment", re.I)
RETRY_STATUSES = {403, 429, 502, 503, 504}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

COOLDOWN_SECONDS = int(os.environ.get("COOLDOWN_SECONDS", "60"))
# Legacy parameter kept for backward-compatibility; the request loop applies a hard ceiling.
MAX_RETRIES = int(os.environ.get("MAX_RETRIES", "10"))

# Configured upstreams are the reliability floor. Adapter-fed nodes remain available as
# overflow, but never outrank a healthy configured node. Keep the attempt ceiling hard even
# when an older MAX_RETRIES setting is still present in the environment.
PRIMARY_NODE_TIER = 0
ADAPTER_NODE_TIER = 1
HOST_FAILURE_BACKOFF_SECONDS = (5.0, 15.0, 30.0, 60.0)


def _backoff_for_streak(streak: int) -> float:
    if streak <= len(HOST_FAILURE_BACKOFF_SECONDS):
        cooldown = HOST_FAILURE_BACKOFF_SECONDS[streak - 1]
    else:
        cooldown = float(COOLDOWN_SECONDS)
    return min(cooldown, float(COOLDOWN_SECONDS))


_configured_attempt_limit = os.environ.get(
    "MAX_ATTEMPTS_PER_REQUEST",
    os.environ.get("MAX_ATTEMPTS", str(MAX_RETRIES + 1)),
)
MAX_ATTEMPTS_PER_REQUEST = max(1, min(6, int(_configured_attempt_limit)))

# Strict end-to-end deadline budget and timeouts (user SLA: 60s global budget, 15s initial attempt)
GLOBAL_REQUEST_TIMEOUT = float(os.environ.get("GLOBAL_REQUEST_TIMEOUT", "60.0"))
INITIAL_REQUEST_TIMEOUT = float(os.environ.get("INITIAL_REQUEST_TIMEOUT", "15.0"))
REPLAY_TIMEOUT = min(5.0, float(os.environ.get("REPLAY_TIMEOUT", "5.0")))
UPSTREAM_CONNECT_TIMEOUT = float(os.environ.get("UPSTREAM_CONNECT_TIMEOUT", "10.0"))
MAX_DECOMPRESSED_BYTES = int(os.environ.get("MAX_DECOMPRESSED_BYTES", str(20 * 1024 * 1024)))
MAX_INTERIM_RESPONSES = 10
ADAPTER_URL = os.environ.get("ADAPTER_URL", "").rstrip("/")
ADAPTER_REFRESH_INTERVAL = int(os.environ.get("ADAPTER_REFRESH_INTERVAL", "300"))
PROXY_AUTH = os.environ.get("PROXY_AUTH", "")
UPSTREAM_PROXIES_ENV = os.environ.get("UPSTREAM_PROXIES", "")


RATE_LIMIT_RPS = float(os.environ.get("RATE_LIMIT_RPS", "0"))
MIN_RATE_LIMIT_RPS = 0.01  # keeps 1 / rps and Retry-After finite
# Longest a request may queue for rate-limit tokens before a 503. Unset: queue until the global budget.
RATE_LIMIT_MAX_WAIT = float(os.environ.get("RATE_LIMIT_MAX_WAIT") or "inf")
MAX_DOMAIN_BUCKETS = 500
MAX_STICKY_DOMAINS = 2000
WORKER_MAX_THREADS = max(32, int(os.environ.get("WORKER_MAX_THREADS", "128")))
ADAPTER_MAX_INFLIGHT = max(1, int(os.environ.get("ADAPTER_MAX_INFLIGHT", "4")))
# Only an otherwise exhausted request may cross a per-domain backoff this far away.
RATE_LIMIT_ESCAPE_THRESHOLD_SECONDS = max(
    0.0, float(os.environ.get("RATE_LIMIT_ESCAPE_THRESHOLD_SECONDS", "300"))
)


def parse_retry_after(
    raw_header: Optional[str],
    now: Optional[Union[float, datetime.datetime]] = None,
    min_seconds: float = 2.0,
    max_seconds: float = float("inf"),
) -> Optional[float]:
    """Parses RFC 9110 Retry-After header (delta-seconds or HTTP-date).
    Never caps an upstream deadline unless a caller explicitly passes max_seconds.
    """
    if not raw_header:
        return None
    raw_clean = str(raw_header).strip().strip("\"'")
    if not raw_clean:
        return None

    # Delta-seconds: strictly digits (RFC 9110 §10.2.3 requires 1*DIGIT)
    if raw_clean.isdigit():
        try:
            val = float(raw_clean)
            if not math.isfinite(val):
                return None
            return min(max(val, min_seconds), max_seconds)
        except (ValueError, OverflowError):
            return None

    # HTTP-date (RFC 9110 §5.6.7: IMF-fixdate, RFC 850, or ANSI C asctime)
    # Normalize leap seconds (:60) to :59
    date_str = re.sub(r":60(?=[^\d]|$)", ":59", raw_clean)
    try:
        dt = email.utils.parsedate_to_datetime(date_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = dt.astimezone(datetime.timezone.utc)

        if now is None:
            now_utc = datetime.datetime.now(datetime.timezone.utc)
        elif isinstance(now, (int, float)):
            now_utc = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc)
        elif isinstance(now, datetime.datetime):
            if now.tzinfo is None:
                now_utc = now.replace(tzinfo=datetime.timezone.utc)
            else:
                now_utc = now.astimezone(datetime.timezone.utc)
        else:
            now_utc = datetime.datetime.now(datetime.timezone.utc)

        delta = (dt - now_utc).total_seconds()
        if delta < -60.0:
            # Stale/past header
            return None
        return min(max(delta, min_seconds), max_seconds)
    except (ValueError, TypeError, IndexError, OverflowError):
        return None


@dataclass
class ProxyNode:
    scheme: str  # "http" | "socks5"
    host: str
    port: int
    auth: Optional[str] = None
    global_cooldown_until: float = 0.0
    host_cooldowns: dict[str, float] = field(default_factory=dict)
    rate_limit_until: dict[str, float] = field(default_factory=dict)
    rate_limit_saturated_until: float = 0.0
    consecutive_rate_limits: dict[str, int] = field(default_factory=dict)
    ema_latency_ms: float = 500.0
    success_count: int = 0
    failure_count: int = 0
    health_generation: int = 0
    host_health_generations: dict[str, int] = field(default_factory=dict)

    # Rate limiting: per-(node, domain) token buckets using RATE_LIMITS override or RATE_LIMIT_RPS default.
    tokens: float = 5.0
    last_token_update: float = field(default_factory=time.time)
    rate_limit_rps: float = RATE_LIMIT_RPS
    bucket_capacity: float = 5.0
    domain_buckets: dict[str, tuple[float, float]] = field(default_factory=dict)
    tier: int = PRIMARY_NODE_TIER
    host_failure_counts: dict[str, int] = field(default_factory=dict)
    host_failure_waves: dict[str, int] = field(default_factory=dict)
    rate_limit_waves: dict[str, int] = field(default_factory=dict)
    global_failure_streak: int = 0
    global_failure_wave: int = 0
    in_flight: int = 0
    _token_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def key(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def url_with_auth(self) -> str:
        if self.auth:
            return f"{self.scheme}://{self.auth}@{self.host}:{self.port}"
        return f"{self.scheme}://{self.host}:{self.port}"

    def is_available_for(self, domain: str, now: float) -> bool:
        if self.global_cooldown_until > now:
            return False
        return max(
            self.host_cooldowns.get(domain, 0.0),
            self.rate_limit_until.get(domain, 0.0),
            self.rate_limit_saturated_until,
        ) <= now

    def get_effective_cooldown(self, domain: str) -> float:
        return max(
            self.global_cooldown_until,
            self.host_cooldowns.get(domain, 0.0),
            self.rate_limit_until.get(domain, 0.0),
            self.rate_limit_saturated_until,
        )

    def can_try_degraded(self, domain: str, now: float) -> bool:
        return (
            self.rate_limit_until.get(domain, 0.0) <= now
            and self.rate_limit_saturated_until <= now
            and not self.is_available_for(domain, now)
        )

    def _bucket_params(self, domain: str) -> tuple[float, float]:
        """(rps, burst) governing domain on this node."""
        if domain in RATE_LIMITS:
            return RATE_LIMITS[domain]
        return self.rate_limit_rps, self.bucket_capacity

    def _bucket_state(self, domain: str, burst: float) -> tuple[float, float]:
        if domain:
            state = self.domain_buckets.get(domain)
            if state is not None:
                return state
            if domain in RATE_LIMITS:
                return burst, 0.0
            return min(self.tokens, burst), self.last_token_update
        return self.tokens, self.last_token_update

    def _prune_domain_buckets(self, now: float) -> None:
        active: dict[str, tuple[float, float, float]] = {}
        for dom, (tok, updated) in self.domain_buckets.items():
            rps, burst = self._bucket_params(dom)
            if rps <= 0:
                continue
            refilled = min(burst, tok + max(0.0, now - updated) * rps)
            if refilled < burst:
                active[dom] = (refilled, now, (burst - refilled) / max(rps, MIN_RATE_LIMIT_RPS))
        if len(active) >= MAX_DOMAIN_BUCKETS:
            # Drop the entries closest to full refill to keep memory strictly bounded.
            drop_keys = sorted(active, key=lambda d: active[d][2])[:100]
            for d in drop_keys:
                active.pop(d, None)
        self.domain_buckets = {dom: (tok, updated) for dom, (tok, updated, _) in active.items()}

    def seconds_to_token(self, now: float, domain: str = "") -> float:
        with self._token_lock:
            rps, burst = self._bucket_params(domain)
            if rps <= 0:
                return 0.0
            tokens, updated = self._bucket_state(domain, burst)
            refilled = min(burst, tokens + max(0.0, now - updated) * rps)
            return max(0.0, 1.0 - refilled) / rps

    def try_consume_token(self, domain: str = "") -> bool:
        with self._token_lock:
            rps, burst = self._bucket_params(domain)
            if rps <= 0:
                return True
            now = time.time()
            tokens, updated = self._bucket_state(domain, burst)
            refilled = min(burst, tokens + max(0.0, now - updated) * rps)
            granted = refilled >= 1.0
            if granted:
                refilled -= 1.0
            if domain:
                if len(self.domain_buckets) >= MAX_DOMAIN_BUCKETS and domain not in self.domain_buckets:
                    self._prune_domain_buckets(now)
                self.domain_buckets[domain] = (refilled, now)
            else:
                self.tokens, self.last_token_update = refilled, now
            return granted

    def record_success(self, duration_ms: float, domain: Optional[str] = None):
        self.health_generation += 1
        self.success_count += 1
        self.global_failure_streak = 0
        self.global_failure_wave = 0
        self.ema_latency_ms = (0.25 * duration_ms) + (0.75 * self.ema_latency_ms)
        if domain:
            if len(self.host_health_generations) >= MAX_STICKY_DOMAINS and domain not in self.host_health_generations:
                now = time.time()
                drop = [
                    k for k in self.host_health_generations
                    if self.host_cooldowns.get(k, 0.0) <= now
                ][:200]
                for k in drop:
                    self.host_health_generations.pop(k, None)
            self.host_health_generations[domain] = self.host_health_generations.get(domain, 0) + 1
            self.consecutive_rate_limits.pop(domain, None)
            self.rate_limit_waves.pop(domain, None)
            self.host_failure_counts.pop(domain, None)
            self.host_failure_waves.pop(domain, None)

    def record_host_rate_limit(
        self,
        domain: str,
        retry_after_s: Optional[float] = None,
        expected_generation: Optional[int] = None,
        count_event: bool = True,
        expected_rate_limit_wave: Optional[int] = None,
    ) -> bool:
        if expected_generation is not None and self.host_health_generations.get(domain, 0) != expected_generation:
            return False
        now = time.time()
        previous_until = self.rate_limit_until.get(domain, 0.0)
        current_wave = self.rate_limit_waves.get(domain, 0)
        same_wave = (
            expected_rate_limit_wave is not None
            and previous_until > now
            and current_wave != expected_rate_limit_wave
        )
        if same_wave and retry_after_s is None:
            return False

        if same_wave:
            # Honor a real Retry-After from a concurrent response without re-escalating the streak.
            cooldown = retry_after_s
        else:
            count = self.consecutive_rate_limits.get(domain, 0) + 1
            if count_event:
                self.consecutive_rate_limits[domain] = count
                self.rate_limit_waves[domain] = current_wave + 1

            if len(self.consecutive_rate_limits) >= 500:
                sorted_domains = list(self.consecutive_rate_limits.keys())
                for d in sorted_domains[:100]:
                    self.consecutive_rate_limits.pop(d, None)
                    self.rate_limit_waves.pop(d, None)

            if retry_after_s is not None:
                cooldown = retry_after_s
            else:
                exp = min(count - 1, 5)
                cooldown = min(10.0 * (2 ** exp), 300.0)

        if len(self.host_cooldowns) >= 500:
            active = {k: v for k, v in self.host_cooldowns.items() if v > now}
            if len(active) >= 500:
                sorted_keys = sorted(active.keys(), key=lambda k: active[k])
                for k in sorted_keys[:100]:
                    active.pop(k, None)
            self.host_cooldowns = active

        until = now + cooldown
        if len(self.rate_limit_until) >= 500 and domain not in self.rate_limit_until:
            active = {key: deadline for key, deadline in self.rate_limit_until.items() if deadline > now}
            if len(active) >= 500:
                key = min(active, key=active.get)
                self.rate_limit_saturated_until = max(self.rate_limit_saturated_until, active.pop(key))
            self.rate_limit_until = active
        self.rate_limit_until[domain] = max(self.rate_limit_until.get(domain, 0.0), until)
        self.host_cooldowns[domain] = max(self.host_cooldowns.get(domain, 0.0), until)
        # Rate limits do not penalize ema_latency_ms and do not increment failure_count
        return True

    def record_host_failure(
        self,
        domain: str,
        expected_generation: Optional[int] = None,
        expected_failure_wave: Optional[int] = None,
    ) -> bool:
        if expected_generation is not None and self.host_health_generations.get(domain, 0) != expected_generation:
            return False
        now = time.time()
        previous_until = self.host_cooldowns.get(domain, 0.0)
        current_wave = self.host_failure_waves.get(domain, 0)
        if expected_failure_wave is not None and previous_until > now and current_wave != expected_failure_wave:
            # Concurrent in-flight failure from the same wave that already triggered cooldown;
            # keep the existing cooldown instead of re-escalating the streak.
            return False

        if len(self.host_cooldowns) >= 500:
            active = {k: v for k, v in self.host_cooldowns.items() if v > now}
            if len(active) >= 500:
                # Evict oldest 100 entries
                sorted_keys = sorted(active.keys(), key=lambda k: active[k])
                for k in sorted_keys[:100]:
                    active.pop(k, None)
            self.host_cooldowns = active

        # Keep the consecutive-failure state bounded with the host cooldown map. Expired
        # entries are deliberately forgotten so a later isolated failure starts at 5 seconds.
        self.host_failure_counts = {
            key: count
            for key, count in self.host_failure_counts.items()
            if self.host_cooldowns.get(key, 0.0) > now
        }
        self.host_failure_waves = {
            key: wave
            for key, wave in self.host_failure_waves.items()
            if self.host_cooldowns.get(key, 0.0) > now
        }

        # A transient destination failure should not banish a configured node for the full
        # production cooldown on its first event. Consecutive failures back off quickly, while
        # a clean success resets the streak. Existing Retry-After deadlines still win below.
        streak = self.host_failure_counts.get(domain, 0) if previous_until > now else 0
        streak += 1
        self.host_failure_counts[domain] = streak
        self.host_failure_waves[domain] = current_wave + 1
        cooldown = _backoff_for_streak(streak)
        self.host_cooldowns[domain] = max(previous_until, now + cooldown)
        return True

    def record_global_failure(
        self,
        expected_generation: Optional[int] = None,
        *,
        connect_timeout: bool = False,
        expected_failure_wave: Optional[int] = None,
    ) -> bool:
        if expected_generation is not None and self.health_generation != expected_generation:
            return False
        now = time.time()
        previous_until = self.global_cooldown_until
        if (
            connect_timeout
            and self.tier == PRIMARY_NODE_TIER
            and expected_failure_wave is not None
            and self.global_failure_wave != expected_failure_wave
        ):
            return False

        self.failure_count += 1
        if connect_timeout and self.tier == PRIMARY_NODE_TIER:
            if previous_until > 0.0 and now > previous_until + max(float(COOLDOWN_SECONDS), 60.0):
                self.global_failure_streak = 0
            self.global_failure_streak += 1
            self.global_failure_wave += 1
            cooldown = _backoff_for_streak(self.global_failure_streak)
        else:
            self.global_failure_streak = len(HOST_FAILURE_BACKOFF_SECONDS) + 1
            self.global_failure_wave += 1
            cooldown = float(COOLDOWN_SECONDS)

        self.global_cooldown_until = max(previous_until, now + cooldown)
        self.ema_latency_ms += 1500.0
        return True


def _extract_root_domain(host: str) -> str:
    """Extract root domain to group subdomains (e.g. api.example.com -> example.com)."""
    if not host:
        return "default"
    host = host.lower().strip(".")
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            return host[:end+1]
    host = host.split(":")[0]
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return host
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "edu", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _parse_rate_limits(raw: str) -> dict[str, tuple[float, float]]:
    """Parse RATE_LIMITS='domain=rps[:burst],...' into root-domain overrides."""
    limits: dict[str, tuple[float, float]] = {}
    for entry in filter(None, (part.strip() for part in raw.split(","))):
        domain, _, spec = (s.strip() for s in entry.lower().partition("="))
        rps_text, _, burst_text = spec.partition(":")
        try:
            rps, burst = float(rps_text), float(burst_text or 1)
        except ValueError:
            rps = burst = math.nan
        if not re.fullmatch(r"[a-z0-9.-]+", domain) or not (
            math.isfinite(rps) and rps >= MIN_RATE_LIMIT_RPS and math.isfinite(burst) and burst >= 1
        ):
            problem = f"expected domain=rps[:burst] with rps >= {MIN_RATE_LIMIT_RPS:g} and burst >= 1"
        elif "." not in domain:
            problem = "a TLD-only rule never matches"
        elif _extract_root_domain(domain) != domain:
            problem = f"lookups use the root domain, so this never matches; use {_extract_root_domain(domain)!r}"
        elif domain in limits:
            problem = "duplicate rule; keeping the first"
        else:
            limits[domain] = (rps, burst)
            continue
        logger.warning(f"[SmartProxy] Ignoring RATE_LIMITS entry {entry!r}: {problem}")
    return limits


RATE_LIMITS = _parse_rate_limits(os.environ.get("RATE_LIMITS", ""))
if RATE_LIMITS or math.isfinite(RATE_LIMIT_MAX_WAIT):
    logger.info(f"[SmartProxy] Rate limits: {RATE_LIMITS} max_wait={RATE_LIMIT_MAX_WAIT:g}s")


class StickyLatencyPool:
    def __init__(self, history_retention_seconds: float = 3600.0, history_capacity: int = 1000):
        self.lock = threading.Lock()
        self.nodes: List[ProxyNode] = []
        self.current_nodes: dict[str, ProxyNode] = {}  # domain -> sticky ProxyNode
        self.history_retention_seconds = max(0.0, history_retention_seconds)
        self.history_capacity = max(0, history_capacity)
        self.retained_nodes: dict[str, tuple[ProxyNode, float]] = {}
        self.retention_saturated_until = 0.0

    def _preserve_active_deadline(self, node: ProxyNode, wall_now: float):
        active_until = max(
            node.global_cooldown_until,
            max(node.host_cooldowns.values(), default=0.0),
            max(node.rate_limit_until.values(), default=0.0),
            node.rate_limit_saturated_until,
        )
        if active_until > wall_now:
            self.retention_saturated_until = max(self.retention_saturated_until, active_until)

    def _prune_retained_nodes(self, now: float):
        cutoff = now - self.history_retention_seconds
        wall_now = time.time()
        for key, (node, removed_at) in list(self.retained_nodes.items()):
            if removed_at < cutoff:
                self._preserve_active_deadline(node, wall_now)
                self.retained_nodes.pop(key, None)
        overflow = len(self.retained_nodes) - self.history_capacity
        if overflow > 0:
            oldest = sorted(self.retained_nodes.items(), key=lambda item: item[1][1])
            for key, (node, _) in oldest[:overflow]:
                self._preserve_active_deadline(node, wall_now)
                self.retained_nodes.pop(key, None)

    def update_nodes(self, new_nodes: List[ProxyNode]):
        if not new_nodes:
            return
        with self.lock:
            now = time.monotonic()
            self._prune_retained_nodes(now)
            existing = {n.key: n for n in self.nodes}
            unique_new: dict[str, ProxyNode] = {}
            for n in new_nodes:
                if n.key not in unique_new:
                    unique_new[n.key] = n

            if self.history_capacity:
                for key, old in existing.items():
                    if key not in unique_new:
                        self.retained_nodes[key] = (old, now)
                self._prune_retained_nodes(now)
            else:
                wall_now = time.time()
                for key, old in existing.items():
                    if key not in unique_new:
                        self._preserve_active_deadline(old, wall_now)

            merged = []
            for key, n in unique_new.items():
                retained = self.retained_nodes.pop(key, None)
                old = existing.get(key) or (retained[0] if retained else None)
                if old is not None:
                    old.scheme = n.scheme
                    old.host = n.host
                    old.port = n.port
                    old.auth = n.auth
                    old.tier = n.tier
                    # Preserve learned production EMA latency if node has live history
                    if retained is None and old.success_count == 0:
                        old.ema_latency_ms = n.ema_latency_ms
                    # Only clear global cooldown if it has already expired
                    if old.global_cooldown_until <= time.time():
                        old.global_cooldown_until = 0.0
                    merged.append(old)
                else:
                    if self.retention_saturated_until > time.time():
                        n.global_cooldown_until = max(
                            n.global_cooldown_until,
                            self.retention_saturated_until,
                        )
                    merged.append(n)
            self.nodes = merged
            valid_keys = {n.key for n in self.nodes}
            self.current_nodes = {
                d: existing[n.key] if n.key in existing else n
                for d, n in self.current_nodes.items()
                if n.key in valid_keys
            }

    @staticmethod
    def _selection_key(node: ProxyNode):
        return (node.tier, node.ema_latency_ms, node.failure_count)

    @staticmethod
    def _is_under_inflight_cap(node: ProxyNode) -> bool:
        return node.tier == PRIMARY_NODE_TIER or node.in_flight < ADAPTER_MAX_INFLIGHT

    def enter_in_flight(self, node: ProxyNode) -> None:
        with self.lock:
            node.in_flight += 1

    def leave_in_flight(self, node: ProxyNode) -> None:
        with self.lock:
            node.in_flight = max(0, node.in_flight - 1)

    def has_inflight_saturated(
        self, domain: str, exclude_keys: Optional[Set[str]] = None
    ) -> bool:
        with self.lock:
            now = time.time()
            exclude = exclude_keys or set()
            return any(
                n.key not in exclude
                and not self._is_under_inflight_cap(n)
                and (
                    n.is_available_for(domain, now)
                    or self._can_try_degraded(n, domain, now)
                    or self._can_escape_rate_limit(n, domain, now)
                )
                for n in self.nodes
            )

    def _set_sticky_locked(self, domain: str, node: ProxyNode) -> None:
        if domain not in self.current_nodes and len(self.current_nodes) >= MAX_STICKY_DOMAINS:
            self.current_nodes.pop(next(iter(self.current_nodes)), None)
        self.current_nodes[domain] = node

    def select_best_for(self, domain: str, check_rate_limit: bool = True) -> Optional[ProxyNode]:
        """Prefers the best available source tier, then latency, and makes it sticky."""
        with self.lock:
            if not self.nodes:
                return None
            now = time.time()
            healthy = [
                n for n in self.nodes
                if n.is_available_for(domain, now) and self._is_under_inflight_cap(n)
            ]
            if healthy:
                healthy.sort(key=self._selection_key)
                if check_rate_limit:
                    # Pick lowest latency node that has token available
                    for candidate in healthy:
                        if candidate.try_consume_token(domain):
                            self._set_sticky_locked(domain, candidate)
                            return candidate
                    return None
                best = healthy[0]
                self._set_sticky_locked(domain, best)
                return best

            return None

    def get_current_or_best(self, domain: str) -> Optional[ProxyNode]:
        """Keeps active sticky node for domain if healthy and has token.
        Performs soft latency re-ranking: if current node latency has degraded
        significantly (> 1.5x) compared to the best available alternative,
        it lazily migrates stickiness to the faster node.
        """
        with self.lock:
            now = time.time()
            current = self.current_nodes.get(domain)
            if current and current.is_available_for(domain, now) and self._is_under_inflight_cap(current):
                # Check for soft re-ranking against other healthy candidates
                healthy_alts = [
                    n for n in self.nodes
                    if n.key != current.key
                    and n.is_available_for(domain, now)
                    and self._is_under_inflight_cap(n)
                ]
                if healthy_alts:
                    healthy_alts.sort(key=self._selection_key)
                    for alt in healthy_alts:
                        preferred_tier = alt.tier < current.tier
                        significantly_faster = (
                            alt.tier == current.tier
                            and current.ema_latency_ms > (alt.ema_latency_ms * 1.5)
                        )
                        if preferred_tier or significantly_faster:
                            if alt.try_consume_token(domain):
                                self._set_sticky_locked(domain, alt)
                                return alt
                        else:
                            break

                if current.try_consume_token(domain):
                    return current
        return self.select_best_for(domain, check_rate_limit=True)

    def has_untried_healthy(self, domain: str, tried_keys: Set[str]) -> bool:
        """Returns True if an untried node exists in any permitted selection tier."""
        with self.lock:
            now = time.time()
            return any(
                n.key not in tried_keys
                and (
                    n.is_available_for(domain, now)
                    or self._can_try_degraded(n, domain, now)
                    or self._can_escape_rate_limit(n, domain, now)
                )
                for n in self.nodes
            )

    def _can_try_degraded(self, node: ProxyNode, domain: str, now: float) -> bool:
        return self.retention_saturated_until <= now and node.can_try_degraded(domain, now)

    def _can_escape_rate_limit(self, node: ProxyNode, domain: str, now: float) -> bool:
        return (
            self.retention_saturated_until <= now
            and node.global_cooldown_until <= now
            and node.rate_limit_saturated_until <= now
            and node.rate_limit_until.get(domain, 0.0) - now > RATE_LIMIT_ESCAPE_THRESHOLD_SECONDS
        )

    def next_token_wait(
        self, domain: str, exclude_keys: Optional[Set[str]] = None,
        degraded: bool = False, rate_limit_escape: bool = False,
    ) -> Optional[float]:
        with self.lock:
            now = time.time()
            untried = [
                n for n in self.nodes
                if n.key not in (exclude_keys or set()) and self._is_under_inflight_cap(n)
            ]
            if rate_limit_escape:
                if any(n.is_available_for(domain, now) or self._can_try_degraded(n, domain, now) for n in untried):
                    return None
                candidates = [n for n in untried if self._can_escape_rate_limit(n, domain, now)]
            elif degraded:
                candidates = [n for n in untried if self._can_try_degraded(n, domain, now)]
            else:
                candidates = [n for n in untried if n.is_available_for(domain, now)]
            return min((n.seconds_to_token(now, domain) for n in candidates), default=None)

    def select_degraded_for(
        self, domain: str, exclude_keys: Optional[Set[str]] = None
    ) -> Optional[ProxyNode]:
        """Last resort: try a cooled, untried node, but never a rate-limited node."""
        with self.lock:
            now = time.time()
            candidates = [
                n for n in self.nodes
                if n.key not in (exclude_keys or set())
                and self._is_under_inflight_cap(n)
                and self._can_try_degraded(n, domain, now)
            ]
            candidates.sort(key=lambda n: (
                n.global_cooldown_until > now,
                n.get_effective_cooldown(domain),
                n.tier,
                n.ema_latency_ms,
                n.failure_count,
            ))
            for candidate in candidates:
                if candidate.try_consume_token(domain):
                    return candidate
            return None

    def select_rate_limit_escape_for(
        self, domain: str, exclude_keys: Optional[Set[str]] = None
    ) -> Optional[ProxyNode]:
        """Final resort after all healthy and non-rate-limited cooled nodes are exhausted."""
        with self.lock:
            now = time.time()
            untried = [
                n for n in self.nodes
                if n.key not in (exclude_keys or set()) and self._is_under_inflight_cap(n)
            ]
            if any(n.is_available_for(domain, now) or self._can_try_degraded(n, domain, now) for n in untried):
                return None
            candidates = [n for n in untried if self._can_escape_rate_limit(n, domain, now)]
            # Cross the least remaining upstream backoff; never change its stored deadline.
            candidates.sort(key=lambda n: (
                n.rate_limit_until[domain], n.ema_latency_ms, n.failure_count,
            ))
            for candidate in candidates:
                if candidate.try_consume_token(domain):
                    return candidate
            return None

    def select_candidate_for(
        self, domain: str, exclude_keys: Optional[Set[str]] = None, check_rate_limit: bool = True
    ) -> Optional[ProxyNode]:
        """Picks the best untried candidate node for domain during a request attempt chain."""
        with self.lock:
            if not self.nodes:
                return None
            exclude = exclude_keys or set()
            now = time.time()
            healthy = [
                n for n in self.nodes
                if n.key not in exclude
                and n.is_available_for(domain, now)
                and self._is_under_inflight_cap(n)
            ]
            if healthy:
                healthy.sort(key=self._selection_key)
                if check_rate_limit:
                    for candidate in healthy:
                        if candidate.try_consume_token(domain):
                            return candidate
                    return None
                return healthy[0]
            return None

    def set_current_node(self, domain: str, node: ProxyNode):
        with self.lock:
            self._set_sticky_locked(domain, node)

    def mark_host_failed(
        self,
        node: ProxyNode,
        domain: str,
        expected_generation: Optional[int] = None,
        expected_failure_wave: Optional[int] = None,
    ) -> bool:
        with self.lock:
            if not node.record_host_failure(domain, expected_generation, expected_failure_wave):
                return False
            if self.current_nodes.get(domain) and self.current_nodes[domain].key == node.key:
                self.current_nodes.pop(domain, None)
            return True

    def mark_host_rate_limit(
        self,
        node: ProxyNode,
        domain: str,
        retry_after_s: Optional[float] = None,
        expected_generation: Optional[int] = None,
        count_event: bool = True,
        expected_rate_limit_wave: Optional[int] = None,
    ) -> bool:
        with self.lock:
            if not node.record_host_rate_limit(
                domain,
                retry_after_s,
                expected_generation,
                count_event,
                expected_rate_limit_wave=expected_rate_limit_wave,
            ):
                return False
            if self.current_nodes.get(domain) and self.current_nodes[domain].key == node.key:
                self.current_nodes.pop(domain, None)
            return True

    def mark_global_failed(
        self,
        node: ProxyNode,
        expected_generation: Optional[int] = None,
        *,
        connect_timeout: bool = False,
        expected_failure_wave: Optional[int] = None,
    ) -> bool:
        with self.lock:
            if not node.record_global_failure(
                expected_generation,
                connect_timeout=connect_timeout,
                expected_failure_wave=expected_failure_wave,
            ):
                return False
            for domain, cur in list(self.current_nodes.items()):
                if cur.key == node.key:
                    self.current_nodes.pop(domain, None)
            return True

    def record_latency(self, node: ProxyNode, duration_ms: float, domain: Optional[str] = None):
        with self.lock:
            node.record_success(duration_ms, domain)

    def count(self) -> int:
        with self.lock:
            return len(self.nodes)


pool = StickyLatencyPool()


def _parse_proxy_url(url_str: str, tier: int = PRIMARY_NODE_TIER) -> Optional[ProxyNode]:
    try:
        parsed = urllib.parse.urlsplit(url_str.strip())
        scheme = parsed.scheme.lower() if parsed.scheme else "http"
        if scheme not in ("http", "https", "socks5", "socks5h"):
            scheme = "http"
        host = parsed.hostname
        port = parsed.port or (8080 if scheme.startswith("http") else 1080)
        auth = None
        if parsed.username or parsed.password:
            auth = f"{parsed.username or ''}:{parsed.password or ''}"
        if host and port:
            return ProxyNode(scheme=scheme, host=host, port=port, auth=auth, tier=tier)
    except Exception:
        pass
    return None


def _parse_yaml_proxies(raw_text: str, tier: int = ADAPTER_NODE_TIER) -> List[ProxyNode]:
    nodes = []
    cur_type = "http"
    cur_server = ""
    cur_port = 0
    cur_user = None
    cur_pass = None

    for line in raw_text.splitlines():
        line = line.strip()
        if line.startswith("- name:") or line.startswith("name:"):
            if cur_server and cur_port:
                auth = f"{cur_user}:{cur_pass}" if cur_user else None
                nodes.append(
                    ProxyNode(scheme=cur_type, host=cur_server, port=cur_port, auth=auth, tier=tier)
                )
            cur_type = "http"
            cur_server = ""
            cur_port = 0
            cur_user = None
            cur_pass = None
        elif line.startswith("type:"):
            cur_type = line.split(":", 1)[1].strip().strip("\"'").lower()
        elif line.startswith("server:"):
            cur_server = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("port:"):
            try:
                cur_port = int(line.split(":", 1)[1].strip().strip("\"'"))
            except ValueError:
                pass
        elif line.startswith("username:"):
            cur_user = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("password:"):
            cur_pass = line.split(":", 1)[1].strip().strip("\"'")

    if cur_server and cur_port:
        auth = f"{cur_user}:{cur_pass}" if cur_user else None
        nodes.append(ProxyNode(scheme=cur_type, host=cur_server, port=cur_port, auth=auth, tier=tier))
    return nodes


def _probe_node(node: ProxyNode, target_url: str = "https://www.gstatic.com/generate_204", timeout: float = 1.2) -> Optional[ProxyNode]:
    """Fast pre-flight probe testing real HTTPS CONNECT tunnel within 1.2s."""
    t0 = time.time()
    conn = None
    try:
        import http.client

        parsed = urllib.parse.urlsplit(target_url)
        # HTTPSConnection checks the certificate and writes Host where stock clients do.
        # A hand-set Host header lands after Accept-Encoding, which robot checks reject.
        conn = http.client.HTTPSConnection(node.host, node.port, timeout=timeout)
        tunnel_headers = {}
        if node.auth:
            encoded_auth = base64.b64encode(node.auth.encode()).decode()
            tunnel_headers["Proxy-Authorization"] = f"Basic {encoded_auth}"
        conn.set_tunnel(parsed.netloc, headers=tunnel_headers)
        conn.request("GET", parsed.path, headers={"Connection": "close"})
        resp = conn.getresponse()
        duration_ms = (time.time() - t0) * 1000.0
        if resp.status == 204:
            node.ema_latency_ms = duration_ms
            return node
    except Exception:
        pass
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    return None


def _refresh_from_sources():
    all_nodes = []

    # 1. Direct environment proxy list
    if UPSTREAM_PROXIES_ENV:
        for entry in UPSTREAM_PROXIES_ENV.split(","):
            node = _parse_proxy_url(entry, tier=PRIMARY_NODE_TIER)
            if node:
                all_nodes.append(node)

    # 2. Adapter feeds
    if ADAPTER_URL:
        feeds = [
            "worldpool.yaml", "proxifly.yaml", "monosans.yaml",
            "proxyscrape.yaml", "vakhov.yaml", "iplocate.yaml",
            "speedx.yaml", "aliilapro.yaml", "hookzof-socks5.yaml",
            "databay-socks5.yaml", "zaeem-https.yaml", "relayglass-https.yaml"
        ]
        for f in feeds:
            try:
                url = f"{ADAPTER_URL}/{f}"
                req = urllib.request.Request(url, headers={"User-Agent": "SmartProxy"})
                with urllib.request.urlopen(req, timeout=4) as resp:
                    text = resp.read().decode("utf-8", errors="replace")
                    all_nodes.extend(_parse_yaml_proxies(text, tier=ADAPTER_NODE_TIER))
            except Exception:
                pass

    if all_nodes:
        valid_raw = [n for n in all_nodes if n.scheme in ("http", "https")]
        if valid_raw:
            if UPSTREAM_PROXIES_ENV and not ADAPTER_URL:
                pool.update_nodes(valid_raw)
                logger.info(f"[SmartProxy] Test pool loaded: {len(valid_raw)} HTTP nodes active.")
            else:
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
                    probed = list(executor.map(_probe_node, valid_raw))
                verified = [n for n in probed if n is not None]
                if verified:
                    pool.update_nodes(verified)
                    logger.info(f"[SmartProxy] Verified pool: {len(verified)}/{len(valid_raw)} healthy nodes active.")
                else:
                    pool.update_nodes(valid_raw)
                    logger.info(f"[SmartProxy] Fallback: {len(valid_raw)} unverified nodes loaded.")


def _background_updater():
    while True:
        try:
            _refresh_from_sources()
        except Exception as e:
            logger.warning(f"[SmartProxy] Pool refresh error: {e}")
        time.sleep(ADAPTER_REFRESH_INTERVAL)


# Initial load on import
try:
    _refresh_from_sources()
except Exception:
    pass


def _check_auth(flow: mitm_http.HTTPFlow) -> bool:
    if not PROXY_AUTH:
        return True
    auth_header = flow.request.headers.get("Proxy-Authorization", "").strip()
    if not auth_header:
        return False
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return False
    try:
        decoded = base64.b64decode(parts[1]).decode("utf-8")
        import hmac
        return hmac.compare_digest(decoded, PROXY_AUTH)
    except Exception:
        return False


def _check_credentials(username: str, password: str) -> bool:
    if not PROXY_AUTH:
        return True
    import hmac

    return hmac.compare_digest(f"{username}:{password}", PROXY_AUTH)


def _starts_like_tls_record(data: bytes) -> bool:
    return len(data) >= 3 and data[0] in (20, 21, 22, 23) and data[1] == 3 and data[2] <= 4


def _could_be_tls_record_prefix(data: bytes) -> bool:
    return (
        len(data) == 1 and data[0] in (20, 21, 22, 23)
        or len(data) == 2 and data[0] in (20, 21, 22, 23) and data[1] == 3
    )


def _decompress_body_safe(
    content: bytes,
    encoding: Optional[str],
    max_bytes: int = MAX_DECOMPRESSED_BYTES,
) -> tuple[bytes, bool]:
    """Safely decompresses body with maximum streaming expansion cap against compression bombs.
    Returns (decompressed_content, True) on successful decompression or uncompressed pass-through.
    Returns (raw_content, False) if decompression failed, truncated, or exceeded max_bytes.
    """
    if not content:
        return b"", True
    enc = (encoding or "").lower().strip()
    if not enc or enc == "identity":
        return content, True

    try:
        if enc in ("gzip", "x-gzip"):
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            decomp = d.decompress(content, max_bytes + 1)
            if len(decomp) > max_bytes or len(d.unconsumed_tail) > 0:
                logger.warning(f"[SmartProxy] Gzip bomb protection triggered (> {max_bytes} bytes)")
                return content, False
            if not d.eof:
                logger.warning("[SmartProxy] Gzip stream truncated / missing EOF")
                return content, False
            return decomp, True

        elif enc in ("deflate", "raw-deflate"):
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    d = zlib.decompressobj(wbits)
                    decomp = d.decompress(content, max_bytes + 1)
                    if len(decomp) > max_bytes or len(d.unconsumed_tail) > 0:
                        logger.warning(f"[SmartProxy] Deflate bomb protection triggered (> {max_bytes} bytes)")
                        return content, False
                    if d.eof:
                        return decomp, True
                except Exception:
                    continue
            return content, False

        elif enc in ("br", "brotli"):
            d = brotli.Decompressor()
            chunks = []
            total = 0
            for i in range(0, len(content), 16384):
                out = d.process(content[i : i + 16384])
                if out:
                    chunks.append(out)
                    total += len(out)
                    if total > max_bytes:
                        logger.warning(f"[SmartProxy] Brotli bomb protection triggered (> {max_bytes} bytes)")
                        return content, False
            if not d.is_finished():
                return content, False
            return b"".join(chunks), True

        elif enc in ("zstd", "zstandard"):
            # ZstdFile reads every frame and raises on a truncated stream.
            with zstd.ZstdFile(io.BytesIO(content)) as stream:
                decomp = stream.read(max_bytes + 1)
            if len(decomp) > max_bytes:
                logger.warning(f"[SmartProxy] Zstd bomb protection triggered (> {max_bytes} bytes)")
                return content, False
            return decomp, True
    except Exception as e:
        logger.warning(f"[SmartProxy] Decompression failed for encoding '{enc}': {e}")
        return content, False

    return content, True


def _extract_sample_body(content: bytes, encoding: Optional[str]) -> bytes:
    if not content:
        return b""
    enc = (encoding or "").lower().strip()
    if not enc or enc == "identity":
        return content[:16384]
    sample, _ = _decompress_body_safe(content, enc, max_bytes=16384)
    return sample[:16384]


def _read_with_deadline(
    resp: Any,
    timeout: float,
    sock: Optional[socket.socket] = None,
    method: str = "GET",
    status_code: int = 200,
    max_bytes: int = 100 * 1024 * 1024,
) -> bytes:
    """Reads response with strict total deadline to prevent Slowloris resource leaks.
    RFC 9110 compliant: HEAD and empty statuses (204, 304, 1xx) return b'' immediately.
    Enforces Content-Length completeness to prevent silent truncation.
    """
    if method.upper() == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
        return b""

    expected_len: Optional[int] = None
    if hasattr(resp, "getheader"):
        cl_hdr = resp.getheader("content-length")
        if cl_hdr and cl_hdr.strip().isdigit():
            expected_len = int(cl_hdr.strip())

    deadline = time.monotonic() + timeout
    chunks = []
    total_len = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Upstream response read deadline exceeded")
        if sock:
            sock.settimeout(max(0.01, remaining))
        elif hasattr(resp, "fp") and resp.fp:
            raw_sock = getattr(resp.fp, "raw", None)
            if raw_sock and hasattr(raw_sock, "_sock") and raw_sock._sock:
                raw_sock._sock.settimeout(max(0.01, remaining))
        if getattr(resp, "chunked", False):
            chunk = resp.read(65536)
        elif hasattr(resp, "fp") and resp.fp and hasattr(resp.fp, "read1"):
            chunk = resp.fp.read1(65536)
        else:
            chunk = resp.read(65536)
        if not chunk:
            break
        chunks.append(chunk)
        total_len += len(chunk)
        if expected_len is not None and total_len >= expected_len:
            break
        if total_len > max_bytes:
            raise ValueError("Response payload exceeds maximum allowed size")

    if expected_len is not None and total_len < expected_len:
        raise ConnectionError(f"Incomplete response read: expected {expected_len} bytes, received {total_len} bytes")

    return b"".join(chunks)


# Dedicated persistent executor for async worker offloading
_WORKER_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=WORKER_MAX_THREADS, thread_name_prefix="smartproxy-worker"
)
_active_addon: Optional["SmartProxyAddon"] = None
_attempt_control_local = threading.local()


class _AttemptControl:
    """Per-attempt cancellation and progress state shared between the event loop and worker thread."""

    def __init__(self, loop: Optional[asyncio.AbstractEventLoop] = None):
        self.cancelled = threading.Event()
        self.started = threading.Event()
        self.proxy_connected = threading.Event()
        self.tls_verified = threading.Event()
        self.entered_real_fetch = False
        self.connect_started_at: Optional[float] = None
        self.worker_started_at: Optional[float] = None
        self.effective_timeout: Optional[float] = None
        self.truncated_by_budget = False
        self.budget_exhausted_before_start = False
        self._loop = loop
        self._started_async = asyncio.Event() if loop is not None else None
        self._lock = threading.Lock()
        self._socks: set[socket.socket] = set()

    def try_start(
        self,
        nominal_timeout: float,
        global_deadline: Optional[float] = None,
    ) -> Optional[float]:
        with self._lock:
            if self.cancelled.is_set():
                return None
            now = time.monotonic()
            if global_deadline is None:
                effective = nominal_timeout
                truncated = False
            else:
                remaining = global_deadline - now
                if remaining <= 0.05:
                    self.budget_exhausted_before_start = True
                    return None
                effective = min(nominal_timeout, remaining)
                truncated = remaining < nominal_timeout
            self.worker_started_at = now
            self.effective_timeout = effective
            self.truncated_by_budget = truncated
            self.started.set()
        if self._loop is not None and self._started_async is not None:
            with contextlib.suppress(RuntimeError):
                self._loop.call_soon_threadsafe(self._started_async.set)
        return effective

    async def wait_started(self) -> None:
        if self._started_async is not None:
            await self._started_async.wait()

    def had_full_connect_timeout(self, required_timeout: float, now: Optional[float] = None) -> bool:
        if self.connect_started_at is None:
            return False
        elapsed = (time.monotonic() if now is None else now) - self.connect_started_at
        tolerance = min(0.25, required_timeout * 0.1)
        return elapsed >= max(0.0, required_timeout - tolerance)

    def add_socket(self, sock: socket.socket) -> bool:
        with self._lock:
            if self.cancelled.is_set():
                with contextlib.suppress(Exception):
                    sock.close()
                return False
            self._socks.add(sock)
            return True

    def remove_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._socks.discard(sock)

    def cancel(self) -> None:
        with self._lock:
            self.cancelled.set()
            socks = list(self._socks)
            self._socks.clear()
        for s in socks:
            with contextlib.suppress(Exception):
                s.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(Exception):
                s.close()


def _run_attempt_sync(
    flow: mitm_http.HTTPFlow,
    node: ProxyNode,
    timeout: float,
    control: _AttemptControl,
    global_deadline: Optional[float] = None,
) -> Optional[mitm_http.Response]:
    effective_timeout = control.try_start(timeout, global_deadline=global_deadline)
    if effective_timeout is None:
        raise UpstreamFetchError(
            UpstreamFailureKind.CALLER_CANCELLED,
            TimeoutError("Attempt cancelled or budget exhausted before worker started"),
        )
    _attempt_control_local.current = control
    try:
        return _fetch_upstream_sync(flow, node, effective_timeout)
    finally:
        _attempt_control_local.current = None


class UpstreamFailureKind(enum.Enum):
    PROXY_CONNECT = "proxy_connect"
    DESTINATION = "destination"
    TLS_CERT_ERROR = "tls_cert_error"
    CALLER_CANCELLED = "caller_cancelled"


class UpstreamFetchError(Exception):
    def __init__(self, kind: UpstreamFailureKind, cause: BaseException):
        super().__init__(f"{kind.value}: {type(cause).__name__}: {cause}")
        self.kind = kind
        self.cause = cause


def _fetch_upstream_sync(flow: mitm_http.HTTPFlow, node: ProxyNode, timeout: float = REPLAY_TIMEOUT) -> Optional[mitm_http.Response]:
    """Synchronous worker function run in background executor thread with strict absolute deadline."""
    global _active_addon
    start_mono = time.monotonic()
    deadline = start_mono + timeout

    def check_deadline() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            raise TimeoutError(f"Replay deadline exceeded ({timeout:.1f}s)")
        return remaining

    parsed = urllib.parse.urlsplit(flow.request.url)
    is_https = parsed.scheme == "https"
    target_host = parsed.hostname
    target_port = parsed.port or (443 if is_https else 80)

    # Header names keep the client's casing, so match them case-insensitively.
    dropped = {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "upgrade", "host"}
    headers = {k: v for k, v in flow.request.headers.items() if k.lower() not in dropped}
    headers["Host"] = target_host
    headers["Connection"] = "close"

    encoded_auth = None
    if node.auth:
        encoded_auth = base64.b64encode(node.auth.encode()).decode()
        if not is_https:
            headers["Proxy-Authorization"] = f"Basic {encoded_auth}"

    body = flow.request.content if flow.request.content else None

    conn = None
    resp = None
    proxy_connected = False
    registered_socks: list[socket.socket] = []
    attempt_control: Optional[_AttemptControl] = getattr(_attempt_control_local, "current", None)
    if attempt_control is not None:
        if attempt_control.cancelled.is_set():
            raise UpstreamFetchError(
                UpstreamFailureKind.CALLER_CANCELLED,
                TimeoutError("Attempt cancelled before fetch"),
            )
        attempt_control.entered_real_fetch = True
    client_conn = getattr(flow, "client_conn", None)
    client_id = getattr(client_conn, "id", None) if client_conn else None

    try:
        import http.client
        import ssl

        # Allow upstream servers/proxies with extensive header sets
        http.client._MAXHEADERS = 1000

        class DeadlineHTTPResponse(http.client.HTTPResponse):
            def __init__(self, sock, *args, **kwargs):
                self._raw_sock = sock
                self._interim_count = 0
                super().__init__(sock, *args, **kwargs)

            def _read_status(self):
                remaining = check_deadline()
                if self._raw_sock:
                    self._raw_sock.settimeout(remaining)
                version, status, reason = super()._read_status()
                if 100 <= status < 200 and status != http.client.SWITCHING_PROTOCOLS:
                    self._interim_count += 1
                    if self._interim_count > MAX_INTERIM_RESPONSES:
                        raise http.client.HTTPException(
                            f"Too many interim 1xx responses (>{MAX_INTERIM_RESPONSES})"
                        )
                return version, status, reason

            def begin(self, *args, **kwargs):
                while True:
                    super().begin(*args, **kwargs)
                    if not (100 <= self.status < 200 and self.status != http.client.SWITCHING_PROTOCOLS):
                        return
                    # Python's http.client only skips 100 Continue. Reset parsed header state
                    # and read the next response on the same buffered stream (self.fp).
                    self.headers = self.msg = None
                    self.version = self.status = self.code = self.reason = http.client._UNKNOWN
                    self.chunked = self.chunk_left = self.length = self.will_close = http.client._UNKNOWN

        class ClosingTunnelHTTPConnection(http.client.HTTPConnection):
            response_class = DeadlineHTTPResponse

            def _tunnel(self):
                connect = b"CONNECT %s:%d HTTP/1.0\r\n" % (
                    self._tunnel_host.encode("ascii"),
                    self._tunnel_port,
                )
                headers = [connect]
                for header, value in self._tunnel_headers.items():
                    headers.append(f"{header}: {value}\r\n".encode("latin-1"))
                headers.append(b"\r\n")
                self.send(b"".join(headers))

                response = self.response_class(self.sock, method=self._method)
                try:
                    _, code, message = response._read_status()
                    if code != 200:
                        self.close()
                        raise OSError(f"Tunnel connection failed: {code} {message.strip()}")
                    while True:
                        line = response.fp.readline(http.client._MAXLINE + 1)
                        if len(line) > http.client._MAXLINE:
                            raise http.client.LineTooLong("header line")
                        if line in (b"\r\n", b"\n", b""):
                            break
                finally:
                    response.close()

        def register_sock(sock: socket.socket) -> None:
            if attempt_control is not None and not attempt_control.add_socket(sock):
                raise ConnectionAbortedError("Attempt timed out or cancelled")
            if client_id and _active_addon and not _active_addon.register_active_socket(client_id, sock):
                raise ConnectionAbortedError("Caller disconnected")
            registered_socks.append(sock)

        connect_timeout = min(UPSTREAM_CONNECT_TIMEOUT, check_deadline())
        conn = ClosingTunnelHTTPConnection(node.host, node.port, timeout=connect_timeout)
        create_connection = conn._create_connection

        def tracked_create_connection(*args, **kwargs):
            nonlocal proxy_connected
            if attempt_control is not None and attempt_control.connect_started_at is None:
                attempt_control.connect_started_at = time.monotonic()
            sock = create_connection(*args, **kwargs)
            proxy_connected = True
            if attempt_control is not None:
                attempt_control.proxy_connected.set()
            register_sock(sock)
            sock.settimeout(check_deadline())
            return sock

        conn._create_connection = tracked_create_connection

        if is_https:
            tunnel_headers = {}
            if encoded_auth:
                tunnel_headers["Proxy-Authorization"] = f"Basic {encoded_auth}"
            conn.set_tunnel(f"{target_host}:{target_port}", headers=tunnel_headers)
            conn.connect()
            context = ssl.create_default_context()
            conn.sock.settimeout(check_deadline())
            conn.sock = context.wrap_socket(conn.sock, server_hostname=target_host)
            if attempt_control is not None:
                attempt_control.tls_verified.set()
            if conn.sock:
                register_sock(conn.sock)
        else:
            conn.connect()

        req_path = flow.request.url if not is_https else (parsed.path or "/")
        if parsed.query and is_https:
            req_path += "?" + parsed.query

        if conn.sock:
            conn.sock.settimeout(check_deadline())
        conn.request(flow.request.method, req_path, body=body, headers=headers)
        if conn.sock:
            conn.sock.settimeout(check_deadline())
        resp = conn.getresponse()
        # This proxy terminates upstream sockets per request and does not support
        # HTTP 101 protocol upgrades. Passing 101 to mitmproxy upgrades HttpStream
        # into TCPLayer/WebsocketLayer, bypassing the upstream pool and looping on
        # synthesized responses. Other 1xx interim statuses are read past in
        # DeadlineHTTPResponse.begin().
        if resp.status == http.client.SWITCHING_PROTOCOLS:
            # The origin or the upstream may have sent it, so cool down this site only.
            logger.warning(f"[SmartProxy] Rejected unsupported HTTP {resp.status} response via {node.key}")
            raise UpstreamFetchError(
                UpstreamFailureKind.DESTINATION,
                ValueError(f"Unsupported HTTP {resp.status} response from upstream"),
            )
        raw_content = _read_with_deadline(
            resp,
            timeout=check_deadline(),
            sock=conn.sock,
            method=flow.request.method,
            status_code=resp.status,
        )

        is_head = flow.request.method.upper() == "HEAD"
        is_empty_status = resp.status in (204, 304)
        orig_clen = resp.getheader("content-length")
        enc_header = resp.getheader("content-encoding")

        # RFC 9110 Representation headers:
        # Only decompress 2xx representation responses.
        # Preserve original Content-Encoding and raw bytes on origin errors (status >= 400).
        if resp.status < 400 and not is_head and not is_empty_status:
            content, decompress_ok = _decompress_body_safe(raw_content, enc_header)
        else:
            content = raw_content
            decompress_ok = False

        drop_headers = {
            "transfer-encoding", "connection", "keep-alive", "proxy-authenticate"
        }
        if not is_head and not is_empty_status:
            drop_headers.add("content-length")

        # Only strip Content-Encoding if 2xx body was successfully decompressed
        if decompress_ok and enc_header:
            drop_headers.add("content-encoding")

        resp_headers = [
            (str(k).encode("utf-8", errors="replace"), str(v).encode("utf-8", errors="replace"))
            for k, v in resp.getheaders()
            if k.lower() not in drop_headers
        ]
        res = mitm_http.Response.make(resp.status, b"", resp_headers)
        # RFC 9110 §9.3.2: preserve original representation Content-Length for HEAD and empty statuses
        if is_head or is_empty_status:
            if orig_clen is not None:
                res.headers["content-length"] = orig_clen
        else:
            # Not Response.make(content): that compresses again when Content-Encoding is kept.
            res.raw_content = content
            res.headers["content-length"] = str(len(content))
        return res
    except UpstreamFetchError:
        raise
    except Exception as e:
        attempt_cancelled = bool(attempt_control and attempt_control.cancelled.is_set())
        cancelled = attempt_cancelled or bool(client_id and _active_addon and _active_addon.is_client_cancelled(client_id))
        tunnel_auth_failure = proxy_connected and str(e).startswith("Tunnel connection failed: 407 ")
        kind = (
            UpstreamFailureKind.CALLER_CANCELLED
            if cancelled
            else UpstreamFailureKind.TLS_CERT_ERROR
            if isinstance(e, ssl.SSLCertVerificationError)
            else UpstreamFailureKind.PROXY_CONNECT
            if not proxy_connected or tunnel_auth_failure
            else UpstreamFailureKind.DESTINATION
        )
        if not attempt_cancelled:
            logger.warning(
                f"[SmartProxy] Replay upstream {kind.value} failure via {node.key}: {type(e).__name__}: {e}"
            )
        raise UpstreamFetchError(kind, e) from e
    finally:
        for s in registered_socks:
            if attempt_control is not None:
                attempt_control.remove_socket(s)
            if client_id and _active_addon:
                _active_addon.unregister_active_socket(client_id, s)
        if resp is not None:
            with contextlib.suppress(OSError):
                resp.close()
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _is_challenge(resp: mitm_http.Response, resp_sample: bytes) -> bool:
    # Cloudflare marks every challenge page with this header, whatever the status.
    return resp.headers.get("cf-mitigated") == "challenge" or bool(CHALLENGE_RE.search(resp_sample))


def _record_blocked_status(
    node: ProxyNode,
    domain: str,
    resp: mitm_http.Response,
    resp_sample: bytes,
    expected_generation: Optional[int] = None,
    expected_failure_wave: Optional[int] = None,
    expected_rate_limit_wave: Optional[int] = None,
):
    is_challenge = _is_challenge(resp, resp_sample)
    headers = resp.headers if resp.headers else {}
    retry_after_raw = headers.get("retry-after") or headers.get("Retry-After")
    if not is_challenge and (resp.status_code == 429 or (resp.status_code == 503 and retry_after_raw)):
        retry_after_s = parse_retry_after(retry_after_raw)
        pool.mark_host_rate_limit(
            node,
            domain,
            retry_after_s,
            expected_generation,
            expected_rate_limit_wave=expected_rate_limit_wave,
        )
    else:
        pool.mark_host_failed(
            node,
            domain,
            expected_generation,
            expected_failure_wave=expected_failure_wave,
        )
        if retry_after_raw:
            retry_after_s = parse_retry_after(retry_after_raw)
            if retry_after_s is not None:
                pool.mark_host_rate_limit(
                    node,
                    domain,
                    retry_after_s,
                    expected_generation,
                    count_event=False,
                    expected_rate_limit_wave=expected_rate_limit_wave,
                )


class RejectSocksRawTCPLayer(layer.Layer):
    """Reject non-HTTP SOCKS payloads without opening the destination socket."""

    def _handle_event(self, event):
        if isinstance(event, events.Start):
            logger.warning("[SmartProxy] Rejected unsupported raw TCP traffic on SOCKS ingress.")
            yield commands.CloseConnection(self.context.client)
            self._handle_event = self.done

    def done(self, event):
        yield from ()


class BufferSocksTLSPrefixLayer(layer.Layer):
    """Buffer a fragmented TLS record prefix before protocol classification."""

    def __init__(self, context):
        super().__init__(context)
        self.events = []
        self.client_data = bytearray()

    def _handle_event(self, event):
        if isinstance(event, events.DataReceived) and event.connection == self.context.client:
            self.client_data.extend(event.data)
            if len(self.client_data) < 3:
                return

            next_layer = layer.NextLayer(self.context)
            for buffered_event in self.events:
                yield from next_layer.handle_event(buffered_event)
            yield from next_layer.handle_event(events.DataReceived(self.context.client, bytes(self.client_data)))
            self._handle_event = next_layer.handle_event
        else:
            self.events.append(event)


class SmartProxyAddon:
    def __init__(self):
        global _active_addon
        _active_addon = self
        self.authenticated_conns: Set[str] = set()
        self.active_sockets_by_client: dict[str, set[socket.socket]] = {}
        self.cancelled_client_ids: dict[str, float] = {}
        self.socket_lock = threading.Lock()

    def register_active_socket(self, client_id: str, sock: socket.socket) -> bool:
        with self.socket_lock:
            cancelled_until = self.cancelled_client_ids.get(client_id, 0.0)
            if cancelled_until > time.monotonic():
                try:
                    sock.close()
                except Exception:
                    pass
                return False
            if client_id not in self.active_sockets_by_client:
                self.active_sockets_by_client[client_id] = set()
            self.active_sockets_by_client[client_id].add(sock)
            return True

    def is_client_cancelled(self, client_id: str) -> bool:
        with self.socket_lock:
            return self.cancelled_client_ids.get(client_id, 0.0) > time.monotonic()

    def unregister_active_socket(self, client_id: str, sock: socket.socket) -> None:
        with self.socket_lock:
            if client_id in self.active_sockets_by_client:
                self.active_sockets_by_client[client_id].discard(sock)

    def load(self, loader):
        loader.add_option(
            "connection_strategy", str, "lazy", "Mitmproxy connection strategy"
        )
        loader.add_option(
            "connect_timeout", float, min(INITIAL_REQUEST_TIMEOUT, UPSTREAM_CONNECT_TIMEOUT), "Upstream connect timeout"
        )

    def configure(self, updated) -> None:
        # Native SOCKS5 only advertises username/password auth when proxyauth is set.
        # Set it from the environment so credentials never appear in process arguments.
        if PROXY_AUTH and ctx.options.proxyauth != PROXY_AUTH:
            ctx.options.proxyauth = PROXY_AUTH

    def running(self) -> None:
        master = getattr(ctx, "master", None)
        dumper = master.addons.get("dumper") if master else None
        if dumper:
            dumper.outfp = _RedactedStream(dumper.outfp)
        _refresh_from_sources()
        t = threading.Thread(target=_background_updater, daemon=True)
        t.start()
        logger.info("[SmartProxy] Background proxy pool updater started.")

    def client_disconnected(self, client: Client) -> None:
        self.authenticated_conns.discard(client.id)
        with self.socket_lock:
            now = time.monotonic()
            self.cancelled_client_ids = {
                key: deadline
                for key, deadline in self.cancelled_client_ids.items()
                if deadline > now
            }
            self.cancelled_client_ids[client.id] = now + GLOBAL_REQUEST_TIMEOUT + REPLAY_TIMEOUT + 1.0
            socks = self.active_sockets_by_client.pop(client.id, set())
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass

    def http_connect(self, flow: mitm_http.HTTPFlow) -> None:
        domain = _extract_root_domain(flow.request.pretty_host)
        flow.metadata["target_domain"] = domain
        flow.metadata["start_time"] = time.monotonic()

        if not PROXY_AUTH:
            return

        if flow.metadata.get("proxyauth") or _check_auth(flow):
            self.authenticated_conns.add(flow.client_conn.id)
            return
        else:
            flow.response = mitm_http.Response.make(
                407,
                b"Proxy Authentication Required\n",
                {"Proxy-Authenticate": 'Basic realm="Smart Proxy"'},
            )

    def socks5_auth(self, data: modes.Socks5AuthData) -> None:
        data.valid = _check_credentials(data.username, data.password)
        if data.valid:
            self.authenticated_conns.add(data.client_conn.id)

    def next_layer(self, nextlayer: layer.NextLayer) -> None:
        if not isinstance(nextlayer.context.client.proxy_mode, mode_specs.Socks5Mode):
            return

        data = nextlayer.data_client()
        if not data or _starts_like_tls_record(data):
            return
        if _could_be_tls_record_prefix(data):
            nextlayer.layer = BufferSocksTLSPrefixLayer(nextlayer.context)
            return

        first_line = data.split(b"\n", 1)[0]
        if b" " in first_line and first_line.split(b" ", 1)[0].isalpha():
            return

        # Avoid rejecting a fragmented HTTP method before its first space arrives.
        if b"\n" not in data and len(data) < 8 and data.isalpha():
            return

        nextlayer.layer = RejectSocksRawTCPLayer(nextlayer.context)

    def requestheaders(self, flow: mitm_http.HTTPFlow) -> None:
        client_conn = getattr(flow, "client_conn", None)
        client_id = getattr(client_conn, "id", None) if client_conn else None
        is_authenticated = (
            client_id in self.authenticated_conns
            or bool(flow.metadata.get("proxyauth"))
            or _check_auth(flow)
        )
        if not is_authenticated:
            flow.response = mitm_http.Response.make(
                407,
                b"Proxy Authentication Required\n",
                {"Proxy-Authenticate": 'Basic realm="Smart Proxy"'},
            )
            return

        if client_id:
            self.authenticated_conns.add(client_id)
        flow.request.headers.pop("Proxy-Authorization", None)

    async def request(self, flow: mitm_http.HTTPFlow) -> None:
        if flow.response is not None:
            return

        client_conn = getattr(flow, "client_conn", None)
        client_id = getattr(client_conn, "id", None) if client_conn else None
        is_authenticated = (
            client_id in self.authenticated_conns
            or bool(flow.metadata.get("proxyauth"))
            or _check_auth(flow)
        )
        if not is_authenticated:
            flow.response = mitm_http.Response.make(
                407,
                b"Proxy Authentication Required\n",
                {"Proxy-Authenticate": 'Basic realm="Smart Proxy"'},
            )
            return

        if client_id:
            self.authenticated_conns.add(client_id)
        flow.request.headers.pop("Proxy-Authorization", None)

        target_host = flow.request.pretty_host
        domain = _extract_root_domain(target_host)
        flow.metadata["target_domain"] = domain

        method = flow.request.method.upper()
        start_time = flow.metadata.get("start_time") or time.monotonic()
        flow.metadata["start_time"] = start_time

        attempt = 0
        tried_keys: Set[str] = set()
        rate_waited = 0.0
        rate_wait_logged = 0.0
        cert_failed_attempts: list[tuple[ProxyNode, int, int, int]] = []
        last_cert_error: Optional[BaseException] = None
        tls_verified_any = False

        def quarantine_cert_failed_node(
            bad_node: ProxyNode,
            bad_gen: int,
            bad_host_gen: int,
            bad_host_wave: int,
        ) -> None:
            if bad_node.tier == PRIMARY_NODE_TIER:
                logger.warning(
                    f"[SmartProxy] Quarantining primary exit {bad_node.key} for {domain} only "
                    f"after TLS certificate verification failed while another exit verified {domain}."
                )
                if not pool.mark_host_failed(
                    bad_node,
                    domain,
                    expected_generation=bad_host_gen,
                    expected_failure_wave=bad_host_wave,
                ):
                    logger.info(
                        f"[SmartProxy] Ignored stale TLS certificate failure on {bad_node.key} for {domain}."
                    )
            else:
                logger.warning(
                    f"[SmartProxy] Quarantining overflow exit {bad_node.key} globally "
                    f"after TLS certificate verification failed while another exit verified {domain}."
                )
                if not pool.mark_global_failed(bad_node, expected_generation=bad_gen):
                    logger.info(
                        f"[SmartProxy] Ignored stale TLS certificate failure on {bad_node.key}."
                    )

        def quarantine_cert_failed_exits() -> None:
            for bad_node, bad_gen, bad_host_gen, bad_host_wave in cert_failed_attempts:
                quarantine_cert_failed_node(bad_node, bad_gen, bad_host_gen, bad_host_wave)
            cert_failed_attempts.clear()

        while attempt < MAX_ATTEMPTS_PER_REQUEST:
            now = time.monotonic()
            remaining_budget = GLOBAL_REQUEST_TIMEOUT - (now - start_time)
            if remaining_budget < 1.0:
                logger.warning(
                    f"[SmartProxy] Request on {domain} exceeded global budget (remaining {remaining_budget:.2f}s < 1.0s). Aborting."
                )
                break

            if client_conn and (
                not getattr(client_conn, "connected", True)
                or (client_id and self.is_client_cancelled(client_id))
            ):
                logger.info(f"[SmartProxy] Client disconnected on {domain}, aborting attempt loop.")
                break

            if attempt == 0:
                node = pool.get_current_or_best(domain)
                if not node or node.key in tried_keys:
                    node = pool.select_candidate_for(domain, exclude_keys=tried_keys)
            else:
                node = pool.select_candidate_for(domain, exclude_keys=tried_keys)

            if not node:
                token_wait = pool.next_token_wait(domain, exclude_keys=tried_keys)
                if token_wait is None:
                    node = pool.select_degraded_for(domain, exclude_keys=tried_keys)
                    if node:
                        logger.info(
                            f"[SmartProxy] No untried healthy node for {domain}; trying cooled {node.key} as last resort."
                        )
                    if not node:
                        token_wait = pool.next_token_wait(domain, exclude_keys=tried_keys, degraded=True)
                    if not node and token_wait is None:
                        node = pool.select_rate_limit_escape_for(domain, exclude_keys=tried_keys)
                        if node:
                            logger.info(
                                f"[SmartProxy] No untried healthy or cooled node for {domain}; "
                                f"trying long-backoff {node.key} as final resort."
                            )
                        else:
                            token_wait = pool.next_token_wait(
                                domain, exclude_keys=tried_keys, rate_limit_escape=True
                            )
                if not node and token_wait is not None:
                    if rate_waited + token_wait > RATE_LIMIT_MAX_WAIT:
                        retry_after = max(1, math.ceil(token_wait))
                        logger.warning(
                            f"[SmartProxy] Rate-limit reject domain={domain} waited={rate_waited:.2f}s "
                            f"next_token={token_wait:.2f}s retry_after={retry_after}s"
                        )
                        flow.response = mitm_http.Response.make(
                            503,
                            b"503 Service Unavailable - Smart Proxy: rate limit reached on all nodes\n",
                            {"Content-Type": "text/plain", "Retry-After": str(retry_after), "Connection": "close"},
                        )
                        return
                    wait = min(max(token_wait, 0.005), 0.25, remaining_budget - 1.0)
                    if wait > 0:
                        slept_from = time.monotonic()
                        await asyncio.sleep(wait)
                        rate_waited += time.monotonic() - slept_from
                        continue
                if not node and pool.has_inflight_saturated(domain, exclude_keys=tried_keys):
                    wait = min(0.05, remaining_budget - 1.0)
                    if wait > 0:
                        await asyncio.sleep(wait)
                        continue
            if node and rate_waited > rate_wait_logged and domain in RATE_LIMITS:
                logger.info(f"[SmartProxy] Rate-limit wait domain={domain} node={node.key} waited={rate_waited:.2f}s")
                rate_wait_logged = rate_waited
            if not node:
                logger.warning(
                    f"[SmartProxy] All available proxy nodes exhausted for {domain} on attempt {attempt + 1}."
                )
                break

            attempt += 1
            tried_keys.add(node.key)
            attempt_generation = node.health_generation
            attempt_host_generation = node.host_health_generations.get(domain, 0)
            attempt_host_failure_wave = node.host_failure_waves.get(domain, 0)
            attempt_rate_limit_wave = node.rate_limit_waves.get(domain, 0)
            attempt_global_failure_wave = node.global_failure_wave

            nominal_attempt_timeout = INITIAL_REQUEST_TIMEOUT if attempt == 1 else REPLAY_TIMEOUT
            attempt_timeout = min(nominal_attempt_timeout, remaining_budget)
            required_connect_timeout = min(UPSTREAM_CONNECT_TIMEOUT, nominal_attempt_timeout)

            logger.info(
                f"[SmartProxy] Attempt {attempt} for {method} {_without_query(flow.request.url)} via {node.key} "
                f"(timeout {attempt_timeout:.1f}s, budget left {remaining_budget:.1f}s)"
            )

            loop = asyncio.get_running_loop()
            global_deadline = start_time + GLOBAL_REQUEST_TIMEOUT
            attempt_started = time.monotonic()
            failure_kind = UpstreamFailureKind.PROXY_CONNECT
            executor_queue_timeout = False
            connect_timeout_failure = False
            cert_error: Optional[BaseException] = None
            attempt_control = _AttemptControl(loop=loop)
            pool.enter_in_flight(node)
            try:
                worker_future = loop.run_in_executor(
                    _WORKER_EXECUTOR,
                    _run_attempt_sync,
                    flow,
                    node,
                    nominal_attempt_timeout,
                    attempt_control,
                    global_deadline,
                )
                # Phase 1: wait for a worker thread to start this attempt before starting the attempt clock.
                queue_wait_limit = min(nominal_attempt_timeout, max(0.0, global_deadline - time.monotonic()))
                start_wait_task = asyncio.create_task(attempt_control.wait_started())
                try:
                    await asyncio.wait(
                        {start_wait_task, worker_future},
                        timeout=queue_wait_limit,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    if not start_wait_task.done():
                        start_wait_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await start_wait_task

                if attempt_control.worker_started_at is not None:
                    attempt_started = attempt_control.worker_started_at

                if worker_future.done():
                    resp = worker_future.result()
                elif not attempt_control.started.is_set():
                    attempt_control.cancel()
                    worker_future.cancel()
                    worker_future.add_done_callback(
                        lambda f: f.exception() if not f.cancelled() else None
                    )
                    logger.warning(
                        f"[SmartProxy] Attempt {attempt} on {node.key} timed out waiting in worker queue ({queue_wait_limit:.1f}s)"
                    )
                    executor_queue_timeout = True
                    failure_kind = UpstreamFailureKind.DESTINATION
                    resp = None
                else:
                    # Phase 2: worker started; enforce the attempt timeout from worker start time.
                    assert attempt_control.worker_started_at is not None
                    assert attempt_control.effective_timeout is not None
                    remaining_exec = max(
                        0.0,
                        (attempt_control.worker_started_at + attempt_control.effective_timeout) - time.monotonic(),
                    )
                    resp = await asyncio.wait_for(worker_future, timeout=remaining_exec)
            except asyncio.TimeoutError:
                attempt_control.cancel()
                effective = attempt_control.effective_timeout or attempt_timeout
                logger.warning(f"[SmartProxy] Attempt {attempt} on {node.key} hit asyncio timeout ({effective:.1f}s)")
                if client_id and self.is_client_cancelled(client_id):
                    failure_kind = UpstreamFailureKind.CALLER_CANCELLED
                elif not attempt_control.started.is_set():
                    executor_queue_timeout = True
                    failure_kind = UpstreamFailureKind.DESTINATION
                elif attempt_control.entered_real_fetch and not attempt_control.proxy_connected.is_set():
                    if attempt_control.had_full_connect_timeout(required_connect_timeout):
                        failure_kind = UpstreamFailureKind.PROXY_CONNECT
                        connect_timeout_failure = True
                    else:
                        executor_queue_timeout = True
                        failure_kind = UpstreamFailureKind.DESTINATION
                elif attempt_control.truncated_by_budget:
                    executor_queue_timeout = True
                    failure_kind = UpstreamFailureKind.DESTINATION
                else:
                    failure_kind = UpstreamFailureKind.DESTINATION
                resp = None
            except asyncio.CancelledError:
                attempt_control.cancel()
                raise
            except UpstreamFetchError as e:
                if attempt_control.budget_exhausted_before_start:
                    executor_queue_timeout = True
                    failure_kind = UpstreamFailureKind.DESTINATION
                else:
                    failure_kind = e.kind
                    if failure_kind == UpstreamFailureKind.TLS_CERT_ERROR:
                        cert_error = e.cause
                    elif failure_kind == UpstreamFailureKind.PROXY_CONNECT and isinstance(e.cause, TimeoutError):
                        if attempt_control.entered_real_fetch and not attempt_control.had_full_connect_timeout(
                            required_connect_timeout
                        ):
                            executor_queue_timeout = True
                        else:
                            connect_timeout_failure = True
                    elif (
                        failure_kind == UpstreamFailureKind.DESTINATION
                        and isinstance(e.cause, TimeoutError)
                        and attempt_control.truncated_by_budget
                    ):
                        executor_queue_timeout = True
                resp = None
            except Exception as e:
                logger.warning(f"[SmartProxy] Attempt {attempt} on {node.key} failed: {e}")
                failure_kind = UpstreamFailureKind.PROXY_CONNECT
                resp = None
            finally:
                pool.leave_in_flight(node)

            if attempt_control.tls_verified.is_set() or (
                resp is not None and flow.request.url.startswith("https://")
            ):
                tls_verified_any = True
                quarantine_cert_failed_exits()

            if resp is not None:
                resp_status = resp.status_code
                # raw_content: .content would decode without a size limit and raise on a damaged body.
                resp_body = resp.raw_content or b""
                resp_sample = _extract_sample_body(resp_body, resp.headers.get("content-encoding"))
                resp_blocked = resp_status in RETRY_STATUSES or _is_challenge(resp, resp_sample)

                allow_replay = (method in SAFE_METHODS) or (flow.request.headers.get("X-Allow-Mutation-Replay") == "1")

                remaining_after = GLOBAL_REQUEST_TIMEOUT - (time.monotonic() - start_time)
                has_untried = pool.has_untried_healthy(domain, tried_keys)
                if (
                    not resp_blocked
                    or not allow_replay
                    or remaining_after < 1.0
                    or not has_untried
                    or attempt >= MAX_ATTEMPTS_PER_REQUEST
                ):
                    flow.response = resp
                    flow.metadata["upstream_proxy"] = node
                    if not resp_blocked:
                        pool.set_current_node(domain, node)
                        pool.record_latency(
                            node,
                            (time.monotonic() - attempt_started) * 1000.0,
                            domain=domain if resp_status < 400 else None,
                        )
                    else:
                        _record_blocked_status(
                            node,
                            domain,
                            resp,
                            resp_sample,
                            attempt_host_generation,
                            expected_failure_wave=attempt_host_failure_wave,
                            expected_rate_limit_wave=attempt_rate_limit_wave,
                        )
                    return
                else:
                    logger.warning(
                        f"[SmartProxy] Attempt {attempt} on {node.key} returned status {resp_status}/challenge. Quarantining for {domain}..."
                    )
                    _record_blocked_status(
                        node,
                        domain,
                        resp,
                        resp_sample,
                        attempt_host_generation,
                        expected_failure_wave=attempt_host_failure_wave,
                        expected_rate_limit_wave=attempt_rate_limit_wave,
                    )
            else:
                if failure_kind == UpstreamFailureKind.CALLER_CANCELLED:
                    logger.info(f"[SmartProxy] Attempt {attempt} on {node.key} cancelled by caller.")
                    break
                if failure_kind == UpstreamFailureKind.TLS_CERT_ERROR:
                    last_cert_error = cert_error
                    if tls_verified_any:
                        quarantine_cert_failed_node(
                            node,
                            attempt_generation,
                            attempt_host_generation,
                            attempt_host_failure_wave,
                        )
                    else:
                        logger.warning(
                            f"[SmartProxy] Attempt {attempt} on {node.key} failed TLS certificate verification for {domain}; trying another exit."
                        )
                        cert_failed_attempts.append(
                            (node, attempt_generation, attempt_host_generation, attempt_host_failure_wave)
                        )
                    # TLS verification failed before any HTTP request bytes were sent, so switching exits is safe for any method.
                    continue
                if executor_queue_timeout:
                    logger.warning(
                        f"[SmartProxy] Attempt {attempt} on {node.key} timed out before getting a full attempt window; skipping node quarantine."
                    )
                elif failure_kind == UpstreamFailureKind.DESTINATION:
                    logger.warning(
                        f"[SmartProxy] Attempt {attempt} on {node.key} failed after proxy connection. Quarantining for {domain}..."
                    )
                    if not pool.mark_host_failed(
                        node,
                        domain,
                        expected_generation=attempt_host_generation,
                        expected_failure_wave=attempt_host_failure_wave,
                    ):
                        logger.info(f"[SmartProxy] Ignored stale destination failure on {node.key} after a newer success or same-wave quarantine.")
                else:
                    logger.warning(
                        f"[SmartProxy] Attempt {attempt} could not connect to {node.key}. Quarantining globally..."
                    )
                    if not pool.mark_global_failed(
                        node,
                        expected_generation=attempt_generation,
                        connect_timeout=connect_timeout_failure,
                        expected_failure_wave=attempt_global_failure_wave if connect_timeout_failure else None,
                    ):
                        logger.info(
                            f"[SmartProxy] Ignored stale failure on {node.key} after a newer success or same-wave quarantine."
                        )
                allow_replay = (method in SAFE_METHODS) or (flow.request.headers.get("X-Allow-Mutation-Replay") == "1")
                if not allow_replay:
                    logger.warning(
                        f"[SmartProxy] Attempt {attempt} failed on unsafe method {method} - aborting further attempts."
                    )
                    break

        if (
            flow.response is None
            and attempt > 0
            and len(cert_failed_attempts) == attempt
            and not tls_verified_any
        ):
            logger.warning(
                f"[SmartProxy] Upstream TLS certificate verification failed on every attempted exit for {domain}; "
                "returning 502 without quarantining exits."
            )
            reason = getattr(last_cert_error, "verify_message", None) or str(last_cert_error or "certificate verify failed")
            flow.response = mitm_http.Response.make(
                502,
                f"502 Bad Gateway - Smart Proxy: upstream TLS certificate verification failed ({reason})\n".encode(
                    "utf-8", errors="replace"
                ),
                [(b"Content-Type", b"text/plain"), (b"Connection", b"close")],
            )

        if attempt >= MAX_ATTEMPTS_PER_REQUEST and flow.response is None:
            logger.warning(
                f"[SmartProxy] Attempt ceiling reached for {domain} ({MAX_ATTEMPTS_PER_REQUEST}); "
                "returning 504 without probing additional upstream nodes."
            )

        if flow.response is None:
            flow.response = mitm_http.Response.make(
                504,
                b"504 Gateway Timeout - Smart Proxy: all upstream attempts failed or SLA budget exceeded\n",
                [(b"Content-Type", b"text/plain"), (b"Connection", b"close")],
            )

    async def response(self, flow: mitm_http.HTTPFlow) -> None:
        # The upstream exchange is over, and the dumper runs after this hook. At high
        # flow_detail it lists query values one by one, which _redact cannot recognise.
        flow.request.path = _without_query(flow.request.path)

    async def error(self, flow: mitm_http.HTTPFlow) -> None:
        await self.response(flow)


addons = [SmartProxyAddon()]
