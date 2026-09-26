"""Login rate limiting (Phase 5 in-memory, Phase 6 Redis-backed).

Sliding/fixed-window counters keyed by client IP and by normalized account
email. The account key applies whether or not the account exists, so
throttling never becomes an account-enumeration oracle. After
``rate_limit_login_max_failures`` failed attempts the key is blocked for
``rate_limit_block_minutes`` (progressive: each further failure while
blocked extends the block).

Two backends, one interface (``check`` / ``record_hit`` / ``record_failure``
/ ``record_success``):

* :class:`RateLimiter` — in-memory, per process, thread-safe. Used when no
  Redis URL is configured (dev / single replica).
* :class:`RedisRateLimiter` — shared counters in Redis, used when
  ``SENTINEL_RATE_LIMIT_REDIS_URL`` is set. The throttle check is a single
  atomic Lua script (block check + fixed-window INCR + EXPIRE), so N API
  replicas share one effective limit instead of each enforcing their own.

FAIL-CLOSED POLICY (Phase 6): if Redis is unreachable or times out during a
limiter operation, the limiter raises :class:`RateLimitUnavailable` instead
of silently allowing the attempt. The login path converts this into a
``503 login temporarily unavailable; try again`` response (NOT 401, NOT
200). The production default is therefore never "unlimited attempts": when
the shared limiter cannot be consulted, no login attempt is permitted.
See docs/rate-limiting.md for the full rationale.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

from .config import get_settings

log = logging.getLogger(__name__)

try:  # redis is an install requirement; the guard keeps the module
    # importable (with loud fallback) if it is ever missing.
    import redis as _redis_mod
    from redis.exceptions import RedisError as _RedisError
except Exception:  # pragma: no cover - defensive seam
    _redis_mod = None
    _RedisError = Exception


class RateLimitUnavailable(Exception):
    """The shared rate limiter could not be consulted (Redis down/timeout).

    Callers must treat this as "deny the attempt" (fail closed), never as
    "allow the attempt".
    """


# ---------------------------------------------------------------------------
# In-memory backend (unchanged Phase 5 semantics; dev / single replica).
# ---------------------------------------------------------------------------

@dataclass
class _KeyState:
    hits: list[float] = field(default_factory=list)      # successful-window timestamps
    failures: list[float] = field(default_factory=list)  # failure timestamps
    blocked_until: float = 0.0


class RateLimiter:
    backend = "memory"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keys: dict[str, _KeyState] = {}

    def _state(self, key: str) -> _KeyState:
        st = self._keys.get(key)
        if st is None:
            st = self._keys[key] = _KeyState()
        return st

    def _prune(self, st: _KeyState, now: float, window: float) -> None:
        cutoff = now - window
        st.hits = [t for t in st.hits if t > cutoff]
        st.failures = [t for t in st.failures if t > cutoff]

    def check(self, key: str) -> tuple[bool, float]:
        """Return (allowed, retry_after_seconds). Does not record anything."""
        s = get_settings()
        if not s.rate_limit_enabled:
            return True, 0.0
        now = time.time()
        with self._lock:
            st = self._state(key)
            if now < st.blocked_until:
                return False, st.blocked_until - now
            self._prune(st, now, 60.0)
            limit = (s.rate_limit_login_ip_per_min if key.startswith("ip:")
                     else s.rate_limit_login_account_per_min)
            if len(st.hits) >= limit:
                return False, 60.0 - (now - st.hits[0])
            return True, 0.0

    def record_hit(self, key: str) -> None:
        if not get_settings().rate_limit_enabled:
            return
        with self._lock:
            self._state(key).hits.append(time.time())

    def record_failure(self, key: str) -> None:
        """Record a failed login. Triggers/extends the block past threshold."""
        s = get_settings()
        if not s.rate_limit_enabled:
            return
        now = time.time()
        with self._lock:
            st = self._state(key)
            self._prune(st, now, 600.0)
            st.failures.append(now)
            if len(st.failures) >= s.rate_limit_login_max_failures:
                # Progressive: extend any existing block, else start a fresh one.
                base = max(now, st.blocked_until)
                st.blocked_until = base + s.rate_limit_block_minutes * 60.0

    def record_success(self, key: str) -> None:
        """Successful login clears the failure count for the account key."""
        if not get_settings().rate_limit_enabled:
            return
        with self._lock:
            st = self._state(key)
            st.failures = []
            st.blocked_until = 0.0


# ---------------------------------------------------------------------------
# Redis backend (Phase 6): shared across replicas, fail closed.
# ---------------------------------------------------------------------------

# Atomic throttle check: if the key is blocked -> deny with block TTL;
# else INCR the 60s fixed window and deny with window TTL past the limit.
# KEYS[1] = block key, KEYS[2] = window key, ARGV[1] = per-minute limit.
_CHECK_LUA = """
local block_ttl = redis.call('TTL', KEYS[1])
if block_ttl and block_ttl > 0 then
  return {0, block_ttl}
end
local count = redis.call('INCR', KEYS[2])
if count == 1 then
  redis.call('EXPIRE', KEYS[2], 60)
end
if count > tonumber(ARGV[1]) then
  local ttl = redis.call('TTL', KEYS[2])
  return {0, ttl}
end
return {1, 0}
"""

# Record a failure: bump the 10-minute failure counter; past the threshold,
# (re)impose the block, extending any existing block (progressive).
# KEYS[1] = failure key, KEYS[2] = block key,
# ARGV[1] = max failures, ARGV[2] = failure window secs, ARGV[3] = block secs.
_FAILURE_LUA = """
local fails = redis.call('INCR', KEYS[1])
if fails == 1 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
if fails >= tonumber(ARGV[1]) then
  local ttl = redis.call('TTL', KEYS[2])
  local dur = tonumber(ARGV[3])
  if ttl and ttl > 0 then
    redis.call('EXPIRE', KEYS[2], ttl + dur)
  else
    redis.call('SET', KEYS[2], '1', 'EX', dur)
  end
end
return fails
"""

_KEY_PREFIX = "sentinel:rl:"


class RedisRateLimiter:
    """Shared login limiter backed by Redis.

    ``check()`` performs the window increment atomically inside Lua, so
    ``record_hit()`` is a no-op here (the attempt was already counted by the
    check that admitted it). Any Redis error raises
    :class:`RateLimitUnavailable` — the caller must fail closed.
    """
    backend = "redis"

    def __init__(self, url: str, timeout: float) -> None:
        if _redis_mod is None:  # pragma: no cover - defensive seam
            raise RuntimeError("redis-py is not installed but a Redis URL was configured")
        self._client = _redis_mod.Redis.from_url(
            url,
            socket_connect_timeout=timeout,
            socket_timeout=timeout,
            health_check_interval=0,
            decode_responses=False,
        )
        self._timeout = timeout

    # -- key layout ------------------------------------------------------
    @staticmethod
    def _k(kind: str, key: str) -> str:
        # key is already namespaced as "ip:..." / "acct:...".
        return f"{_KEY_PREFIX}{kind}:{key}"

    def _limit_for(self, key: str) -> int:
        s = get_settings()
        return (s.rate_limit_login_ip_per_min if key.startswith("ip:")
                else s.rate_limit_login_account_per_min)

    def _run(self, fn):
        try:
            return fn()
        except _RedisError as e:
            # Fail closed: never degrade to "no limit".
            raise RateLimitUnavailable(
                f"rate-limit Redis unavailable: {e}") from e

    # -- interface (mirrors RateLimiter) ---------------------------------
    def check(self, key: str) -> tuple[bool, float]:
        if not get_settings().rate_limit_enabled:
            return True, 0.0
        def _do():
            allowed, retry = self._client.eval(
                _CHECK_LUA, 2,
                self._k("block", key), self._k("win", key),
                self._limit_for(key))
            return bool(allowed), max(0.0, float(retry))
        return self._run(_do)

    def record_hit(self, key: str) -> None:
        # No-op: check() already counted this attempt atomically.
        return

    def record_failure(self, key: str) -> None:
        s = get_settings()
        if not s.rate_limit_enabled:
            return
        def _do():
            self._client.eval(
                _FAILURE_LUA, 2,
                self._k("fail", key), self._k("block", key),
                s.rate_limit_login_max_failures, 600,
                int(s.rate_limit_block_minutes * 60))
        self._run(_do)

    def record_success(self, key: str) -> None:
        if not get_settings().rate_limit_enabled:
            return
        def _do():
            self._client.delete(self._k("fail", key), self._k("block", key))
        self._run(_do)

    def ping(self) -> bool:
        """Best-effort connectivity probe. Never raises."""
        try:
            return bool(self._client.ping())
        except _RedisError:
            return False


# ---------------------------------------------------------------------------
# Factory / key helpers (public interface used by the auth router).
# ---------------------------------------------------------------------------

_limiter: RateLimiter | RedisRateLimiter | None = None
_limiter_lock = threading.Lock()


def get_limiter() -> RateLimiter | RedisRateLimiter:
    """Return the process-wide limiter.

    ``SENTINEL_RATE_LIMIT_REDIS_URL`` set -> shared Redis limiter.
    Unset -> in-memory per-process limiter (dev / single replica only).
    """
    global _limiter
    if _limiter is None:
        with _limiter_lock:
            if _limiter is None:
                s = get_settings()
                url = (s.rate_limit_redis_url or "").strip()
                if url and _redis_mod is not None:
                    log.info("login rate limiter: Redis-backed (%s, timeout=%.2fs)",
                             _redact_url(url), s.rate_limit_redis_timeout)
                    _limiter = RedisRateLimiter(url, s.rate_limit_redis_timeout)
                else:
                    if url and _redis_mod is None:  # pragma: no cover
                        log.error("SENTINEL_RATE_LIMIT_REDIS_URL is set but redis-py "
                                  "is not installed; falling back to in-memory limiter")
                    else:
                        log.warning("login rate limiter: in-memory (single process). "
                                    "Set SENTINEL_RATE_LIMIT_REDIS_URL for shared "
                                    "multi-replica enforcement.")
                    _limiter = RateLimiter()
    return _limiter


def _redact_url(url: str) -> str:
    # Never log credentials that may be embedded in the URL.
    try:
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(url)
        if parts.password:
            netloc = parts.hostname or ""
            if parts.username:
                netloc = f"{parts.username}:***@{netloc}"
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return "<redis-url>"


def reset_limiter_for_tests() -> None:
    """Drop the process-wide singleton (tests only)."""
    global _limiter
    with _limiter_lock:
        _limiter = None


def ip_key(ip: str) -> str:
    return f"ip:{ip or 'unknown'}"


def account_key(email: str) -> str:
    return f"acct:{email.strip().lower()}"


# ---------------------------------------------------------------------------
# Trusted-proxy client IP derivation (Phase 7).
# ---------------------------------------------------------------------------

def _parse_trusted_proxies(raw: str | None) -> tuple:
    """Parse SENTINEL_TRUSTED_PROXIES into ip_network objects.

    Comma-separated CIDRs; single IPs are accepted (as /32 or /128).
    Malformed entries are skipped (never crash on bad config), empty string
    yields an empty tuple (=> no proxy is trusted, see derive_client_ip).
    """
    nets = []
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ip_network(part, strict=False))
        except ValueError:
            log.warning("SENTINEL_TRUSTED_PROXIES: ignoring malformed entry %r", part)
    return tuple(nets)


_BRACKETED = re.compile(r"^\[([^\]]+)\](?::\d{1,5})?$")


def _parse_xff_entry(entry: str):
    """Parse one X-Forwarded-For entry into an IP address object.

    Handles bare IPv4/IPv6, bracketed IPv6 ("[::1]"), and port-suffixed
    forms ("1.2.3.4:5678", "[::1]:443"). Returns None for anything
    unparseable (empty, "unknown", garbage) — the caller skips these.
    """
    entry = (entry or "").strip()
    if not entry:
        return None
    m = _BRACKETED.fullmatch(entry)
    if m:
        entry = m.group(1)
    else:
        try:
            return ip_address(entry)
        except ValueError:
            pass
        # Try host:port for IPv4-style entries only (a bare IPv6 address
        # contains many colons; splitting those would corrupt a valid IP,
        # and they were already tried above).
        if entry.count(":") == 1:
            head = entry.rsplit(":", 1)[0]
            try:
                return ip_address(head)
            except ValueError:
                return None
    try:
        return ip_address(entry)
    except ValueError:
        return None


def _is_trusted(ip, nets: tuple) -> bool:
    return any(ip in net for net in nets)


def derive_client_ip(peer_host: str, x_forwarded_for: str | None) -> str:
    """Derive the client IP used for login rate-limit keys.

    X-FORWARDED-FOR PARSING RULE (Phase 7):
      1. The direct TCP peer comes from the ASGI connection
         (``request.client.host``) — never from a header.
      2. If ``SENTINEL_TRUSTED_PROXIES`` is unset (the default) or the peer
         is not inside one of the trusted CIDRs, the header is IGNORED and
         the peer IP is returned. A spoofed X-Forwarded-For from an
         untrusted peer therefore can never move a request into another
         client's bucket (or out of the attacker's own).
      3. Otherwise (peer is trusted), the header is parsed: entries are
         split on commas, stripped, and parsed as IPs (bare, bracketed, or
         port-suffixed; unparseable entries are skipped). Starting from the
         RIGHTMOST entry, walk left past any entries that are themselves in
         the trusted proxy list; the first untrusted entry is the client IP.
         If every entry is trusted, the LEFTMOST entry is the client IP.
         (The rightmost untrusted entry is the address the closest trusted
         proxy actually appended, so an attacker who prepended fake entries
         to the left cannot steer the result.)
      4. If the header is absent, empty, or has no parseable entries, fall
         back to the peer IP. This function never returns an empty string
         and never raises.

    When trusted proxies are not configured the behavior is identical to
    before Phase 7: the direct peer IP is always used.
    """
    peer = peer_host or "unknown"
    nets = _parse_trusted_proxies(get_settings().trusted_proxies)
    if not nets:
        return peer
    try:
        peer_ip = ip_address(peer)
    except ValueError:
        # ASGI should always give an IP here; fail safe to the peer value.
        return peer
    if not _is_trusted(peer_ip, nets):
        return peer
    entries = []
    for part in (x_forwarded_for or "").split(","):
        parsed = _parse_xff_entry(part)
        if parsed is not None:
            entries.append(parsed)
    if not entries:
        return peer
    client = entries[0]  # leftmost; kept if every entry is trusted
    for entry in reversed(entries):
        if _is_trusted(entry, nets):
            continue
        client = entry
        break
    return str(client)
