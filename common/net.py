"""Worker-level network safety.

EgressGuard is the step-zero control: no HTTP request leaves a worker unless
its destination is inside the customer-authorized allowlist. This is enforced
in code at the transport layer (GuardedSession), not just in UI policy, so a
bug in the crawler cannot turn the scanner into an SSRF cannon aimed at the
wrong host.

Central egress primitive (WS-2): resolve_and_authorize_target() is the ONE
place where a URL becomes a TCP connection. Every worker network path --
urllib3 fetch (GuardedSession), websocket handshake, httpx service calls,
raw TLS sockets -- resolves ONCE per scan (DnsPin), authorizes the pinned
answer against the egress policy, then dials the pinned answer. There is no
second resolution between the policy check and the TCP connect, so hostile
DNS cannot flip the destination (DNS-rebinding check-time/connect-time
TOCTOU) on ANY path, not just the urllib3 one.

DNS rebinding (Phase 7): every GuardedSession can carry a per-scan DnsPin.
The pin resolves each hostname ONCE per scan; the EgressGuard's private-IP
policy is evaluated against the pinned answer and the transport layer dials
the pinned answer, so a hostile DNS server cannot flip the IP between the
policy check and the TCP connect (the classic check-time/connect-time
TOCTOU). Redirect hops are re-checked per hop against the same pin.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3 import connection as _u3_conn


class EgressBlocked(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class ResponseTooLarge(requests.exceptions.RequestException):
    """A response body exceeded the configured max_response_bytes cap.

    Measured on DECOMPRESSED bytes, so gzip/deflate bombs are caught even
    though their Content-Length (compressed size) looks innocent.
    Subclasses RequestException so every existing fetch-error handler treats
    an oversized response as a failed fetch, never as content.
    """


def _normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except Exception:
        return host


class EgressGuard:
    def __init__(self, allowed_domains: list[str], allow_private: bool = False):
        self.allowed = {_normalize_host(d) for d in allowed_domains if d}
        self.allow_private = allow_private
        # When True, the hostname allowlist is skipped but scheme validation
        # and private/loopback-IP DNS blocking still apply. Used ONLY for
        # customer-configured integration endpoints (Slack/Jira/webhooks),
        # whose hosts are not scan targets and can't be allowlisted per scan.
        self.skip_allowlist = False

    @classmethod
    def public_only(cls, allow_private: bool = False) -> "EgressGuard":
        """Guard for non-scan outbound traffic: no allowlist, but http(s)
        scheme + private-IP DNS blocking are still enforced at the transport
        layer. Callers must still use trust_env=False sessions."""
        g = cls([], allow_private=allow_private)
        g.skip_allowlist = True
        return g

    def _host_allowed(self, host: str) -> bool:
        host = _normalize_host(host)
        if host in self.allowed:
            return True
        return any(host.endswith("." + d) for d in self.allowed)

    def check_url(self, url: str, pin: "DnsPin | None" = None) -> str:
        """Validate a URL against the allowlist. Returns it unchanged or raises.

        When `pin` is given, DNS is resolved through the scan's DnsPin so the
        private-IP policy is evaluated against the exact IP the transport
        will dial (no check-time/connect-time TOCTOU).
        """
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise EgressBlocked(f"blocked scheme {parsed.scheme!r} for {url!r}")
        if parsed.username or parsed.password:
            raise EgressBlocked(f"credentials embedded in URL {url!r}")
        host = parsed.hostname or ""
        if not self.skip_allowlist and not self._host_allowed(host):
            raise EgressBlocked(f"host {host!r} not in scan allowlist {sorted(self.allowed)}")
        if not self.allow_private:
            if pin is not None:
                ip_strs = pin.resolve(host)  # raises EgressBlocked on DNS failure
            else:
                try:
                    ip_strs = [info[4][0] for info in socket.getaddrinfo(host, None)]
                except socket.gaierror as exc:
                    raise EgressBlocked(f"DNS resolution failed for {host!r}: {exc}")
            for ip_str in ip_strs:
                ip = ipaddress.ip_address(ip_str)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                    raise EgressBlocked(f"host {host!r} resolves to non-public IP {ip}; refusing")
        return url


class DnsPin:
    """Per-scan DNS pinning: resolve once, reuse for the pin's lifetime.

    The security property is *consistency*: the EgressGuard's private-IP
    policy and the transport's TCP connect both resolve through this cache,
    so a hostile DNS server cannot return a benign IP at check time and a
    private/loopback IP at connect time (DNS rebinding).

    One DnsPin per scan, shared by every GuardedSession of that scan. It is
    NOT shared across scans: each scan re-resolves from scratch.
    """

    def __init__(self) -> None:
        self._cache: dict[str, list[str]] = {}
        self._lock = threading.Lock()

    def resolve(self, host: str) -> list[str]:
        """Return the pinned IP-address strings for `host`.

        First call resolves via the system resolver and caches; later calls
        return the cached answer even if DNS has since changed. Raises
        EgressBlocked when resolution fails (fail closed). IP literals are
        returned as-is without a resolver round-trip.
        """
        key = _normalize_host(host)
        try:
            return [str(ipaddress.ip_address(key))]
        except ValueError:
            pass
        with self._lock:
            if key not in self._cache:
                try:
                    infos = socket.getaddrinfo(key, None)
                except socket.gaierror as exc:
                    raise EgressBlocked(f"DNS resolution failed for {host!r}: {exc}")
                ips = [info[4][0] for info in infos]
                if not ips:
                    raise EgressBlocked(f"DNS resolution returned no addresses for {host!r}")
                self._cache[key] = ips
            return list(self._cache[key])

    def reset(self) -> None:
        """Drop all cached answers (scan teardown / tests)."""
        with self._lock:
            self._cache.clear()

    def snapshot(self) -> dict[str, list[str]]:
        """Return a copy of the pinned host -> IP table.

        Used for the cross-process pin handoff to the browser worker: the
        scan worker ships its pin table inside each render request so
        Chromium dials the scan's pinned answers for already-resolved hosts.
        """
        with self._lock:
            return {h: list(ips) for h, ips in self._cache.items()}

    def seed(self, entries: dict[str, list[str]] | None) -> None:
        """Pre-populate the pin table (e.g. from the scan worker's snapshot).

        Never overwrites an existing entry: first answer wins, preserving
        the resolve-once invariant. Malformed entries fail closed.
        """
        if not entries:
            return
        with self._lock:
            for host, ips in entries.items():
                key = _normalize_host(str(host))
                if key in self._cache or not ips:
                    continue
                try:
                    self._cache[key] = [str(ipaddress.ip_address(i)) for i in ips]
                except ValueError:
                    raise EgressBlocked(f"refusing malformed dns_pin seed for {host!r}")


# ---------------------------------------------------------------------------
# Central egress primitive (WS-2).
#
# resolve_and_authorize_target() is the ONE place where a URL becomes a
# network destination. Every worker network path (urllib3 fetch via
# GuardedSession, websocket handshake, httpx service calls, raw TLS
# sockets) must go through it plus one of the pinned dial helpers below.
#
# The security property: resolve ONCE (DnsPin), authorize the pinned answer
# against the egress policy, then dial the pinned answer. Check and connect
# share one DNS answer, so hostile DNS cannot flip the destination between
# them (DNS-rebinding TOCTOU) on any path.
#
# scan_ctx protocol (duck-typed): any object with
#   .guard    -- EgressGuard enforcing the egress policy, and
#   .dns_pin  -- DnsPin; or .pin as a fallback. When neither is present a
#                throwaway per-call DnsPin is used, which still closes the
#                race for that call (check and dial share one pinned answer).
# _ScanCtx, CheckContext, GuardedAdapter and EgressCtx all satisfy this.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PinnedTarget:
    """A URL resolved once and authorized against the egress policy.

    `host` is the ORIGINAL hostname: TLS SNI, certificate hostname
    verification and the HTTP Host header all use it, so virtual-host
    routing and TLS trust are unaffected by pinning. `ip` is the pinned
    address the TCP connect MUST dial: it is the exact answer the policy
    was evaluated against.
    """

    url: str   # original URL as requested
    host: str  # original hostname (SNI / Host header / cert verification)
    port: int
    ip: str    # pinned IP to dial
    tls: bool


@dataclass
class EgressCtx:
    """Minimal scan_ctx for the egress primitive (ad-hoc / non-scan callers)."""

    guard: EgressGuard
    dns_pin: "DnsPin | None" = None


_WS_SCHEMES = {"ws": "http", "wss": "https"}


def _scan_pin(scan_ctx) -> "DnsPin":
    pin = getattr(scan_ctx, "dns_pin", None)
    if pin is None:
        pin = getattr(scan_ctx, "pin", None)
    return pin if pin is not None else DnsPin()


def resolve_and_authorize_target(url_or_host: str, *, scan_ctx) -> PinnedTarget:
    """Resolve ONCE, authorize against the egress policy, return a PinnedTarget.

    Accepts http(s):// and ws(s):// URLs (ws/wss are vetted as their http(s)
    equivalents, since EgressGuard only speaks http(s)) or a bare
    `host[:port]`. Raises EgressBlocked when the URL violates the policy --
    including when the *pinned* DNS answer is a private/loopback/link-local/
    multicast/reserved IP and the guard forbids it. The returned target's
    `ip` is the exact answer the policy saw: dial it, not a fresh lookup.
    """
    raw = (url_or_host or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme in _WS_SCHEMES:
        vet = _WS_SCHEMES[scheme] + raw[len(scheme):]
    elif scheme in ("http", "https"):
        vet = raw
    else:
        raise EgressBlocked(f"blocked scheme {parsed.scheme!r} for {url_or_host!r}")
    guard = scan_ctx.guard
    pin = _scan_pin(scan_ctx)
    guard.check_url(vet, pin=pin)  # policy evaluated against the PINNED answer
    host = parsed.hostname or ""
    ip = pin.resolve(host)[0]  # cache hit: the same answer the policy saw
    tls = scheme in ("https", "wss")
    port = parsed.port or (443 if tls else 80)
    return PinnedTarget(url=raw, host=_normalize_host(host),
                        port=port, ip=ip, tls=tls)


def pinned_tcp_socket(target: PinnedTarget, timeout: float = 10.0) -> socket.socket:
    """TCP socket to the target's PINNED ip:port. No DNS is consulted here."""
    return socket.create_connection((target.ip, target.port), timeout=timeout)


def pinned_tls_socket(target: PinnedTarget, timeout: float = 10.0,
                      context: "ssl.SSLContext | None" = None) -> ssl.SSLSocket:
    """TLS over the pinned TCP socket.

    SNI and certificate hostname verification use the ORIGINAL hostname
    (target.host); only the TCP destination is the pinned IP. The default
    context verifies certificates (CERT_REQUIRED + check_hostname).
    """
    ctx = context or ssl.create_default_context()
    raw = pinned_tcp_socket(target, timeout=timeout)
    try:
        server_hostname = target.host if ctx.check_hostname else None
        return ctx.wrap_socket(raw, server_hostname=server_hostname)
    except Exception:
        raw.close()
        raise


def pinned_websocket_connect(target: PinnedTarget, *, open_timeout: float = 10.0,
                             close_timeout: float = 10.0,
                             ssl_context: "ssl.SSLContext | None" = None,
                             **kwargs):
    """WebSocket handshake over a pinned connection.

    Dials target.ip (for wss: websockets performs the TLS wrap over the
    pinned TCP socket with SNI and certificate verification against the
    original hostname), then runs the websockets handshake over that
    socket; the handshake's Host header and request-target still carry the
    original hostname/URL. Ambient proxy env vars are never consulted
    (proxy=None), matching the scanner-wide trust_env=False invariant.
    """
    from websockets.sync.client import connect  # optional dependency
    sock = pinned_tcp_socket(target, timeout=open_timeout)
    kwargs.setdefault("proxy", None)
    try:
        if target.tls:
            # websockets wraps the pinned TCP socket itself: SNI and cert
            # verification use the original hostname (target.host). A
            # caller-supplied ssl_context is honored (e.g. a test CA);
            # otherwise websockets builds a verifying default context.
            return connect(target.url, sock=sock, ssl=ssl_context,
                           server_hostname=target.host,
                           open_timeout=open_timeout,
                           close_timeout=close_timeout, **kwargs)
        return connect(target.url, sock=sock, open_timeout=open_timeout,
                       close_timeout=close_timeout, **kwargs)
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """http.client connection that dials a pinned IP.

    self.host stays the ORIGINAL hostname, so the Host header (and any
    virtual-host routing) is unaffected; only the TCP destination is
    overridden. No proxy/tunnel support by design: this transport never
    proxies.
    """

    def __init__(self, host: str, pinned_ip: str, port: int | None = None, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(host, port, **kwargs)

    def connect(self) -> None:
        # Never consult DNS here: the IP was authorized by the primitive.
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Like _PinnedHTTPConnection, but TLS.

    SNI and certificate hostname verification use the ORIGINAL hostname
    (self.host), exactly like stock HTTPSConnection; only the TCP
    destination is the pinned IP.
    """

    def __init__(self, host: str, pinned_ip: str, port: int | None = None, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(host, port, **kwargs)

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address)
        server_hostname = self.host if self._context.check_hostname else None
        try:
            self.sock = self._context.wrap_socket(
                sock, server_hostname=server_hostname)
        except Exception:
            # Don't leak the raw TCP socket when the TLS handshake fails.
            try:
                sock.close()
            except OSError:
                pass
            raise


class PinnedHTTPXTransport(httpx.BaseTransport):
    """httpx transport on top of the central egress primitive.

    Every request goes through resolve_and_authorize_target(): the policy is
    evaluated against the pinned DNS answer and the socket dials that same
    answer. TLS SNI / cert verification / Host header use the original
    hostname. Redirects are NOT followed at this layer -- build the client
    with follow_redirects=True and every hop is re-resolved + re-authorized.

    This is the escape hatch for libraries that manage their own sockets:
    small JSON/form service calls, not bulk transfer. The request body is
    buffered (no streaming uploads) and the response body is buffered (no
    response streaming).
    """

    def __init__(self, scan_ctx, timeout: float = 15.0,
                 ssl_context: "ssl.SSLContext | None" = None):
        self._scan_ctx = scan_ctx
        self._timeout = timeout
        self._ssl_context = ssl_context

    def _timeout_for(self, request: httpx.Request) -> float:
        ext = (request.extensions or {}).get("timeout")
        if isinstance(ext, dict):
            vals = [v for v in ext.values()
                    if isinstance(v, (int, float)) and v]
            if vals:
                return max(vals)
        return self._timeout

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        target = resolve_and_authorize_target(str(request.url),
                                              scan_ctx=self._scan_ctx)
        timeout = self._timeout_for(request)
        if target.tls:
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                target.host, target.ip, target.port,
                timeout=timeout, context=self._ssl_context)
        else:
            conn = _PinnedHTTPConnection(target.host, target.ip, target.port,
                                         timeout=timeout)
        # http.client wants a str path; raw_path is the already-encoded bytes.
        path = request.url.raw_path.decode("ascii") or "/"
        headers = {k.decode("latin-1"): v.decode("latin-1")
                   for k, v in request.headers.raw}
        body = request.content or None
        try:
            conn.request(request.method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            rheaders = [(k, v) for k, v in resp.getheaders()]
            status = resp.status
        finally:
            conn.close()
        return httpx.Response(status, headers=rheaders, content=data,
                              request=request)


def pinned_httpx_client(scan_ctx, timeout: float = 15.0,
                        follow_redirects: bool = False,
                        ssl_context: "ssl.SSLContext | None" = None) -> httpx.Client:
    """httpx.Client whose every request goes through the egress primitive.

    trust_env=False is forced: ambient proxy env vars must never reroute
    scanner traffic (the sandbox NO_PROXY value even crashes httpx's
    proxy-bypass parser, which is why the old code passed trust_env=False).
    """
    transport = PinnedHTTPXTransport(scan_ctx, timeout=timeout,
                                     ssl_context=ssl_context)
    return httpx.Client(transport=transport, trust_env=False,
                        timeout=timeout, follow_redirects=follow_redirects)


# Thread-local handoff: GuardedAdapter.send() installs the scan's DnsPin here
# before delegating to urllib3, and the pinned connection classes below read
# it in connect(). requests/urllib3 connect on the calling thread, so this is
# consistent without plumbing the pin through pool internals.
_pin_local = threading.local()


class _PinnedDialMixin:
    """Dial the DNS-pinned IP while keeping the original hostname for TLS.

    urllib3 dials ``self._dns_host`` inside ``_new_conn()``; swapping it for
    the pinned answer changes only the TCP connect target. The Host header,
    TLS SNI and certificate hostname verification all keep using the real
    hostname. When no pin is installed (pin=None sessions, non-scan code),
    behavior is identical to stock urllib3 (resolve at connect time).
    """

    def _new_conn(self):  # type: ignore[no-untyped-def]
        pin = getattr(_pin_local, "pin", None)
        if pin is None:
            return super()._new_conn()  # noqa: F821
        try:
            ipaddress.ip_address(self.host)  # noqa: F821 - urllib3 connection attr
            return super()._new_conn()  # noqa: F821 - IP literal: nothing to pin
        except ValueError:
            pass
        orig, self._dns_host = self._dns_host, pin.resolve(self.host)[0]  # noqa: F821
        try:
            return super()._new_conn()  # noqa: F821
        finally:
            self._dns_host = orig


class PinnedHTTPConnection(_PinnedDialMixin, _u3_conn.HTTPConnection):
    """urllib3 HTTPConnection with scan-scoped DNS pinning."""


class PinnedHTTPSConnection(_PinnedDialMixin, _u3_conn.HTTPSConnection):
    """urllib3 HTTPSConnection with scan-scoped DNS pinning."""


class PinnedHTTPConnectionPool(urllib3.HTTPConnectionPool):
    ConnectionCls = PinnedHTTPConnection  # type: ignore[assignment]


class PinnedHTTPSConnectionPool(urllib3.HTTPSConnectionPool):
    ConnectionCls = PinnedHTTPSConnection  # type: ignore[assignment]


class PinnedPoolManager(urllib3.PoolManager):
    """PoolManager whose pools dial through the scan's DnsPin."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pool_classes_by_scheme = {
            "http": PinnedHTTPConnectionPool,
            "https": PinnedHTTPSConnectionPool,
        }


class Budget:
    """Payload budget: caps the number of *active* test requests per scan.

    Passive traffic (crawl, discovery) is counted but not capped; active
    payload-bearing requests raise BudgetExceeded when the budget is spent.
    """

    def __init__(self, payload_budget: int):
        self.payload_budget = payload_budget
        self.active_used = 0
        self.passive_used = 0
        self._lock = threading.Lock()

    def charge(self, kind: str = "passive") -> None:
        with self._lock:
            if kind == "active":
                if self.active_used >= self.payload_budget:
                    raise BudgetExceeded(f"payload budget exhausted ({self.payload_budget})")
                self.active_used += 1
            else:
                self.passive_used += 1


class GuardedAdapter(HTTPAdapter):
    def __init__(self, guard: EgressGuard, budget: Budget, kind: str = "passive",
                 pin: DnsPin | None = None, max_response_bytes: int | None = None,
                 *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.guard = guard
        self.budget = budget
        self.kind = kind
        self.pin = pin
        # None => fall back to the SENTINEL_MAX_RESPONSE_BYTES setting at
        # send time. An explicit value (tests, special callers) wins.
        self.max_response_bytes = max_response_bytes

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):  # type: ignore[override]
        # PinnedPoolManager behaves exactly like urllib3's PoolManager when
        # no pin is installed (see _PinnedDialMixin), so it is always safe.
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block
        self.poolmanager = PinnedPoolManager(
            num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)

    def send(self, request, **kwargs):  # type: ignore[override]
        # THE central egress primitive: the guard's private-IP policy and the
        # transport's dial resolve through the same pinned answer -- no
        # rebinding window between policy check and TCP connect. requests
        # follows redirects by calling send() again per hop, so every
        # redirect target is re-resolved + re-authorized against the pin.
        resolve_and_authorize_target(request.url, scan_ctx=self)
        self.budget.charge(self.kind)
        cap = self.max_response_bytes
        if cap is None:
            cap = _default_max_response_bytes()
        prev = getattr(_pin_local, "pin", None)
        _pin_local.pin = self.pin
        try:
            if cap > 0:
                # Force streaming so the body is measured (decompressed) as
                # it arrives instead of being pre-buffered unbounded by
                # urllib3. No caller in the tree uses stream=True today, so
                # forcing it here changes nothing for them: they still get a
                # fully-populated Response, just with a hard size bound.
                kwargs["stream"] = True
            resp = super().send(request, **kwargs)
        finally:
            _pin_local.pin = prev
        if cap > 0:
            resp = _read_body_capped(resp, cap)
        return resp


def _default_max_response_bytes() -> int:
    # Lazy import: common.config must never be imported at module top here
    # (import-cycle hygiene with the settings layer).
    from common.config import get_settings
    try:
        return int(get_settings().max_response_bytes)
    except Exception:
        return 10_000_000


def _read_body_capped(resp: requests.Response, cap: int) -> requests.Response:
    """Buffer a streamed response body up to `cap` DECOMPRESSED bytes.

    Raises ResponseTooLarge instead of buffering anything bigger. Mirrors
    requests' own body-consumption semantics (raw.stream with
    decode_content=True, then _content is set) so .content/.text/.json() and
    header access all behave exactly as callers expect.
    """
    raw = getattr(resp, "raw", None)
    if raw is None:
        return resp
    # HEAD / 204 / 304 carry no body by definition: never reject on the
    # Content-Length fast path, just record an empty body.
    if (getattr(getattr(resp, "request", None), "method", "") or "").upper() == "HEAD" \
            or resp.status_code in (204, 304):
        resp._content = b""
        resp._content_consumed = True
        try:
            resp.close()
        except Exception:
            pass
        return resp
    try:
        # Fast path: exact length known and no content-encoding -> reject
        # without downloading a single body byte.
        encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
        if not encoding or encoding == "identity":
            try:
                length = int(resp.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                length = 0
            if length > cap:
                raise ResponseTooLarge(
                    f"response body {length} bytes exceeds the {cap}-byte cap "
                    f"(Content-Length, no content-encoding)")
        # Slow path: stream-decode and count DECODED bytes. This catches
        # gzip/deflate bombs whose Content-Length is the innocent-looking
        # compressed size, and chunked bodies with no length at all.
        chunks: list[bytes] = []
        total = 0
        for chunk in raw.stream(65536, decode_content=True):
            total += len(chunk)
            if total > cap:
                raise ResponseTooLarge(
                    f"response body exceeds the {cap}-byte cap (decompressed)")
            chunks.append(chunk)
        resp._content = b"".join(chunks)
        resp._content_consumed = True
    finally:
        # Always release the connection back to the pool, including on the
        # reject path (aborts the socket instead of draining the bomb).
        try:
            resp.close()
        except Exception:
            pass
    return resp


class GuardedSession(requests.Session):
    """requests.Session whose every request passes the EgressGuard + budget.

    Pass a per-scan `pin` (DnsPin) to close the DNS-rebinding TOCTOU between
    the guard's private-IP check and the TCP connect.
    """

    def __init__(self, guard: EgressGuard, budget: Budget, kind: str = "passive",
                 timeout: float = 15.0, user_agent: str = "SentinelScanner/0.1 (+security-assessment)",
                 pin: DnsPin | None = None, max_response_bytes: int | None = None):
        super().__init__()
        self._timeout = timeout
        # Scanner traffic must never be rerouted by ambient proxy env vars:
        # EgressGuard alone decides where requests may go.
        self.trust_env = False
        adapter = GuardedAdapter(guard, budget, kind, pin=pin,
                                 max_response_bytes=max_response_bytes)
        self.mount("http://", adapter)
        self.mount("https://", adapter)
        self.headers.update({"User-Agent": user_agent})

    def request(self, *args, **kwargs):  # type: ignore[override]
        kwargs.setdefault("timeout", self._timeout)
        kwargs.setdefault("allow_redirects", True)
        return super().request(*args, **kwargs)
