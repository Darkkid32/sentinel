"""Scan-scoped egress proxy for the browser worker (WS-1).

Chromium resolves DNS with its own network stack, independently of the
scan's DnsPin. Without intervention, a hostile authoritative DNS server can
hand the browser a different answer than the one the EgressGuard vetted for
the Python/urllib3 stack: DNS rebinding against the browser (the Phase 7
TOCTOU, but in the Chromium stack).

EgressProxy closes it. It is a loopback-only forward proxy (plain HTTP
relay + CONNECT tunnels) with a per-instance lifetime. The browser worker
launches Chromium with Playwright's ``proxy=`` option pointed at it, so
EVERY browser TCP connection goes through this proxy. Each request/CONNECT
target is:

  1. vetted by the scan's EgressGuard against the proxy's per-instance
     DnsPin (resolve once; the private-IP policy is evaluated on the pinned
     answer, never on a fresh lookup), then
  2. dialed at the PINNED IP -- the hostname is never re-resolved.

TLS is never terminated: CONNECT is a blind byte tunnel, so SNI, hostname
verification and the certificate chain stay end-to-end between Chromium and
the origin. Plain-HTTP requests are relayed with the original Host header
(and request-target semantics) preserved.

Every policy decision and every dial is appended to ``dial_log`` for
audit/testing: a test can assert that a rebound 127.0.0.1 was never a dial
target.

Stdlib only (socket + threading): this module must stay dependency-free so
the browser-worker image needs no new packages.
"""
from __future__ import annotations

import socket
import threading
from urllib.parse import urlsplit

from common.net import (DnsPin, EgressBlocked, EgressCtx, EgressGuard,
                        PinnedTarget, pinned_tcp_socket,
                        resolve_and_authorize_target)

_MAX_HEAD_BYTES = 65536
_VIA = "1.1 sentinel-egress-proxy"


class _SockReader:
    """Socket reader that serves already-buffered bytes first.

    HTTP head parsing routinely over-reads into the body; without this,
    those bytes would be lost between the head read and the body forward.
    """

    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self._sock = sock
        self._buf = bytearray(initial)

    def read_exact(self, n: int) -> bytes:
        """Read up to n bytes; short (possibly empty) on EOF/error."""
        while len(self._buf) < n:
            try:
                chunk = self._sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_line(self) -> bytes | None:
        """Read up to CRLF (content without CRLF); None on EOF/error."""
        while b"\r\n" not in self._buf:
            try:
                chunk = self._sock.recv(8192)
            except OSError:
                return None
            if not chunk:
                return None
            self._buf.extend(chunk)
        line, _, rest = bytes(self._buf).partition(b"\r\n")
        self._buf = bytearray(rest)
        return line

    def read_until_close(self, dst: socket.socket) -> None:
        if self._buf:
            try:
                dst.sendall(bytes(self._buf))
            except OSError:
                return
            self._buf.clear()
        try:
            while True:
                chunk = self._sock.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass


class EgressProxy:
    """Loopback-only forward proxy enforcing DnsPin + EgressGuard.

    Bind address is hardcoded to 127.0.0.1 (never 0.0.0.0); peers that are
    not loopback are dropped even if they somehow connect. Use as a context
    manager (or start()/stop()) around the browser's lifetime.
    """

    def __init__(self, guard: EgressGuard, pin: DnsPin | None = None,
                 connect_timeout: float = 10.0):
        self._guard = guard
        self._pin = pin or DnsPin()
        self._connect_timeout = connect_timeout
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Loopback-only: the proxy must never be reachable off-host.
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(128)
        self.port = self._sock.getsockname()[1]
        self._dial_log: list[dict] = []
        self._log_lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        """Proxy URL for Playwright's ``proxy=`` server option."""
        return f"http://127.0.0.1:{self.port}"

    @property
    def dial_log(self) -> list[dict]:
        """Audit trail: every authorize/dial/block decision, oldest first.

        Entries: {"host", "port", "ip", "action", "reason"?} where action is
        one of "dial" | "dial_failed" | "blocked".
        """
        with self._log_lock:
            return list(self._dial_log)

    def _log(self, entry: dict) -> None:
        with self._log_lock:
            self._dial_log.append(entry)

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def start(self) -> "EgressProxy":
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="sentinel-egress-proxy")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._running = False
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> "EgressProxy":
        return self.start()

    def __exit__(self, *exc: object) -> bool:
        self.stop()
        return False

    # ------------------------------------------------------------------
    # accept loop
    # ------------------------------------------------------------------
    def _serve(self) -> None:
        self._sock.settimeout(0.5)
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                peer_ip = conn.getpeername()[0]
            except OSError:
                peer_ip = ""
            # Defense in depth: bound to 127.0.0.1, but drop non-loopback
            # peers anyway in case the bind was ever widened by mistake.
            if not peer_ip.startswith("127."):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            t = threading.Thread(target=self._handle, args=(conn,),
                                 daemon=True)
            t.start()

    # ------------------------------------------------------------------
    # per-connection dispatch
    # ------------------------------------------------------------------
    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(30)
            head, reader = self._read_head(conn)
            if not head:
                return
            method, target, headers = self._parse_head(head)
            if method == "CONNECT":
                self._handle_connect(conn, target)
            else:
                self._handle_forward(conn, reader, method, target, headers)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # policy: the single enforcement point for every browser connection
    # ------------------------------------------------------------------
    def _resolve_target(self, url: str) -> PinnedTarget:
        """Resolve ONCE and authorize against the scan's egress policy.

        Uses the shared egress primitive: the private-IP policy is evaluated
        on the pinned DNS answer and the returned target's ``ip`` is that
        exact answer -- the dial below uses it verbatim, never a fresh
        lookup. No check-time/connect-time TOCTOU. Raises EgressBlocked
        (fail closed) on any refusal.
        """
        return resolve_and_authorize_target(
            url, scan_ctx=EgressCtx(self._guard, self._pin))

    def _dial(self, target: PinnedTarget) -> socket.socket:
        """TCP-connect to the target's PINNED ip:port. No DNS consulted.

        Uses the central egress primitive's pinned dial: the socket is
        connected to target.ip verbatim (the exact answer the guard
        authorized) -- no re-resolution is possible at this layer.
        """
        self._log({"host": target.host, "port": target.port, "ip": target.ip,
                   "action": "dial"})
        try:
            sock = pinned_tcp_socket(target, timeout=self._connect_timeout)
        except OSError as exc:
            self._log({"host": target.host, "port": target.port,
                       "ip": target.ip, "action": "dial_failed",
                       "reason": str(exc)[:200]})
            raise
        # Symmetric with the client-side 30s timeout: bounds the
        # response-head wait and idle CONNECT tunnels.
        sock.settimeout(30)
        return sock

    def _blocked(self, host: str, port: int | None, reason: str) -> None:
        self._log({"host": host, "port": port, "ip": None,
                   "action": "blocked", "reason": reason[:200]})

    # ------------------------------------------------------------------
    # CONNECT: blind byte tunnel (TLS stays end-to-end; SNI/hostname intact)
    # ------------------------------------------------------------------
    def _handle_connect(self, conn: socket.socket, target: str) -> None:
        host, _, port_s = target.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            return
        # CONNECT is only ever used for TLS (https/wss): vet as https. The
        # scheme choice is immaterial to the guard (both are allowed); what
        # matters is the hostname allowlist + private-IP-on-pinned-IP check.
        try:
            target = self._resolve_target(f"https://{host}:{port}/")
        except EgressBlocked as exc:
            self._blocked(host, port, str(exc))
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
                         b"Connection: close\r\n\r\n")
            return
        try:
            upstream = self._dial(target)
        except OSError:
            try:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                             b"Connection: close\r\n\r\n")
            except OSError:
                pass
            return
        try:
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._relay(conn, upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # plain HTTP: relay with Host/request-target semantics preserved
    # ------------------------------------------------------------------
    def _handle_forward(self, conn: socket.socket, reader: _SockReader,
                        method: str, target: str,
                        headers: list[tuple[str, str]]) -> None:
        if "://" in target:
            url = target  # absolute-form, as proxies receive it
        else:
            # Origin-form: shouldn't happen via a configured proxy, but
            # handle it rather than dropping the request.
            host_hdr = ""
            for k, v in headers:
                if k.lower() == "host":
                    host_hdr = v
                    break
            url = f"http://{host_hdr}{target}"
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            target = self._resolve_target(url)
        except EgressBlocked as exc:
            self._blocked(host, port, str(exc))
            body = b"blocked by Sentinel egress policy"
            conn.sendall(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                b"Content-Length: " + str(len(body)).encode() +
                b"\r\nConnection: close\r\n\r\n" + body)
            return
        try:
            upstream = self._dial(target)
        except OSError:
            try:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                             b"Connection: close\r\n\r\n")
            except OSError:
                pass
            return
        try:
            self._relay_http(conn, reader, upstream, method, parts, headers)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _relay_http(self, conn: socket.socket, conn_reader: _SockReader,
                    upstream: socket.socket,
                    method: str, parts, headers: list[tuple[str, str]]) -> None:
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        out: list[str] = [f"{method} {path} HTTP/1.1"]
        for k, v in headers:
            lk = k.lower()
            if lk in ("proxy-connection", "proxy-authenticate",
                      "proxy-authorization", "connection", "keep-alive"):
                continue
            out.append(f"{k}: {v}")
        out.append("Connection: close")
        out.append(f"Via: {_VIA}")
        upstream.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
        # Request body: forward only when framing headers promise one. A
        # bodyless request (typical GET) has no terminator -- reading "until
        # close" here would deadlock against a client awaiting the response.
        self._forward_body(conn_reader, upstream, headers,
                           unframed_means_empty=True)
        # Relay the response; force close semantics so a missing
        # Content-Length can be delimited by connection close.
        resp_head, upstream_reader = self._read_head(upstream)
        if not resp_head:
            # Upstream accepted the TCP connection but never sent an HTTP
            # response (RST / blackhole / protocol mismatch): answer 502
            # rather than closing silently, so the browser gets a proper
            # error page instead of ERR_EMPTY_RESPONSE.
            try:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                             b"Connection: close\r\n\r\n")
            except OSError:
                pass
            return
        lines = resp_head.decode("latin-1").split("\r\n")
        resp_headers = self._parse_headers(lines[1:])
        out_resp = [lines[0]]
        for k, v in resp_headers:
            if k.lower() in ("connection", "keep-alive", "proxy-connection"):
                continue
            out_resp.append(f"{k}: {v}")
        out_resp.append("Connection: close")
        conn.sendall(("\r\n".join(out_resp) + "\r\n\r\n").encode("latin-1"))
        self._forward_body(upstream_reader, conn, resp_headers)

    # ------------------------------------------------------------------
    # byte plumbing
    # ------------------------------------------------------------------
    def _read_head(self, sock: socket.socket) -> tuple[bytes, _SockReader]:
        """Read an HTTP head; returns (head, reader holding any over-read)."""
        buf = b""
        while b"\r\n\r\n" not in buf:
            try:
                chunk = sock.recv(8192)
            except (socket.timeout, OSError):
                return b"", _SockReader(sock)
            if not chunk:
                return b"", _SockReader(sock)
            buf += chunk
            if len(buf) > _MAX_HEAD_BYTES:
                return b"", _SockReader(sock)
        head, _, rest = buf.partition(b"\r\n\r\n")
        return head, _SockReader(sock, rest)

    @staticmethod
    def _parse_head(head: bytes) -> tuple[str, str, list[tuple[str, str]]]:
        lines = head.decode("latin-1").split("\r\n")
        method, target = lines[0].split(" ", 2)[:2]
        return method.upper(), target, EgressProxy._parse_headers(lines[1:])

    @staticmethod
    def _parse_headers(lines: list[str]) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for line in lines:
            if ":" in line:
                k, v = line.split(":", 1)
                out.append((k.strip(), v.strip()))
        return out

    @staticmethod
    def _body_len(headers: list[tuple[str, str]]) -> int | None:
        for k, v in headers:
            if k.lower() == "content-length":
                try:
                    return max(0, int(v))
                except ValueError:
                    return 0
        return None

    @staticmethod
    def _is_chunked(headers: list[tuple[str, str]]) -> bool:
        return any(k.lower() == "transfer-encoding" and "chunked" in v.lower()
                   for k, v in headers)

    def _forward_body(self, src: _SockReader, dst: socket.socket,
                      headers: list[tuple[str, str]],
                      unframed_means_empty: bool = False) -> None:
        """Forward exactly one message body, framed by headers.

        When `unframed_means_empty` (request side), a message with no
        Content-Length and no Transfer-Encoding carries no body: nothing is
        read. Otherwise (response side) an unframed body runs to connection
        close -- safe because the upstream side always gets
        "Connection: close".
        """
        if self._is_chunked(headers):
            self._forward_chunked(src, dst)
            return
        remaining = self._body_len(headers)
        if remaining is None:
            if unframed_means_empty:
                return
            src.read_until_close(dst)
            return
        while remaining > 0:
            chunk = src.read_exact(min(65536, remaining))
            if not chunk:
                break
            try:
                dst.sendall(chunk)
            except OSError:
                break
            remaining -= len(chunk)

    @staticmethod
    def _forward_chunked(src: _SockReader, dst: socket.socket) -> None:
        """Relay a chunked stream verbatim (bytes, never decoded)."""
        try:
            while True:
                line = src.read_line()
                if line is None:
                    return  # EOF/error: abort the relay
                try:
                    size = int(line.split(b";")[0].strip(), 16)
                except ValueError:
                    return
                dst.sendall(line + b"\r\n")
                data = src.read_exact(size + 2)  # chunk data + trailing CRLF
                if len(data) < size + 2:
                    return
                dst.sendall(data)
                if size == 0:
                    # Trailers (if any) end at the first empty line.
                    while True:
                        tline = src.read_line()
                        if tline is None:
                            return
                        dst.sendall(tline + b"\r\n")
                        if tline == b"":
                            return
        except OSError:
            pass

    @staticmethod
    def _relay(a: socket.socket, b: socket.socket) -> None:
        """Bidirectional byte copy until either side closes (CONNECT)."""
        def _copy(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        t = threading.Thread(target=_copy, args=(a, b), daemon=True)
        t.start()
        _copy(b, a)
        t.join(timeout=60)
