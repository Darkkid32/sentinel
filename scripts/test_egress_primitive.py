"""Case WS-2: ONE central egress primitive for every worker network path.

Proves, with a REAL hostile DNS (programmable per-call answers through
socket.getaddrinfo -- the same hostile-DNS simulation the Phase 7 pinning
tests use) and REAL servers/sockets, that the single primitive in
common/net.py -- resolve_and_authorize_target() + the pinned dial helpers --
closes the DNS-rebinding check-time/connect-time TOCTOU on EVERY path:

  T1  urllib3 fetch      (GuardedSession, refactored onto the primitive)
  T2  websocket handshake (pinned_websocket_connect)
  T3  httpx POST          (PinnedHTTPXTransport / pinned_httpx_client)
  T4  httpx over TLS      (SNI + cert verification against the real hostname)
  T5  websocket over TLS  (wss, same TLS guarantees)
  T6  fail closed         (hostile first answer -> EgressBlocked, no dial)

T1-T3 each run in two halves:
  (a) pinned success: hostile DNS flips 127.0.0.2 -> 127.0.0.1 between the
      policy check and the dial; the primitive resolves once, dials the
      pinned answer, and the internal victim is never touched.
  (b) genuinely hostile: DNS flips public-IP -> 127.0.0.1 with private IPs
      forbidden. The CONTROL runs the pre-primitive pattern (guard.check_url,
      then the library's own resolver at connect time) and MUST reach the
      victim -- proving the test detects the race. The primitive, under the
      identical hostile DNS, dials the PINNED public IP (connection refused)
      and never touches the victim.

allow_private=True in (a) keeps the loopback test servers reachable; the
(b) halves use allow_private=False so the guard's IP policy is evaluated
against real hostile answers.

Ports 8671-8675 (fresh 86xx range). No stray listeners: everything is shut
down and getaddrinfo/proxy env are restored in the finally block.

Usage: .venv/bin/python scripts/test_egress_primitive.py
"""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402  -- raw control path only
from common.net import (Budget, DnsPin, EgressBlocked, EgressCtx, EgressGuard,  # noqa: E402
                        GuardedSession, PinnedTarget, pinned_httpx_client,
                        pinned_websocket_connect, resolve_and_authorize_target)

REBIND_HOST = "rebind.test"
INTERNAL_MARKER = b"INTERNAL-SECRET-REBIND-MARKER"
# A real public IP (example.com, as in test_dns_pinning.py): passes the
# guard's private/reserved checks, and this sandbox has no route to it, so
# dials fail fast -- exactly what the pinned path must do instead of
# following a flipped DNS answer to 127.0.0.1.
FAKE_PUBLIC_IP = "93.184.216.34"
P_HTTP = 8671  # plain HTTP: server A on 127.0.0.2, victim on 127.0.0.1
P_WS = 8672    # websocket: server on 127.0.0.2, victim accept-counter on .1
P_HX = 8673    # httpx: server A' on 127.0.0.2, victim on 127.0.0.1
P_TLS = 8674   # TLS HTTP: server on 127.0.0.2, victim accept-counter on .1
P_WSS = 8675   # TLS websocket: server on 127.0.0.2, victim counter on .1

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))


# ---------------------------------------------------------------- fake DNS
_real_getaddrinfo = socket.getaddrinfo


class FakeDNS:
    """Programmable hostile DNS: per-host answer queues, popped per call."""

    def __init__(self):
        self.answers: dict[str, list[list[str]]] = {}
        self.calls: dict[str, int] = {}

    def set(self, host: str, answer_queues: list[list[str]]) -> None:
        self.answers[host] = [list(a) for a in answer_queues]
        self.calls[host] = 0

    def __call__(self, host, port, *args, **kwargs):
        if host in self.answers:
            self.calls[host] += 1
            q = self.answers[host]
            ips = q.pop(0) if len(q) > 1 else q[0]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))
                    for ip in ips]
        return _real_getaddrinfo(host, port, *args, **kwargs)


fake_dns = FakeDNS()


# ---------------------------------------------------------------- servers
class VictimHandler(BaseHTTPRequestHandler):
    """The 'internal' server: stands in for 169.254.169.254-style targets."""
    server_version = "Victim/1.0"

    def log_message(self, *args):
        pass

    def _count(self):
        self.server.hits += 1

    def do_GET(self):
        self._count()
        body = INTERNAL_MARKER
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._count()
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = b"victim-post"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class PublicHandler(BaseHTTPRequestHandler):
    """The pinned-answer server: the legitimate scan target."""
    server_version = "Public/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"public-ok host=" + self.headers.get("Host", "?").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n)
        self.server.posts.append(  # type: ignore[attr-defined]
            {"host": self.headers.get("Host"), "body": data})
        body = b"public-post-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start_http(handler, ip: str, port: int, tls_ctx=None):
    srv = ThreadingHTTPServer((ip, port), handler)
    srv.hits = 0  # type: ignore[attr-defined]
    srv.posts = []  # type: ignore[attr-defined]
    if tls_ctx is not None:
        srv.socket = tls_ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class VictimCounter:
    """Raw TCP accept counter: proves whether a SYN ever arrived."""

    def __init__(self, port: int):
        self.port = port
        self.count = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(8)
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                c, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.count += 1
            try:
                c.close()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        self._t.join(timeout=3)
        try:
            self._sock.close()
        except Exception:
            pass


def start_ws(ip: str, port: int, tls_ctx=None):
    from websockets.sync.server import serve

    def handler(ws):
        try:
            ws.send("ws-echo:" + ws.recv(timeout=5))
        except Exception:
            pass  # client went away (e.g. a control's raw TCP probe)

    srv = serve(handler, ip, port, ssl=tls_ctx)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> int:
    # The sandbox sets proxy env vars; the scanner never honors them
    # (trust_env=False / proxy=None). Scrub them so the RAW-library
    # controls below resolve directly like the primitive does.
    saved_proxy = {}
    for k in list(os.environ):
        if "proxy" in k.lower():
            saved_proxy[k] = os.environ.pop(k)
    socket.getaddrinfo = fake_dns  # type: ignore[assignment]

    http_a = start_http(PublicHandler, "127.0.0.2", P_HTTP)
    http_victim = start_http(VictimHandler, "127.0.0.1", P_HTTP)
    hx_a = start_http(PublicHandler, "127.0.0.2", P_HX)
    hx_victim = start_http(VictimHandler, "127.0.0.1", P_HX)
    ws_a = start_ws("127.0.0.2", P_WS)
    ws_victim = VictimCounter(P_WS)
    tls_victim = VictimCounter(P_TLS)
    wss_victim = VictimCounter(P_WSS)
    extra = []  # late-started servers, shut down in finally
    try:
        # ---------------- T0: primitive API surface ----------------
        fake_dns.set(REBIND_HOST, [["127.0.0.2"]])
        t0 = resolve_and_authorize_target(
            f"http://{REBIND_HOST}:{P_HTTP}/x",
            scan_ctx=EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                               DnsPin()))
        check("T0 primitive returns a PinnedTarget",
              isinstance(t0, PinnedTarget) and t0.host == REBIND_HOST
              and t0.port == P_HTTP and not t0.tls,
              f"{t0}")
        t0w = resolve_and_authorize_target(
            f"wss://{REBIND_HOST}/ws",
            scan_ctx=EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                               DnsPin()))
        check("T0 wss maps to TLS with default port 443",
              t0w.tls and t0w.port == 443, f"{t0w}")
        t0wp = resolve_and_authorize_target(
            f"wss://{REBIND_HOST}:{P_WSS}/ws",
            scan_ctx=EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                               DnsPin()))
        check("T0 wss honors an explicit port",
              t0wp.tls and t0wp.port == P_WSS, f"{t0wp}")
        t0b = resolve_and_authorize_target(
            f"{REBIND_HOST}:{P_HTTP}",
            scan_ctx=EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                               DnsPin()))
        check("T0 bare host[:port] accepted", t0b.port == P_HTTP and not t0b.tls)
        for bad in ("ftp://x.test/", "file:///etc/passwd",
                    f"http://user:pw@{REBIND_HOST}/"):
            try:
                resolve_and_authorize_target(
                    bad, scan_ctx=EgressCtx(
                        EgressGuard([REBIND_HOST], allow_private=True), DnsPin()))
                check(f"T0 rejects {bad!r}", False, "no exception")
            except EgressBlocked:
                check(f"T0 rejects {bad!r}", True)

        # ---------------- T1: urllib3 fetch ----------------
        # T1a: pinned success. Hostile DNS flips between the policy check
        # and the dial, but the primitive resolves once and dials the
        # pinned answer; the resolver is consulted exactly once.
        fake_dns.set(REBIND_HOST, [["127.0.0.2"], ["127.0.0.1"]])
        pin1 = DnsPin()
        sess = GuardedSession(EgressGuard([REBIND_HOST], allow_private=True),
                              Budget(50), timeout=5, pin=pin1)
        r = sess.get(f"http://{REBIND_HOST}:{P_HTTP}/")
        check("T1a urllib3: pinned fetch hits the authorized server",
              r.status_code == 200 and b"public-ok" in r.content,
              f"status={r.status_code}")
        check("T1a urllib3: internal victim got ZERO hits after the flip",
              http_victim.hits == 0, f"victim_hits={http_victim.hits}")
        check("T1a urllib3: resolver consulted once (resolve-once)",
              fake_dns.calls[REBIND_HOST] == 1,
              f"calls={fake_dns.calls[REBIND_HOST]}")

        # T1b: the genuinely hostile case -- public IP at check time,
        # loopback at connect time, private IPs forbidden. The control runs
        # the pre-primitive pattern (policy check, then the library's own
        # resolver at connect time) and MUST leak INTERNAL-SECRET, proving
        # the test detects the race; the primitive must dial the pinned
        # public IP (connection refused) and never touch the victim.
        strict = EgressGuard([REBIND_HOST], allow_private=False)
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        strict.check_url(f"http://{REBIND_HOST}:{P_HTTP}/")  # check: public
        _raw_sess = requests.Session()
        _raw_sess.trust_env = False
        rc = _raw_sess.get(f"http://{REBIND_HOST}:{P_HTTP}/",
                           timeout=4)  # connect: 127.0.0.1
        t1b_hole = http_victim.hits >= 1 and INTERNAL_MARKER in rc.content
        check("T1b control: pre-primitive pattern leaks INTERNAL-SECRET",
              t1b_hole,
              "" if t1b_hole else
              "control did not demonstrate the race -- test is blind!")
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        vh = http_victim.hits
        refused = False
        try:
            GuardedSession(strict, Budget(50), timeout=4,
                           pin=DnsPin()).get(f"http://{REBIND_HOST}:{P_HTTP}/")
        except EgressBlocked:
            pass  # must NOT happen: the pinned answer is public
        except Exception:
            refused = True  # dial to the pinned public IP failed: correct
        check("T1b primitive: rebinding BLOCKED "
              "(dialed pinned public IP, refused; victim untouched)",
              refused and http_victim.hits == vh,
              f"refused={refused} victim_hits={http_victim.hits}")

        # ---------------- T2: websocket handshake ----------------
        # T2a: pinned success.
        fake_dns.set(REBIND_HOST, [["127.0.0.2"], ["127.0.0.1"]])
        pin2 = DnsPin()
        target = resolve_and_authorize_target(
            f"ws://{REBIND_HOST}:{P_WS}/ws",
            scan_ctx=EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                               pin2))
        with pinned_websocket_connect(target, open_timeout=5,
                                      close_timeout=5) as ws:
            ws.send("ping2")
            echo = ws.recv(timeout=5)
        check("T2a websocket: pinned handshake reaches the authorized server",
              echo == "ws-echo:ping2", f"echo={echo!r}")
        check("T2a websocket: internal victim got ZERO TCP connects",
              ws_victim.count == 0, f"victim_connects={ws_victim.count}")

        # T2b: hostile case -- control runs the pre-primitive pattern
        # (guard.check_url, then websockets' own resolver in connect()).
        from websockets.sync.client import connect as _raw_connect
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        strict.check_url(f"http://{REBIND_HOST}:{P_WS}/ws")  # check: public
        try:
            with _raw_connect(f"ws://{REBIND_HOST}:{P_WS}/ws",
                              open_timeout=4, close_timeout=4):
                pass
        except Exception:
            pass  # victim is not a ws server; the TCP connect is the point
        check("T2b control: pre-primitive pattern dials the victim",
              ws_victim.count == 1,
              f"victim_connects={ws_victim.count} -- control is blind!"
              if ws_victim.count != 1 else "")
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        vc = ws_victim.count
        refused2 = False
        try:
            target2 = resolve_and_authorize_target(
                f"ws://{REBIND_HOST}:{P_WS}/ws",
                scan_ctx=EgressCtx(strict, DnsPin()))
            with pinned_websocket_connect(target2, open_timeout=4,
                                          close_timeout=4):
                pass
        except EgressBlocked:
            pass  # must NOT happen: the pinned answer is public
        except Exception:
            refused2 = True  # dial to the pinned public IP failed: correct
        check("T2b primitive: rebinding BLOCKED "
              "(dialed pinned public IP, refused; victim untouched)",
              refused2 and ws_victim.count == vc,
              f"refused={refused2} victim_connects={ws_victim.count}")

        # ---------------- T3: httpx POST ----------------
        # T3a: pinned success (Host header keeps the original hostname).
        fake_dns.set(REBIND_HOST, [["127.0.0.2"], ["127.0.0.1"]])
        pin3 = DnsPin()
        client = pinned_httpx_client(
            EgressCtx(EgressGuard([REBIND_HOST], allow_private=True), pin3),
            timeout=5)
        try:
            rh = client.post(f"http://{REBIND_HOST}:{P_HX}/submit",
                             json={"plant": "xss-probe"})
        finally:
            client.close()
        posted = hx_a.posts[0] if hx_a.posts else {}
        check("T3a httpx: pinned POST reaches the authorized server",
              rh.status_code == 200 and b"public-post-ok" in rh.content,
              f"status={rh.status_code}")
        check("T3a httpx: Host header keeps the ORIGINAL hostname "
              "(virtual-host routing intact)",
              posted.get("host") == f"{REBIND_HOST}:{P_HX}",
              f"host={posted.get('host')!r}")
        check("T3a httpx: internal victim got ZERO hits after the flip",
              hx_victim.hits == 0, f"victim_hits={hx_victim.hits}")

        # T3b: hostile case -- control runs the pre-primitive pattern
        # (guard.check_url, then httpx's own resolver at connect time).
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        before_hx = hx_victim.hits
        strict.check_url(f"http://{REBIND_HOST}:{P_HX}/submit")  # check: public
        import httpx as _httpx
        _httpx.post(f"http://{REBIND_HOST}:{P_HX}/submit", json={"x": 1},
                    trust_env=False, timeout=4)  # connect: 127.0.0.1
        t3b_hole = hx_victim.hits == before_hx + 1
        check("T3b control: pre-primitive pattern hits the victim",
              t3b_hole,
              "" if t3b_hole else
              "control did not demonstrate the race -- test is blind!")
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        vh3 = hx_victim.hits
        refused3 = False
        hclient = pinned_httpx_client(EgressCtx(strict, DnsPin()), timeout=4)
        try:
            hclient.post(f"http://{REBIND_HOST}:{P_HX}/submit",
                         json={"x": 1})
        except EgressBlocked:
            pass  # must NOT happen: the pinned answer is public
        except Exception:
            refused3 = True  # dial to the pinned public IP failed: correct
        finally:
            hclient.close()
        check("T3b primitive: rebinding BLOCKED "
              "(dialed pinned public IP, refused; victim untouched)",
              refused3 and hx_victim.hits == vh3,
              f"refused={refused3} victim_hits={hx_victim.hits}")

        # ---------------- T4: httpx over TLS ----------------
        if shutil.which("openssl"):
            tmp = tempfile.mkdtemp(prefix="egress-prim-tls-")
            crt = os.path.join(tmp, "cert.pem")
            keyf = os.path.join(tmp, "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", keyf, "-out", crt, "-days", "1", "-nodes",
                 "-subj", f"/CN={REBIND_HOST}",
                 "-addext", f"subjectAltName=DNS:{REBIND_HOST}"],
                check=True, capture_output=True)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(crt, keyf)
            tls_a = start_http(PublicHandler, "127.0.0.2", P_TLS, srv_ctx)
            extra.append(tls_a)
            trust_ctx = ssl.create_default_context()
            trust_ctx.load_verify_locations(cafile=crt)

            fake_dns.set(REBIND_HOST, [["127.0.0.2"], ["127.0.0.1"]])
            pin4 = DnsPin()
            tclient = pinned_httpx_client(
                EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                           pin4),
                timeout=5, ssl_context=trust_ctx)
            try:
                rt = tclient.post(f"https://{REBIND_HOST}:{P_TLS}/submit",
                                  json={"tls": 1})
            finally:
                tclient.close()
            tposted = tls_a.posts[0] if tls_a.posts else {}
            check("T4 https: pinned TLS POST succeeds with hostname cert",
                  rt.status_code == 200 and b"public-post-ok" in rt.content,
                  f"status={rt.status_code}")
            check("T4 https: Host header keeps the ORIGINAL hostname",
                  tposted.get("host") == f"{REBIND_HOST}:{P_TLS}",
                  f"host={tposted.get('host')!r}")
            check("T4 https: internal victim got ZERO TCP connects",
                  tls_victim.count == 0, f"victim_connects={tls_victim.count}")

            # Negative: without trusting the throwaway cert, verification
            # must fail -- proving cert validation is intact, not skipped.
            fake_dns.set(REBIND_HOST, [["127.0.0.2"]])
            pin4b = DnsPin()
            bad_client = pinned_httpx_client(
                EgressCtx(EgressGuard([REBIND_HOST], allow_private=True),
                           pin4b),
                timeout=5)
            refused = False
            try:
                bad_client.post(f"https://{REBIND_HOST}:{P_TLS}/",
                                json={"tls": 1})
            except ssl.SSLError:
                refused = True
            except Exception as exc:  # noqa: BLE001
                print(f"      (T4-neg unexpected: {type(exc).__name__}: {exc})")
            finally:
                bad_client.close()
            check("T4 https: untrusted cert FAILS verification (not skipped)",
                  refused, "")
        else:
            check("T4 https (SKIPPED: no openssl)", True, "skipped")

        # ---------------- T5: websocket over TLS ----------------
        if shutil.which("openssl"):
            srv_ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx2.load_cert_chain(crt, keyf)
            wss_a = start_ws("127.0.0.2", P_WSS, srv_ctx2)
            extra.append(wss_a)
            fake_dns.set(REBIND_HOST, [["127.0.0.2"], ["127.0.0.1"]])
            pin5 = DnsPin()
            wtarget = resolve_and_authorize_target(
                f"wss://{REBIND_HOST}:{P_WSS}/ws",
                scan_ctx=EgressCtx(
                    EgressGuard([REBIND_HOST], allow_private=True), pin5))
            with pinned_websocket_connect(wtarget, open_timeout=5,
                                          close_timeout=5,
                                          ssl_context=trust_ctx) as ws:
                ws.send("ping5")
                echo5 = ws.recv(timeout=5)
            check("T5 wss: pinned TLS handshake reaches the authorized server",
                  echo5 == "ws-echo:ping5", f"echo={echo5!r}")
            check("T5 wss: internal victim got ZERO TCP connects",
                  wss_victim.count == 0, f"victim_connects={wss_victim.count}")
        else:
            check("T5 wss (SKIPPED: no openssl)", True, "skipped")

        # ---------------- T6: fail closed ----------------
        fake_dns.set(REBIND_HOST, [["127.0.0.1"]])  # hostile from the start
        closed_guard = EgressGuard([REBIND_HOST], allow_private=False)
        vh0, vc0 = http_victim.hits, ws_victim.count
        paths = {
            "urllib3": lambda: GuardedSession(
                closed_guard, Budget(50), timeout=5,
                pin=DnsPin()).get(f"http://{REBIND_HOST}:{P_HTTP}/"),
            "websocket": lambda: pinned_websocket_connect(
                resolve_and_authorize_target(
                    f"ws://{REBIND_HOST}:{P_WS}/ws",
                    scan_ctx=EgressCtx(closed_guard, DnsPin())),
                open_timeout=5, close_timeout=5),
            "httpx": lambda: pinned_httpx_client(
                EgressCtx(closed_guard, DnsPin()),
                timeout=5).post(f"http://{REBIND_HOST}:{P_HX}/submit",
                                json={"x": 1}),
        }
        for name, fn in paths.items():
            try:
                fn()
                check(f"T6 fail-closed: {name} blocked BEFORE any dial", False,
                      "no exception raised")
            except EgressBlocked:
                check(f"T6 fail-closed: {name} blocked BEFORE any dial", True)
            except Exception as exc:  # noqa: BLE001
                check(f"T6 fail-closed: {name} blocked BEFORE any dial", False,
                      f"wrong exception: {type(exc).__name__}: {exc}")
        check("T6 fail-closed: victims untouched",
              http_victim.hits == vh0 and ws_victim.count == vc0,
              f"http_hits={http_victim.hits} ws_connects={ws_victim.count}")
    finally:
        socket.getaddrinfo = _real_getaddrinfo  # type: ignore[assignment]
        os.environ.update(saved_proxy)
        for s in extra:
            try:
                s.shutdown()
            except Exception:
                pass
        ws_a.shutdown()
        http_a.shutdown(); http_victim.shutdown()
        hx_a.shutdown(); hx_victim.shutdown()
        ws_victim.stop(); tls_victim.stop(); wss_victim.stop()

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} assertions passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
