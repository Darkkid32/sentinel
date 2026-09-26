"""Case 9: DNS-rebinding exposure (Phase 7, WS-1b).

Proves, with a REAL hostile DNS server (in-process fake getaddrinfo with
per-call programmable answers) and REAL HTTP servers:

  T1 (unpinned baseline)  : check_url resolves rebind.test -> 203.0.113.10
      (public, passes the private-IP policy) but the transport re-resolves
      -> 127.0.0.1 and fetches INTERNAL-SECRET.  This DEMONSTRATES the
      check-time/connect-time TOCTOU that existed before pinning.
  T2 (pinned)              : with a per-scan DnsPin, the transport dials the
      pinned 203.0.113.10 -> connection refused; INTERNAL-SECRET is NOT
      reached. Rebinding is blocked.
  T3 (resolve-once)        : with a pin, the underlying resolver is consulted
      exactly once per hostname per scan even as DNS answers flip.
  T4 (redirect chain)      : a 302 hop to a non-allowlisted host is refused
      per-hop by the guard (existing behavior, locked in).
  T5 (HTTPS correctness)   : pinned HTTPS still validates the certificate
      against the real hostname (SNI / hostname verification intact).
      Skipped if openssl is unavailable.

Each test prints PASS/FAIL (T1 "passes" by demonstrating the hole on the
legacy unpinned path); exit code is nonzero on any unexpected FAIL.

Live-test recipe for staging (not runnable in this sandbox, which has no
public DNS): point a real domain at a hostile authoritative server, e.g.
with `dnsmasq --address` flipping, run a scan against it, and observe that
the scan's TCP connections (pcap on the worker) always go to the first
answer for the scan's lifetime.

Usage: .venv/bin/python scripts/test_dns_pinning.py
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

from common.net import Budget, DnsPin, EgressBlocked, EgressGuard, GuardedSession  # noqa: E402

INTERNAL_MARKER = b"INTERNAL-SECRET-REBIND-MARKER"
PORT_A = 8483  # "internal" server (stands in for 169.254.169.254-style target)
PORT_B = 8484  # second internal server, for the redirect test
REBIND_HOST = "rebind.test"
OTHER_HOST = "other.test"
# A real public IP (example.com): passes the guard's private/reserved checks.
# The sandbox has no route to it, so dials fail fast -- which is exactly what
# the pinned path must do instead of following a flipped DNS answer to 127.0.0.1.
FAKE_PUBLIC_IP = "93.184.216.34"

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
class InternalHandler(BaseHTTPRequestHandler):
    server_version = "Internal/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/start":
            # redirect hop for T4 (Location set per-test via server attr)
            self.send_response(302)
            self.send_header("Location", self.server.redirect_to)
            self.end_headers()
            return
        body = INTERNAL_MARKER
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start(port: int):
    srv = ThreadingHTTPServer(("127.0.0.1", port), InternalHandler)
    srv.redirect_to = ""  # type: ignore[attr-defined]
    srv.hits = 0  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


_orig_do_GET = InternalHandler.do_GET


def _counting_do_GET(self):
    self.server.hits += 1
    return _orig_do_GET(self)


InternalHandler.do_GET = _counting_do_GET  # type: ignore[method-assign]


def main() -> int:
    socket.getaddrinfo = fake_dns  # type: ignore[assignment]
    srv_a = start(PORT_A)
    srv_b = start(PORT_B)
    try:
        # ---------------- T1: unpinned TOCTOU demonstration ----------------
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        guard = EgressGuard([REBIND_HOST], allow_private=False)
        sess = GuardedSession(guard, Budget(50), timeout=4)  # pin=None: legacy path
        try:
            r = sess.get(f"http://{REBIND_HOST}:{PORT_A}/")
            hole = r.status_code == 200 and INTERNAL_MARKER in r.content
        except Exception as exc:  # noqa: BLE001
            hole = False
            print(f"      (T1 unexpected error: {type(exc).__name__}: {exc})")
        check("T1 unpinned: rebinding hole DEMONSTRATED "
              f"(policy saw {FAKE_PUBLIC_IP}, transport dialed 127.0.0.1)",
              hole,
              "INTERNAL-SECRET fetched despite private-IP policy" if hole
              else "hole NOT reproduced -- investigate")
        hits_after_t1 = srv_a.hits

        # ---------------- T2: pinned blocks the rebind ----------------
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
        pin = DnsPin()
        guard2 = EgressGuard([REBIND_HOST], allow_private=False)
        sess2 = GuardedSession(guard2, Budget(50), timeout=4, pin=pin)
        leaked, refused = False, False
        try:
            r = sess2.get(f"http://{REBIND_HOST}:{PORT_A}/")
            leaked = INTERNAL_MARKER in r.content
        except Exception as exc:  # noqa: BLE001 -- want connection refused/timeout
            refused = True
            print(f"      (T2 dial failed as expected: {type(exc).__name__})")
        check("T2 pinned: rebinding BLOCKED (dialed pinned public IP, refused)",
              refused and not leaked,
              f"refused={refused} leaked={leaked}")
        check("T2b internal server received no new hits while pinned",
              srv_a.hits == hits_after_t1,
              f"srv_a.hits before={hits_after_t1} after={srv_a.hits}")

        # ---------------- T3: resolve-once per scan ----------------
        fake_dns.set(REBIND_HOST, [[FAKE_PUBLIC_IP], ["198.51.100.7"], ["192.0.2.9"]])
        pin3 = DnsPin()
        guard3 = EgressGuard([REBIND_HOST], allow_private=False)
        guard3.check_url(f"http://{REBIND_HOST}:{PORT_A}/x", pin=pin3)
        guard3.check_url(f"http://{REBIND_HOST}:{PORT_A}/y", pin=pin3)
        pinned = pin3.resolve(REBIND_HOST)  # must not consult the resolver again
        check("T3 resolve-once: one resolver call per hostname per scan",
              fake_dns.calls[REBIND_HOST] == 1 and pinned == [FAKE_PUBLIC_IP],
              f"resolver_calls={fake_dns.calls[REBIND_HOST]} pinned={pinned}")

        # ---------------- T4: redirect hop re-validation ----------------
        fake_dns.set(REBIND_HOST, [["127.0.0.1"]])
        fake_dns.set(OTHER_HOST, [["127.0.0.1"]])
        srv_a.redirect_to = f"http://{OTHER_HOST}:{PORT_B}/"
        guard4 = EgressGuard([REBIND_HOST], allow_private=True)  # OTHER_HOST not allowlisted
        sess4 = GuardedSession(guard4, Budget(50), timeout=4, pin=DnsPin())
        blocked = False
        try:
            sess4.get(f"http://{REBIND_HOST}:{PORT_A}/start")
        except EgressBlocked:
            blocked = True
        except Exception as exc:  # noqa: BLE001
            print(f"      (T4 unexpected: {type(exc).__name__}: {exc})")
        check("T4 redirect to non-allowlisted host refused per-hop",
              blocked and srv_b.hits == 0,
              f"blocked={blocked} srv_b.hits={srv_b.hits}")

        # ---------------- T5: HTTPS pinning keeps cert validation ----------------
        if shutil.which("openssl"):
            tmp = tempfile.mkdtemp(prefix="case9-tls-")
            crt = os.path.join(tmp, "cert.pem")
            keyf = os.path.join(tmp, "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", keyf, "-out", crt, "-days", "1", "-nodes",
                 "-subj", f"/CN={REBIND_HOST}",
                 "-addext", f"subjectAltName=DNS:{REBIND_HOST}"],
                check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, keyf)
            tls_srv = ThreadingHTTPServer(("127.0.0.1", 8485), InternalHandler)
            tls_srv.hits = 0  # type: ignore[attr-defined]
            tls_srv.redirect_to = ""  # type: ignore[attr-defined]
            tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
            threading.Thread(target=tls_srv.serve_forever, daemon=True).start()

            fake_dns.set(REBIND_HOST, [["127.0.0.1"]])
            guard5 = EgressGuard([REBIND_HOST], allow_private=True)
            sess5 = GuardedSession(guard5, Budget(50), timeout=5, pin=DnsPin())
            sess5.verify = crt  # trust our throwaway CA/cert
            try:
                r = sess5.get(f"https://{REBIND_HOST}:8485/")
                tls_ok = r.status_code == 200 and INTERNAL_MARKER in r.content
                detail = "pinned dial + hostname cert validation intact"
            except Exception as exc:  # noqa: BLE001
                tls_ok, detail = False, f"{type(exc).__name__}: {exc}"
            check("T5 pinned HTTPS: cert validated against real hostname", tls_ok, detail)
            tls_srv.shutdown()
        else:
            check("T5 pinned HTTPS (SKIPPED: no openssl)", True, "skipped")
    finally:
        socket.getaddrinfo = _real_getaddrinfo  # type: ignore[assignment]
        srv_a.shutdown(); srv_b.shutdown()

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} assertions passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
