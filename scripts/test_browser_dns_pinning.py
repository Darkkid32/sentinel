"""WS-1: Chromium DNS pinning (browser-stack DNS-rebinding closure).

Phase 7 pinned the Python/urllib3 stack (common/net.py DnsPin): resolve
once per scan, evaluate the egress policy on the pinned answer, dial the
pinned answer. But Chromium resolves DNS with its OWN network stack, so a
hostile authoritative DNS server could hand the browser a different answer
than the one the EgressGuard vetted -- DNS rebinding against the browser.

This test proves, with a REAL Chromium (Playwright), REAL HTTP(S) servers
and a REAL hostile DNS view (in-process programmable getaddrinfo -- the
proxy under test resolves via Python's socket stack, which is exactly what
the fake controls; Chromium itself never resolves these .test names, so any
page load at all proves the traffic went through the proxy):

  S1 (legit pinned navigation) : stable.test is pinned to 127.0.0.2 by the
      scan worker's DnsPin; the pin table is shipped inside the /render
      request and the browser worker seeds its per-render pin with it. The
      page loads, the origin sees the Via: sentinel-egress-proxy header
      (proof the request transited the proxy), and the hostile-DNS stub was
      consulted exactly ONCE -- for the worker-side seed resolve, never by
      the browser stack.
  S2a (rebind, seeded pin)     : rebind.test flips public -> 127.0.0.1
      mid-scan. The scan's seeded pin (public IP) is used verbatim: the
      proxy dials the pinned public IP (connection fails -- no route, as in
      the lab) and the loopback "internal" server sees ZERO TCP accepts.
      Zero fresh DNS lookups browser-side.
  S2b (rebind, resolve-once)   : without a seed, the per-render pin resolves
      exactly ONCE (first answer: public) and keeps dialing it after DNS
      flips to 127.0.0.1. Evil server: zero TCP accepts.
  S2c (fail closed)            : after the flip, with the production
      allow_private=False policy, the flipped loopback answer is refused by
      the guard (HTTP 403) -- never dialed.
  S3 (rebind on redirect hop) : entry page 302-redirects to evilredir.test,
      whose DNS flips public -> 127.0.0.1 between hops. The redirect target
      is pinned on first use (public), the proxy dials the pinned IP, the
      evil server sees zero TCP accepts, and no INTERNAL-SECRET leaks into
      captured traffic.
  S4 (JS-discovered URL)       : page JavaScript fetch()es jsevil.test --
      a host that cannot be pre-resolved. It is pinned on first use
      (public), resolve-once holds across repeated fetches even as DNS
      flips to 127.0.0.1, and the evil server sees zero TCP accepts.
  S5a (TLS: verification live): https://tlstest.test behind the proxy with
      a self-signed cert and product settings (ignore_https_errors=False)
      FAILS with a certificate error -- proving the proxy is a blind
      CONNECT tunnel (no MITM): TLS verification stays end-to-end. The
      origin records SNI == the real hostname (not the pinned IP).
  S5b (TLS: pinned dial works): same, with a test-only trust override --
      the page loads 200 over the pinned-IP dial with correct SNI.
  S6a (scope blocking, e2e)   : an out-of-scope subresource is never
      fetched with the proxy in place: the origin sees no request for it
      and it is never even DNS-resolved (route interception fires before
      proxying).
  S6b (scope blocking, direct): the real _install_egress_route handler +
      real EgressProxy + real Chromium: the route handler observes and
      aborts the out-of-scope URL (proving interception still fires with a
      proxy configured) while the in-scope page loads through the proxy.
  S7 (xss-validate plant pin) : the stored-XSS plant POST honors the scan's
      seeded pin (zero fresh DNS) and the display render goes through the
      egress proxy.

"Connection target log shows no 127.0.0.1": the evil servers count TCP
accepts at the socket layer, so any dial to 127.0.0.1:8552/8553 -- even one
that never completes an HTTP request -- would be observed. Zero accepts ==
no loopback connection, asserted at the proxy layer's dial targets.

Ports are fresh loopback ports in the 85xx range. Everything is real: no
mocks of the proxy, the guard, the pin, or the browser.

Usage: .venv/bin/python scripts/test_browser_dns_pinning.py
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

os.environ.setdefault("SENTINEL_CHROMIUM_EXECUTABLE", "/opt/meta-chromium/chrome")

from common.config import get_settings  # noqa: E402
from common.net import DnsPin, EgressGuard  # noqa: E402

# ---------------------------------------------------------------- ports
LEGIT_PORT = 8551   # legit HTTP server on 127.0.0.2
EVIL_A_PORT = 8552  # "internal" server A on 127.0.0.1 (rebind target)
EVIL_B_PORT = 8553  # "internal" server B on 127.0.0.1 (rebind target)
TLS_PORT = 8554     # TLS server on 127.0.0.2

FAKE_PUBLIC_IP = "93.184.216.34"  # example.com: passes the guard's
# private/reserved checks; the sandbox has no route to it, so pinned dials
# fail fast -- exactly what the pinned path must do instead of following a
# flipped DNS answer to 127.0.0.1.
INTERNAL_A = b"INTERNAL-SECRET-A-REBIND"
INTERNAL_B = b"INTERNAL-SECRET-B-REBIND"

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

    def reset_calls(self, host: str) -> None:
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


def set_lab_private(allow: bool) -> None:
    """Toggle the lab's allow_private_ips setting per scenario."""
    os.environ["SENTINEL_ALLOW_PRIVATE_IPS"] = "true" if allow else "false"
    get_settings.cache_clear()


# ---------------------------------------------------------------- servers
class CountingHTTPServer(ThreadingHTTPServer):
    """HTTP server counting TCP accepts at the socket layer.

    Any dial to this server -- even one that never sends HTTP -- increments
    tcp_accepts. This is the proxy-layer "connection target" assertion: a
    rebound dial to 127.0.0.1 would be observed here.
    """

    daemon_threads = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.tcp_accepts = 0
        self.hits = 0
        self.requests: list[dict] = []

    def get_request(self):
        conn, addr = super().get_request()
        self.tcp_accepts += 1
        return conn, addr


class LegitHandler(BaseHTTPRequestHandler):
    server_version = "Legit/1.0"

    def log_message(self, *args):
        pass

    def _record(self):
        self.server.requests.append({
            "host": self.headers.get("Host"),
            "path": self.path,
            "via": self.headers.get("Via"),
            "method": self.command,
        })

    def do_GET(self):
        self._record()
        if self.path == "/redir":
            body = b"redirecting"
            self.send_response(302)
            self.send_header("Location", f"http://evilredir.test:{EVIL_B_PORT}/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/jsfetch":
            body = (b"<html><body>jsfetch<script>(async () => {"
                    b"for (let i = 0; i < 5; i++) {"
                    b"  try { await fetch('http://jsevil.test:" + str(EVIL_B_PORT).encode() + b"/ping'); }"
                    b"  catch (e) {}"
                    b"  await new Promise(r => setTimeout(r, 300));"
                    b"}"
                    b"document.title = 'FETCH-DONE';"
                    b"})();</script></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/scope":
            body = (b'<html><body>scope<img src="http://outofscope.test:'
                    + str(LEGIT_PORT).encode() + b'/evil.png"></body></html>')
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/planted":
            body = b"<html><body>planted page, no marker here</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"LEGIT-ROOT stable content"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        self._record()
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        self.server.requests[-1]["post_body"] = data[:200]
        body = b"planted"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EvilHandler(BaseHTTPRequestHandler):
    server_version = "Evil/1.0"
    marker = b""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.hits += 1
        body = self.marker
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TlsHandler(BaseHTTPRequestHandler):
    server_version = "TlsLegit/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"TLS-OK pinned dial"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    servers: list[CountingHTTPServer] = []
    try:
        return _run(servers)
    finally:
        socket.getaddrinfo = _real_getaddrinfo  # type: ignore[assignment]
        for s in servers:
            try:
                s.shutdown()
            except Exception:
                pass
        try:
            get_settings.cache_clear()
        except Exception:
            pass


def _run(servers: list[CountingHTTPServer]) -> int:
    socket.getaddrinfo = fake_dns  # type: ignore[assignment]

    legit = CountingHTTPServer(("127.0.0.2", LEGIT_PORT), LegitHandler)

    class EvilA(EvilHandler):
        marker = INTERNAL_A

    class EvilB(EvilHandler):
        marker = INTERNAL_B

    evil_a = CountingHTTPServer(("127.0.0.1", EVIL_A_PORT), EvilA)
    evil_b = CountingHTTPServer(("127.0.0.1", EVIL_B_PORT), EvilB)
    servers.extend([legit, evil_a, evil_b])
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()

    # TLS server with SNI recording.
    sni_seen: list[str | None] = []
    tls_srv = None
    tmp = None
    if shutil.which("openssl"):
        tmp = tempfile.mkdtemp(prefix="ws1-tls-")
        crt = os.path.join(tmp, "cert.pem")
        keyf = os.path.join(tmp, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", keyf, "-out", crt, "-days", "1", "-nodes",
             "-subj", "/CN=tlstest.test",
             "-addext", "subjectAltName=DNS:tlstest.test"],
            check=True, capture_output=True)
        tls_srv = CountingHTTPServer(("127.0.0.2", TLS_PORT), TlsHandler)

        def sni_cb(sock, server_name, ctx):
            sni_seen.append(server_name)

        sslctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sslctx.load_cert_chain(crt, keyf)
        sslctx.set_servername_callback(sni_cb)
        tls_srv.socket = sslctx.wrap_socket(tls_srv.socket, server_side=True)
        servers.append(tls_srv)
        threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
    else:
        print("(openssl missing: S5 TLS scenarios will be skipped)")

    from fastapi.testclient import TestClient
    from browser_worker import service as svc
    client = TestClient(svc.app)
    assert client.get("/health").status_code == 200

    def render(url, allowed, dns_pin=None, timeout_ms=20000):
        payload = {"url": url, "allowed_domains": allowed,
                   "timeout_ms": timeout_ms}
        if dns_pin is not None:
            payload["dns_pin"] = dns_pin
        return client.post("/render", json=payload)

    # ============ S1: legitimate pinned-IP navigation ==================
    set_lab_private(True)
    fake_dns.set("stable.test", [["127.0.0.2"]])
    # The scan worker resolves once; the pin table ships with the request.
    worker_pin = DnsPin()
    worker_pin.resolve("stable.test")
    seed = worker_pin.snapshot()
    r = render(f"http://stable.test:{LEGIT_PORT}/", ["stable.test"],
               dns_pin=seed)
    assert r.status_code == 200, r.text[:300]
    data = r.json()
    ok_page = ("error" not in data and data.get("status") == 200
               and any("LEGIT-ROOT" in (req.get("body_snippet") or "")
                       for req in data.get("requests", [])))
    via_seen = any(req.get("via") == "1.1 sentinel-egress-proxy"
                   for req in legit.requests
                   if req.get("host", "").startswith("stable.test"))
    check("S1 legit pinned-IP navigation succeeds through the proxy",
          ok_page and via_seen,
          f"page_ok={ok_page} via_header_seen={via_seen}")
    # The worker-side seed resolve was the ONLY DNS lookup: the browser
    # stack (route check + proxy dial) used the seed, zero fresh DNS.
    check("S1 browser stack performed zero fresh DNS resolutions",
          fake_dns.calls.get("stable.test", 0) == 1,
          f"getaddrinfo calls for stable.test: {fake_dns.calls.get('stable.test', 0)}")
    legit.requests.clear()

    # ============ S2a: rebinding, seeded scan pin =====================
    set_lab_private(False)  # production policy
    fake_dns.set("rebind.test", [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
    worker_pin2 = DnsPin()
    worker_pin2.resolve("rebind.test")  # pins the PUBLIC answer
    seed2 = worker_pin2.snapshot()
    evil_a.tcp_accepts = 0
    r = render(f"http://rebind.test:{EVIL_A_PORT}/", ["rebind.test"],
               dns_pin=seed2, timeout_ms=25000)
    assert r.status_code == 200, r.text[:300]
    data = r.json()
    check("S2a seeded pin: loopback never connected after DNS flip",
          evil_a.tcp_accepts == 0,
          f"evil 127.0.0.1:{EVIL_A_PORT} tcp_accepts={evil_a.tcp_accepts}")
    check("S2a seeded pin: zero fresh browser-side DNS",
          fake_dns.calls.get("rebind.test", 0) == 1,
          f"calls={fake_dns.calls.get('rebind.test', 0)} (worker seed only)")

    # ============ S2b: rebinding, resolve-once without seed ============
    fake_dns.set("rebind.test",
                 [[FAKE_PUBLIC_IP], ["127.0.0.1"], ["127.0.0.1"]])
    evil_a.tcp_accepts = 0
    r = render(f"http://rebind.test:{EVIL_A_PORT}/", ["rebind.test"],
               timeout_ms=25000)
    assert r.status_code == 200, r.text[:300]
    check("S2b resolve-once: flipped loopback answer never dialed",
          evil_a.tcp_accepts == 0,
          f"evil tcp_accepts={evil_a.tcp_accepts}")
    check("S2b resolve-once: resolver consulted exactly once per render",
          fake_dns.calls.get("rebind.test", 0) == 1,
          f"calls={fake_dns.calls.get('rebind.test', 0)}")

    # ============ S2c: fail closed after the flip ======================
    # DNS now answers 127.0.0.1 (queue popped); production policy refuses.
    evil_a.tcp_accepts = 0
    r = render(f"http://rebind.test:{EVIL_A_PORT}/", ["rebind.test"],
               timeout_ms=25000)
    check("S2c flipped loopback answer refused (403), never dialed",
          r.status_code == 403 and evil_a.tcp_accepts == 0,
          f"status={r.status_code} tcp_accepts={evil_a.tcp_accepts}")

    # ============ S3: rebinding during a redirect hop =================
    set_lab_private(True)
    fake_dns.set("hop.test", [["127.0.0.2"]])
    fake_dns.set("evilredir.test", [[FAKE_PUBLIC_IP], ["127.0.0.1"]])
    evil_b.tcp_accepts = 0
    evil_b.hits = 0
    r = render(f"http://hop.test:{LEGIT_PORT}/redir",
               ["hop.test", "evilredir.test"], timeout_ms=25000)
    assert r.status_code == 200, r.text[:300]
    data = r.json()
    leaked = any(INTERNAL_B.decode() in (req.get("body_snippet") or "")
                 for req in data.get("requests", []))
    redir_pinned = (evil_b.tcp_accepts == 0 and evil_b.hits == 0
                    and fake_dns.calls.get("evilredir.test", 0) == 1
                    and not leaked)
    # The redirect hop went through the proxy to the PINNED public IP: the
    # dial failed safely, the proxy answered 502, and Chromium surfaced the
    # HTTP error status for the navigation (goto raises
    # ERR_HTTP_RESPONSE_CODE_FAILURE on error-status navigations). The evil
    # server never saw a byte.
    err3 = data.get("error") or ""
    surfaced = "ERR_HTTP_RESPONSE_CODE_FAILURE" in err3
    check("S3 redirect-hop rebinding pinned; evil untouched; HTTP error surfaced",
          redir_pinned and surfaced,
          f"evil_accepts={evil_b.tcp_accepts} dns_calls={fake_dns.calls.get('evilredir.test', 0)} "
          f"err={err3[:70]!r} secret_leaked={leaked}")

    # ============ S4: JS-discovered URL ================================
    fake_dns.set("jstest.test", [["127.0.0.2"]])
    fake_dns.set("jsevil.test",
                 [[FAKE_PUBLIC_IP], ["127.0.0.1"], ["127.0.0.1"]])
    evil_b.tcp_accepts = 0
    r = render(f"http://jstest.test:{LEGIT_PORT}/jsfetch",
               ["jstest.test", "jsevil.test"], timeout_ms=25000)
    assert r.status_code == 200, r.text[:300]
    check("S4 JS-discovered host pinned on first use; flip neutered",
          evil_b.tcp_accepts == 0
          and fake_dns.calls.get("jsevil.test", 0) == 1,
          f"evil_accepts={evil_b.tcp_accepts} "
          f"dns_calls={fake_dns.calls.get('jsevil.test', 0)}")

    # ============ S5a: TLS verification stays live through proxy ======
    if tls_srv is not None:
        fake_dns.set("tlstest.test", [["127.0.0.2"]])
        sni_seen.clear()
        r = render(f"https://tlstest.test:{TLS_PORT}/sni", ["tlstest.test"],
                   timeout_ms=25000)
        assert r.status_code == 200, r.text[:300]
        data = r.json()
        err = data.get("error", "")
        check("S5a untrusted origin cert still rejected through proxy "
              "(TLS end-to-end, no MITM)",
              "error" in data and "CERT" in err.upper(),
              f"error={err[:120]}")
        check("S5a SNI carries the real hostname, not the pinned IP",
              bool(sni_seen) and all(s == "tlstest.test" for s in sni_seen),
              f"sni_seen={sni_seen}")
    else:
        check("S5a TLS negative (SKIPPED: no openssl)", True, "skipped")
        check("S5a SNI hostname (SKIPPED: no openssl)", True, "skipped")

    # ============ S5b: TLS positive over pinned dial ==================
    if tls_srv is not None:
        from playwright.sync_api import sync_playwright
        from browser_worker.egress_proxy import EgressProxy
        fake_dns.set("tlstest.test", [["127.0.0.2"]])
        sni_seen.clear()
        guard = EgressGuard(["tlstest.test"], allow_private=True)
        body_ok = False
        dial_ok = False
        with EgressProxy(guard, DnsPin(), connect_timeout=10) as px:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    proxy={"server": px.url},
                    args=["--no-sandbox", "--disable-dev-shm-usage",
                          "--disable-quic"],
                    executable_path=os.environ["SENTINEL_CHROMIUM_EXECUTABLE"])
                # Test-only trust override (product code keeps
                # ignore_https_errors=False, as proven by S5a): the point
                # here is the pinned-IP dial carries a working TLS session
                # with correct SNI/hostname semantics.
                ctx = browser.new_context(ignore_https_errors=True)
                page = ctx.new_page()
                resp = page.goto(f"https://tlstest.test:{TLS_PORT}/sni",
                                 timeout=15000)
                body_ok = resp.status == 200 and "TLS-OK" in page.content()
                browser.close()
            dial_ok = any(e.get("ip") == "127.0.0.2"
                          and e.get("action") == "dial"
                          for e in px.dial_log)
        check("S5b HTTPS page loads over the pinned-IP dial",
              body_ok and dial_ok,
              f"body_ok={body_ok} pinned_dial_logged={dial_ok}")
        check("S5b SNI == real hostname on the pinned connection",
              bool(sni_seen) and all(s == "tlstest.test" for s in sni_seen),
              f"sni_seen={sni_seen}")
    else:
        check("S5b TLS positive (SKIPPED: no openssl)", True, "skipped")
        check("S5b SNI pinned (SKIPPED: no openssl)", True, "skipped")

    # ============ S6a: scope blocking end-to-end ======================
    set_lab_private(True)
    fake_dns.set("scopetest.test", [["127.0.0.2"]])
    fake_dns.set("outofscope.test", [["127.0.0.2"]])
    legit.requests.clear()
    r = render(f"http://scopetest.test:{LEGIT_PORT}/scope", ["scopetest.test"],
               timeout_ms=20000)
    assert r.status_code == 200, r.text[:300]
    data = r.json()
    out_reached = [q for q in legit.requests
                   if (q.get("host") or "").startswith("outofscope.test")]
    check("S6a out-of-scope subresource never fetched (proxy in place)",
          data.get("status") == 200 and not out_reached
          and fake_dns.calls.get("outofscope.test", 0) == 0,
          f"page_status={data.get('status')} "
          f"outofscope_requests={len(out_reached)} "
          f"dns_calls={fake_dns.calls.get('outofscope.test', 0)}")

    # ============ S6b: route interception fires before proxying =======
    from playwright.sync_api import sync_playwright
    from browser_worker.egress_proxy import EgressProxy
    from browser_worker.service import _install_egress_route
    fake_dns.set("scopetest.test", [["127.0.0.2"]])
    fake_dns.set("outofscope.test", [["127.0.0.2"]])
    legit.requests.clear()

    class RecordingGuard:
        def __init__(self, inner):
            self.inner = inner
            self.checked: list[str] = []

        def check_url(self, url, pin=None):
            self.checked.append(url)
            return self.inner.check_url(url, pin=pin)

    rec = RecordingGuard(EgressGuard(["scopetest.test"], allow_private=True))
    pin6 = DnsPin()
    route_saw_outofscope = []
    with EgressProxy(rec.inner, pin6, connect_timeout=10) as px:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                proxy={"server": px.url},
                args=["--no-sandbox", "--disable-dev-shm-usage",
                      "--disable-quic"],
                executable_path=os.environ["SENTINEL_CHROMIUM_EXECUTABLE"])
            ctx = browser.new_context(ignore_https_errors=False)
            _install_egress_route(ctx, rec, pin6)  # the real product handler
            page = ctx.new_page()
            page.goto(f"http://scopetest.test:{LEGIT_PORT}/scope",
                      wait_until="networkidle", timeout=20000)
            page.wait_for_timeout(1000)  # let the aborted subresource settle
            browser.close()
    route_saw_outofscope = [u for u in rec.checked if "outofscope.test" in u]
    out_reached = [q for q in legit.requests
                   if (q.get("host") or "").startswith("outofscope.test")]
    check("S6b request interception still fires with proxy configured",
          bool(route_saw_outofscope) and not out_reached,
          f"route_evaluated_outofscope={bool(route_saw_outofscope)} "
          f"server_requests={len(out_reached)}")

    # ============ S7: xss-validate plant honors the scan pin ==========
    set_lab_private(True)
    fake_dns.set("pstest.test", [[FAKE_PUBLIC_IP]])  # hostile: public first
    # The scan's pinned answer for pstest.test is loopback (lab): seed it.
    seed7 = {"pstest.test": ["127.0.0.2"]}
    legit.requests.clear()
    r = client.post("/xss-validate", json={
        "url": f"http://pstest.test:{LEGIT_PORT}/planted",
        "allowed_domains": ["pstest.test"],
        "marker": "SENTINEL_XSS_NOMATCH_12345",
        "timeout_ms": 20000,
        "post_setup": {"url": f"http://pstest.test:{LEGIT_PORT}/plant",
                       "data": {"a": "b"}},
        "dns_pin": seed7,
    })
    assert r.status_code == 200, r.text[:300]
    data = r.json()
    plant_posts = [q for q in legit.requests
                   if q.get("path") == "/plant" and q.get("method") == "POST"]
    check("S7 plant POST used the scan's pinned IP (zero fresh DNS)",
          data.get("executed") is False and len(plant_posts) == 1
          and fake_dns.calls.get("pstest.test", 0) == 0,
          f"executed={data.get('executed')} plant_posts={len(plant_posts)} "
          f"dns_calls={fake_dns.calls.get('pstest.test', 0)}")

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} assertions passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
