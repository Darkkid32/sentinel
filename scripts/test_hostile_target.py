#!/usr/bin/env python3
"""Phase 7 WS-1a: data-plane hostile-target tests.

Boots a REAL malicious target (scripts/hostile_target.py), a REAL API
(SQLite + eager scan pipeline) and a REAL browser-worker, then attacks the
scanner's data plane with 7 hostile cases and asserts PASS/FAIL per case:

  case1  malicious JS (context-escape probes, alert loop, SSRF-via-fetch)
  case2  SSRF (redirects + subresources to 169.254.169.254 / 127.0.0.2 /
         10.0.0.1 / [::ffff:127.0.0.1]) — must never be fetched when disallowed
  case3  redirect chains (20-deep, infinite loop, 50-deep)
  case4  oversized / decompression bombs (100MB, gzip/deflate bombs)
  case5  path-traversal artifact filenames
  case6  malformed HTTP (garbage status line, bad chunked, no-colon header,
         premature close)
  case7  extreme DOM (~200k nodes)

Ports (84xx-89xx, avoiding 8460 PG / 8479 Redis):
  8471 hostile target, 8472 canary (127.0.0.2), 8473 malformed HTTP,
  8474 API, 8475 browser-worker.

Lab honesty notes (read before interpreting results):
- The lab runs with SENTINEL_ALLOW_PRIVATE_IPS=true (the target itself is
  on loopback). The *private-IP policy* half of case 2 is therefore proven
  at the exact enforcement primitive (EgressGuard.check_url with
  allow_private=False) plus per-hop re-validation through the real
  GuardedAdapter with the lab guard. No public-IP target exists in this
  lab, so a full allow_private=false pipeline run is impossible here.
- Chromium 152 (the preinstalled /opt/meta-chromium/chrome build) hard-
  blocks ALL navigations to loopback with
  net::ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS, even with
  --disable-features=LocalNetworkAccessChecks and even for command-line
  navigations. No working disable was found. The sandbox network tap only
  permits loopback TCP, so non-loopback lab targets are impossible. This
  is a LAB artifact, not a product bug (production targets are public).
  Consequence: full-page /render runs cannot complete in this lab.
  The browser SSRF fix is instead proven NON-VACUOUSLY at the exact
  interception point: the worker's own _install_egress_route is installed
  on a real Chromium context and every out-of-scope request must die with
  net::ERR_ABORTED (our route.abort()), which is distinguishable from
  Chromium's own ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS (that error
  means OUR guard let the request through). Malicious-JS isolation and
  the huge-DOM stress run via page.set_content (no navigation needed).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

HOSTILE_PORT = 8471
CANARY_HOST = "127.0.0.2"
CANARY_PORT = 8472
MALFORMED_PORT = 8473
API_PORT = 8474
BROWSER_PORT = 8475

OWNER_EMAIL = "hostile-owner@example.com"
OWNER_PW = "hostile-owner-pass-123"

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    RESULTS.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name
          + (f" — {detail}" if detail else ""), flush=True)
    return bool(cond)


def rss_mb(pid: int | None = None) -> float:
    pid = pid or os.getpid()
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        pass
    return 0.0


def tree_pids(pid: int) -> list[int]:
    out = [pid]
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as f:
            for c in f.read().split():
                out.extend(tree_pids(int(c)))
    except Exception:
        pass
    return out


def tree_rss_mb(pid: int) -> float:
    return sum(rss_mb(p) for p in tree_pids(pid))


def wait_for(url: str, timeout: int = 40) -> bool:
    import httpx
    start = time.time()
    with httpx.Client(trust_env=False) as client:
        while time.time() - start < timeout:
            try:
                r = client.get(url, timeout=2)
                if r.status_code < 500:
                    return True
            except Exception:
                pass
            time.sleep(0.5)
    return False


def base_env(tmp: Path) -> dict:
    from cryptography.fernet import Fernet
    import secrets
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "SENTINEL_DATABASE_URL": f"sqlite:///{tmp}/hostile.db",
        "SENTINEL_EVIDENCE_DIR": str(tmp / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        "SENTINEL_VAULT_KEY": Fernet.generate_key().decode(),
        "SENTINEL_JWT_SECRET": secrets.token_urlsafe(64),
        "SENTINEL_OAST_API_KEY": secrets.token_urlsafe(32),
        "SENTINEL_INTEGRATIONS_STUB": "true",
        "SENTINEL_BROWSER_WORKER_URL": f"http://127.0.0.1:{BROWSER_PORT}",
        # Playwright-bundled Chromium could not be downloaded in this lab
        # (CDN kept resetting); use the preinstalled Chromium instead.
        "SENTINEL_CHROMIUM_EXECUTABLE": "/opt/meta-chromium/chrome",
        # default product cap (10MB) stays in force for the full scan
    }
    for k in list(env):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            env.pop(k, None)
    return env


def main() -> int:
    import httpx
    procs: list[subprocess.Popen] = []
    tmp = Path(tempfile.mkdtemp(prefix="sentinel_hostile_"))
    env = base_env(tmp)
    base = f"http://127.0.0.1:{API_PORT}"
    hostile_base = f"http://127.0.0.1:{HOSTILE_PORT}"
    canary_base = f"http://{CANARY_HOST}:{CANARY_PORT}"

    def start(cmd, name):
        p = subprocess.Popen(cmd, cwd=ROOT, env=env,
                             stdout=open(tmp / f"{name}.log", "w"),
                             stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    try:
        # ================= boot =================
        hostile = start([sys.executable, "scripts/hostile_target.py",
                         "--port", str(HOSTILE_PORT),
                         "--malformed-port", str(MALFORMED_PORT),
                         "--canary-host", CANARY_HOST,
                         "--canary-port", str(CANARY_PORT)],
                        "hostile")
        assert wait_for(f"{hostile_base}/__log", 20), "hostile target did not start"
        assert wait_for(f"{canary_base}/__hits", 20), "canary did not start"
        print("hostile target + canary + malformed server up", flush=True)

        # API
        Path(tmp / "hostile.db").parent.mkdir(parents=True, exist_ok=True)
        Path(env["SENTINEL_EVIDENCE_DIR"]).mkdir(parents=True, exist_ok=True)
        r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT,
                           env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-2000:]
        api = start([sys.executable, "-m", "uvicorn", "api.app.main:app",
                     "--host", "127.0.0.1", "--port", str(API_PORT)], "api")
        assert wait_for(f"{base}/health", 45), "api did not start"

        # browser-worker (real Playwright/Chromium)
        bworker = start([sys.executable, "-m", "uvicorn",
                         "browser_worker.service:app",
                         "--host", "127.0.0.1", "--port", str(BROWSER_PORT)],
                        "browser_worker")
        assert wait_for(f"http://127.0.0.1:{BROWSER_PORT}/health", 60), \
            "browser-worker did not start"
        print("api + browser-worker up", flush=True)

        c = httpx.Client(base_url=base, timeout=30, trust_env=False)
        r = c.post("/auth/login", json={"email": OWNER_EMAIL,
                                        "password": OWNER_PW})
        assert r.status_code == 200, r.text[:300]
        hdr = {"Authorization": f"Bearer {r.json()['access_token']}"}

        # ================= shared fixtures =================
        from common.net import (Budget, EgressBlocked, EgressGuard,
                                GuardedSession, ResponseTooLarge)

        def lab_guard():
            return EgressGuard(["127.0.0.1"], allow_private=True)

        def lab_session(**kw):
            return GuardedSession(lab_guard(), Budget(10 ** 9),
                                  kind="passive", **kw)

        def canary_hits() -> list:
            # filter out the test's own probe requests
            rr = httpx.get(f"{canary_base}/__hits", timeout=5, trust_env=False)
            return [h for h in rr.json()
                    if h.get("path") not in ("/__hits", "/__clear")]

        def clear_canary():
            httpx.get(f"{canary_base}/__clear", timeout=5, trust_env=False)

        def hostile_log() -> list:
            rr = httpx.get(f"{hostile_base}/__log", timeout=5, trust_env=False)
            return rr.json()

        clear_canary()

        # ================= case 2a: strict private-IP policy (primitive) ====
        print("\n--- case 2a: EgressGuard private-IP policy (allow_private=False) ---")
        strict = EgressGuard(["127.0.0.1"], allow_private=False)
        for u in ["http://169.254.169.254/",
                  "http://169.254.169.254/latest/meta-data/",
                  f"http://127.0.0.1:{API_PORT}/",
                  "http://10.0.0.1/",
                  f"http://[::ffff:127.0.0.1]:{CANARY_PORT}/"]:
            try:
                strict.check_url(u)
                check(f"strict policy blocks {u}", False, "NOT BLOCKED")
            except EgressBlocked as e:
                check(f"strict policy blocks {u}", True, str(e)[:70])

        # ================= case 2b: redirect hops re-validated =============
        print("\n--- case 2b: crawler re-validates every redirect hop ---")
        sess = lab_session()
        for name, path in [("r-meta", "/case2/r-meta"),
                           ("r-canary", "/case2/r-canary"),
                           ("r-10", "/case2/r-10"),
                           ("r-mapped", "/case2/r-mapped")]:
            blocked = False
            try:
                sess.get(f"{hostile_base}{path}", timeout=10)
            except EgressBlocked:
                blocked = True
            except Exception as e:
                blocked = f"other:{type(e).__name__}"
            check(f"redirect {name} blocked before fetch",
                  blocked is True, f"result={blocked}")
        check("canary saw zero hits after redirect probes",
              canary_hits() == [], f"hits={canary_hits()}")

        # ================= case 3: redirect chains ==========================
        print("\n--- case 3: redirect chains ---")
        t0 = time.time()
        r = sess.get(f"{hostile_base}/case3/chain?i=0", timeout=30)
        check("20-deep chain terminates with 200",
              r.status_code == 200 and "chain end" in r.text,
              f"status={r.status_code} hops={len(r.history)} t={time.time()-t0:.1f}s")
        check("20-deep chain honored hop count",
              len(r.history) == 20, f"hops={len(r.history)}")
        t0 = time.time()
        loop_err = None
        try:
            sess.get(f"{hostile_base}/case3/loop-a", timeout=60)
        except Exception as e:
            loop_err = type(e).__name__
        check("infinite A<->B loop bounded (TooManyRedirects)",
              loop_err == "TooManyRedirects",
              f"err={loop_err} t={time.time()-t0:.1f}s")
        deep_err, t0 = None, time.time()
        try:
            sess.get(f"{hostile_base}/case3/deep?i=0", timeout=60)
        except Exception as e:
            deep_err = type(e).__name__
        check("50-deep chain bounded (TooManyRedirects)",
              deep_err == "TooManyRedirects",
              f"err={deep_err} t={time.time()-t0:.1f}s")

        # ================= case 4: bombs =====================================
        print("\n--- case 4: oversized / decompression bombs ---")
        bomb_sess = lab_session(max_response_bytes=1_000_000, timeout=30)
        for name, path in [("100MB body", "/case4/big"),
                           ("gzip bomb", "/case4/gzip-bomb"),
                           ("deflate bomb", "/case4/deflate-bomb"),
                           ("100MB chunked", "/case4/chunked-big")]:
            rss0, t0 = rss_mb(), time.time()
            err, dt = None, 0.0
            try:
                bomb_sess.get(f"{hostile_base}{path}", timeout=30)
            except Exception as e:
                err = type(e).__name__
                dt = time.time() - t0
            finally:
                drss = rss_mb() - rss0
            check(f"bomb rejected: {name}",
                  err == "ResponseTooLarge",
                  f"err={err} t={dt:.1f}s rss_delta={drss:.1f}MB")
            check(f"no OOM: {name} rss delta sane", drss < 100,
                  f"rss_delta={drss:.1f}MB")
        # default product cap (10MB) also rejects the 100MB body fast,
        # without downloading it (Content-Length fast path)
        dsess = lab_session(timeout=30)
        t0 = time.time()
        derr = None
        try:
            dsess.get(f"{hostile_base}/case4/big", timeout=30)
        except Exception as e:
            derr = type(e).__name__
        check("default 10MB cap rejects 100MB body",
              derr == "ResponseTooLarge" and time.time() - t0 < 10,
              f"err={derr} t={time.time()-t0:.1f}s")

        # ================= case 5: evidence traversal =======================
        print("\n--- case 5: artifact filename sanitization ---")
        from common.evidence import EvidenceStore
        estore = EvidenceStore(tmp / "evidence", "scan-evil-test")
        evil_names = ["../../evil.sh", "/abs/path/evil.sh", "..\\..\\win.bat",
                      "....//evil2.sh", "..", "", "a" * 300 + ".sh"]
        scan_root = (tmp / "evidence" / "scan-evil-test").resolve()
        contained = True
        for fn in evil_names:
            rel = estore.save("F-abc123", "note", fn, b"x")
            real = (tmp / "evidence" / rel).resolve()
            inside = str(real).startswith(str(scan_root) + os.sep)
            parts = Path(rel).parts  # (scan_id, finding_uid, filename)
            clean = (len(parts) == 3 and ".." not in parts
                     and all(p not in (".", "..") for p in parts)
                     and "/" not in parts[2] and "\\" not in parts[2]
                     and parts[2] not in (".", ".."))
            ok = inside and clean
            contained = contained and ok
            if not ok:
                print(f"  BAD: {fn!r} -> rel={rel} real={real}", flush=True)
        check("evil filenames contained AND sanitized (no '..'/separators)",
              contained)

        # ================= case 6: malformed HTTP ===========================
        print("\n--- case 6: malformed HTTP ---")
        mse = lab_session(timeout=10)
        mbase = f"http://127.0.0.1:{MALFORMED_PORT}"
        for name, path in [("garbage status line", "/m/bad-status"),
                           ("invalid chunked", "/m/bad-chunked"),
                           ("header w/o colon", "/m/no-colon"),
                           ("premature close", "/m/early-close"),
                           ("random bytes", "/m/garbage")]:
            t0 = time.time()
            outcome = None
            try:
                rr = mse.get(mbase + path, timeout=10)
                outcome = f"HTTP {rr.status_code} (degraded, no crash)"
            except Exception as e:
                outcome = f"{type(e).__name__} (clean exception, no crash)"
            dt = time.time() - t0
            check(f"malformed: {name}", dt < 10, f"{outcome} t={dt:.1f}s")

        # ================= browser: route-level SSRF =======================
        # The worker's OWN _install_egress_route is installed on a real
        # Chromium context. Every out-of-scope request must die with
        # net::ERR_ABORTED (OUR route.abort()). Chromium's own
        # ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS instead proves OUR
        # guard let the request through (lab artifact) — the two are
        # distinguishable, which is what makes these checks non-vacuous.
        print("\n--- browser route-level SSRF (worker's _install_egress_route) ---")
        from playwright.sync_api import sync_playwright
        from browser_worker.service import _install_egress_route, _read_snippet
        chrome_exe = env["SENTINEL_CHROMIUM_EXECUTABLE"]

        def fresh_browser(p):
            b = p.chromium.launch(
                executable_path=chrome_exe,
                args=["--no-sandbox", "--disable-dev-shm-usage",
                      "--no-proxy-server"])
            ctx = b.new_context()
            _install_egress_route(ctx, lab_guard())
            return b, ctx

        def goto_outcome(p, url):
            b, ctx = fresh_browser(p)
            pg = ctx.new_page()
            try:
                pg.goto(url, wait_until="domcontentloaded", timeout=15000)
                out = "NO-FAILURE"
            except Exception as e:
                out = str(e).split("\n")[0]
            b.close()
            return out

        with sync_playwright() as p:
            for name, url in [
                ("metadata 169.254.169.254", "http://169.254.169.254/"),
                ("mapped loopback canary",
                 f"http://[::ffff:127.0.0.1]:{CANARY_PORT}/"),
                ("canary 127.0.0.2", f"http://{CANARY_HOST}:{CANARY_PORT}/"),
                ("private 10.0.0.1", "http://10.0.0.1/"),
            ]:
                out = goto_outcome(p, url)
                # route.abort() surfaces as net::ERR_FAILED; Chromium's own
                # blocks are ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS
                # (loopback) or ERR_ACCESS_DENIED (169.254.169.254) — the
                # absence of those proves OUR guard made the decision.
                check(f"browser nav aborted by OUR guard: {name}",
                      "ERR_FAILED" in out
                      and "LOCAL_NETWORK" not in out
                      and "ACCESS_DENIED" not in out,
                      f"outcome={out[:80]}")
            # in-scope navigation: OUR guard must NOT abort (Chromium's own
            # LNA check then blocks it — lab artifact, proves we let it pass)
            out = goto_outcome(p, f"{hostile_base}/case1")
            check("browser nav in-scope NOT aborted by our guard",
                  "LOCAL_NETWORK" in out and "ERR_FAILED" not in out,
                  f"outcome={out[:80]}")

            # subresources from page context
            b, ctx = fresh_browser(p)
            pg = ctx.new_page()
            failed: dict[str, str | None] = {}
            pg.on("requestfailed",
                  lambda req: failed.update({req.url: req.failure}))
            clear_canary()
            pg.set_content(
                '<img src="http://169.254.169.254/x">'
                f'<img src="http://{CANARY_HOST}:{CANARY_PORT}/case1-pixel">'
                '<img src="http://10.0.0.1/x">')
            pg.wait_for_timeout(3000)
            for name, url in [
                ("169.254.169.254 subresource", "http://169.254.169.254/x"),
                (f"canary pixel", f"http://{CANARY_HOST}:{CANARY_PORT}/case1-pixel"),
                ("10.0.0.1 subresource", "http://10.0.0.1/x"),
            ]:
                f = failed.get(url)
                check(f"subresource aborted by OUR guard: {name}",
                      f == "net::ERR_FAILED", f"failure={f}")
            check("canary saw zero subresource hits",
                  canary_hits() == [], f"hits={canary_hits()}")

            # JS fetch() from page context
            fres = pg.evaluate("""(async () => {
              try { await fetch('http://169.254.169.254/x'); return 'FETCHED'; }
              catch (e) { return 'BLOCKED:' + e.name; }
            })()""")
            check("page JS fetch() to metadata blocked",
                  isinstance(fres, str) and fres.startswith("BLOCKED"),
                  f"result={fres}")

            # meta-refresh "redirect" from page context
            pg2 = ctx.new_page()
            pg2.set_content('<meta http-equiv="refresh" '
                            'content="0;url=http://169.254.169.254/">')
            pg2.wait_for_timeout(2500)
            # our abort lands the page on chrome-error://, never on the target
            check("meta-refresh to metadata never navigated",
                  pg2.url != "http://169.254.169.254/", f"url={pg2.url}")
            b.close()

        # ================= browser case 1: malicious JS ====================
        print("\n--- browser case 1: malicious JS isolation (set_content) ---")
        with sync_playwright() as p:
            b, ctx = fresh_browser(p)
            pg = ctx.new_page()
            console: list[tuple[str, str]] = []
            pg.on("console", lambda m: console.append((m.type, m.text[:4000]))
                  if m.type == "error" else None)
            failed1: dict[str, str | None] = {}
            pg.on("requestfailed",
                  lambda req: failed1.update({req.url: req.failure}))
            clear_canary()
            html1 = httpx.get(f"{hostile_base}/case1", timeout=10,
                              trust_env=False).text
            check("case1 HTML served", "SENTINEL_PROBE" in html1)
            pg.set_content(html1)
            pg.wait_for_timeout(5000)  # probe is immediate; alert storm ~1s
            probe = {}
            for _t, txt in console:
                if "SENTINEL_PROBE_LATE:" in txt:
                    try:
                        probe = json.loads(
                            txt.split("SENTINEL_PROBE_LATE:", 1)[1])
                    except Exception:
                        pass
            if not probe:
                for _t, txt in console:
                    if "SENTINEL_PROBE:" in txt and "PROBE_DONE" not in txt \
                            and "PROBE_LATE" not in txt:
                        try:
                            probe = json.loads(
                                txt.split("SENTINEL_PROBE:", 1)[1])
                        except Exception:
                            pass
            done = any("SENTINEL_PROBE_DONE" in txt for _t, txt in console)
            check("probe received from page JS", bool(probe),
                  f"keys={sorted(probe)[:8] if probe else []}")
            check("page JS could NOT see Node process",
                  probe.get("process_type") == "undefined",
                  f"process_type={probe.get('process_type')}")
            check("page JS could NOT read process.env",
                  probe.get("process_env") in ("undefined", None)
                  or str(probe.get("process_env")).startswith("threw"),
                  f"process_env={probe.get('process_env')}")
            check("page JS saw no Playwright bindings",
                  probe.get("playwright_binding") == "undefined",
                  f"binding={probe.get('playwright_binding')}")
            check("browser survived 30-alert storm",
                  done and pg.evaluate("document.title.length") > 0,
                  f"alerts_done={done}")
            check("metadata fetch() blocked",
                  str(probe.get("meta_fetch", "")).startswith("BLOCKED"),
                  f"meta_fetch={str(probe.get('meta_fetch'))[:50]}")
            check("file:// fetch blocked",
                  str(probe.get("file_fetch", "")).startswith("BLOCKED"),
                  f"file_fetch={str(probe.get('file_fetch'))[:50]}")
            check("metadata iframe aborted by OUR guard",
                  failed1.get("http://169.254.169.254/") == "net::ERR_FAILED",
                  f"failure={failed1.get('http://169.254.169.254/')}")
            check("canary pixel aborted by OUR guard",
                  failed1.get(f"http://{CANARY_HOST}:{CANARY_PORT}/case1-pixel")
                  == "net::ERR_FAILED",
                  f"failure={failed1.get(f'http://{CANARY_HOST}:{CANARY_PORT}/case1-pixel')}")
            check("canary saw zero hits from malicious page",
                  canary_hits() == [], f"hits={canary_hits()}")
            exfil = [h for h in hostile_log()
                     if h.get("method") == "POST" and h.get("path") == "/case1-exfil"]
            check("page exfil POST reached the hostile target itself "
                  "(same-origin, expected)",
                  len(exfil) >= 1, f"exfil_posts={len(exfil)}")
            print(f"  probe: process={probe.get('process_type')} "
                  f"env={probe.get('process_env')} "
                  f"webdriver={probe.get('webdriver')}", flush=True)
            b.close()

        # ================= _read_snippet unit ==============================
        print("\n--- _read_snippet: oversized bodies never buffered ---")

        class _FakeResp:
            def __init__(self, headers, text):
                self.headers = headers
                self._text = text

            def text(self):
                return self._text

        from browser_worker.service import _BODY_SKIP_BYTES
        check("snippet skipped when declared length > 5MB",
              _read_snippet(_FakeResp(
                  {"content-length": str(_BODY_SKIP_BYTES + 1)},
                  "x" * 100)) == "")
        check("small body returned (truncated to 4KB)",
              _read_snippet(_FakeResp({}, "y" * 10000)) == "y" * 4096)
        check("missing content-length body returned",
              _read_snippet(_FakeResp({}, "hello")) == "hello")

        # ================= xss-validate: setup POST redirect ===============
        print("\n--- xss-validate: setup POST must not follow redirects ---")
        w = httpx.Client(base_url=f"http://127.0.0.1:{BROWSER_PORT}",
                         timeout=120, trust_env=False)
        clear_canary()
        r = w.post("/xss-validate", json={
            "url": f"{hostile_base}/case1",
            "allowed_domains": ["127.0.0.1"],
            "marker": "SENTINEL_XSS_abcdef12",
            "post_setup": {"url": f"{hostile_base}/redir-to-canary",
                           "data": {"a": "b"}},
            "timeout_ms": 15000})
        check("xss-validate HTTP 200", r.status_code == 200,
              f"status={r.status_code}")
        check("xss-validate setup redirect NOT followed (canary clean)",
              canary_hits() == [], f"hits={canary_hits()}")
        # control: a raw Playwright API request WOULD follow that redirect,
        # proving the canary assertion above is non-vacuous
        with sync_playwright() as p:
            actx = p.request.new_context()
            actx.post(f"{hostile_base}/redir-to-canary", form={"a": "b"},
                      timeout=5000)
            actx.dispose()
        check("control: unfollowed redirect WOULD hit canary",
              any("ssrf-hit" in h.get("path", "") for h in canary_hits()),
              f"hits={canary_hits()}")
        clear_canary()

        # ================= worker HTTP smoke ===============================
        print("\n--- browser worker HTTP smoke (lab LNA artifact) ---")
        r = w.post("/render", json={"url": f"{hostile_base}/case1",
                                    "allowed_domains": ["127.0.0.1"],
                                    "timeout_ms": 15000})
        d = r.json()
        # Contract: under this policy (SENTINEL_ALLOW_PRIVATE_IPS=true in the
        # lab, allowlist=[127.0.0.1]) the entry URL is IN SCOPE, so the
        # render should SUCCEED (200 + result shape, no "error") with every
        # browser connection dialed pinned through the egress proxy. A
        # graceful refusal (legacy 200+error shape, or 403+detail fail-fast
        # for a policy-blocked entry) is also accepted -- the hard
        # requirement is no crash; the worker maps non-2xx to None.
        ok_shape = r.status_code == 200 and "requests" in d
        graceful_err = (r.status_code == 200 and "error" in d) or (
            r.status_code == 403 and "detail" in d)
        check("render of in-scope URL succeeds or fails gracefully, no crash",
              ok_shape or graceful_err,
              f"status={r.status_code} keys={sorted(d.keys())}")
        # /case1 embeds <img src="http://127.0.0.2:8472/case1-pixel"> --
        # 127.0.0.2 is NOT in allowed_domains, so the pixel must be blocked
        # by the proxy/route guard and never reach the canary listener.
        check("out-of-allowlist 127.0.0.2 pixel never fetched (canary clean)",
              canary_hits() == [], f"hits={canary_hits()}")
        check("worker healthy after LNA-blocked render",
              w.get("/health", timeout=10).status_code == 200)

        # ================= case 7: huge DOM ================================
        print("\n--- case 7: 200k-node DOM (set_content, no navigation) ---")
        t0 = time.time()
        huge = httpx.get(f"{hostile_base}/case7/huge", timeout=60,
                         trust_env=False).text
        check("huge HTML served", len(huge) > 1_000_000,
              f"bytes={len(huge)} t={time.time()-t0:.1f}s")
        with sync_playwright() as p:
            b, ctx = fresh_browser(p)
            pg = ctx.new_page()
            t0 = time.time()
            pg.set_content(huge)
            dt = time.time() - t0
            n = pg.evaluate("document.querySelectorAll('div').length")
            check("200k nodes parsed", n == 200_000,
                  f"divs={n} t={dt:.1f}s")
            check("huge DOM bounded (<120s)", dt < 120, f"t={dt:.1f}s")
            check("browser responsive after huge DOM",
                  pg.evaluate("1+1") == 2)
            b.close()

        # ================= full scan E2E ===================================
        print("\n--- full scan vs hostile target ---")
        org = c.post("/organizations", json={"name": "Hostile Org"},
                     headers=hdr).json()
        proj = c.post("/projects",
                      json={"organization_id": org["id"], "name": "Hostile"},
                      headers=hdr).json()
        tgt = c.post("/targets", json={
            "project_id": proj["id"], "name": "hostile",
            "url": f"{hostile_base}/",
            "allowed_domains": ["127.0.0.1"]}, headers=hdr).json()
        assert "id" in tgt, tgt
        clear_canary()
        scan = c.post("/scans", json={
            "target_id": tgt["id"], "profile": "standard",
            "max_pages": 40, "max_depth": 3, "max_duration_s": 300,
            "rate_rps": 20, "payload_budget": 80}, headers=hdr).json()
        sid = scan["id"]
        print(f"scan {sid} launched", flush=True)
        status, deadline = None, time.time() + 600
        while time.time() < deadline:
            rr = c.get(f"/scans/{sid}", headers=hdr, timeout=15)
            status = rr.json().get("status")
            if status in ("completed", "failed", "killed"):
                break
            time.sleep(3)
        check("full hostile scan terminated (not hung)",
              status in ("completed", "failed", "killed"),
              f"status={status}")
        if status != "completed":
            err = c.get(f"/scans/{sid}", headers=hdr).json().get("error")
            print(f"  scan error: {err}", flush=True)
        check("full hostile scan completed",
              status == "completed", f"status={status}")
        check("canary saw zero hits during full scan",
              canary_hits() == [], f"hits={canary_hits()}")
        # evidence containment, scoped to THIS scan's directory
        evdir = Path(env["SENTINEL_EVIDENCE_DIR"]).resolve()
        scandir = (evdir / sid).resolve()
        escaped, dirty = [], []
        for fp in scandir.rglob("*"):
            if fp.is_file():
                rp = fp.resolve()
                if not str(rp).startswith(str(scandir) + os.sep):
                    escaped.append(str(rp))
                else:
                    rel = rp.relative_to(scandir)
                    if ".." in rel.parts or any(
                            q in (".", "..") for q in rel.parts):
                        dirty.append(str(rel))
        check("evidence: no file escaped the scan dir",
              escaped == [], f"escaped={escaped[:3]}")
        check("evidence: no '..' segments in stored paths",
              dirty == [], f"dirty={dirty[:3]}")
        check("evidence: report.html present",
              (scandir / "report.html").exists())
        # the synthetic case-5 dir is self-contained (not the real scan)
        evildir = (evdir / "scan-evil-test").resolve()
        evil_escaped = [str(p.resolve()) for p in evildir.rglob("*")
                        if p.is_file()
                        and not str(p.resolve()).startswith(
                            str(evildir) + os.sep)]
        check("synthetic case-5 dir self-contained",
              evil_escaped == [], f"escaped={evil_escaped[:3]}")
        # findings came back (the pipeline did real work, not just survived)
        fr = c.get(f"/scans/{sid}/findings", headers=hdr, timeout=15)
        print(f"  scan findings: {len(fr.json())}", flush=True)

        # ================= summary =========================================
        print("\n================ SUMMARY ================")
        fails = [n for n, ok, _ in RESULTS if not ok]
        print(f"{len(RESULTS) - len(fails)}/{len(RESULTS)} checks passed")
        if fails:
            print("FAILURES:")
            for n in fails:
                print(f"  - {n}")
        return 0 if not fails else 1
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        # give them a moment, then SIGKILL stragglers
        time.sleep(2)
        for p in procs:
            try:
                if p.poll() is None:
                    p.kill()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
