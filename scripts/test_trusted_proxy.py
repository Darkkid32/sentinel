#!/usr/bin/env python3
"""Phase 7 (WS-2) tests: trusted-proxy client IP derivation for login throttling.

Proves against REAL services (no mocks):

UNIT (derive_client_ip, in-process):
  (u1)  SENTINEL_TRUSTED_PROXIES unset -> direct peer IP always, XFF ignored.
  (u2)  Peer NOT in trusted CIDRs -> spoofed XFF ignored.
  (u3)  Trusted peer, single XFF entry -> that IP.
  (u4)  Trusted chain "client, proxy1, proxy2" (proxies in trusted list)
        -> client.
  (u5)  All-trusted entries -> leftmost.
  (u6)  Attacker-prepended fake entries ("evil, real-client", appended by
        trusted LB) -> real-client (rightmost untrusted wins).
  (u7)  Empty / absent / all-malformed XFF -> peer IP, no crash, no empty.
  (u8)  Malformed entries skipped ("junk, 203.0.113.7" -> 203.0.113.7;
        "unknown" entries skipped).
  (u9)  IPv4+IPv6: bracketed "[2001:db8::1]:443", bare "::1", IPv4 with port
        "203.0.113.7:5678".
  (u10) Malformed trusted_proxies entries are ignored, valid ones still apply.
  (u11) CIDR matching: peer 10.1.2.3 trusted via 10.0.0.0/8; 11.0.0.1 not.

INTEGRATION (real API boot on loopback, SQLite + eager, in-memory limiter):
  (i1) Untrusted peer (TRUSTED_PROXIES unset): spoofed XFF is IGNORED —
       all requests share the peer bucket (3x401 then 429 with XFF set,
       still 429 with a different XFF and with no XFF).
  (i2) Trusted peer (TRUSTED_PROXIES="127.0.0.1, 10.0.0.0/8"): XFF client
       "203.0.113.7" gets its own bucket (3x401 then 429), and a different
       XFF client "198.51.100.9" gets an INDEPENDENT bucket (first attempt
       401, not 429).
  (i3) Chain "203.0.113.7, 10.1.2.3, 10.4.5.6" resolves to the same bucket as
       plain "203.0.113.7" (429 immediately after (i2) throttled it).
  (i4) Attacker-prepended entries handled per the rule: chain
       "198.51.100.9, 203.0.113.55" (203.0.113.55 = LB-appended, untrusted)
       resolves to 203.0.113.55; and "1.2.3.4, 203.0.113.55" hits the SAME
       bucket as "203.0.113.55" alone (spoofed left entry ignored).
  (i5) Empty / malformed XFF (",,,", "garbage, [::ffff:999.999.999.999]")
       never crashes and never produces an empty IP (login proceeds 401).

Boots scratch API instances on loopback ports 8490-8491.
"""
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

API_TRUSTED_PORT = 8490    # TRUSTED_PROXIES="127.0.0.1, 10.0.0.0/8"
API_UNTRUSTED_PORT = 8491  # TRUSTED_PROXIES unset

OWNER_EMAIL = "owner7@example.com"
OWNER_PW = "owner-pass-123456"

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = Fernet.generate_key().decode()
STRONG_JWT = secrets.token_urlsafe(64)
STRONG_OAST = secrets.token_urlsafe(32)

FAILED = []


def check(name: str, cond: bool, extra: str = ""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra else ""))
    if not cond:
        FAILED.append(name)


# ---------------------------------------------------------------------------
# Unit tests of derive_client_ip
# ---------------------------------------------------------------------------

def run_unit() -> None:
    from common.config import get_settings
    from common import rate_limit as rl

    def derive(peer: str, xff, trusted: str):
        os.environ["SENTINEL_TRUSTED_PROXIES"] = trusted
        get_settings.cache_clear()
        try:
            return rl.derive_client_ip(peer, xff)
        finally:
            get_settings.cache_clear()

    # (u1) unset -> peer always, XFF ignored
    check("(u1) unset: peer used, XFF ignored",
          derive("203.0.113.9", "1.1.1.1", "") == "203.0.113.9")
    # (u2) peer not in trusted list -> XFF ignored
    check("(u2) untrusted peer: spoofed XFF ignored",
          derive("198.51.100.1", "9.9.9.9", "10.0.0.0/8") == "198.51.100.1")
    # (u3) trusted peer, single XFF entry
    check("(u3) trusted peer: single XFF entry",
          derive("127.0.0.1", "203.0.113.7", "127.0.0.1") == "203.0.113.7")
    # (u4) chain client, proxy1, proxy2 -> client
    check("(u4) chain resolves to client",
          derive("10.9.9.9", "203.0.113.7, 10.1.2.3, 10.4.5.6",
                 "10.9.9.9, 10.0.0.0/8") == "203.0.113.7")
    # (u5) all-trusted entries -> leftmost
    check("(u5) all-trusted entries -> leftmost",
          derive("10.9.9.9", "10.1.1.1, 10.2.2.2", "10.0.0.0/8") == "10.1.1.1")
    # (u6) attacker-prepended fake entries: rightmost untrusted wins
    check("(u6) prepended spoof ignored (rightmost untrusted wins)",
          derive("10.9.9.9", "1.2.3.4, 203.0.113.55",
                 "10.9.9.9") == "203.0.113.55")
    # (u7) empty / absent / all-malformed -> peer, never empty, never raises
    check("(u7) empty XFF -> peer", derive("10.9.9.9", "", "10.9.9.9") == "10.9.9.9")
    check("(u7) absent XFF -> peer", derive("10.9.9.9", None, "10.9.9.9") == "10.9.9.9")
    r = derive("10.9.9.9", ",,, ,", "10.9.9.9")
    check("(u7) all-empty entries -> peer, non-empty", r == "10.9.9.9", repr(r))
    r = derive("10.9.9.9", "garbage, [::ffff:999.999.999.999]", "10.9.9.9")
    check("(u7) all-malformed -> peer, non-empty", r == "10.9.9.9", repr(r))
    # (u8) malformed entries skipped
    check("(u8) malformed skipped, valid survives",
          derive("10.9.9.9", "junk, 203.0.113.7", "10.9.9.9") == "203.0.113.7")
    check("(u8) 'unknown' entries skipped",
          derive("10.9.9.9", "unknown, 203.0.113.7", "10.9.9.9") == "203.0.113.7")
    check("(u8) lone 'unknown' -> peer",
          derive("10.9.9.9", "unknown", "10.9.9.9") == "10.9.9.9")
    # (u9) IPv6 and port-suffixed forms
    check("(u9) bracketed IPv6 with port",
          derive("10.9.9.9", "[2001:db8::1]:443", "10.9.9.9") == "2001:db8::1")
    check("(u9) bare IPv6",
          derive("10.9.9.9", "::1", "10.9.9.9") == "::1")
    check("(u9) IPv4 with port",
          derive("10.9.9.9", "203.0.113.7:5678", "10.9.9.9") == "203.0.113.7")
    check("(u9) bracketed IPv6 chain, trusted proxy",
          derive("10.9.9.9", "[2001:db8::1]:1234, 10.0.0.5",
                 "10.9.9.9, 10.0.0.0/8") == "2001:db8::1")
    # (u10) malformed trusted_proxies entries ignored
    check("(u10) malformed CIDR entries ignored, valid still apply",
          derive("10.9.9.9", "203.0.113.7", "not-a-cidr, , 10.9.9.9") == "203.0.113.7")
    # (u11) CIDR matching
    check("(u11) peer in 10.0.0.0/8 trusted",
          derive("10.1.2.3", "203.0.113.7", "10.0.0.0/8") == "203.0.113.7")
    check("(u11) peer outside CIDR not trusted",
          derive("11.0.0.1", "203.0.113.7", "10.0.0.0/8") == "11.0.0.1")
    check("(u11) trusted chain with proxy skipped right-to-left",
          derive("10.1.2.3", "203.0.113.7, 10.9.9.9",
                 "10.0.0.0/8") == "203.0.113.7")
    # never empty / never raises with junk peer input
    r = derive("", "junk", "10.0.0.0/8")
    check("(u12) empty peer never yields empty result", r != "", repr(r))


# ---------------------------------------------------------------------------
# Integration: real API boot
# ---------------------------------------------------------------------------

def base_env(tmp: Path, **overrides):
    DB = tmp / "p7.db"
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
"SENTINEL_DATABASE_URL": f"sqlite:///{DB}",
        "SENTINEL_EVIDENCE_DIR": str(tmp / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        "SENTINEL_VAULT_KEY": VAULT_KEY,
        "SENTINEL_INTEGRATIONS_STUB": "true",
        "SENTINEL_JWT_SECRET": STRONG_JWT,
        "SENTINEL_OAST_API_KEY": STRONG_OAST,
        # Tight IP bucket, loose account bucket so IP-key behavior is visible.
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "3",
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": "100",
        "SENTINEL_RATE_LIMIT_BLOCK_MINUTES": "15",
        # Never trust ambient TRUSTED_PROXIES from the shell for the untrusted case.
        "SENTINEL_TRUSTED_PROXIES": "",
    }
    env.update(overrides)
    for k in list(env):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            env.pop(k, None)
    return env


def wait_for(url: str, timeout: int = 30) -> bool:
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


def start_api(env, port: int):
    import subprocess
    (Path(env["SENTINEL_DATABASE_URL"].replace("sqlite:///", "")).parent).mkdir(
        parents=True, exist_ok=True)
    Path(env["SENTINEL_EVIDENCE_DIR"]).mkdir(parents=True, exist_ok=True)
    r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "api.app.main:app",
         "--host", "127.0.0.1", "--port", str(port),
         # --no-proxy-headers: the app must see the TRUE TCP peer in
         # request.client.host. Uvicorn >= 0.30 enables proxy-headers by
         # default and would otherwise rewrite request.client from
         # X-Forwarded-For for loopback peers, letting a spoofed header
         # bypass the SENTINEL_TRUSTED_PROXIES trust check under test.
         "--no-proxy-headers"],
        cwd=ROOT, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def login(client, email, password, headers=None):
    return client.post("/auth/login",
                       json={"email": email, "password": password},
                       headers=headers or {})


def run_integration() -> None:
    import subprocess
    import httpx
    procs = []
    try:
        # ---- untrusted API: SENTINEL_TRUSTED_PROXIES unset ----
        tmp_u = Path(tempfile.mkdtemp(prefix="sentinel_p7u_"))
        env_u = base_env(tmp_u)
        api_u = start_api(env_u, API_UNTRUSTED_PORT)
        procs.append(api_u)
        assert wait_for(f"http://127.0.0.1:{API_UNTRUSTED_PORT}/health",
                        timeout=25), "untrusted API did not start"
        cu = httpx.Client(base_url=f"http://127.0.0.1:{API_UNTRUSTED_PORT}",
                          timeout=10, trust_env=False)

        # (i1) spoofed XFF ignored when peer untrusted: all share peer bucket.
        st = [login(cu, OWNER_EMAIL, "wrong-password",
                    {"X-Forwarded-For": "9.9.9.9"}).status_code for _ in range(4)]
        check("(i1) spoofed XFF ignored: 3x401 then 429 on peer bucket",
              st == [401, 401, 401, 429], str(st))
        r = login(cu, OWNER_EMAIL, "wrong-password", {"X-Forwarded-For": "8.8.8.8"})
        check("(i1) different spoofed XFF: same peer bucket, still 429",
              r.status_code == 429, str(r.status_code))
        r = login(cu, OWNER_EMAIL, "wrong-password")
        check("(i1) no XFF: same peer bucket, still 429", r.status_code == 429,
              str(r.status_code))

        # ---- trusted API: TRUSTED_PROXIES="127.0.0.1, 10.0.0.0/8" ----
        tmp_t = Path(tempfile.mkdtemp(prefix="sentinel_p7t_"))
        env_t = base_env(tmp_t, SENTINEL_TRUSTED_PROXIES="127.0.0.1, 10.0.0.0/8")
        api_t = start_api(env_t, API_TRUSTED_PORT)
        procs.append(api_t)
        assert wait_for(f"http://127.0.0.1:{API_TRUSTED_PORT}/health",
                        timeout=25), "trusted API did not start"
        ct = httpx.Client(base_url=f"http://127.0.0.1:{API_TRUSTED_PORT}",
                          timeout=10, trust_env=False)

        # (i2) XFF client gets its own bucket; different XFF clients independent.
        st = [login(ct, OWNER_EMAIL, "wrong-password",
                    {"X-Forwarded-For": "203.0.113.7"}).status_code
              for _ in range(4)]
        check("(i2) XFF client 203.0.113.7: own bucket 3x401 then 429",
              st == [401, 401, 401, 429], str(st))
        r = login(ct, OWNER_EMAIL, "wrong-password",
                  {"X-Forwarded-For": "198.51.100.9"})
        check("(i2) different XFF client: independent bucket (401, not 429)",
              r.status_code == 401, str(r.status_code))
        check("(i2) 429 detail text",
              ct.post("/auth/login", json={"email": OWNER_EMAIL,
                                           "password": "wrong-password"},
                      headers={"X-Forwarded-For": "203.0.113.7"}).json().get("detail")
              == "too many login attempts; try again later")

        # (i3) chain resolves to same bucket as plain client.
        r = login(ct, OWNER_EMAIL, "wrong-password",
                  {"X-Forwarded-For": "203.0.113.7, 10.1.2.3, 10.4.5.6"})
        check("(i3) chain 'client, p1, p2' hits client's throttled bucket (429)",
              r.status_code == 429, str(r.status_code))

        # (i4) attacker-prepended fake entries handled per the rule.
        st = [login(ct, OWNER_EMAIL, "wrong-password",
                    {"X-Forwarded-For": "203.0.113.55"}).status_code
              for _ in range(4)]
        check("(i4) LB-appended client 203.0.113.55 throttles: 3x401 then 429",
              st == [401, 401, 401, 429], str(st))
        r = login(ct, OWNER_EMAIL, "wrong-password",
                  {"X-Forwarded-For": "1.2.3.4, 203.0.113.55"})
        check("(i4) spoofed left entry ignored: same bucket (429)",
              r.status_code == 429, str(r.status_code))

        # (i5) empty / malformed XFF: no crash, login proceeds (401).
        r = login(ct, OWNER_EMAIL, "wrong-password", {"X-Forwarded-For": ",,,"})
        check("(i5) empty XFF: no crash, 401", r.status_code == 401,
              str(r.status_code))
        r = login(ct, OWNER_EMAIL, "wrong-password",
                  {"X-Forwarded-For": "garbage, [::ffff:999.999.999.999]"})
        check("(i5) malformed XFF: no crash, 401", r.status_code == 401,
              str(r.status_code))
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass


def main() -> int:
    print("== unit: derive_client_ip ==")
    run_unit()
    print("== integration: real API boot ==")
    run_integration()
    print()
    if FAILED:
        print(f"{len(FAILED)} FAILED: {FAILED}")
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
