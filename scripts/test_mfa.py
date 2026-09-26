#!/usr/bin/env python3
"""WS-2: TOTP MFA tests for Sentinel (Phase 8, closes ASVS 4.3.1 gap).

Self-contained: uses the scratch PostgreSQL 16 on 127.0.0.1:8855 and the
scratch Redis 7.4 on 127.0.0.1:8879 (started by this script if absent),
then boots ONE real API on 127.0.0.1:8861 with the REAL distributed
(Redis-backed) login limiter and runs the full MFA matrix over HTTP:

  T0.  RFC 6238 Appendix B TOTP vectors (stdlib implementation, no mocks).
  T1.  Owner (MFA-mandatory role) password login -> mfa_setup_required, an
       enroll-purpose pending token, NO session row, NO tokens.
  T2.  Enrollment start/confirm: wrong TOTP -> 401; correct TOTP -> enabled,
       10 recovery codes, otpauth:// URI, secret encrypted at rest.
  T3.  Pending token cannot mint a session: /auth/refresh -> 401;
       enroll-purpose token at /auth/mfa/verify -> 403.
  T4.  Login -> mfa_required; correct TOTP -> full session (access+refresh
       work, one AuthSession family exists).
  T5.  Recovery codes: each works once, then dead; exhaustion flagged;
       TOTP login still works after exhaustion.
  T6.  Self-disable with TOTP revokes ALL sessions (old refresh -> 401);
       password-only disable refused (400).
  T7.  Re-enroll (mandatory for owner), then disable via recovery code.
  T8.  Reset without recent password auth refused: no token -> 401,
       garbage -> 401, wrong purpose -> 403; admin-assisted reset RBAC
       (analyst 403, admin-vs-owner 403, self via admin endpoint 400);
       admin reset revokes target sessions + is audited.
  T9.  Opt-in for analyst: password-only login works; enroll from active
       session; subsequent logins require TOTP.
  T10. TOTP brute force throttled: 5 wrong codes -> 401s, 6th -> 429 with
       Retry-After (fail-closed Redis limiter, real 15-min block).
  T11. Schema: migration 009 recorded; users columns + mfa_recovery_codes
       exist in real PostgreSQL; plaintext secrets/codes never stored.
  T12. Audit: mfa lifecycle events present in audit_log.

Cleanup: every process this script starts is terminated; ports swept clean.

Run: ~/workspace/sentinel/.venv/bin/python scripts/test_mfa.py
"""
from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
VENV_PY = PROJECT / ".venv" / "bin" / "python"
sys.path.insert(0, str(PROJECT))

from cryptography.fernet import Fernet  # noqa: E402
_VAULT_KEY = Fernet.generate_key().decode()
# The test process itself decrypts one blob for the round-trip check, so it
# needs the same vault key (get_settings() is per-process cached).
os.environ["SENTINEL_VAULT_KEY"] = _VAULT_KEY

from common.mfa import totp_at  # noqa: E402  (real implementation under test)

PG_PORT = int(os.environ.get("MFA_PG_PORT", "8855"))
REDIS_PORT = int(os.environ.get("MFA_REDIS_PORT", "8879"))
API_PORT = int(os.environ.get("MFA_API_PORT", "8861"))
PG_URL = f"postgresql+psycopg://sentinel@127.0.0.1:{PG_PORT}/sentinel_mfa"
REDIS_URL = f"redis://127.0.0.1:{REDIS_PORT}/0"
REDIS_BIN = PROJECT / ".infra" / "redis" / "redis-server"
PGBIN = Path("/tmp/pgbin_mfa/pgserver/pginstall/bin")
PG_DATA = Path("/tmp/pgdata_mfa/data")

OWNER_EMAIL = "owner-mfa@example.com"
OWNER_PW = "owner-pass-123"
ADMIN2_EMAIL = "admin2-mfa@example.com"
ADMIN2_PW = "admin2-pass-123"
ANALYST_EMAIL = "analyst-mfa@example.com"
ANALYST_PW = "analyst-pass-123"

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = _VAULT_KEY
STRONG_JWT = secrets.token_urlsafe(64)
STRONG_OAST = secrets.token_urlsafe(32)

PASS_COUNT = 0
FAIL_COUNT = 0
_started: list[subprocess.Popen] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS_COUNT, FAIL_COUNT
    if cond:
        PASS_COUNT += 1
        print(f"PASS {name}")
    else:
        FAIL_COUNT += 1
        print(f"FAIL {name}" + (f" — {detail}" if detail else ""))


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def wait_for_port(port: int, timeout: float = 40.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if port_open(port):
            return
        time.sleep(0.3)
    raise RuntimeError(f"timeout waiting for 127.0.0.1:{port}")


# --------------------------------------------------------------------------
# Infrastructure (real Postgres 16, real Redis 7.4, real API).
# --------------------------------------------------------------------------

def ensure_postgres() -> None:
    if port_open(PG_PORT):
        print(f"postgres already on {PG_PORT}; reusing")
        return
    print(f"starting scratch postgres 16 on 127.0.0.1:{PG_PORT} ...")
    PG_DATA.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        ["su", "pg", "-c",
         f"{PGBIN}/initdb -D {PG_DATA} -U postgres --auth=trust -E UTF8"],
        capture_output=True, text=True, timeout=120)
    if r.returncode != 0 and "exists" not in (r.stderr + r.stdout):
        raise RuntimeError(f"initdb failed: {(r.stderr + r.stdout)[-2000:]}")
    r = subprocess.run(
        ["su", "pg", "-c",
         f"{PGBIN}/pg_ctl -D {PG_DATA} -l /tmp/pgdata_mfa/logfile "
         f"-o '-p {PG_PORT} -k /tmp/pgrun_mfa -c listen_addresses=127.0.0.1' start"],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"pg_ctl start failed: {r.stderr[-2000:]}")
    wait_for_port(PG_PORT)
    subprocess.run(
        ["su", "pg", "-c",
         f"{PGBIN}/psql -h /tmp/pgrun_mfa -p {PG_PORT} -U postgres -d postgres "
         f"-c \"CREATE ROLE sentinel SUPERUSER LOGIN;\" "
         f"-c 'CREATE DATABASE sentinel_mfa OWNER sentinel;'"],
        capture_output=True, text=True)
    # Fresh scratch database every run: drop + recreate so MFA state never
    # leaks between runs (each run must start unenrolled).
    subprocess.run(
        ["su", "pg", "-c",
         f"{PGBIN}/psql -h /tmp/pgrun_mfa -p {PG_PORT} -U postgres -d postgres "
         f"-c 'DROP DATABASE IF EXISTS sentinel_mfa;' "
         f"-c 'CREATE DATABASE sentinel_mfa OWNER sentinel;'"],
        capture_output=True, text=True)
    # Also start from an empty limiter (no throttled keys from prior runs).
    subprocess.run([str(REDIS_BIN).replace("redis-server", "redis-cli"),
                    "-p", str(REDIS_PORT), "flushdb"],
                   capture_output=True, timeout=15)
    print("postgres ready")


def ensure_redis() -> None:
    if port_open(REDIS_PORT):
        print(f"redis already on {REDIS_PORT}; reusing")
        return
    print(f"starting scratch redis 7.4 on 127.0.0.1:{REDIS_PORT} ...")
    p = subprocess.Popen(
        [str(REDIS_BIN), "--port", str(REDIS_PORT), "--bind", "127.0.0.1",
         "--protected-mode", "yes", "--save", "", "--appendonly", "no",
         "--daemonize", "yes", "--logfile", "/tmp/redis_mfa.log"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _started.append(p)
    wait_for_port(REDIS_PORT)
    print("redis ready")


def base_env() -> dict:
    env = {
        **os.environ,
        "PYTHONPATH": str(PROJECT),
        "SENTINEL_ENVIRONMENT": "dev",
        "SENTINEL_DATABASE_URL": PG_URL,
        "SENTINEL_EVIDENCE_DIR": tempfile.mkdtemp(prefix="sentinel_mfa_ev_"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_JWT_SECRET": STRONG_JWT,
        "SENTINEL_OAST_API_KEY": STRONG_OAST,
        "SENTINEL_VAULT_KEY": VAULT_KEY,
        "SENTINEL_INTEGRATIONS_STUB": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        # Real distributed limiter (fail-closed). Generous per-minute
        # budgets; the TOTP brute-force test drives the failure-block path
        # (5 failures -> 15-min block -> 429).
        "SENTINEL_RATE_LIMIT_REDIS_URL": REDIS_URL,
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": "5",
        "SENTINEL_RATE_LIMIT_BLOCK_MINUTES": "15",
    }
    for k in list(env):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            env.pop(k, None)
    return env


def start_api(env: dict) -> subprocess.Popen:
    r = subprocess.run([str(VENV_PY), "-m", "db.migrate"], cwd=PROJECT, env=env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    p = subprocess.Popen(
        [str(VENV_PY), "-m", "uvicorn", "api.app.main:app",
         "--host", "127.0.0.1", "--port", str(API_PORT)],
        cwd=PROJECT, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _started.append(p)
    return p


def wait_for_api(base: str, timeout: int = 40) -> None:
    import httpx
    t0 = time.time()
    with httpx.Client(trust_env=False) as c:
        while time.time() - t0 < timeout:
            try:
                if c.get(base + "/health", timeout=2).status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.5)
    raise RuntimeError("api never came up")


# --------------------------------------------------------------------------
# Direct-DB helpers (real PostgreSQL assertions).
# --------------------------------------------------------------------------

_engine = None

def db_engine():
    global _engine
    if _engine is None:
        from sqlalchemy import create_engine
        _engine = create_engine(PG_URL)
    return _engine


def db_scalar(sql: str, params: dict | None = None):
    from sqlalchemy import text
    with db_engine().connect() as conn:
        return conn.execute(text(sql), params or {}).scalar()


def db_all(sql: str, params: dict | None = None):
    from sqlalchemy import text
    with db_engine().connect() as conn:
        return conn.execute(text(sql), params or {}).all()


# --------------------------------------------------------------------------
# HTTP helpers.
# --------------------------------------------------------------------------

def new_client():
    import httpx
    return httpx.Client(base_url=f"http://127.0.0.1:{API_PORT}",
                        timeout=30, trust_env=False)


def login_password(c, email, password):
    return c.post("/auth/login", json={"email": email, "password": password})


def enroll_flow(c, pending_token):
    """Run start+confirm; return (secret, recovery_codes)."""
    r = c.post("/auth/mfa/enroll/start", json={"mfa_pending_token": pending_token})
    assert r.status_code == 200, r.text
    body = r.json()
    secret = body["secret"]
    r = c.post("/auth/mfa/enroll/confirm",
               json={"mfa_pending_token": pending_token,
                     "totp_code": totp_at(secret)})
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def full_login_totp(c, email, password, secret):
    """Password step + TOTP verify -> (access, refresh)."""
    r = login_password(c, email, password)
    assert r.status_code == 200 and r.json().get("mfa_required"), r.text
    pt = r.json()["mfa_pending_token"]
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": pt, "totp_code": totp_at(secret)})
    assert r.status_code == 200, r.text
    b = r.json()
    return b["access_token"], b["refresh_token"]


# --------------------------------------------------------------------------
# Tests.
# --------------------------------------------------------------------------

def main() -> int:
    ensure_postgres()
    ensure_redis()
    env = base_env()
    api = start_api(env)
    try:
        wait_for_api(f"http://127.0.0.1:{API_PORT}")
        try:
            run_tests()
        except Exception as exc:  # never skip teardown/summary on a crash
            global FAIL_COUNT
            FAIL_COUNT += 1
            print(f"FAIL test-runner crashed: {type(exc).__name__}: {exc}")
            import traceback
            traceback.print_exc()
    finally:
        for p in _started:
            try:
                p.terminate()
                p.wait(timeout=10)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        # Stop the scratch postgres WE started (data dir is ours).
        subprocess.run(
            ["su", "pg", "-c", f"{PGBIN}/pg_ctl -D {PG_DATA} -m fast stop"],
            capture_output=True, timeout=30)
        # Stop the scratch redis WE started.
        subprocess.run([str(REDIS_BIN).replace("redis-server", "redis-cli"),
                        "-p", str(REDIS_PORT), "shutdown", "nosave"],
                       capture_output=True, timeout=15)
        time.sleep(1)
        for port, name in ((PG_PORT, "postgres"), (REDIS_PORT, "redis"),
                           (API_PORT, "api")):
            check(f"port {port} ({name}) clean after teardown", not port_open(port))

    print(f"\nMFA TEST SUMMARY: {PASS_COUNT} passed, {FAIL_COUNT} failed")
    return 1 if FAIL_COUNT else 0


def run_tests() -> None:
    c = new_client()

    # ---- T0. RFC 6238 Appendix B vectors (SHA-1) ----
    # Seed = ASCII "12345678901234567890" (20 bytes; the 32-byte string is
    # the RFC's SHA-256 seed — a classic errata trap).
    import base64
    rfc_secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    vectors = [(59, "94287082"), (1111111109, "07081804"),
               (1111111111, "14050471"), (1234567890, "89005924"),
               (2000000000, "69279037"), (20000000000, "65353130")]
    from common.mfa import totp_at as _ta
    ok = all(_ta(rfc_secret, for_time=t, digits=8) == code for t, code in vectors)
    check("T0 RFC 6238 Appendix B vectors verify (stdlib TOTP)", ok)
    from common.mfa import verify_totp
    check("T0 wrong code rejected", not verify_totp(rfc_secret, "00000000", for_time=59))
    check("T0 window accepts adjacent step",
          verify_totp(rfc_secret, _ta(rfc_secret, for_time=59, digits=6), for_time=89))

    # ---- T1. Owner password login -> enrollment required, no session ----
    r = login_password(c, OWNER_EMAIL, OWNER_PW)
    check("T1 owner login 200", r.status_code == 200, r.text[:200])
    b = r.json()
    check("T1 mfa_setup_required (mandatory for owner)",
          b.get("mfa_setup_required") is True, str(b)[:200])
    check("T1 no access/refresh issued at password step",
          not b.get("access_token") and not b.get("refresh_token"))
    enroll_pt = b.get("mfa_pending_token")
    check("T1 enroll-purpose pending token issued", bool(enroll_pt))
    n_sess = db_scalar(
        "SELECT COUNT(*) FROM auth_sessions s JOIN users u ON u.id=s.user_id "
        "WHERE u.email=:e", {"e": OWNER_EMAIL})
    check("T1 zero AuthSession rows after password step (no session before MFA)",
          n_sess == 0, f"count={n_sess}")

    # ---- T2. Enrollment ----
    r = c.post("/auth/mfa/enroll/start", json={"mfa_pending_token": enroll_pt})
    check("T2 enroll/start 200", r.status_code == 200, r.text[:200])
    sb = r.json()
    check("T2 otpauth:// URI returned", sb["otpauth_uri"].startswith("otpauth://totp/"))
    check("T2 URI carries issuer+secret params",
          "issuer=Sentinel" in sb["otpauth_uri"] and "secret=" in sb["otpauth_uri"])
    secret = sb["secret"]
    check("T2 secret looks like base32", len(secret) >= 32)
    r = c.post("/auth/mfa/enroll/confirm",
               json={"mfa_pending_token": enroll_pt, "totp_code": "000000"})
    check("T2 confirm with wrong TOTP -> 401", r.status_code == 401, r.text[:120])
    r = c.post("/auth/mfa/enroll/confirm",
               json={"mfa_pending_token": enroll_pt,
                     "totp_code": totp_at(secret)})
    check("T2 confirm with correct TOTP -> 200", r.status_code == 200, r.text[:200])
    codes = r.json()["recovery_codes"]
    check("T2 10 recovery codes issued", len(codes) == 10, str(len(codes)))
    check("T2 codes unique + formatted",
          len(set(codes)) == 10 and all(len(x) == 14 and x[4] == "-" for x in codes))
    stored = db_scalar("SELECT totp_secret_enc FROM users WHERE email=:e",
                       {"e": OWNER_EMAIL})
    check("T2 secret at rest is encrypted (not plaintext)",
          stored and stored != secret and len(stored) > 64)
    hashes = [row[0] for row in db_all(
        "SELECT code_hash FROM mfa_recovery_codes r JOIN users u ON u.id=r.user_id "
        "WHERE u.email=:e", {"e": OWNER_EMAIL})]
    check("T2 only code hashes stored (no plaintext)",
          len(hashes) == 10 and not any(h in codes or h == codes[0].replace("-", "")
                                        for h in hashes))
    from common.mfa import decrypt_totp_secret
    check("T2 encrypted secret round-trips via vault",
          decrypt_totp_secret(stored) == secret)

    # ---- T3. Pending token cannot mint a session ----
    r = c.post("/auth/refresh", json={"refresh_token": enroll_pt})
    check("T3 pending token at /auth/refresh -> 401", r.status_code == 401)
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": enroll_pt, "totp_code": totp_at(secret)})
    check("T3 enroll-purpose token at verify -> 403 (purpose mismatch)",
          r.status_code == 403, r.text[:120])

    # ---- T4. Login -> mfa_required; correct TOTP -> full session ----
    r = login_password(c, OWNER_EMAIL, OWNER_PW)
    b = r.json()
    check("T4 login returns mfa_required + verify pending token",
          b.get("mfa_required") is True and bool(b.get("mfa_pending_token")))
    check("T4 still no tokens at password step",
          not b.get("access_token") and not b.get("refresh_token"))
    verify_pt = b["mfa_pending_token"]
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": verify_pt, "totp_code": "000000"})
    check("T4 wrong TOTP -> 401", r.status_code == 401)
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": verify_pt,
                     "totp_code": totp_at(secret)})
    check("T4 correct TOTP -> 200 with tokens", r.status_code == 200, r.text[:200])
    vb = r.json()
    check("T4 access+refresh issued after MFA",
          bool(vb.get("access_token")) and bool(vb.get("refresh_token")))
    hdr = {"Authorization": f"Bearer {vb['access_token']}"}
    r = c.get("/auth/me", headers=hdr)
    check("T4 access token works (/auth/me)", r.status_code == 200)
    r = c.post("/auth/refresh", json={"refresh_token": vb["refresh_token"]})
    check("T4 refresh token rotates", r.status_code == 200
          and r.json()["refresh_token"] != vb["refresh_token"])
    owner_refresh = r.json()["refresh_token"]  # live token for T6
    owner_hdr = {"Authorization": f"Bearer {r.json()['access_token']}"}
    n_sess = db_scalar(
        "SELECT COUNT(*) FROM auth_sessions s JOIN users u ON u.id=s.user_id "
        "WHERE u.email=:e AND s.revoked_at IS NULL", {"e": OWNER_EMAIL})
    check("T4 exactly one live session family exists", n_sess == 1, f"count={n_sess}")

    # ---- T5. Recovery codes: single-use, exhaustion ----
    r = login_password(c, OWNER_EMAIL, OWNER_PW)
    pt = r.json()["mfa_pending_token"]
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": pt, "recovery_code": codes[0]})
    check("T5 recovery code login -> 200", r.status_code == 200, r.text[:200])
    check("T5 recovery login reports 9 remaining",
          r.json().get("recovery_codes_remaining") == 9)
    r = login_password(c, OWNER_EMAIL, OWNER_PW)
    pt2 = r.json()["mfa_pending_token"]
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": pt2, "recovery_code": codes[0]})
    check("T5 same recovery code again -> 401 (dead)", r.status_code == 401)
    used = db_scalar(
        "SELECT COUNT(*) FROM mfa_recovery_codes r JOIN users u ON u.id=r.user_id "
        "WHERE u.email=:e AND r.used_at IS NOT NULL", {"e": OWNER_EMAIL})
    check("T5 used code marked consumed in DB", used == 1, f"used={used}")
    # Burn the remaining 9 codes.
    last_body = None
    for i, code in enumerate(codes[1:]):
        r = login_password(c, OWNER_EMAIL, OWNER_PW)
        assert r.status_code == 200, r.text
        rr = c.post("/auth/mfa/verify",
                    json={"mfa_pending_token": r.json()["mfa_pending_token"],
                          "recovery_code": code})
        assert rr.status_code == 200, f"code {i}: {rr.text[:120]}"
        last_body = rr.json()
    check("T5 exhaustion flagged on last code",
          last_body.get("recovery_codes_exhausted") is True
          and last_body.get("recovery_codes_remaining") == 0, str(last_body)[:200])
    r = c.get("/auth/mfa/status", headers={
        "Authorization": f"Bearer {last_body['access_token']}"})
    check("T5 status reports exhausted",
          r.status_code == 200 and r.json()["recovery_codes_exhausted"] is True,
          r.text[:200])
    # TOTP login still works after exhaustion.
    a, _ = full_login_totp(c, OWNER_EMAIL, OWNER_PW, secret)
    r = c.get("/auth/me", headers={"Authorization": f"Bearer {a}"})
    check("T5 TOTP login works after code exhaustion", r.status_code == 200)

    # ---- T6. Self-disable revokes all sessions; password-only refused ----
    a2, r2 = full_login_totp(c, OWNER_EMAIL, OWNER_PW, secret)
    hdr2 = {"Authorization": f"Bearer {a2}"}
    r = c.post("/auth/mfa/disable", json={}, headers=hdr2)
    check("T6 disable with no proof -> 400 (password-only refused)",
          r.status_code == 400, r.text[:120])
    r = c.post("/auth/mfa/disable", json={"totp_code": totp_at(secret)}, headers=hdr2)
    check("T6 disable with TOTP -> 200", r.status_code == 200, r.text[:120])
    r = c.post("/auth/refresh", json={"refresh_token": r2})
    check("T6 old refresh token rejected after disable (sessions revoked)",
          r.status_code == 401, r.text[:120])
    r = c.post("/auth/refresh", json={"refresh_token": owner_refresh})
    check("T6 earlier session also revoked", r.status_code == 401)
    n_live = db_scalar(
        "SELECT COUNT(*) FROM auth_sessions s JOIN users u ON u.id=s.user_id "
        "WHERE u.email=:e AND s.revoked_at IS NULL", {"e": OWNER_EMAIL})
    check("T6 zero live sessions remain", n_live == 0, f"live={n_live}")
    r = login_password(c, OWNER_EMAIL, OWNER_PW)
    check("T6 owner login after disable forces re-enrollment (mandatory)",
          r.json().get("mfa_setup_required") is True, r.text[:200])

    # ---- T7. Re-enroll, then disable via recovery code ----
    pt = r.json()["mfa_pending_token"]
    secret2, codes2 = enroll_flow(c, pt)
    check("T7 re-enrollment works", bool(secret2) and len(codes2) == 10)
    a3, r3 = full_login_totp(c, OWNER_EMAIL, OWNER_PW, secret2)
    hdr3 = {"Authorization": f"Bearer {a3}"}
    r = c.post("/auth/mfa/disable", json={"recovery_code": codes2[3]}, headers=hdr3)
    check("T7 disable with recovery code -> 200", r.status_code == 200, r.text[:120])
    r = c.post("/auth/refresh", json={"refresh_token": r3})
    check("T7 session revoked after code-disable", r.status_code == 401)
    # Re-enroll once more so later tests see an MFA-enabled owner.
    r = login_password(c, OWNER_EMAIL, OWNER_PW)
    secret, codes = enroll_flow(c, r.json()["mfa_pending_token"])
    check("T7 owner MFA re-enabled for remaining tests", bool(secret))

    # ---- T8. Reset without recent password auth refused; admin RBAC ----
    r = c.post("/auth/mfa/enroll/start", json={})
    check("T8 enroll/start with no credential -> 401", r.status_code == 401)
    r = c.post("/auth/mfa/enroll/start", json={"mfa_pending_token": "garbage.token.here"})
    check("T8 enroll/start with garbage token -> 401", r.status_code == 401)
    r = login_password(c, OWNER_EMAIL, OWNER_PW)  # verify-purpose token
    vpt = r.json()["mfa_pending_token"]
    r = c.post("/auth/mfa/enroll/start", json={"mfa_pending_token": vpt})
    check("T8 verify-purpose token at enroll/start -> 403",
          r.status_code == 403, r.text[:120])
    # Create analyst (opt-in role) via the owner's session.
    oa, _ = full_login_totp(c, OWNER_EMAIL, OWNER_PW, secret)
    ohdr = {"Authorization": f"Bearer {oa}"}
    r = c.post("/users", headers=ohdr,
               json={"email": ANALYST_EMAIL, "password": ANALYST_PW, "role": "analyst"})
    check("T8 analyst created", r.status_code == 201, r.text[:120])
    analyst_id = r.json()["id"]
    # Analyst: password-only login works (opt-in, not enrolled).
    r = login_password(c, ANALYST_EMAIL, ANALYST_PW)
    check("T8 analyst without MFA gets direct session (opt-in)",
          r.status_code == 200 and bool(r.json().get("access_token")), r.text[:200])
    analyst_access = r.json()["access_token"]
    ahdr = {"Authorization": f"Bearer {analyst_access}"}
    r = c.post(f"/users/{analyst_id}/mfa/disable", headers=ahdr)
    check("T8 analyst cannot use admin reset endpoint -> 403", r.status_code == 403)
    r = c.post(f"/users/{analyst_id}/mfa/disable", headers=ohdr)
    check("T8 admin reset on non-enrolled user -> 409", r.status_code == 409)
    owner_id = db_scalar("SELECT id FROM users WHERE email=:e", {"e": OWNER_EMAIL})
    r = c.post(f"/users/{owner_id}/mfa/disable", headers=ohdr)
    check("T8 owner cannot reset own MFA via admin endpoint -> 400",
          r.status_code == 400, r.text[:120])
    # Enroll the analyst via the session (opt-in) path, then admin-reset them.
    r = c.post("/auth/mfa/enroll/start", json={}, headers=ahdr)
    check("T8 analyst opt-in enroll/start via session -> 200", r.status_code == 200)
    asec = r.json()["secret"]
    r = c.post("/auth/mfa/enroll/confirm", json={"totp_code": totp_at(asec)}, headers=ahdr)
    check("T8 analyst opt-in enroll/confirm -> 200", r.status_code == 200)
    r = c.post(f"/users/{analyst_id}/mfa/disable", headers=ohdr)
    check("T8 owner-assisted reset of analyst -> 200", r.status_code == 200)
    n_live = db_scalar("SELECT COUNT(*) FROM auth_sessions WHERE user_id=:u "
                       "AND revoked_at IS NULL", {"u": analyst_id})
    check("T8 analyst sessions revoked by admin reset", n_live == 0, f"live={n_live}")
    r = login_password(c, ANALYST_EMAIL, ANALYST_PW)
    check("T8 analyst can log in directly again after reset",
          r.status_code == 200 and bool(r.json().get("access_token")))
    analyst_access2 = r.json()["access_token"]
    ahdr2 = {"Authorization": f"Bearer {analyst_access2}"}
    # Admin (non-owner) cannot reset an owner's MFA.
    r = c.post("/users", headers=ohdr,
               json={"email": ADMIN2_EMAIL, "password": ADMIN2_PW, "role": "admin"})
    check("T8 admin2 created", r.status_code == 201)
    r = login_password(c, ADMIN2_EMAIL, ADMIN2_PW)
    a2pt = r.json()["mfa_pending_token"]  # admin: mandatory enrollment
    a2secret, _ = enroll_flow(c, a2pt)
    a2a, _ = full_login_totp(c, ADMIN2_EMAIL, ADMIN2_PW, a2secret)
    a2hdr = {"Authorization": f"Bearer {a2a}"}
    r = c.post(f"/users/{owner_id}/mfa/disable", headers=a2hdr)
    check("T8 admin cannot reset owner's MFA -> 403", r.status_code == 403)

    # ---- T9. Opt-in analyst: login requires TOTP once enrolled ----
    r = c.post("/auth/mfa/enroll/start", json={}, headers=ahdr2)
    asec2 = r.json()["secret"]
    r = c.post("/auth/mfa/enroll/confirm", json={"totp_code": totp_at(asec2)}, headers=ahdr2)
    check("T9 analyst re-enrolled", r.status_code == 200)
    r = login_password(c, ANALYST_EMAIL, ANALYST_PW)
    check("T9 enrolled analyst login -> mfa_required",
          r.json().get("mfa_required") is True)
    r = c.post("/auth/mfa/verify",
               json={"mfa_pending_token": r.json()["mfa_pending_token"],
                     "totp_code": totp_at(asec2)})
    check("T9 analyst TOTP verify -> session", r.status_code == 200
          and bool(r.json().get("access_token")))

    # ---- T10. TOTP brute force throttled (LAST: blocks mfa: keys) ----
    # admin2 has fresh mfa: keys; 5 wrong codes -> 401, 6th -> 429.
    # Flush the scratch limiter first so earlier deliberate failures in
    # this run cannot shift the count (deterministic 5x401 -> 429).
    subprocess.run([str(REDIS_BIN).replace("redis-server", "redis-cli"),
                    "-p", str(REDIS_PORT), "flushdb"],
                   capture_output=True, timeout=15)
    r = login_password(c, ADMIN2_EMAIL, ADMIN2_PW)
    tpt = r.json()["mfa_pending_token"]
    statuses = []
    last = None
    for _ in range(6):
        rr = c.post("/auth/mfa/verify",
                    json={"mfa_pending_token": tpt, "totp_code": "000000"})
        statuses.append(rr.status_code)
        last = rr
    check("T10 five wrong TOTPs -> 401", statuses[:5] == [401] * 5, str(statuses))
    check("T10 sixth attempt -> 429 throttled", statuses[5] == 429, str(statuses))
    check("T10 Retry-After present on 429", "retry-after" in last.headers,
          str(dict(last.headers)))
    try:
        ra = int(last.headers.get("retry-after", "0"))
    except ValueError:
        ra = 0
    check("T10 Retry-After sane (block TTL ~900s)", 800 <= ra <= 960, f"ra={ra}")

    # ---- T11. Schema (real PostgreSQL) ----
    vers = {row[0] for row in db_all("SELECT version FROM schema_migrations")}
    check("T11 migration 009 recorded", "009" in vers, str(sorted(vers)))
    cols = {row[0] for row in db_all(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_name='users'")}
    check("T11 users MFA columns exist",
          {"totp_secret_enc", "mfa_enabled", "mfa_enrolled_at",
           "pending_totp_secret_enc", "pending_enrollment_expires_at"} <= cols)
    tbls = {row[0] for row in db_all(
        "SELECT tablename FROM pg_tables WHERE schemaname='public'")}
    check("T11 mfa_recovery_codes table exists", "mfa_recovery_codes" in tbls)

    # ---- T12. Audit trail ----
    actions = {row[0] for row in db_all(
        "SELECT DISTINCT action FROM audit_log WHERE action LIKE 'auth.mfa%'")}
    expected = {"auth.mfa_enabled", "auth.mfa_disabled", "auth.mfa_admin_disabled",
                "auth.mfa_recovery_code_used", "auth.mfa_verify_failed",
                "auth.mfa_enroll_started", "auth.mfa_enroll_failed"}
    check("T12 MFA lifecycle audited", expected <= actions,
          f"missing={sorted(expected - actions)}")
    # Recovery-code use is audited with remaining count, no code material.
    det = db_all("SELECT detail FROM audit_log WHERE action='auth.mfa_recovery_code_used' "
                 "LIMIT 1")
    dkeys = set(det[0][0].keys()) if det else set()
    check("T12 recovery-code audit has remaining count, no secret material",
          "recovery_codes_remaining" in dkeys
          and not any("secret" in k or k in ("code", "recovery_code") for k in dkeys),
          str(sorted(dkeys)) if det else "no rows")


if __name__ == "__main__":
    sys.exit(main())
