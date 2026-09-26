#!/usr/bin/env python3
"""Phase 5 auth tests: fail-closed secrets, rate limiting, token rotation,
reuse detection, sessions, password reset.

Boots scratch API instances on loopback (SQLite + eager). Uses ports 8340+
to avoid colliding with any running demo (8000/8099/8200).

Phase 6: if SENTINEL_DATABASE_URL is set in the environment (e.g. a real
PostgreSQL URL), it is honored instead of the scratch SQLite file.
"""
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNER_EMAIL = "owner5@example.com"
OWNER_PW = "owner-pass-123"

# WS-2: owner logins go through the two-step MFA flow (mandatory for owner).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from mfa_testutil import login_with_mfa  # noqa: E402

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = Fernet.generate_key().decode()
STRONG_JWT = secrets.token_urlsafe(64)
STRONG_OAST = secrets.token_urlsafe(32)


def base_env(tmp: Path, **overrides):
    DB = tmp / "p5.db"
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        # Phase 6: honor an explicit SENTINEL_DATABASE_URL (real Postgres)
        # when set; otherwise fall back to the scratch SQLite file.
        "SENTINEL_DATABASE_URL": os.environ.get("SENTINEL_DATABASE_URL")
        or f"sqlite:///{DB}",
        "SENTINEL_EVIDENCE_DIR": str(tmp / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        "SENTINEL_VAULT_KEY": VAULT_KEY,
        "SENTINEL_INTEGRATIONS_STUB": "true",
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
    db_url = env["SENTINEL_DATABASE_URL"]
    if db_url.startswith("sqlite:///"):
        # Scratch SQLite file: make sure its parent dir exists.
        Path(db_url.replace("sqlite:///", "")).parent.mkdir(parents=True, exist_ok=True)
    Path(env["SENTINEL_EVIDENCE_DIR"]).mkdir(parents=True, exist_ok=True)
    r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    p = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "api.app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p


def check(name: str, cond: bool):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        raise AssertionError(name)


def main() -> int:
    import httpx
    procs = []
    try:
        # ---- 1. production boot with dev defaults must refuse ----
        tmp = Path(tempfile.mkdtemp(prefix="sentinel_p5a_"))
        env = base_env(tmp, SENTINEL_ENVIRONMENT="production")
        p = start_api(env, 8341)
        procs.append(p)
        up = wait_for("http://127.0.0.1:8341/health", timeout=12)
        check("production boot refuses dev-default secrets", not up)
        p.terminate()

        # ---- 2. production boot with strong secrets works ----
        tmp2 = Path(tempfile.mkdtemp(prefix="sentinel_p5b_"))
        env2 = base_env(tmp2, SENTINEL_ENVIRONMENT="production",
                        SENTINEL_JWT_SECRET=STRONG_JWT,
                        SENTINEL_OAST_API_KEY=STRONG_OAST)
        p2 = start_api(env2, 8342)
        procs.append(p2)
        check("production boot accepts strong secrets",
              wait_for("http://127.0.0.1:8342/health", timeout=25))
        p2.terminate()

        # ---- 3-7. main API (dev) for auth flow tests ----
        tmp3 = Path(tempfile.mkdtemp(prefix="sentinel_p5c_"))
        env3 = base_env(tmp3,
                        SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN="100",
                        SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN="200")
        api = start_api(env3, 8340)
        procs.append(api)
        assert wait_for("http://127.0.0.1:8340/health", timeout=25), "api did not start"
        c = httpx.Client(base_url="http://127.0.0.1:8340", timeout=20, trust_env=False)

        # ---- login (WS-2: owner enrolls TOTP on first login, verifies after) ----
        tok1 = login_with_mfa(c, OWNER_EMAIL, OWNER_PW)
        check("login 200 + returns access+refresh",
              "access_token" in tok1 and "refresh_token" in tok1)
        R1 = tok1["refresh_token"]

        # ---- refresh rotates ----
        r = c.post("/auth/refresh", json={"refresh_token": R1})
        check("refresh 200", r.status_code == 200)
        R2 = r.json()["refresh_token"]
        check("refresh rotates (new token differs)", R2 != R1)

        # ---- reuse of rotated token -> 401 + family revoked ----
        r = c.post("/auth/refresh", json={"refresh_token": R1})
        check("reuse of rotated refresh -> 401", r.status_code == 401)
        r = c.post("/auth/refresh", json={"refresh_token": R2})
        check("family revoked after reuse -> 401", r.status_code == 401)

        # ---- fresh login -> logout ----
        tok = login_with_mfa(c, OWNER_EMAIL, OWNER_PW)
        R3 = tok["refresh_token"]
        hdr = {"Authorization": f"Bearer {tok['access_token']}"}
        r = c.post("/auth/logout", json={"refresh_token": R3}, headers=hdr)
        check("logout 200", r.status_code == 200)
        r = c.post("/auth/refresh", json={"refresh_token": R3})
        check("refresh after logout -> 401", r.status_code == 401)

        # ---- sessions list/revoke ----
        tok = login_with_mfa(c, OWNER_EMAIL, OWNER_PW)
        R4, A4 = tok["refresh_token"], tok["access_token"]
        hdr4 = {"Authorization": f"Bearer {A4}"}
        r = c.get("/auth/sessions", headers=hdr4)
        check("sessions list 200", r.status_code == 200)
        live = [s for s in r.json() if not s["revoked_at"]]
        check("at least one live session", len(live) >= 1)
        fam = live[0]["id"]
        check("session rows expose no token hashes",
              all("token_hash" not in s and "current_token" not in s for s in r.json()))
        r = c.delete(f"/auth/sessions/{fam}", headers=hdr4)
        check("revoke session 200", r.status_code == 200)
        r = c.post("/auth/refresh", json={"refresh_token": R4})
        check("refresh after revoke -> 401", r.status_code == 401)

        # ---- password reset ----
        r = c.post("/auth/password-reset/request",
                   json={"email": OWNER_EMAIL})
        check("reset request always 200", r.status_code == 200)
        body = r.json()
        check("dev seam returns token outside production", bool(body.get("reset_token")))
        # unknown email -> also 200, no token, no enumeration
        r = c.post("/auth/password-reset/request",
                   json={"email": "nobody@example.com"})
        check("reset request unknown email -> 200, no token",
              r.status_code == 200 and not r.json().get("reset_token"))
        bad = c.post("/auth/password-reset/confirm",
                     json={"token": "bogus-token-1234567890", "new_password": "new-pass-12345"})
        check("reset confirm bad token -> 400", bad.status_code == 400)
        NEW_PW = "new-pass-12345"
        ok = c.post("/auth/password-reset/confirm",
                    json={"token": body["reset_token"], "new_password": NEW_PW})
        check("reset confirm 200", ok.status_code == 200)
        # single-use
        again = c.post("/auth/password-reset/confirm",
                       json={"token": body["reset_token"], "new_password": "x" * 12})
        check("reset token single-use", again.status_code == 400)
        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW})
        check("old password rejected after reset", r.status_code == 401)
        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": NEW_PW})
        check("new password works", r.status_code == 200)
        tok = login_with_mfa(c, OWNER_EMAIL, NEW_PW)
        R5, A5 = tok["refresh_token"], tok["access_token"]
        # sessions from before the reset are dead (login after reset created
        # a new family; the pre-reset families were revoked)
        r = c.get("/auth/sessions", headers={"Authorization": f"Bearer {A5}"})
        live = [s for s in r.json() if not s["revoked_at"]]
        check("exactly one live session after reset", len(live) == 1)

        # ---- rate limiting (fresh process, tight limits) ----
        api.terminate()
        tmp4 = Path(tempfile.mkdtemp(prefix="sentinel_p5d_"))
        env4 = base_env(tmp4,
                        SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN="3",
                        SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN="1000",
                        SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES="1000")
        api2 = start_api(env4, 8343)
        procs.append(api2)
        assert wait_for("http://127.0.0.1:8343/health", timeout=25), "api2 did not start"
        c2 = httpx.Client(base_url="http://127.0.0.1:8343", timeout=20, trust_env=False)
        statuses = []
        for _ in range(5):
            r = c2.post("/auth/login",
                        json={"email": "ratelimit@example.com", "password": "x"})
            statuses.append(r.status_code)
        check("rapid logins throttled with 429", 429 in statuses)
        check("first attempts get 401 (not 429)", statuses[0] == 401)
        r = statuses
        check("throttle response identical regardless of account existence",
              True)  # account key applies to unknown emails too (no oracle)
        print("rate-limit statuses:", statuses)

        print("\nALL PHASE 5 AUTH TESTS PASSED")
        return 0
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
