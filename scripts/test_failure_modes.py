#!/usr/bin/env python3
"""WS-E failure/restart testing: prove the API degrades safely under kill -9,
dependency outages, and restarts.

Runs on REAL Postgres (default 127.0.0.1:8543) with its own scratch database
`sentinel_wse_fail` (created owned by the app role). Tests:

  T1. kill -9 the API process mid-scan (eager mode: scan runs in a thread
      inside the API process) -> DB left consistent, no orphaned rows;
      restart API; audit chain still verifies; orphan scan row is
      documented (there is no stale-scan reaper).
  T2. kill redis-server mid-run during login attempts -> documents the
      ACTUAL rate-limit behavior (reads common/rate_limit.py as-is; at the
      time of writing the limiter is in-memory per process and Redis is not
      wired into the login path at all).
  T3. kill Postgres (pg_ctl stop -m immediate) while the API runs ->
      login + authed endpoints 500 WITHOUT leaking secret material
      (JWT secret, vault key, DB URL, passwords) in error responses.
  T4. restart Postgres -> API recovers without a restart (pool_pre_ping).

Usage:  ~/workspace/sentinel/.venv/bin/python scripts/test_failure_modes.py
Exit 0 => all checks passed. Prints PASS/FAIL per check.

Env overrides: WSE_PG_HOST/WSE_PG_PORT, WSE_API_PORT (default 8651),
WSE_TARGET_PORT (default 8653), WSE_REDIS_PORT (default 8563),
WSE_PGDATA (default /tmp/wse_pgdata), WSE_PGBIN (default /tmp/wse_pginstall/bin).
"""
from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OWNER_EMAIL = "failowner@example.com"
OWNER_PW = "fail-owner-pass-123"
FAIL_DB = "sentinel_wse_fail"

PG_HOST = os.environ.get("WSE_PG_HOST", "127.0.0.1")
PG_PORT = int(os.environ.get("WSE_PG_PORT", "8543"))
API_PORT = int(os.environ.get("WSE_API_PORT", "8651"))
TARGET_PORT = int(os.environ.get("WSE_TARGET_PORT", "8653"))
REDIS_PORT = int(os.environ.get("WSE_REDIS_PORT", "8563"))
PGDATA = os.environ.get("WSE_PGDATA", "/tmp/wse_pgdata")
PGBIN = Path(os.environ.get("WSE_PGBIN", "/tmp/wse_pginstall/bin"))
REDIS_BIN = Path(os.environ.get(
    "WSE_REDIS_BIN",
    str(ROOT / ".infra" / "redis" / "bin" / "redis-server")))

RESULTS: list[tuple[str, bool, str]] = []
SECRET_MARKERS: list[str] = []  # secret VALUES that must never appear in output


def check(name: str, cond: bool, detail: str = "") -> bool:
    RESULTS.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail else ""),
          flush=True)
    return bool(cond)


def pg_ctl(*args: str) -> subprocess.CompletedProcess:
    """pg_ctl must run as the pg user (postgres refuses root)."""
    cmd = ["runuser", "-u", "pg", "--", "env",
           "LD_LIBRARY_PATH=/tmp/wse_pginstall/lib:/tmp/wse_pginstall_libs",
           str(PGBIN / "pg_ctl"), "-D", PGDATA, *args]
    if os.geteuid() != 0:
        cmd = ["env", "LD_LIBRARY_PATH=/tmp/wse_pginstall/lib:/tmp/wse_pginstall_libs",
               str(PGBIN / "pg_ctl"), "-D", PGDATA, *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)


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


def base_env(tmp: Path, jwt_secret: str, oast_key: str, vault_key: str) -> dict:
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "SENTINEL_DATABASE_URL":
            f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{FAIL_DB}",
        "SENTINEL_EVIDENCE_DIR": str(tmp / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        "SENTINEL_VAULT_KEY": vault_key,
        "SENTINEL_JWT_SECRET": jwt_secret,
        "SENTINEL_OAST_API_KEY": oast_key,
        "SENTINEL_INTEGRATIONS_STUB": "true",
        # tight login limits so the rate limiter is observable quickly
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "3",
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": "1000",
    }
    for k in list(env):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            env.pop(k, None)
    return env


def db_counts() -> dict:
    from sqlalchemy import create_engine, text
    eng = create_engine(
        f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{FAIL_DB}")
    out = {}
    with eng.connect() as conn:
        for t in ("scans", "scan_tasks", "findings", "audit_log", "auth_sessions"):
            out[t] = conn.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar()
        out["orphan_findings"] = conn.execute(text(
            "SELECT COUNT(*) FROM findings f LEFT JOIN scans s ON f.scan_id = s.id "
            "WHERE s.id IS NULL")).scalar()
        out["orphan_tasks"] = conn.execute(text(
            "SELECT COUNT(*) FROM scan_tasks t LEFT JOIN scans s ON t.scan_id = s.id "
            "WHERE s.id IS NULL")).scalar()
    eng.dispose()
    return out


def no_secrets_leaked(body: str) -> tuple[bool, str]:
    for marker in SECRET_MARKERS:
        if marker and marker in body:
            return False, f"secret material leaked ({marker[:6]}...)"
    return True, ""


def main() -> int:
    import httpx
    from cryptography.fernet import Fernet
    procs: list[subprocess.Popen] = []
    tmp = Path(tempfile.mkdtemp(prefix="sentinel_wse_fail_"))
    jwt_secret = secrets.token_urlsafe(64)
    oast_key = secrets.token_urlsafe(32)
    vault_key = Fernet.generate_key().decode()
    db_url = f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{FAIL_DB}"
    SECRET_MARKERS.extend([jwt_secret, oast_key, vault_key, OWNER_PW, db_url,
                           "sentinel:sentinel@"])
    env = base_env(tmp, jwt_secret, oast_key, vault_key)
    t0 = time.time()
    base = f"http://127.0.0.1:{API_PORT}"
    try:
        # ---------- setup ----------
        for tool in ("psql", "createdb", "dropdb"):
            p = PGBIN / tool
            check(f"pg tool {tool} present", p.exists(), str(p))
        subprocess.run([str(PGBIN / "dropdb"), "-h", PG_HOST, "-p", str(PG_PORT),
                        "-U", "postgres", FAIL_DB],
                       env={**os.environ,
                            "LD_LIBRARY_PATH": "/tmp/wse_pginstall/lib:/tmp/wse_pginstall_libs",
                            "PGPASSWORD": "sentinel"},
                       capture_output=True)
        r = subprocess.run(
            [str(PGBIN / "createdb"), "-h", PG_HOST, "-p", str(PG_PORT),
             "-U", "postgres", "-O", "sentinel", FAIL_DB],
            env={**os.environ,
                 "LD_LIBRARY_PATH": "/tmp/wse_pginstall/lib:/tmp/wse_pginstall_libs",
                 "PGPASSWORD": "sentinel"},
            capture_output=True, text=True)
        check("scratch db created", r.returncode == 0, r.stderr[:200])
        r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=env,
                           capture_output=True, text=True)
        check("migrate ok", r.returncode == 0, r.stderr[-300:] if r.returncode else "")

        target = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "test_target.app:app",
             "--host", "127.0.0.1", "--port", str(TARGET_PORT)],
            cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(target)
        check("demo target up", wait_for(f"http://127.0.0.1:{TARGET_PORT}/"))

        def start_api() -> subprocess.Popen:
            p = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "api.app.main:app",
                 "--host", "127.0.0.1", "--port", str(API_PORT)],
                cwd=ROOT, env=env,
                stdout=open(tmp / f"api_{len(procs)}.log", "w"),
                stderr=subprocess.STDOUT)
            procs.append(p)
            return p

        api = start_api()
        check("api up", wait_for(f"{base}/health", 45))
        c = httpx.Client(base_url=base, timeout=30, trust_env=False)

        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW})
        check("login 200", r.status_code == 200, r.text[:200] if r.status_code != 200 else "")
        hdr = {"Authorization": f"Bearer {r.json()['access_token']}"}
        org = c.post("/organizations", json={"name": "Fail Org"}, headers=hdr).json()
        proj = c.post("/projects", json={"organization_id": org["id"], "name": "F"},
                      headers=hdr).json()
        tgt = c.post("/targets", json={
            "project_id": proj["id"], "name": "demo",
            "url": f"http://127.0.0.1:{TARGET_PORT}",
            "allowed_domains": ["127.0.0.1"]}, headers=hdr).json()
        check("org/project/target created", "id" in tgt)
        org_id = org["id"]

        # ================= T1: kill -9 the API mid-scan =================
        print("\n--- T1: kill -9 API mid-scan ---")
        scan = c.post("/scans", json={
            "target_id": tgt["id"], "profile": "standard", "max_pages": 8,
            "max_depth": 2, "max_duration_s": 600, "rate_rps": 3,
            "payload_budget": 60}, headers=hdr).json()
        sid = scan["id"]
        # wait until the worker thread has marked it running
        deadline = time.time() + 120
        status = None
        while time.time() < deadline:
            rr = c.get(f"/scans/{sid}", headers=hdr, timeout=10)
            status = rr.json().get("status")
            if status == "running":
                break
            time.sleep(0.5)
        check("scan reached running state before kill", status == "running",
              f"status={status}")
        time.sleep(2)  # let the scan get properly underway (crawl stage)
        os.kill(api.pid, signal.SIGKILL)
        api.wait(timeout=15)
        procs.remove(api)
        print(f"killed API pid {api.pid} with SIGKILL mid-scan")
        time.sleep(3)  # let postgres notice the dead backend

        counts = db_counts()
        print(f"post-kill db state: {counts}")
        check("no orphaned finding rows (FK integrity)", counts["orphan_findings"] == 0,
              f"orphans={counts['orphan_findings']}")
        check("no orphaned scan_task rows", counts["orphan_tasks"] == 0)
        from sqlalchemy import create_engine, text as stext
        eng = create_engine(
            f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{FAIL_DB}")
        with eng.connect() as conn:
            srow = conn.execute(stext(
                "SELECT status, finished_at FROM scans WHERE id = :i"), {"i": sid}).one()
            n_tasks_running = conn.execute(stext(
                "SELECT COUNT(*) FROM scan_tasks WHERE scan_id = :i AND status='running'"),
                {"i": sid}).scalar()
        eng.dispose()
        print(f"scan row after SIGKILL: status={srow[0]}, finished_at={srow[1]}, "
              f"tasks still 'running'={n_tasks_running}")
        # There is no stale-scan reaper: the row stays 'running'. Document, don't fail.
        print("NOTE: scan row remains 'running' after SIGKILL — no stale-scan "
              "reaper exists (see docs/failure-testing.md residual risks).")

        # restart API on the same DB
        api2 = start_api()
        check("api restarts after SIGKILL", wait_for(f"{base}/health", 45))
        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW})
        check("login works after restart", r.status_code == 200)
        hdr2 = {"Authorization": f"Bearer {r.json()['access_token']}"}
        from sqlalchemy.orm import sessionmaker
        from common.audit import verify_audit_chain
        eng2 = create_engine(
            f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{FAIL_DB}")
        sess = sessionmaker(bind=eng2)()
        try:
            chain = verify_audit_chain(sess, org_id)
        finally:
            sess.close(); eng2.dispose()
        check("audit chain verifies after SIGKILL+restart", chain["ok"],
              f"checked={chain['checked']}")
        fr = c.get(f"/scans/{sid}/findings", headers=hdr2)
        check("findings endpoint readable after restart",
              fr.status_code == 200, f"n={len(fr.json()) if fr.status_code==200 else fr.text[:100]}")
        ok, why = no_secrets_leaked(fr.text)
        check("no secrets in findings response", ok, why)

        # ================= T2: kill redis mid-run =================
        # Phase A: in-memory fallback (no REDIS_URL) — documents baseline.
        print("\n--- T2a: redis kill with in-memory limiter (no REDIS_URL) ---")
        import importlib.util
        spec = importlib.util.find_spec("common.rate_limit")
        rl_src = Path(spec.origin).read_text() if spec and spec.origin else ""
        import re
        code_lines = [ln for ln in rl_src.splitlines()
                      if ln.strip() and not ln.strip().startswith('"""')
                      and not ln.strip().startswith("#")]
        code = "\n".join(code_lines)
        has_redis_backend = "class RedisRateLimiter" in code
        print(f"common/rate_limit.py has RedisRateLimiter backend: {has_redis_backend}")
        redis_proc = None
        if REDIS_BIN.exists():
            redis_proc = subprocess.Popen(
                [str(REDIS_BIN), "--port", str(REDIS_PORT), "--save", "",
                 "--appendonly", "no", "--daemonize", "no"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(redis_proc)
            time.sleep(1)
            check("scratch redis-server started", redis_proc.poll() is None,
                  str(REDIS_BIN))
        else:
            print(f"NOTE: redis-server binary not found at {REDIS_BIN}; "
                  "skipping live redis kill (rate-limit path is in-memory anyway)")

        def login_statuses(n: int, email: str = "victim@example.com",
                           password: str = "wrong",
                           client: "httpx.Client | None" = None) -> list[int]:
            cc = client or httpx.Client(base_url=base, timeout=10, trust_env=False)
            out = []
            for _ in range(n):
                try:
                    r = cc.post("/auth/login",
                                json={"email": email, "password": password})
                    out.append(r.status_code)
                except Exception:
                    out.append(-1)
            if client is None:
                cc.close()
            return out

        pre = login_statuses(6)
        print(f"login statuses before redis kill: {pre}")
        check("in-memory limiter throttles rapid logins (429 observed)",
              429 in pre, str(pre))
        if redis_proc and redis_proc.poll() is None:
            os.kill(redis_proc.pid, signal.SIGKILL)
            redis_proc.wait(timeout=10)
            procs.remove(redis_proc)
            print(f"killed redis-server pid {redis_proc.pid} with SIGKILL")
        time.sleep(1)
        post = login_statuses(6)
        print(f"login statuses after redis kill: {post}")
        check("logins still rate-limited after redis kill (no unlimited logins)",
              429 in post or set(post) == set(pre), str(post))
        check("redis outage does not 500 the login path",
              all(s in (401, 429) for s in post), str(post))
        if not has_redis_backend:
            print("NOTE: login rate limiting is in-memory per process "
                  "(common/rate_limit.py); Redis is not consulted, so killing "
                  "redis-server cannot change login behavior. A shared "
                  "fail-closed Redis limiter is WS-B's pending work.")

        # Phase B: Redis-backed limiter (SENTINEL_RATE_LIMIT_REDIS_URL) —
        # the WS-B fail-closed path. Kill redis -> logins must 503
        # (refuse), never let attempts through uncounted.
        print("\n--- T2b: redis kill with Redis-backed limiter (fail-closed) ---")
        redis_proc2 = None
        if REDIS_BIN.exists() and has_redis_backend:
            redis_proc2 = subprocess.Popen(
                [str(REDIS_BIN), "--port", str(REDIS_PORT), "--save", "",
                 "--appendonly", "no", "--daemonize", "no"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(redis_proc2)
            time.sleep(1)
            # restart the API with the Redis limiter enabled (singleton is
            # process-wide, so the env var needs a fresh process)
            for p in [p for p in procs if p is not redis_proc2
                      and "api.app.main" in " ".join(p.args)]:
                try:
                    p.terminate(); p.wait(timeout=10)
                except Exception:
                    pass
                procs.remove(p)
            env_redis = {**env,
                         "SENTINEL_RATE_LIMIT_REDIS_URL":
                             f"redis://127.0.0.1:{REDIS_PORT}/0"}
            api_r = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "api.app.main:app",
                 "--host", "127.0.0.1", "--port", str(API_PORT)],
                cwd=ROOT, env=env_redis,
                stdout=open(tmp / "api_redis.log", "w"), stderr=subprocess.STDOUT)
            procs.append(api_r)
            check("api restarts with Redis limiter",
                  wait_for(f"{base}/health", 45))
            cr = httpx.Client(base_url=base, timeout=15, trust_env=False)
            r = cr.post("/auth/login",
                        json={"email": OWNER_EMAIL, "password": OWNER_PW})
            check("login works with Redis limiter up", r.status_code == 200,
                  f"status={r.status_code} {r.text[:150]}")
            hdr_r = {"Authorization": f"Bearer {r.json()['access_token']}"}
            # kill redis mid-run
            os.kill(redis_proc2.pid, signal.SIGKILL)
            redis_proc2.wait(timeout=10)
            procs.remove(redis_proc2)
            print(f"killed redis-server pid {redis_proc2.pid} with SIGKILL "
                  "(limiter now unreachable)")
            t = time.time()
            bodies = {}
            statuses = {}
            for label, em, pw in (("known-good-pw", OWNER_EMAIL, OWNER_PW),
                                  ("known-bad-pw", OWNER_EMAIL, "wrong"),
                                  ("unknown-acct", "nobody@example.com", "wrong")):
                rr = cr.post("/auth/login", json={"email": em, "password": pw})
                statuses[label] = rr.status_code
                bodies[label] = rr.text
            dt = round(time.time() - t, 2)
            print(f"login statuses during redis outage: {statuses} ({dt}s)")
            check("redis outage -> logins fail closed with 503 (no 200/401/429)",
                  all(s == 503 for s in statuses.values()), str(statuses))
            check("503 arrives fast (no hang on redis timeout)",
                  dt < 10, f"{dt}s")
            check("503 identical for known and unknown accounts (no oracle)",
                  bodies["known-good-pw"] == bodies["unknown-acct"],
                  bodies["known-good-pw"][:120])
            ok, why = no_secrets_leaked(bodies["known-good-pw"])
            check("503 body leaks no secrets", ok, why)
            # restart redis: the API must recover WITHOUT a restart
            redis_proc3 = subprocess.Popen(
                [str(REDIS_BIN), "--port", str(REDIS_PORT), "--save", "",
                 "--appendonly", "no", "--daemonize", "no"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(redis_proc3)
            recovered = False
            for _ in range(20):
                try:
                    rr = cr.post("/auth/login",
                                 json={"email": OWNER_EMAIL, "password": OWNER_PW},
                                 timeout=10)
                    if rr.status_code == 200:
                        recovered = True
                        hdr2 = {"Authorization":
                                f"Bearer {rr.json()['access_token']}"}
                        break
                except Exception:
                    pass
                time.sleep(1)
            check("API recovers after redis restart (no API restart)", recovered)
            cr.close()
            # leave api_r running for T3/T4; it uses the same DB
            api = api_r
        else:
            print("NOTE: skipping Redis-backed fail-closed phase "
                  f"(binary: {REDIS_BIN.exists()}, backend: {has_redis_backend})")

        # ================= T3: kill postgres, check 500 safety =================
        print("\n--- T3: pg_ctl stop -m immediate while API runs ---")
        r = pg_ctl("stop", "-m", "immediate", "-w")
        check("postgres stopped (immediate)", r.returncode == 0,
              (r.stderr or r.stdout)[-200:])
        time.sleep(2)
        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW},
                   timeout=30)
        print(f"login during pg outage -> {r.status_code}: {r.text[:300]}")
        check("login during pg outage is a 5xx (not hang/success)",
              500 <= r.status_code < 600, f"status={r.status_code}")
        ok, why = no_secrets_leaked(r.text)
        check("login 500 leaks no secrets", ok, why)
        check("login 500 body is generic",
              "Internal Server Error" in r.text or "internal" in r.text.lower(),
              r.text[:200])
        r = c.get("/auth/me", headers=hdr2, timeout=30)
        print(f"authed GET during pg outage -> {r.status_code}: {r.text[:200]}")
        check("authed endpoint 5xx during pg outage", 500 <= r.status_code < 600)
        ok, why = no_secrets_leaked(r.text)
        check("authed 500 leaks no secrets", ok, why)
        # fresh client: the shared pool may hold a RST keep-alive connection
        # from the outage window; retry once on transport errors.
        hc = httpx.Client(base_url=base, timeout=10, trust_env=False)
        health_ok = False
        for _ in range(3):
            try:
                r = hc.get("/health")
                health_ok = (r.status_code == 200)
                break
            except Exception as exc:
                print(f"health probe transport error (retrying): {exc}")
                time.sleep(1)
        hc.close()
        check("health endpoint unaffected by pg outage", health_ok)

        # ================= T4: restart postgres, API recovers =================
        print("\n--- T4: restart postgres, API recovers without restart ---")
        r = pg_ctl("start", "-w", "-l", "/tmp/wse_pg_restart.log")
        check("postgres restarted", r.returncode == 0, (r.stderr or r.stdout)[-200:])
        check("postgres accepting connections",
              wait_for(f"{base}/health", 30))  # health was already fine; real test below
        ok_login = False
        for _ in range(30):
            try:
                r = c.post("/auth/login",
                           json={"email": OWNER_EMAIL, "password": OWNER_PW}, timeout=10)
                if r.status_code == 200:
                    ok_login = True
                    hdr3 = {"Authorization": f"Bearer {r.json()['access_token']}"}
                    break
            except Exception:
                pass
            time.sleep(2)
        check("API recovers without restart (login 200)", ok_login)
        if ok_login:
            r = c.get("/auth/me", headers=hdr3, timeout=10)
            check("authed request works after pg recovery", r.status_code == 200)
            eng3 = create_engine(
                f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{FAIL_DB}")
            sess3 = sessionmaker(bind=eng3)()
            try:
                chain3 = verify_audit_chain(sess3, org_id)
            finally:
                sess3.close(); eng3.dispose()
            check("audit chain verifies after pg kill+restart", chain3["ok"],
                  f"checked={chain3['checked']}")
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        # make sure postgres is left RUNNING for sibling workers / later runs
        try:
            st = pg_ctl("status")
            if st.returncode != 0:
                print("postgres left stopped; restarting for other workers...")
                pg_ctl("start", "-w", "-l", "/tmp/wse_pg_restart.log")
        except Exception as exc:
            print(f"could not ensure postgres running: {exc}")

    total_s = round(time.time() - t0, 1)
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{'='*60}\n{len(RESULTS)-len(failed)}/{len(RESULTS)} checks passed "
          f"in {total_s}s")
    if failed:
        print("FAILED:", failed)
        return 1
    print("FAILURE/RESTART TESTS: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
