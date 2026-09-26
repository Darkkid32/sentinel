#!/usr/bin/env python3
"""WS-E backup/restore drill: prove a real-Postgres pg_dump/pg_restore round-trip.

Boots on REAL Postgres (pgserver binaries, port 8543 by default):
  1. migrate a fresh scratch database
  2. create org/user/project/target, run a real scan against the repo's
     loopback demo target (SENTINEL_TASK_EAGER=true, no Celery needed),
     generating findings + audit rows + auth sessions + refresh-token family
  3. snapshot row counts + findings JSON + audit-chain verification
  4. pg_dump (custom format), DROP + recreate the database, pg_restore
  5. restart the API and verify: counts match, audit chain still verifies,
     refresh-token rotation still works, findings query returns identical rows

Prerequisites: a Postgres server reachable at SENTINEL_DATABASE_URL
(default 127.0.0.1:8543). The script creates its own scratch database
`sentinel_wse_drill` so it never touches other workers' data.

Usage:  ~/workspace/sentinel/.venv/bin/python scripts/test_backup_restore.py
Exit 0 => all checks passed. Prints PASS/FAIL per check.
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OWNER_EMAIL = "drillowner@example.com"
OWNER_PW = "drill-owner-pass-123"
DRILL_DB = "sentinel_wse_drill"

PG_PORT = int(os.environ.get("WSE_PG_PORT", "8543"))
PG_HOST = os.environ.get("WSE_PG_HOST", "127.0.0.1")
API_PORT = int(os.environ.get("WSE_API_PORT", "8650"))
TARGET_PORT = int(os.environ.get("WSE_TARGET_PORT", "8652"))

# pg binaries: prefer the /tmp copy (runnable by the pg user); the .infra
# copy is a fallback that only works when run by root.
_PG_CANDIDATES = [
    Path("/tmp/wse_pginstall/bin"),
    ROOT / ".infra" / "pgserver" / "pgserver" / "pginstall" / "bin",
]


def pg_bin(name: str) -> str:
    for d in _PG_CANDIDATES:
        p = d / name
        if p.exists():
            return str(p)
    raise FileNotFoundError(f"pg binary {name!r} not found in { _PG_CANDIDATES}")


def pg_env() -> dict:
    env = dict(os.environ)
    ld = "/tmp/wse_pginstall/lib:/tmp/wse_pginstall_libs"
    prev = env.get("LD_LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = ld + (":" + prev if prev else "")
    env["PGPASSWORD"] = "sentinel"
    return env


def run_pg_tool(name: str, *args: str, capture: bool = True) -> subprocess.CompletedProcess:
    """Run a libpq client tool (pg_dump/pg_restore/psql/createdb/dropdb)."""
    cmd = [pg_bin(name), "-h", PG_HOST, "-p", str(PG_PORT), "-U", "postgres",
           *args]
    return subprocess.run(cmd, env=pg_env(),
                          capture_output=capture, text=True)


def base_env(tmp: Path) -> dict:
    from cryptography.fernet import Fernet
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "SENTINEL_DATABASE_URL":
            f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{DRILL_DB}",
        "SENTINEL_EVIDENCE_DIR": str(tmp / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        "SENTINEL_VAULT_KEY": Fernet.generate_key().decode(),
        "SENTINEL_JWT_SECRET": secrets.token_urlsafe(64),
        "SENTINEL_OAST_API_KEY": secrets.token_urlsafe(32),
        "SENTINEL_INTEGRATIONS_STUB": "true",
    }
    for k in list(env):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            env.pop(k, None)
    return env


RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    RESULTS.append((name, cond, detail))
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail else ""))
    return cond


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


def wait_scan(client, scan_id: str, headers: dict, timeout: int = 420) -> dict:
    start = time.time()
    while time.time() - start < timeout:
        r = client.get(f"/scans/{scan_id}", headers=headers, timeout=15)
        if r.status_code != 200:
            raise RuntimeError(f"GET /scans/{scan_id} -> {r.status_code}: {r.text[:500]}")
        st = r.json()
        if st["status"] in ("completed", "failed", "killed"):
            return st
        time.sleep(3)
    raise TimeoutError(f"scan {scan_id} did not finish in {timeout}s")


COUNT_TABLES = ["organizations", "users", "projects", "targets", "scans",
                "scan_tasks", "endpoints", "findings", "audit_log",
                "auth_sessions", "password_reset_tokens"]


def row_counts() -> dict:
    from sqlalchemy import create_engine, text
    eng = create_engine(
        f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{DRILL_DB}")
    counts = {}
    with eng.connect() as conn:
        for t in COUNT_TABLES:
            counts[t] = conn.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar()
    eng.dispose()
    return counts


def verify_chain(org_id: str) -> dict:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from common.audit import verify_audit_chain
    eng = create_engine(
        f"postgresql+psycopg2://sentinel:sentinel@{PG_HOST}:{PG_PORT}/{DRILL_DB}")
    sess = sessionmaker(bind=eng)()
    try:
        return verify_audit_chain(sess, org_id)
    finally:
        sess.close()
        eng.dispose()


def main() -> int:
    import httpx
    procs: list[subprocess.Popen] = []
    tmp = Path(tempfile.mkdtemp(prefix="sentinel_wse_drill_"))
    env = base_env(tmp)
    timings: dict[str, float] = {}
    t0 = time.time()
    try:
        # ---- 0. postgres reachable? ----
        r = run_pg_tool("pg_isready")
        check("postgres reachable", r.returncode == 0, r.stdout.strip())

        # ---- 1. fresh scratch database + migrations ----
        # PG16: a fresh database's public schema is not writable by a
        # non-owner role, so create it owned by the app role.
        run_pg_tool("dropdb", DRILL_DB)  # idempotent: ignore failure
        r = run_pg_tool("createdb", "-O", "sentinel", DRILL_DB)
        check("create scratch db", r.returncode == 0, r.stderr.strip()[:200])
        t = time.time()
        mr = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT,
                            env=env, capture_output=True, text=True)
        timings["migrate_s"] = round(time.time() - t, 1)
        (tmp / "migrate.log").write_text(mr.stdout + "\n--- STDERR ---\n" + mr.stderr)
        check("migrations apply on real postgres", mr.returncode == 0,
              mr.stderr.strip()[-300:] if mr.returncode else
              f"{timings['migrate_s']}s (log: {tmp}/migrate.log)")

        # ---- 2. demo target + API ----
        target = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "test_target.app:app",
             "--host", "127.0.0.1", "--port", str(TARGET_PORT)],
            cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(target)
        check("demo target up", wait_for(f"http://127.0.0.1:{TARGET_PORT}/"))

        api = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "api.app.main:app",
             "--host", "127.0.0.1", "--port", str(API_PORT)],
            cwd=ROOT, env=env,
            stdout=open(tmp / "api1.log", "w"), stderr=subprocess.STDOUT)
        procs.append(api)
        check("api up (real postgres)", wait_for(f"http://127.0.0.1:{API_PORT}/health", 45))

        c = httpx.Client(base_url=f"http://127.0.0.1:{API_PORT}",
                         timeout=30, trust_env=False)

        # ---- 3. bootstrap owner login + refresh rotation ----
        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW})
        check("login 200", r.status_code == 200, r.text[:200] if r.status_code != 200 else "")
        if r.status_code != 200:
            raise RuntimeError(f"login failed, aborting drill: {r.text[:500]}")
        tok = r.json()
        R1 = tok["refresh_token"]
        r = c.post("/auth/refresh", json={"refresh_token": R1})
        check("refresh rotates pre-dump", r.status_code == 200)
        R2 = r.json()["refresh_token"]
        check("rotated token differs", R2 != R1)
        hdr = {"Authorization": f"Bearer {r.json()['access_token']}"}
        me = c.get("/auth/me", headers=hdr).json()

        # ---- 4. org / project / target ----
        org = c.post("/organizations", json={"name": "Drill Org"}, headers=hdr).json()
        proj = c.post("/projects", json={"organization_id": org["id"], "name": "Drill"},
                      headers=hdr).json()
        tgt = c.post("/targets", json={
            "project_id": proj["id"], "name": "demo",
            "url": f"http://127.0.0.1:{TARGET_PORT}",
            "allowed_domains": ["127.0.0.1"]}, headers=hdr).json()
        check("org/project/target created", all(k in org and k in proj and k in tgt
              for k in ("id",)), f"org={org['id'][:8]}")

        # ---- 5. real scan (eager, in-process) ----
        t = time.time()
        scan = c.post("/scans", json={
            "target_id": tgt["id"], "profile": "safe", "max_pages": 3,
            "max_duration_s": 180, "rate_rps": 20}, headers=hdr).json()
        st = wait_scan(c, scan["id"], hdr)
        timings["scan_s"] = round(time.time() - t, 1)
        check("scan completed", st["status"] == "completed",
              f"status={st['status']} in {timings['scan_s']}s")
        findings = c.get(f"/scans/{scan['id']}/findings", headers=hdr).json()
        check("scan produced findings", len(findings) > 0, f"n={len(findings)}")

        # ---- 6. pre-dump snapshot ----
        before_counts = row_counts()
        chain = verify_chain(org["id"])
        check("audit chain verifies pre-dump", chain["ok"], f"checked={chain['checked']}")
        findings_json = json.dumps(sorted(findings, key=lambda f: f["id"]),
                                   sort_keys=True)
        print(f"pre-dump counts: {before_counts}")

        # ---- 7. pg_dump (custom format) ----
        dump_path = tmp / "sentinel_drill.dump"
        t = time.time()
        r = subprocess.run([pg_bin("pg_dump"), "-h", PG_HOST, "-p", str(PG_PORT),
                            "-U", "postgres", "-Fc", "-f", str(dump_path), DRILL_DB],
                           env=pg_env(), capture_output=True, text=True)
        timings["dump_s"] = round(time.time() - t, 1)
        dump_size = dump_path.stat().st_size if dump_path.exists() else 0
        check("pg_dump -Fc succeeds", r.returncode == 0 and dump_size > 0,
              f"{dump_size/1024:.1f} KiB in {timings['dump_s']}s")

        # ---- 8. drop + recreate + pg_restore ----
        api.terminate(); api.wait(timeout=15)
        procs.remove(api)
        r = run_pg_tool("dropdb", DRILL_DB)
        check("dropdb", r.returncode == 0, r.stderr.strip()[:200])
        r = run_pg_tool("createdb", "-O", "sentinel", DRILL_DB)
        check("recreatedb", r.returncode == 0, r.stderr.strip()[:200])
        t = time.time()
        r = subprocess.run([pg_bin("pg_restore"), "-h", PG_HOST, "-p", str(PG_PORT),
                            "-U", "postgres", "-d", DRILL_DB, str(dump_path)],
                           env=pg_env(), capture_output=True, text=True)
        timings["restore_s"] = round(time.time() - t, 1)
        check("pg_restore succeeds", r.returncode == 0,
              r.stderr.strip()[-300:] or f"{timings['restore_s']}s")

        # ---- 9. restart API on the restored DB ----
        api2 = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "api.app.main:app",
             "--host", "127.0.0.1", "--port", str(API_PORT)],
            cwd=ROOT, env=env,
            stdout=open(tmp / "api2.log", "w"), stderr=subprocess.STDOUT)
        procs.append(api2)
        check("api restarts on restored db",
              wait_for(f"http://127.0.0.1:{API_PORT}/health", 45))

        # ---- 10. verify restored state ----
        after_counts = row_counts()
        check("row counts match after restore", after_counts == before_counts,
              f"before={before_counts} after={after_counts}")
        chain2 = verify_chain(org["id"])
        check("audit chain verifies after restore",
              chain2["ok"] and chain2["checked"] == chain["checked"],
              f"checked={chain2['checked']}")
        r = c.post("/auth/refresh", json={"refresh_token": R2})
        check("refresh-token family survives restore (rotation works)",
              r.status_code == 200 and r.json()["refresh_token"] != R2,
              f"status={r.status_code}")
        r = c.post("/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW})
        check("password login works after restore", r.status_code == 200)
        hdr2 = {"Authorization": f"Bearer {r.json()['access_token']}"}
        findings2 = c.get(f"/scans/{scan['id']}/findings", headers=hdr2).json()
        findings2_json = json.dumps(sorted(findings2, key=lambda f: f["id"]),
                                    sort_keys=True)
        check("findings query identical after restore",
              findings2_json == findings_json, f"n={len(findings2)}")
        st2 = c.get(f"/scans/{scan['id']}", headers=hdr2).json()
        check("scan row intact after restore",
              st2["status"] == "completed" and abs((st2["risk_score"] or 0) -
              (st["risk_score"] or 0)) < 1e-9,
              f"risk_score={st2['risk_score']}")
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass

    timings["total_s"] = round(time.time() - t0, 1)
    print(f"\ntimings: {timings}")
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{'='*60}\n{len(RESULTS)-len(failed)}/{len(RESULTS)} checks passed"
          f" in {timings['total_s']}s")
    if failed:
        print("FAILED:", failed)
        return 1
    print("BACKUP/RESTORE DRILL: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
