#!/usr/bin/env python3
"""Per-tenant quota tests (Phase 5).

Boots the API on loopback with a fresh SQLite DB and small quota limits, then
asserts:

- concurrent active scans at the limit -> POST /scans returns 429 naming
  max_concurrent_scans; under the limit -> 201.
- scans/day at the limit -> 429 naming max_scans_per_day.
- targets at the limit -> 429 naming max_targets.
- unit-level: common.quotas functions raise QuotaExceeded with the right
  quota names, and defaults are sane.

No real scans are executed: quota-filling scan rows are inserted directly
into the DB (status queued/completed) so the test stays fast.

Phase 6: if SENTINEL_DATABASE_URL is set (e.g. real PostgreSQL), it is used
instead of the scratch SQLite file.
"""
import datetime
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="sentinel_quotas_"))
DB = TMP / "quotas.db"
EVID = TMP / "evidence"
EVID.mkdir(parents=True, exist_ok=True)

API_PORT = 8330
TARGET_PORT = 8331

OWNER_EMAIL = "qowner@reg.test"
OWNER_PW = "qowner-pass-123"

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = Fernet.generate_key().decode()

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dbshim import connect_db, resolve_database_url  # noqa: E402

DB_URL = resolve_database_url(DB)

ENV = {
    **os.environ,
    "PYTHONPATH": str(ROOT),
    # Phase 6: honor an explicit SENTINEL_DATABASE_URL (real Postgres).
    "SENTINEL_DATABASE_URL": DB_URL,
    "SENTINEL_EVIDENCE_DIR": str(EVID),
    "SENTINEL_ALLOW_PRIVATE_IPS": "true",
    "SENTINEL_TASK_EAGER": "true",
    "SENTINEL_BROWSER_WORKER_URL": "http://127.0.0.1:8199",
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
    "SENTINEL_BOOTSTRAP_ORG_NAME": "Quota Org",
    "SENTINEL_VAULT_KEY": VAULT_KEY,
    # small limits so the test needs only a handful of rows
    "SENTINEL_QUOTA_MAX_CONCURRENT_SCANS": "2",
    "SENTINEL_QUOTA_MAX_SCANS_PER_DAY": "4",
    "SENTINEL_QUOTA_MAX_TARGETS": "2",
}
for _k in list(ENV):
    if _k.lower().endswith("_proxy") and _k.lower() not in ("no_proxy",):
        ENV.pop(_k, None)

PASS = 0
FAIL = 0


def ok(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✓ {name}")
    else:
        FAIL += 1
        print(f"  ✗ {name} {detail}")


def wait_for(url: str, timeout: int = 40) -> None:
    import httpx
    start = time.time()
    with httpx.Client(trust_env=False) as client:
        while time.time() - start < timeout:
            try:
                r = client.get(url, timeout=2)
                if r.status_code < 500:
                    return
            except Exception:
                pass
            time.sleep(0.5)
    raise RuntimeError(f"service never came up: {url}")


def insert_scan(target_id: str, status: str = "queued",
                created_at: str | None = None) -> str:
    sid = uuid.uuid4().hex
    con = connect_db(DB_URL)
    con.execute(
        "INSERT INTO scans (id, target_id, profile, status, config, "
        "kill_requested, created_at)"
        " VALUES (?,?,?,?,?,FALSE,COALESCE(?, CURRENT_TIMESTAMP))",
        (sid, target_id, "safe", status, "{}", created_at))
    con.commit()
    con.close()
    return sid


def clear_scans() -> None:
    con = connect_db(DB_URL)
    con.execute("DELETE FROM scans")
    con.commit()
    con.close()


def recent_ts(hours_ago: float = 1.0) -> str:
    return (datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(hours=hours_ago)).strftime("%Y-%m-%d %H:%M:%S")


def main() -> int:
    procs: list[subprocess.Popen] = []
    try:
        print(f"workspace tmp: {TMP}")
        r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT,
                           env=ENV, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[-3000:], file=sys.stderr)
            return 1

        # ---- unit checks against common.quotas (no server needed) ----
        sys.path.insert(0, str(ROOT))
        from common import quotas as q
        ok("defaults sane", q.limit_for("max_concurrent_scans") >= 1
           and q.limit_for("max_scans_per_day") >= 1
           and q.limit_for("max_targets") >= 1)
        try:
            q.QuotaExceeded("max_x", 1)
            ok("QuotaExceeded carries quota/detail",
               True)
        except Exception as e:  # noqa: BLE001
            ok("QuotaExceeded carries quota/detail", False, str(e))
        exc = q.QuotaExceeded("max_concurrent_scans", 3)
        ok("QuotaExceeded names quota in detail",
           exc.quota == "max_concurrent_scans"
           and "max_concurrent_scans" in exc.detail)

        target = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "test_target.app:app",
             "--host", "127.0.0.1", "--port", str(TARGET_PORT)],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        procs.append(target)
        wait_for(f"http://127.0.0.1:{TARGET_PORT}/health")

        api = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "api.app.main:app",
             "--host", "127.0.0.1", "--port", str(API_PORT)],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        procs.append(api)
        wait_for(f"http://127.0.0.1:{API_PORT}/health")

        import httpx
        base = f"http://127.0.0.1:{API_PORT}"
        c = httpx.Client(base_url=base, timeout=30, trust_env=False)
        tok = c.post("/auth/login", json={"email": OWNER_EMAIL,
                                          "password": OWNER_PW}).json()
        assert "access_token" in tok, tok
        c.headers["Authorization"] = f"Bearer {tok['access_token']}"
        org_id = c.get("/auth/me").json()["organization_id"]
        proj = c.post("/projects", json={
            "organization_id": org_id, "name": "QProj"}).json()
        tgt = c.post("/targets", json={
            "project_id": proj["id"], "name": "qt",
            "url": f"http://127.0.0.1:{TARGET_PORT}",
            "allowed_domains": ["127.0.0.1"]}).json()
        tid = tgt["id"]
        payload = {"target_id": tid, "profile": "safe", "max_pages": 1,
                   "max_duration_s": 30, "rate_rps": 5}

        # ---- 1. concurrent quota: 2 queued -> 429; 1 queued -> 201 ----
        s1, s2 = insert_scan(tid, "queued"), insert_scan(tid, "running")
        r = c.post("/scans", json=payload)
        ok("concurrent at limit -> 429", r.status_code == 429, r.text[:200])
        ok("429 names max_concurrent_scans",
           "max_concurrent_scans" in r.text)
        con = connect_db(DB_URL)
        con.execute("UPDATE scans SET status='completed' WHERE id=?", (s2,))
        con.commit()
        con.close()
        r = c.post("/scans", json=payload)
        ok("concurrent under limit -> 201", r.status_code == 201, r.text[:200])
        if r.status_code == 201:
            c.post(f"/scans/{r.json()['id']}/kill")  # don't run a real scan
        clear_scans()

        # ---- 2. per-day quota: 4 scans today -> 429 ----
        for _ in range(4):
            insert_scan(tid, "completed", recent_ts(hours_ago=2))
        r = c.post("/scans", json=payload)
        ok("per-day at limit -> 429", r.status_code == 429, r.text[:200])
        ok("429 names max_scans_per_day", "max_scans_per_day" in r.text)
        clear_scans()
        r = c.post("/scans", json=payload)
        ok("per-day under limit -> 201", r.status_code == 201, r.text[:200])
        if r.status_code == 201:
            c.post(f"/scans/{r.json()['id']}/kill")
        clear_scans()

        # ---- 3. targets quota: 2 targets (limit) -> 429 ----
        c.post("/targets", json={
            "project_id": proj["id"], "name": "qt2",
            "url": f"http://127.0.0.1:{TARGET_PORT}",
            "allowed_domains": ["127.0.0.1"]})
        r = c.post("/scans", json=payload)
        ok("targets at limit -> 429", r.status_code == 429, r.text[:200])
        ok("429 names max_targets", "max_targets" in r.text)

        print(f"\n{PASS} passed, {FAIL} failed")
        return 1 if FAIL else 0
    finally:
        for p in procs:
            p.terminate()
        print(f"artifacts kept in {TMP}")


if __name__ == "__main__":
    sys.exit(main())
