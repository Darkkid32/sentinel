#!/usr/bin/env python3
"""WS-1 live proof: stale-scan reaper + Redis durability on REAL staging.

Runs against the staging topology (scripts/staging_topology.sh) with real
PostgreSQL, real Redis (AOF appendfsync everysec + RDB), real Celery
workers/beat, real OAST, and the real browser worker. NO mocks anywhere.

Scenarios (each prints PASS/FAIL with evidence):
  T1  worker SIGKILL mid-scan -> heartbeat TTL expires -> the reaper marks
      the scan failed, interrupts the active ScanTask, writes the
      scan.stale_reaped audit event, and auto-retries the safe stage (crawl)
      as a clone. The clone runs to completion on a fresh worker. A manual
      re-dispatch of the original task id is refused by the terminal-state
      redelivery guard (scan.redelivery_skipped audit).
  T2  Redis FLUSHALL (total data loss) -> the worker fences itself via
      _LeaseLost: the scan row stays `running` with finished_at NULL and no
      scan.killed audit (the worker writes NOTHING terminal). The reaper
      then performs the authoritative failed/interrupted transition + audit,
      and the post-flush retry clone completes on the surviving worker.
  T3  Redis SIGTERM + restart on the same data dir -> AOF/RDB durability:
      a proof marker key, the queued Celery message for a pending scan, and
      the config survive; the scan then runs to completion.
  T4  synthetic stale scan sitting in an unsafe stage (security-checks) ->
      the reaper marks it failed with an explicit-failure error and does
      NOT auto-retry.
  T5  audit hash-chain verification over the touched org.

Exit 0 only if every scenario passes. Leaves staging running; run
scripts/staging_teardown.sh afterwards.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

API = "http://127.0.0.1:8551"
REDIS_PORT = 8555
PIDDIR = "/tmp/staging_pids"
PROOF_WORKER_PID = "/tmp/proof_worker.pid"
PROOF_WORKER_LOG = "/tmp/staging_logs/proof_worker.log"

TARGET_URL = "http://127.0.0.1:8545"

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""),
          flush=True)
    if not ok:
        raise AssertionError(f"{name}: {detail}")


def secrets() -> dict:
    # Later entries win: the topology appends one block per build, and the
    # last block is the live one.
    sec = {}
    for path in ("/tmp/staging_secrets.env", "/tmp/staging_api.env",
                 "/tmp/staging_worker.env"):
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if line and "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        sec[k] = v
        except OSError:
            pass
    return sec


SEC = secrets()

# --------------------------------------------------------------------------
# helpers: http, pg, redis
# --------------------------------------------------------------------------
def api_request(method: str, path: str, token: str | None = None,
                body: dict | None = None) -> tuple[int, dict | str]:
    req = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()[:500]


def pg():
    import psycopg2
    return psycopg2.connect(
        host="127.0.0.1", port=8554, dbname="sentinel_staging",
        user="sentinel_app", password=SEC["PG_APP_PASSWORD"])


def rclient(user: str):
    import redis as redis_lib
    pw = SEC["REDIS_API_PASSWORD"] if user == "api" else SEC["REDIS_WORKER_PASSWORD"]
    return redis_lib.Redis(host="127.0.0.1", port=REDIS_PORT,
                           username=user, password=pw, decode_responses=True)


def wait_until(desc: str, fn, timeout_s: int, interval_s: float = 5.0):
    deadline = time.time() + timeout_s
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timeout waiting for: {desc} (last={last!r})")


def scan_row(scan_id: str) -> dict:
    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, status, error, finished_at, config FROM scans WHERE id=%s",
                    (scan_id,))
        row = cur.fetchone()
        assert row, f"scan {scan_id} not found"
        return {"id": row[0], "status": row[1], "error": row[2],
                "finished_at": row[3], "config": row[4]}


def scan_tasks(scan_id: str) -> list[tuple[str, str]]:
    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT stage, status FROM scan_tasks WHERE scan_id=%s ORDER BY created_at",
                    (scan_id,))
        return [(r[0], r[1]) for r in cur.fetchall()]


def audit_actions(scan_id: str) -> list[str]:
    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT action FROM audit_log WHERE detail->>'scan_id'=%s ORDER BY created_at",
                    (scan_id,))
        return [r[0] for r in cur.fetchall()]


def heartbeat(scan_id: str) -> str | None:
    return rclient("api").get(f"sentinel:worker:heartbeat:{scan_id}")


def port_open() -> bool:
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect(("127.0.0.1", REDIS_PORT))
        return True
    except OSError:
        return False
    finally:
        s.close()


# --------------------------------------------------------------------------
# worker lifecycle (the proof owns the scan worker after T1's SIGKILL)
# --------------------------------------------------------------------------
def _worker_env() -> dict:
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
           "HOME": "/tmp", "PYTHONPATH": ROOT}
    with open("/tmp/staging_worker.env") as fh:
        for line in fh:
            line = line.strip()
            if line and "=" in line:
                k, v = line.split("=", 1)
                env[k] = v.strip('"')
    return env


def worker_start() -> int:
    logf = open(PROOF_WORKER_LOG, "ab")  # noqa: PTH123
    proc = subprocess.Popen(
        [f"{ROOT}/.venv/bin/celery", "-A", "common.celery_app", "worker",
         "--loglevel=info", "-n", "proof-scan-worker@%h",
         "--concurrency=2", "-Q", "celery"],
        cwd=ROOT, env=_worker_env(), stdout=logf, stderr=subprocess.STDOUT,
        start_new_session=True)
    with open(PROOF_WORKER_PID, "w") as fh:
        fh.write(str(proc.pid))

    def ready():
        with open(PROOF_WORKER_LOG, "rb") as fh:  # noqa: PTH123
            return b"ready." in fh.read()[-200000:]

    wait_until("proof worker ready", ready, 60, 2.0)
    return proc.pid


def _tree_pids(pid: int) -> list[int]:
    """pid + all descendants (celery prefork children must die with the parent)."""
    out = subprocess.run(["ps", "-eo", "pid,ppid"], capture_output=True,
                         text=True).stdout.splitlines()
    children: dict[int, list[int]] = {}
    for line in out[1:]:
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            children.setdefault(int(parts[1]), []).append(int(parts[0]))
    seen = [pid]
    stack = [pid]
    while stack:
        cur = stack.pop()
        for c in children.get(cur, []):
            if c not in seen:
                seen.append(c)
                stack.append(c)
    return seen


def _kill_tree(pid: int, sig: int) -> None:
    for p in _tree_pids(pid):
        try:
            os.kill(p, sig)
        except ProcessLookupError:
            pass


def _tree_gone(pid: int) -> bool:
    for p in _tree_pids(pid):
        try:
            os.kill(p, 0)
            return False
        except ProcessLookupError:
            pass
    return True


def worker_stop(pidfile: str) -> None:
    try:
        with open(pidfile) as fh:
            pid = int(fh.read().strip())
    except (OSError, ValueError):
        return
    _kill_tree(pid, signal.SIGTERM)
    for _ in range(100):
        if _tree_gone(pid):
            break
        time.sleep(0.1)
    else:
        _kill_tree(pid, signal.SIGKILL)
    try:
        os.unlink(pidfile)
    except OSError:
        pass


# --------------------------------------------------------------------------
# setup: login, project, target
# --------------------------------------------------------------------------
MFA_SECRET_FILE = "/tmp/ws1_mfa_secret"


def _totp(secret_b32: str) -> str:
    from common.mfa import totp_at
    return totp_at(secret_b32)


def login() -> str:
    """Bootstrap owner login, completing TOTP MFA enrollment on first run."""
    st, body = api_request("POST", "/auth/login", body={
        "email": "owner@staging.local",
        "password": SEC["SENTINEL_BOOTSTRAP_OWNER_PASSWORD"]})
    assert st == 200, f"login failed: {st} {body}"
    if body.get("access_token"):
        return body["access_token"]
    pending = body["mfa_pending_token"]
    if body.get("mfa_setup_required"):
        st, body = api_request("POST", "/auth/mfa/enroll/start",
                               body={"mfa_pending_token": pending})
        assert st == 200, f"mfa enroll/start: {st} {body}"
        secret = body["secret"]
        with open(MFA_SECRET_FILE, "w") as fh:
            fh.write(secret)
        os.chmod(MFA_SECRET_FILE, 0o600)
        code = _totp(secret)
        st, body = api_request("POST", "/auth/mfa/enroll/confirm",
                               body={"mfa_pending_token": pending,
                                     "totp_code": code})
        assert st == 200, f"mfa enroll/confirm: {st} {body}"
        # enrollment done; log in again for a 'verify'-purpose pending token
        st, body = api_request("POST", "/auth/login", body={
            "email": "owner@staging.local",
            "password": SEC["SENTINEL_BOOTSTRAP_OWNER_PASSWORD"]})
        assert st == 200, f"re-login failed: {st} {body}"
        assert body.get("access_token") is None, "expected mfa challenge"
        pending = body["mfa_pending_token"]
        with open(MFA_SECRET_FILE) as fh:
            secret = fh.read().strip()
    else:
        with open(MFA_SECRET_FILE) as fh:
            secret = fh.read().strip()
    # verify (fresh TOTP code; retry once across a 30s boundary)
    for _ in range(3):
        code = _totp(secret)
        st, body = api_request("POST", "/auth/mfa/verify",
                               body={"mfa_pending_token": pending,
                                     "totp_code": code})
        if st == 200 and body.get("access_token"):
            return body["access_token"]
        time.sleep(5)
    raise AssertionError(f"mfa verify failed: {st} {body}")


def setup() -> tuple[str, str, str]:
    token = login()

    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM organizations LIMIT 1")
        org_id = cur.fetchone()[0]
        cur.execute("SELECT id FROM projects WHERE name='ws1-proof'")
        row = cur.fetchone()
    if row:
        project_id = row[0]
    else:
        st, body = api_request("POST", "/projects", token,
                               {"organization_id": org_id, "name": "ws1-proof"})
        assert st == 201, f"project create: {st} {body}"
        project_id = body["id"]

    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM targets WHERE project_id=%s AND url=%s",
                    (project_id, TARGET_URL))
        row = cur.fetchone()
    if row:
        target_id = row[0]
    else:
        st, body = api_request("POST", "/targets", token, {
            "project_id": project_id, "name": "ws1-benign",
            "url": TARGET_URL, "allowed_domains": ["127.0.0.1"]})
        assert st == 201, f"target create: {st} {body}"
        target_id = body["id"]
    return token, project_id, target_id


def create_scan(token: str, target_id: str, **kw) -> str:
    body = {"target_id": target_id, "profile": "standard",
            "max_pages": 20, "max_depth": 2, **kw}
    st, resp = api_request("POST", "/scans", token, body)
    assert st == 201, f"scan create: {st} {resp}"
    return resp["id"]


# --------------------------------------------------------------------------
# T1: worker SIGKILL -> reaper reaps + auto-retries safe stage
# --------------------------------------------------------------------------
def t1_worker_sigkill(token: str, target_id: str) -> None:
    print("\n=== T1: worker SIGKILL mid-scan ===", flush=True)
    with open(f"{PIDDIR}/celery_worker.pid") as fh:
        topo_worker_pid = int(fh.read().strip())

    s1 = create_scan(token, target_id)

    def _running_or_die():
        st = scan_row(s1)["status"]
        if st in ("completed", "failed", "killed"):
            raise AssertionError(
                f"S1 reached terminal state {st} before SIGKILL — test void")
        return st == "running"

    wait_until("S1 running", _running_or_die, 90, 1.0)
    wait_until("S1 heartbeat present", lambda: heartbeat(s1) is not None, 30, 1.0)
    print(f"S1={s1} running, heartbeat owner={heartbeat(s1)}", flush=True)

    # kill the WHOLE worker tree: prefork children run the task and hold the
    # heartbeat refresher; killing only the parent would leave the scan alive.
    _kill_tree(topo_worker_pid, signal.SIGKILL)
    print(f"SIGKILLed topology scan worker tree rooted at pid {topo_worker_pid}",
          flush=True)
    t_kill = time.time()

    def reaped():
        r = scan_row(s1)
        return r if r["status"] == "failed" else None

    r = wait_until("reaper marks S1 failed", reaped, 300, 5.0)
    dt = time.time() - t_kill
    check("T1 reaper marks scan failed", True,
          f"{dt:.0f}s after SIGKILL; error={r['error']!r}")
    check("T1 error names the reaper", "reap" in (r["error"] or "").lower(), r["error"])
    check("T1 finished_at set by reaper", r["finished_at"] is not None)
    check("T1 heartbeat key gone", heartbeat(s1) is None)

    tasks = dict(scan_tasks(s1))
    check("T1 no task left running",
          not [st for st, s in tasks.items() if s == "running"], str(tasks))
    check("T1 active task interrupted",
          any(s == "interrupted" for s in tasks.values()), str(tasks))
    check("T1 completed stages stay done",
          all(s == "done" for st, s in tasks.items() if s != "interrupted"),
          str(tasks))

    acts = audit_actions(s1)
    check("T1 scan.stale_reaped audit written", "scan.stale_reaped" in acts, str(acts))

    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, status, config FROM scans "
                    "WHERE config->>'_reaper_retry_of'=%s", (s1,))
        clones = cur.fetchall()
    check("T1 retry clone created (safe stage)", len(clones) == 1,
          f"clones={[(c[0][:8], c[1]) for c in clones]}")
    c1 = clones[0][0]
    check("T1 clone attempt recorded",
          clones[0][2].get("_reaper_attempt") == 1, str(clones[0][2]))

    # fresh worker runs the clone to completion
    worker_start()

    def done():
        row = scan_row(c1)
        return row if row["status"] in ("completed", "failed") else None

    rc = wait_until("retry clone completes", done, 420, 5.0)
    check("T1 retry clone completed", rc["status"] == "completed",
          f"status={rc['status']} error={rc['error']}")

    # the original scan must not be resurrectable: exercise the
    # terminal-state redelivery guard deterministically by re-dispatching
    # the original scan id through the real task entry point.
    check("T1 original scan still failed", scan_row(s1)["status"] == "failed")
    proc = subprocess.run(
        [f"{ROOT}/.venv/bin/python", "-c",
         "from worker.tasks import run_scan_task;"
         f"run_scan_task.apply(args=['{s1}'])"],
        cwd=ROOT, env=_worker_env(), capture_output=True, text=True, timeout=180)
    check("T1 redelivery guard refuses terminal scan",
          "scan.redelivery_skipped" in audit_actions(s1),
          f"rc={proc.returncode} stderr={proc.stderr[-300:]}")
    check("T1 scan still failed after redelivery", scan_row(s1)["status"] == "failed")


# --------------------------------------------------------------------------
# T2: Redis FLUSHALL -> worker fences, reaper reconciles
# --------------------------------------------------------------------------
def t2_redis_flushall(token: str, target_id: str) -> None:
    print("\n=== T2: Redis FLUSHALL (total data loss) ===", flush=True)
    s2 = create_scan(token, target_id)

    def _running_or_die2():
        st = scan_row(s2)["status"]
        if st in ("completed", "failed", "killed"):
            raise AssertionError(
                f"S2 reached terminal state {st} before FLUSHALL — test void")
        return st == "running"

    wait_until("S2 running", _running_or_die2, 90, 1.0)
    wait_until("S2 heartbeat present", lambda: heartbeat(s2) is not None, 30, 1.0)
    print(f"S2={s2} running with heartbeat", flush=True)

    rclient("api").flushall()
    print("FLUSHALL issued as api redis user", flush=True)
    check("T2 heartbeat wiped by FLUSHALL", heartbeat(s2) is None)

    def fenced():
        with open(PROOF_WORKER_LOG, "rb") as fh:  # noqa: PTH123
            return b"fencing worker" in fh.read()[-200000:]

    wait_until("worker fences via _LeaseLost", fenced, 90, 2.0)
    check("T2 worker fenced (lease lost), task ended", True)

    # the worker must write NOTHING terminal: scan stays running, no finished_at
    time.sleep(30)
    r = scan_row(s2)
    check("T2 worker wrote no terminal state",
          r["status"] == "running" and r["finished_at"] is None,
          f"status={r['status']} finished_at={r['finished_at']}")
    acts = audit_actions(s2)
    check("T2 no scan.killed from worker", "scan.killed" not in acts, str(acts))

    def reaped():
        row = scan_row(s2)
        return row if row["status"] == "failed" else None

    r = wait_until("reaper reconciles S2", reaped, 300, 5.0)
    check("T2 reaper marks scan failed", "reap" in (r["error"] or "").lower(), r["error"])
    tasks = dict(scan_tasks(s2))
    check("T2 active task interrupted",
          any(s == "interrupted" for s in tasks.values()), str(tasks))
    acts = audit_actions(s2)
    check("T2 scan.stale_reaped audit written", "scan.stale_reaped" in acts, str(acts))

    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, status FROM scans WHERE config->>'_reaper_retry_of'=%s", (s2,))
        clones = cur.fetchall()
    check("T2 retry clone dispatched post-flush", len(clones) == 1,
          f"clones={[(c[0][:8], c[1]) for c in clones]}")
    c2 = clones[0][0]

    def done():
        row = scan_row(c2)
        return row if row["status"] in ("completed", "failed") else None

    rc = wait_until("post-flush clone completes", done, 420, 5.0)
    check("T2 post-flush retry clone completed", rc["status"] == "completed",
          f"status={rc['status']} error={rc['error']}")


# --------------------------------------------------------------------------
# T3: Redis SIGTERM + restart -> AOF/RDB durability
# --------------------------------------------------------------------------
def t3_redis_restart(token: str, target_id: str) -> None:
    print("\n=== T3: Redis SIGTERM + restart (durability) ===", flush=True)
    worker_stop(PROOF_WORKER_PID)  # message must wait in the queue

    s3 = create_scan(token, target_id)
    wait_until("S3 queued", lambda: scan_row(s3)["status"] == "queued", 30, 1.0)

    api_r = rclient("api")
    qlen_before = api_r.llen("celery")
    check("T3 scan message queued", qlen_before >= 1, f"llen={qlen_before}")
    raw = api_r.lindex("celery", -1)
    check("T3 queued message is S3's", raw is not None and s3 in raw, (raw or "")[:120])

    marker = f"ws1-proof-{time.time()}"
    api_r.set("sentinel:proof:marker", marker)
    cfg = dict(api_r.config_get("appendonly"))
    check("T3 appendonly enabled pre-kill", cfg.get("appendonly") == "yes", str(cfg))

    with open(f"{PIDDIR}/redis.pid") as fh:
        redis_pid = int(fh.read().strip())
    os.kill(redis_pid, signal.SIGTERM)
    wait_until("redis port closed", lambda: not port_open(), 30, 1.0)
    print("redis SIGTERMed, restarting on the same data dir", flush=True)

    logf = open("/tmp/staging_logs/redis.log", "ab")  # noqa: PTH123
    proc = subprocess.Popen(
        [f"{ROOT}/.infra/redis/redis-server", "--port", str(REDIS_PORT),
         "--bind", "127.0.0.1", "--aclfile", "/tmp/staging_redis.acl",
         "--dir", "/tmp/staging_redis_data",
         "--appendonly", "yes", "--appendfsync", "everysec",
         "--save", "900 1", "--save", "300 10"],
        stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
    with open(f"{PIDDIR}/redis.pid", "w") as fh:
        fh.write(str(proc.pid))

    wait_until("redis port open", port_open, 30, 1.0)
    time.sleep(2)
    api_r2 = rclient("api")
    check("T3 marker key survived restart", api_r2.get("sentinel:proof:marker") == marker)
    check("T3 queued message survived restart",
          api_r2.llen("celery") == qlen_before, f"llen={api_r2.llen('celery')}")
    raw2 = api_r2.lindex("celery", -1)
    check("T3 queued message intact", raw2 is not None and s3 in raw2, (raw2 or "")[:120])
    cfg2 = dict(api_r2.config_get("appendonly"))
    check("T3 appendonly still yes after restart", cfg2.get("appendonly") == "yes")
    api_r2.delete("sentinel:proof:marker")

    worker_start()

    def done():
        row = scan_row(s3)
        return row if row["status"] in ("completed", "failed") else None

    r = wait_until("S3 completes after restart", done, 420, 5.0)
    check("T3 scan completed after redis restart", r["status"] == "completed",
          f"status={r['status']} error={r['error']}")


# --------------------------------------------------------------------------
# T4: unsafe stage -> explicit failure, no auto-retry
# --------------------------------------------------------------------------
def t4_unsafe_stage_no_retry(target_id: str) -> None:
    print("\n=== T4: stale scan at unsafe stage -> explicit failure ===", flush=True)
    import uuid
    s4 = "s4-" + uuid.uuid4().hex[:8]
    with pg() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO scans (id, target_id, profile, status, config, started_at, created_at)"
            " VALUES (%s,%s,'standard','running',%s,"
            " now() - interval '130 seconds', now() - interval '130 seconds')",
            (s4, target_id, json.dumps({"_ws1_heartbeat": True})))
        cur.execute(
            "INSERT INTO scan_tasks (id, scan_id, stage, status, created_at)"
            " VALUES (%s,%s,'security-checks','running', now() - interval '120 seconds')",
            ("t-" + uuid.uuid4().hex[:8], s4))
        conn.commit()
    print(f"synthetic stale scan S4={s4} (security-checks, no live worker)", flush=True)

    def reaped():
        row = scan_row(s4)
        return row if row["status"] == "failed" else None

    r = wait_until("reaper fails S4 explicitly", reaped, 180, 5.0)
    check("T4 unsafe stage -> explicit failure",
          "manual re-run" in (r["error"] or ""), r["error"])
    with pg() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM scans WHERE config->>'_reaper_retry_of'=%s", (s4,))
        n = cur.fetchone()[0]
    check("T4 no auto-retry for unsafe stage", n == 0, f"clones={n}")
    tasks = dict(scan_tasks(s4))
    check("T4 active task interrupted", tasks.get("security-checks") == "interrupted",
          str(tasks))
    with pg() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM scan_tasks WHERE scan_id=%s", (s4,))
        cur.execute("DELETE FROM scans WHERE id=%s", (s4,))
        conn.commit()


# --------------------------------------------------------------------------
# T5: audit chain
# --------------------------------------------------------------------------
def t5_audit_chain() -> None:
    print("\n=== T5: audit chain verification ===", flush=True)
    from common.audit import verify_audit_chain
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    eng = create_engine(
        f"postgresql+psycopg2://sentinel_app:{SEC['PG_APP_PASSWORD']}"
        "@127.0.0.1:8554/sentinel_staging")
    db = sessionmaker(bind=eng)()
    try:
        with pg() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM organizations LIMIT 1")
            org_id = cur.fetchone()[0]
        res = verify_audit_chain(db, org_id)
        check("T5 audit hash chain valid", res.get("ok") is True, str(res)[:200])
    finally:
        db.close()


def main() -> int:
    print("WS-1 live proof against staging topology (real PG/Redis/Celery/OAST)",
          flush=True)
    token, _project_id, target_id = setup()
    print(f"target={target_id}", flush=True)
    try:
        t1_worker_sigkill(token, target_id)
        t2_redis_flushall(token, target_id)
        t3_redis_restart(token, target_id)
        t4_unsafe_stage_no_retry(target_id)
        t5_audit_chain()
    finally:
        worker_stop(PROOF_WORKER_PID)
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
