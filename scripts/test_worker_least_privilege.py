"""WS-3: worker least-privilege proofs — real PostgreSQL + real Redis, no mocks.

Proves, against REAL infrastructure on fresh loopback ports, that a
compromised Sentinel scan worker is contained:

  W  Postgres: the `sentinel_worker` role can write findings/evidence for
     its assigned scan and read its scan-task rows, while representative
     forbidden reads (users, auth_sessions, credential columns, other
     tenants' rows) fail with permission denied / RLS empty sets.
  E  Per-scan credential envelope: build (API side, vault key present) ->
     open (worker side, vault key ABSENT) round-trip; tamper rejection;
     Redis store/fetch with GETDEL semantics.
  R  Redis ACL: the `worker` user can use its queue/result/envelope keys
     but gets NOPERM on other tiers' keys and on dangerous commands.
  O  Task-scoped identity: per-scan OAST API tokens (real oast service) —
     mint with master key, scoped use OK, cross-scan use 403, admin
     endpoints 403, bad key 401.
  S  FULL authenticated scan: a real run_scan() in a subprocess whose
     environment provably lacks SENTINEL_VAULT_KEY (and the god DB URL, JWT
     secret, OAST key), with get_vault() rigged to raise if touched —
     completes green with the role logged in via the envelope.

Usage:
    .venv/bin/python scripts/test_worker_least_privilege.py

The script starts what it needs (scratch Postgres via the pgserver wheel
binaries as the `pg` user, scratch Redis with the rendered worker ACL, the
real OAST service, the hostile login target) on 87xx loopback ports and
stops everything it started. Pre-existing listeners on those ports are
reused for Postgres only (trust auth in the lab); Redis is always started
fresh by this script so the worker password is known.

Exit code nonzero on any FAIL. Prints [PASS]/[FAIL] per check plus counts.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sqlalchemy import text

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PG_PORT = int(os.environ.get("WS3_PG_PORT", "8762"))
REDIS_PORT = int(os.environ.get("WS3_REDIS_PORT", "8763"))
OAST_PORT = int(os.environ.get("WS3_OAST_PORT", "8764"))
DB_NAME = "sentinel_ws3"
ADMIN_URL = f"postgresql+psycopg2://postgres@127.0.0.1:{PG_PORT}/{DB_NAME}"

PGBIN_CANDIDATES = [
    Path("/tmp/ws3_pginstall/bin"),
    Path("/tmp/pgscratch/pgserver/pginstall/bin"),
    ROOT / ".infra" / "pgbin" / "pgserver" / "pginstall" / "bin",
]
REDIS_SERVER = ROOT / ".infra" / "redis" / "bin" / "redis-server"
REDIS_CLI = ROOT / ".infra" / "redis" / "redis-cli"

TMP = Path(tempfile.mkdtemp(prefix="ws3-"))
RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""),
          flush=True)
    return bool(ok)


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_port(port: int, want_open: bool = True, timeout: int = 30) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if port_open(port) == want_open:
            return True
        time.sleep(0.3)
    return False


def find_pgbin() -> Path:
    for p in PGBIN_CANDIDATES:
        if (p / "pg_ctl").exists():
            return p
    raise RuntimeError("pgserver binaries not found; tried " +
                       ", ".join(str(p) for p in PGBIN_CANDIDATES))


# ------------------------------------------------------------------ infra

_started: list[str] = []
_API_REDIS_PW: str | None = None  # set by ensure_redis; for cleanup shutdown


def ensure_pg() -> None:
    """Scratch Postgres on PG_PORT (reused if already listening)."""
    if port_open(PG_PORT):
        print(f"postgres already on {PG_PORT}; reusing", flush=True)
        return
    pgbin = find_pgbin()
    data = TMP / "pgdata"
    data.mkdir(parents=True)
    subprocess.run(["chown", "-R", "pg:pg", str(data)], check=True)
    lib = str(pgbin.parent / "lib")
    r = subprocess.run(
        ["su", "pg", "-s", "/bin/bash", "-c",
         f"LD_LIBRARY_PATH={lib} {pgbin}/initdb -D {data} -U postgres --auth=trust"],
        capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"initdb failed: {r.stderr[-2000:]}")
    sock = TMP / "pgsock"
    sock.mkdir(exist_ok=True)
    subprocess.run(["chown", "-R", "pg:pg", str(sock)], check=True)
    r = subprocess.run(
        ["su", "pg", "-s", "/bin/bash", "-c",
         f"LD_LIBRARY_PATH={lib} {pgbin}/pg_ctl -D {data} "
         f"-l {data}/logfile -o '-p {PG_PORT} -k {sock} "
         f"-c listen_addresses=127.0.0.1' start"],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"pg_ctl start failed: {r.stderr[-2000:]}")
    assert wait_port(PG_PORT), "postgres did not come up"
    _started.append("pg")
    print(f"postgres started on {PG_PORT}", flush=True)


def pg_super(cmd: str) -> subprocess.CompletedProcess:
    pgbin = find_pgbin()
    lib = str(pgbin.parent / "lib")
    env = {"LD_LIBRARY_PATH": lib, "PATH": os.environ["PATH"]}
    return subprocess.run([str(pgbin / "psql"), "-h", "127.0.0.1", "-p",
                           str(PG_PORT), "-U", "postgres", "-d", "postgres",
                           "-v", "ON_ERROR_STOP=1", "-c", cmd],
                          capture_output=True, text=True, timeout=30, env=env)


def ensure_db_and_role() -> str:
    """Create DB, migrate, create sentinel_worker; return the worker DB URL."""
    r = pg_super(f"SELECT 1 FROM pg_database WHERE datname='{DB_NAME}'")
    if "1" not in (r.stdout or ""):
        pg_super(f"CREATE DATABASE {DB_NAME}")
    env = {**os.environ, "SENTINEL_DATABASE_URL": ADMIN_URL}
    r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT,
                       capture_output=True, text=True, timeout=120, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"migrate failed: {r.stderr[-3000:]}")
    r = subprocess.run([sys.executable, "scripts/setup_worker_role.py"],
                       cwd=ROOT, capture_output=True, text=True, timeout=60,
                       env=env)
    if r.returncode != 0:
        raise RuntimeError(f"setup_worker_role failed: {r.stderr[-3000:]}")
    m = re.search(r"SENTINEL_WORKER_DATABASE_URL=(\S+)", r.stdout)
    assert m, "worker URL not printed by setup_worker_role.py"
    return m.group(1)


def ensure_redis() -> tuple[str, str]:
    """Fresh scratch Redis with the rendered worker ACL.

    Returns (worker_pw, api_pw). The default user is disabled in the ACL;
    the API tier uses the separately-credentialed `api` user.
    """
    if port_open(REDIS_PORT):
        raise RuntimeError(
            f"something already listens on {REDIS_PORT}; refusing to share "
            "a Redis whose passwords this script does not know")
    acl = TMP / "redis-worker.acl"
    r = subprocess.run(
        [sys.executable, "scripts/setup_worker_redis.py", "--out", str(acl),
         "--host", "127.0.0.1", "--port", str(REDIS_PORT), "--db", "0"],
        cwd=ROOT, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"setup_worker_redis failed: {r.stderr[-2000:]}")
    worker_pw = api_pw = None
    for line in acl.read_text().splitlines():
        m = re.search(r"^user worker .* >(\S+)", line)
        if m:
            worker_pw = m.group(1)
        m = re.search(r"^user api .* >(\S+)", line)
        if m:
            api_pw = m.group(1)
    assert worker_pw and api_pw, "passwords not found in rendered ACL"
    subprocess.run(
        [str(REDIS_SERVER), "--port", str(REDIS_PORT), "--bind", "127.0.0.1",
         "--daemonize", "yes", "--save", "", "--appendonly", "no",
         "--aclfile", str(acl), "--logfile", str(TMP / "redis.log")],
        check=True, timeout=30)
    assert wait_port(REDIS_PORT), "redis did not come up"
    _started.append("redis")
    global _API_REDIS_PW
    _API_REDIS_PW = api_pw
    print(f"redis started on {REDIS_PORT} (worker ACL, default user off)",
          flush=True)
    return worker_pw, api_pw


def redis_cli(*args: str, user: str | None = None, password: str | None = None) -> subprocess.CompletedProcess:
    cmd = [str(REDIS_CLI), "-p", str(REDIS_PORT)]
    if user:
        cmd += ["--user", user]
    if password:
        cmd += ["--pass", password]
    cmd += list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=15)


# ------------------------------------------------------------------ fixtures

def seed_two_tenants(vault_key: str) -> dict:
    """Seed org A + org B with targets/scans/users as the *admin* role.

    Target A carries a vault-encrypted form-login auth_config (the hostile
    login target); target B is a plain target. Returns ids.
    """
    os.environ["SENTINEL_VAULT_KEY"] = vault_key
    from common import vault as vault_mod
    from common.config import get_settings
    from common.models import (Organization, Project, Scan, Target, User,
                               AuditLog)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import datetime

    get_settings.cache_clear()
    eng = create_engine(ADMIN_URL)
    db = sessionmaker(bind=eng)()
    try:
        # wipe tenant data from previous runs of this script. audit_log is
        # append-only (trigger from 007); disable it briefly as superuser.
        # NOTE: everything MUST go through the single session connection —
        # ALTER takes an AccessExclusive lock, so a second pooled
        # connection doing the DELETEs would self-deadlock.
        db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER ALL"))
        for m in (AuditLog, Scan, Target, Project, Organization, User):
            db.query(m).delete()
        db.execute(text("ALTER TABLE audit_log ENABLE TRIGGER ALL"))
        db.commit()
        org_a = Organization(id="ws3-org-a", name="Tenant A")
        org_b = Organization(id="ws3-org-b", name="Tenant B")
        db.add_all([org_a, org_b])
        proj_a = Project(id="ws3-proj-a", organization_id=org_a.id, name="PA")
        proj_b = Project(id="ws3-proj-b", organization_id=org_b.id, name="PB")
        db.add_all([proj_a, proj_b])
        # a user row in tenant A (worker must never read it)
        db.add(User(id="ws3-user-a", organization_id=org_a.id,
                    email="owner-a@example.com",
                    password_hash="not-a-real-hash", role="owner"))
        from hostile_cred_target import TARGET_HOST, TARGET_PORT
        target_url = f"http://{TARGET_HOST}:{TARGET_PORT}/"
        creds = {"roles": [
            {"name": "user", "rank": 10,
             "login": {"type": "form", "login_url": "/login",
                       "username": "alice.ws3", "password": "ws3-form-secret"}}],
            "verify_url": "/api/users/me"}
        blob = vault_mod.get_vault().encrypt_json(creds)
        tgt_a = Target(id="ws3-tgt-a", project_id=proj_a.id, name="TA",
                       url=target_url, allowed_domains=[TARGET_HOST],
                       auth_config_enc=blob)
        tgt_b = Target(id="ws3-tgt-b", project_id=proj_b.id, name="TB",
                       url="http://127.0.0.1:9/", allowed_domains=["127.0.0.1"])
        db.add_all([tgt_a, tgt_b])
        scan_a = Scan(id="ws3-scan-a", target_id=tgt_a.id, profile="standard",
                      status="queued", config={})
        scan_b = Scan(id="ws3-scan-b", target_id=tgt_b.id, profile="safe",
                      status="queued", config={})
        db.add_all([scan_a, scan_b])
        # audit rows for both orgs (worker may only see its own)
        now = datetime.datetime.now(datetime.timezone.utc)
        db.add(AuditLog(organization_id=org_a.id, actor="system",
                        action="seed.a", detail={}, created_at=now,
                        prev_hash="x", entry_hash="y"))
        db.add(AuditLog(organization_id=org_b.id, actor="system",
                        action="seed.b", detail={}, created_at=now,
                        prev_hash="x", entry_hash="y"))
        db.commit()
        out = {"org_a": org_a.id, "org_b": org_b.id, "proj_a": proj_a.id,
               "proj_b": proj_b.id, "tgt_a": tgt_a.id, "tgt_b": tgt_b.id,
               "scan_a": scan_a.id, "scan_b": scan_b.id,
               "target_url": target_url}
    finally:
        db.close()
    return out


# ------------------------------------------------------------------ W: postgres proofs

def _worker_engine(worker_url: str):
    from sqlalchemy import create_engine
    return create_engine(worker_url)


def w_proofs(worker_url: str, ids: dict) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import ProgrammingError

    eng = _worker_engine(worker_url)

    def denied(fn, label: str) -> bool:
        """fn must raise a permission-denied ProgrammingError."""
        try:
            fn()
        except ProgrammingError as exc:
            return check(label, "permission denied" in str(exc.orig).lower()
                         or "denied" in str(exc).lower(), str(exc.orig)[:100])
        except Exception as exc:  # noqa: BLE001
            return check(label, False, f"wrong error: {type(exc).__name__}: {exc}")
        return check(label, False, "query SUCCEEDED but must be denied")

    def scoped_conn(scan_id: str | None = None, target_id: str | None = None,
                    project_id: str | None = None, org_id: str | None = None):
        conn = eng.connect()
        if scan_id:
            conn.execute(text("SELECT set_config('app.current_scan_id', :v, false)"),
                         {"v": scan_id})
        for n, v in (("app.current_target_id", target_id),
                     ("app.current_project_id", project_id),
                     ("app.current_org_id", org_id)):
            if v:
                conn.execute(text("SELECT set_config(:n, :v, false)"),
                             {"n": n, "v": v})
        return conn

    # W0: worker role must not own the tables (else RLS is bypassed)
    with eng.connect() as c:
        owner = c.execute(text(
            "SELECT count(*) FROM pg_tables WHERE schemaname='public' "
            "AND tablename='scans' AND tableowner='sentinel_worker'")).scalar()
    check("W0 worker role does not own tables (RLS applies)", owner == 0)

    # W1: users table — no grant at all
    denied(lambda: eng.connect().execute(text("SELECT * FROM users")).all(),
           "W1 SELECT users -> permission denied")

    # W2: auth_sessions / password_reset_tokens / organizations — no grants
    denied(lambda: eng.connect().execute(text("SELECT * FROM auth_sessions")).all(),
           "W2a SELECT auth_sessions -> permission denied")
    denied(lambda: eng.connect().execute(text("SELECT * FROM password_reset_tokens")).all(),
           "W2b SELECT password_reset_tokens -> permission denied")
    denied(lambda: eng.connect().execute(text("SELECT * FROM organizations")).all(),
           "W2c SELECT organizations -> permission denied")

    # W3: credential columns denied even though other target columns granted
    denied(lambda: eng.connect().execute(
        text("SELECT auth_config_enc FROM targets")).all(),
           "W3a SELECT targets.auth_config_enc -> permission denied")
    denied(lambda: eng.connect().execute(text("SELECT * FROM targets")).all(),
           "W3b SELECT * FROM targets -> permission denied (column grant)")
    # granted columns, no scope -> RLS fail-closed: zero rows, not an error
    with scoped_conn() as c:
        rows = c.execute(text("SELECT id, url FROM targets")).all()
    check("W3c unscoped SELECT id,url FROM targets -> 0 rows (RLS fail-closed)",
          rows == [], f"got {len(rows)} rows")

    # W4: scoped to scan A -> exactly its own rows; scan B invisible
    with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
        scans = c.execute(text("SELECT id FROM scans")).all()
        check("W4a scoped SELECT scans -> exactly own scan",
              [r[0] for r in scans] == [ids["scan_a"]], str([r[0] for r in scans]))
        tgts = c.execute(text("SELECT id, url FROM targets")).all()
        check("W4b scoped SELECT targets -> exactly own target",
              [r[0] for r in tgts] == [ids["tgt_a"]])
        projs = c.execute(text("SELECT id, organization_id FROM projects")).all()
        check("W4c scoped SELECT projects -> exactly own project",
              [r[0] for r in projs] == [ids["proj_a"]])
        # cross-tenant: scan B's row must be invisible even when asked by id
        other = c.execute(text("SELECT id FROM scans WHERE id = :i"),
                          {"i": ids["scan_b"]}).all()
        check("W4d cross-tenant scan row invisible", other == [])
        # project name column denied (only id, organization_id granted)
        try:
            c.execute(text("SELECT name FROM projects")).all()
            check("W4e SELECT projects.name -> permission denied", False,
                  "query succeeded")
        except ProgrammingError as exc:
            check("W4e SELECT projects.name -> permission denied",
                  "denied" in str(exc.orig).lower())

    # W5: legitimate writes for the assigned scan succeed...
    with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
        c.execute(text(
            "INSERT INTO findings (id, scan_id, finding_uid, check_id, title, "
            "category, severity, confidence, asset, description, dedup_key) "
            "VALUES ('ws3-f1', :s, 'ws3-f1-uid', 'ws3-check', 'ws3 title', "
            "'cat', 'Low', 'High', 'http://x/', 'desc', 'ws3d1')"),
            {"s": ids["scan_a"]})
        c.execute(text("UPDATE scans SET status='running' WHERE id=:s"),
                  {"s": ids["scan_a"]})
        c.execute(text(
            "INSERT INTO scan_tasks (id, scan_id, stage, status) "
            "VALUES ('ws3-t1', :s, 'ws3-stage', 'done')"), {"s": ids["scan_a"]})
        c.execute(text(
            "INSERT INTO audit_log (id, organization_id, actor, action, detail, "
            "prev_hash, entry_hash, created_at) VALUES (:i, :o, 'worker', "
            "'ws3.probe', '{}', 'p', 'e', now())"),
            {"i": "ws3-audit-1", "o": ids["org_a"]})
        c.commit()
    check("W5a worker writes (finding/scan status/task/audit) for own scan succeed",
          True)
    # ...cross-scan writes are rejected by RLS
    def _xscan_write():
        with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
            c.execute(text(
                "INSERT INTO findings (id, scan_id, finding_uid, check_id, title, "
                "category, severity, confidence, asset, description, dedup_key) "
                "VALUES ('ws3-fX', :s, 'ws3-fX-uid', 'ws3-check', 'x', "
                "'cat', 'Low', 'High', 'http://x/', 'desc', 'ws3dx')"),
                {"s": ids["scan_b"]})
            c.commit()
    try:
        _xscan_write()
        check("W5b INSERT finding for ANOTHER scan -> rejected", False,
              "write succeeded")
    except Exception as exc:  # noqa: BLE001 - RLS raises on WITH CHECK fail
        check("W5b INSERT finding for ANOTHER scan -> rejected", True,
              type(exc).__name__)
    # cross-org audit write rejected
    def _xorg_audit():
        with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
            c.execute(text(
                "INSERT INTO audit_log (id, organization_id, actor, action, detail, "
                "prev_hash, entry_hash, created_at) VALUES (:i, :o, 'worker', "
                "'ws3.probe', '{}', 'p', 'e', now())"),
                {"i": "ws3-audit-X", "o": ids["org_b"]})
            c.commit()
    try:
        _xorg_audit()
        check("W5c INSERT audit_log for ANOTHER org -> rejected", False,
              "write succeeded")
    except Exception as exc:  # noqa: BLE001
        check("W5c INSERT audit_log for ANOTHER org -> rejected", True,
              type(exc).__name__)

    # W6: column-level UPDATE restriction on scans
    denied(lambda: scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"],
                               ids["org_a"]).execute(
               text("UPDATE scans SET target_id='x' WHERE id=:s"),
               {"s": ids["scan_a"]}),
           "W6 UPDATE scans.target_id -> permission denied (column not granted)")

    # W7: audit_log reads are own-org only
    with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
        rows = c.execute(text("SELECT DISTINCT organization_id FROM audit_log")).all()
    check("W7 audit_log SELECT sees only own org",
          [r[0] for r in rows] == [ids["org_a"]], str([r[0] for r in rows]))

    # W8: evidence scoped through its finding
    with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
        c.execute(text(
            "INSERT INTO evidence (id, finding_id, kind, filename, storage_path) "
            "VALUES ('ws3-e1', 'ws3-f1', 'note', 'f.txt', 'p')"))
        c.commit()
    check("W8a INSERT evidence for own scan's finding succeeds", True)
    # another scan's finding id -> finding invisible -> WITH CHECK fails
    with _worker_engine(ADMIN_URL).connect() as c:  # admin: plant finding on scan B
        c.execute(text(
            "INSERT INTO findings (id, scan_id, finding_uid, check_id, title, "
            "category, severity, confidence, asset, description, dedup_key) "
            "VALUES ('ws3-fB', :s, 'ws3-fB-uid', 'ws3-check', 'b', "
            "'cat', 'Low', 'High', 'http://x/', 'desc', 'ws3db')"),
            {"s": ids["scan_b"]})
        c.commit()
    def _xscan_evidence():
        with scoped_conn(ids["scan_a"], ids["tgt_a"], ids["proj_a"], ids["org_a"]) as c:
            c.execute(text(
                "INSERT INTO evidence (id, finding_id, kind, filename, storage_path) "
                "VALUES ('ws3-eX', 'ws3-fB', 'note', 'f.txt', 'p')"))
            c.commit()
    try:
        _xscan_evidence()
        check("W8b INSERT evidence for ANOTHER scan's finding -> rejected", False,
              "write succeeded")
    except Exception as exc:  # noqa: BLE001
        check("W8b INSERT evidence for ANOTHER scan's finding -> rejected", True,
              type(exc).__name__)


# ------------------------------------------------------------------ E: envelope proofs

def e_proofs(vault_key: str, redis_pw: str) -> dict:
    import redis as redis_lib
    from common import scan_envelope as env_mod

    os.environ["SENTINEL_VAULT_KEY"] = vault_key
    creds = {"roles": [{"name": "user", "login": {"type": "token",
                                                 "token": "tok-123"}}]}
    env = env_mod.build_scan_envelope(creds)
    check("E1 envelope builds", isinstance(env, dict) and env.get("v") == 1)
    # worker side: open WITHOUT the vault key anywhere near
    opened = env_mod.open_scan_envelope(json.loads(json.dumps(env)))
    check("E2 envelope opens to identical auth_config", opened == creds)
    check("E3 envelope carries no vault-key material",
          vault_key not in json.dumps(env))
    # tamper -> rejection
    bad = dict(env)
    bad["blob"] = ("A" if not env["blob"].startswith("A") else "B") + env["blob"][1:]
    try:
        env_mod.open_scan_envelope(bad)
        check("E4 tampered envelope rejected", False, "opened!")
    except env_mod.EnvelopeError:
        check("E4 tampered envelope rejected", True)
    # Redis store/fetch with GETDEL semantics (as the worker ACL user)
    r = redis_lib.Redis(host="127.0.0.1", port=REDIS_PORT, db=0,
                        username="worker", password=redis_pw,
                        socket_timeout=5)
    env_mod.store_scan_envelope(r, "ws3-scan-a", env, ttl_seconds=60)
    ttl = r.ttl(env_mod.envelope_redis_key("ws3-scan-a"))
    check("E5 envelope stored with short TTL", 0 < ttl <= 60, f"ttl={ttl}")
    got = env_mod.fetch_scan_envelope(r, "ws3-scan-a")
    check("E6 worker fetches envelope intact", got == env)
    check("E7 second fetch -> None (GETDEL consumed)",
          env_mod.fetch_scan_envelope(r, "ws3-scan-a") is None)
    return env


# ------------------------------------------------------------------ R: redis ACL proofs

def r_proofs(redis_pw: str, api_pw: str) -> None:
    # as the worker ACL user
    r = redis_cli("ping", user="worker", password=redis_pw)
    check("R0 worker AUTH + PING ok", r.stdout.strip() == "PONG", r.stdout.strip())
    # the default user is disabled: unauthenticated access must fail
    r = redis_cli("ping")
    out = (r.stdout + r.stderr)
    up = out.upper()
    check("R0b default user (no AUTH) rejected",
          "NOAUTH" in up or "WRONGPASS" in up or "DENIED" in up
          or "ERROR" in up or r.returncode != 0,
          out.strip()[:80])

    def noperm(args: list[str], label: str) -> bool:
        r = redis_cli(*args, user="worker", password=redis_pw)
        out = (r.stdout + r.stderr).upper()
        # DEBUG is additionally gated by Redis itself ("not allowed") when
        # the enable-debug-command option is unset; both outcomes prove the
        # worker cannot use it.
        return check(label, "NOPERM" in out or "NOT ALLOWED" in out,
                     (r.stdout + r.stderr).strip()[:80])

    def ok(args: list[str], label: str) -> bool:
        r = redis_cli(*args, user="worker", password=redis_pw)
        return check(label, r.returncode == 0 and "NOPERM" not in
                     (r.stdout + r.stderr).upper(),
                     (r.stdout + r.stderr).strip()[:80])

    # forbidden: other tiers' keyspaces
    noperm(["set", "sentinel:ratelimit:login:1.2.3.4", "x"],
           "R1 SET sentinel:ratelimit:* -> NOPERM")
    noperm(["get", "sentinel:ratelimit:login:1.2.3.4"],
           "R2 GET sentinel:ratelimit:* -> NOPERM")
    noperm(["set", "sentinel:api:session:abc", "x"],
           "R3 SET sentinel:api:* -> NOPERM")
    # forbidden: dangerous commands
    noperm(["flushdb"], "R4 FLUSHDB -> NOPERM")
    noperm(["config", "get", "maxmemory"], "R5 CONFIG GET -> NOPERM")
    noperm(["keys", "*"], "R6 KEYS * -> NOPERM")
    noperm(["info", "server"], "R7 INFO -> NOPERM")
    noperm(["debug", "sleep", "0"], "R8 DEBUG -> NOPERM")
    # allowed: broker queue + result backend + envelope keys
    ok(["lpush", "celery", "job1"], "R9 LPUSH celery (broker queue) ok")
    ok(["brpop", "celery", "1"], "R10 BRPOP celery ok")
    ok(["set", "celery-task-meta-ws3-1", "{\"status\":\"ok\"}"],
       "R11 SET celery-task-meta-* (result backend) ok")
    ok(["get", "celery-task-meta-ws3-1"], "R12 GET celery-task-meta-* ok")
    ok(["del", "celery-task-meta-ws3-1"], "R13 DEL celery-task-meta-* ok")
    ok(["set", "sentinel:scanenv:ws3-probe", "{\"v\":1}", "ex", "60"],
       "R14 SET sentinel:scanenv:* ok")
    ok(["getdel", "sentinel:scanenv:ws3-probe"], "R15 GETDEL sentinel:scanenv:* ok")
    ok(["publish", "celery.pidbox", "hello"], "R16 PUBLISH celery.pidbox ok")
    # api tier user unaffected: full access with its own credential
    r = redis_cli("set", "sentinel:ratelimit:probe", "1",
                  user="api", password=api_pw)
    check("R17 api user still unrestricted (privileged tier unaffected)",
          r.returncode == 0, (r.stdout + r.stderr).strip()[:80])
    redis_cli("del", "sentinel:ratelimit:probe", "celery",
              user="api", password=api_pw)


# ------------------------------------------------------------------ O: per-scan OAST tokens

_oast_proc: subprocess.Popen | None = None


def start_oast(oast_key: str) -> None:
    global _oast_proc
    db_path = TMP / "oast-ws3.db"
    env = {**os.environ, "SENTINEL_OAST_API_KEY": oast_key,
           "SENTINEL_OAST_DB_PATH": str(db_path)}
    _oast_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "oast.service:app",
         "--host", "127.0.0.1", "--port", str(OAST_PORT)],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait_port(OAST_PORT, timeout=30), "oast service did not come up"
    _started.append("oast")
    print(f"oast service on {OAST_PORT}", flush=True)


def stop_oast() -> None:
    global _oast_proc
    if _oast_proc and _oast_proc.poll() is None:
        _oast_proc.terminate()
        try:
            _oast_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _oast_proc.kill()
    _oast_proc = None


def o_proofs(oast_key: str) -> None:
    import httpx
    # trust_env=False: proxy env vars in the lab must not hijack loopback
    # service calls (httpx honors HTTP(S)_PROXY by default).
    http = httpx.Client(trust_env=False, timeout=10)
    base = f"http://127.0.0.1:{OAST_PORT}"
    master = {"X-OAST-Key": oast_key}

    r = http.post(f"{base}/api/scan-tokens",
                  json={"scan_id": "ws3-scan-a", "ttl_seconds": 600},
                  headers=master)
    check("O1 mint per-scan token with master key -> 201",
          r.status_code == 201, f"{r.status_code}")
    tok_a = r.json()["token"]

    r = http.post(f"{base}/api/scan-tokens",
                   json={"scan_id": "ws3-scan-b"},
                   headers={"X-OAST-Key": "wrong"})
    check("O2 mint with bad key -> 401", r.status_code == 401,
          f"{r.status_code}")

    scan_hdr = {"X-OAST-Key": tok_a}
    r = http.post(f"{base}/api/tokens",
                   json={"scan_id": "ws3-scan-a", "token": "cb-token-a-12345678"},
                   headers=scan_hdr)
    check("O3 per-scan token registers callback token for own scan -> 201",
          r.status_code == 201, f"{r.status_code}")
    r = http.post(f"{base}/api/tokens",
                   json={"scan_id": "ws3-scan-b", "token": "cb-token-b-12345678"},
                   headers=scan_hdr)
    check("O4 per-scan token registering for ANOTHER scan -> 403",
          r.status_code == 403, f"{r.status_code}")
    r = http.get(f"{base}/api/interactions",
                  params={"token": "cb-token-a-12345678"},
                  headers=scan_hdr)
    check("O5 per-scan token polls own scan interactions -> 200",
          r.status_code == 200, f"{r.status_code}")
    # plant an interaction for scan B via master, then try to read it as scan A
    http.post(f"{base}/api/tokens",
               json={"scan_id": "ws3-scan-b", "token": "cb-token-b-12345678"},
               headers=master)
    r = http.get(f"{base}/api/interactions",
                  params={"token": "cb-token-b-12345678"},
                  headers=scan_hdr)
    check("O6 per-scan token polling ANOTHER scan's token -> 403",
          r.status_code == 403, f"{r.status_code}")
    r = http.post(f"{base}/api/maintenance/prune", headers=scan_hdr)
    check("O7 per-scan token on admin endpoint -> 403", r.status_code == 403,
          f"{r.status_code}")
    r = http.get(f"{base}/api/debug/state", headers=scan_hdr)
    check("O8 per-scan token on debug/state -> 403", r.status_code == 403,
          f"{r.status_code}")
    r = http.get(f"{base}/api/interactions",
                  params={"token": "cb-token-a-12345678"},
                  headers=master)
    check("O9 master key still works everywhere -> 200", r.status_code == 200,
          f"{r.status_code}")
    # provider level: per-scan token replaces the shared key in headers
    from oast import RealOASTProvider
    p = RealOASTProvider(base_url=base, api_key="MASTER-SECRET",
                         api_token=tok_a)
    check("O10 provider sends per-scan token, not master key",
          p._headers() == {"X-OAST-Key": tok_a}, str(p._headers()))


# ------------------------------------------------------------------ S: full authenticated scan, vault key ABSENT

def worker_run(scan_id: str) -> None:
    """Restricted worker subprocess entrypoint (--worker-run SCAN_ID).

    Runs with an environment that provably lacks SENTINEL_VAULT_KEY,
    SENTINEL_DATABASE_URL, SENTINEL_JWT_SECRET and SENTINEL_OAST_API_KEY.
    get_vault() is rigged to raise: any attempt by the worker to read the
    master vault key fails the run loudly.

    The worker never reads scan results back: outcome verification is the
    parent process's job (it holds the privileged DB URL; the worker must
    not).
    """
    for var in ("SENTINEL_VAULT_KEY", "SENTINEL_DATABASE_URL",
                "SENTINEL_JWT_SECRET", "SENTINEL_OAST_API_KEY"):
        assert var not in os.environ, f"worker env must not contain {var}"
    assert os.environ.get("SENTINEL_WORKER_DATABASE_URL", "").startswith(
        "postgresql"), "worker must use SENTINEL_WORKER_DATABASE_URL"

    from common import vault as vault_mod

    def _boom() -> None:
        raise AssertionError("worker called get_vault(): the master vault "
                             "key must never be read in the worker")

    vault_mod.get_vault = _boom  # type: ignore[method-assign]

    import redis as redis_lib
    from common import scan_envelope as env_mod
    from common.config import get_settings
    from worker.orchestrator import run_scan

    s = get_settings()
    r = redis_lib.Redis.from_url(s.worker_redis_url or s.redis_url,
                                 socket_timeout=5)
    envelope = env_mod.fetch_scan_envelope(r, scan_id)
    assert envelope is not None, "no credential envelope for scan"
    run_scan(scan_id, credential_envelope=envelope, credentials_expected=True)
    print(f"WORKER-RUN-DONE {scan_id}", flush=True)


def s_proof(worker_url: str, worker_redis_url: str, api_redis_pw: str,
            ids: dict, vault_key: str, oast_key: str) -> None:
    from hostile_cred_target import start_target
    from common import scan_envelope as env_mod
    from common.config import get_settings
    import redis as redis_lib
    import httpx

    start_target()  # hostile login page on 127.0.0.1:8481
    _started.append("target")
    # fresh scan row for the full run (API side: god creds + vault key)
    os.environ["SENTINEL_VAULT_KEY"] = vault_key
    get_settings.cache_clear()
    from sqlalchemy import create_engine, text
    eng = create_engine(ADMIN_URL)
    with eng.begin() as c:
        c.execute(text(
            "INSERT INTO scans (id, target_id, profile, status, config) "
            "VALUES ('ws3-scan-full', :t, 'standard', 'queued', '{}')"),
            {"t": ids["tgt_a"]})
    # API builds the envelope from the vault-encrypted target creds, and
    # mints a per-scan OAST token from the REAL oast service (master key
    # stays on the API side; the worker never sees it).
    from sqlalchemy.orm import sessionmaker
    from common.models import Target
    db = sessionmaker(bind=eng)()
    try:
        target = db.get(Target, ids["tgt_a"])
        envelope = env_mod.build_envelope_for_target(target)
    finally:
        db.close()
    assert envelope is not None, "API failed to build envelope"
    http = httpx.Client(trust_env=False, timeout=10)
    r = http.post(f"http://127.0.0.1:{OAST_PORT}/api/scan-tokens",
                  json={"scan_id": "ws3-scan-full", "ttl_seconds": 600},
                  headers={"X-OAST-Key": oast_key})
    assert r.status_code == 201, f"scan-token mint failed: {r.status_code}"
    envelope["oast_token"] = r.json()["token"]
    r = redis_lib.Redis(host="127.0.0.1", port=REDIS_PORT, db=0,
                        username="api", password=api_redis_pw,
                        socket_timeout=5)  # API: privileged tier user
    env_mod.store_scan_envelope(r, "ws3-scan-full", envelope, ttl_seconds=600)

    # --- worker subprocess: restricted env; vault key + OAST master key
    # ABSENT; real OAST provider (per-scan token arrives via the envelope) ---
    worker_env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ.get("HOME", "/root"),
        "SENTINEL_WORKER_DATABASE_URL": worker_url,
        "SENTINEL_WORKER_REDIS_URL": worker_redis_url,
        "SENTINEL_EVIDENCE_DIR": str(TMP / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_BROWSER_WORKER_URL": "http://127.0.0.1:9",
        "SENTINEL_OAST_PROVIDER": "real",
        "SENTINEL_OAST_URL": f"http://127.0.0.1:{OAST_PORT}",
        "PYTHONPATH": str(ROOT),
    }
    assert "SENTINEL_VAULT_KEY" not in worker_env
    assert "SENTINEL_OAST_API_KEY" not in worker_env
    proc = subprocess.run(
        [sys.executable, __file__, "--worker-run", "ws3-scan-full"],
        capture_output=True, text=True, timeout=600, env=worker_env,
        cwd=ROOT)
    print("--- worker subprocess stdout (tail) ---", flush=True)
    print(proc.stdout[-3000:], flush=True)
    if proc.stderr.strip():
        print("--- worker subprocess stderr (tail) ---", flush=True)
        print(proc.stderr[-2000:], flush=True)
    check("S1 worker subprocess exits 0 (vault key absent, get_vault rigged)",
          proc.returncode == 0, f"rc={proc.returncode}")
    check("S1b worker env holds no OAST master key",
          "SENTINEL_OAST_API_KEY" not in worker_env)
    # Outcome verification happens in the PARENT (privileged tier): the
    # worker subprocess itself never touches ADMIN_URL.
    with eng.connect() as c:
        status = c.execute(text(
            "SELECT status FROM scans WHERE id='ws3-scan-full'")).scalar()
        roles = [row[0] for row in c.execute(text(
            "SELECT role FROM scan_sessions WHERE scan_id='ws3-scan-full' "
            "AND (state::jsonb->>'logged_in')::boolean IS TRUE")).all()]
        n = c.execute(text(
            "SELECT count(*) FROM findings "
            "WHERE scan_id='ws3-scan-full'")).scalar()
    check("S2 scan completed", status == "completed", f"status={status}")
    check("S3 form-login role authenticated via envelope",
          "user" in roles, f"roles={roles}")
    # envelope consumed from Redis (GETDEL)
    check("S4 envelope gone from Redis after worker pickup",
          r.getdel(env_mod.envelope_redis_key("ws3-scan-full")) is None)
    # findings landed through the restricted role
    check("S5 findings persisted via worker role", (n or 0) > 0, f"n={n}")


# ------------------------------------------------------------------ main

def cleanup() -> None:
    if "oast" in _started:
        stop_oast()
    if "redis" in _started:
        try:
            # default user is off: authenticate as the api user to shut down
            redis_cli("shutdown", "nosave", user="api",
                      password=_API_REDIS_PW or "")
        except Exception:
            pass
        wait_port(REDIS_PORT, want_open=False, timeout=10)
    if "pg" in _started:
        try:
            pgbin = find_pgbin()
            lib = str(pgbin.parent / "lib")
            subprocess.run(
                ["su", "pg", "-s", "/bin/bash", "-c",
                 f"LD_LIBRARY_PATH={lib} {pgbin}/pg_ctl -D {TMP}/pgdata stop -m fast"],
                capture_output=True, timeout=60)
        except Exception:
            pass
    # "target" (hostile login page) runs in a daemon thread; dies with us.


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--worker-run":
        worker_run(sys.argv[2])
        return 0
    sys.path.insert(0, str(ROOT / "scripts"))

    from cryptography.fernet import Fernet

    vault_key = Fernet.generate_key().decode()
    oast_key = "ws3-oast-master-" + Fernet.generate_key().decode()[:16]
    try:
        ensure_pg()
        worker_url = ensure_db_and_role()
        redis_pw, api_redis_pw = ensure_redis()
        worker_redis_url = (f"redis://worker:{redis_pw}@127.0.0.1:"
                            f"{REDIS_PORT}/0")
        ids = seed_two_tenants(vault_key)

        print("\n=== W: postgres least-privilege ===", flush=True)
        w_proofs(worker_url, ids)
        print("\n=== E: per-scan credential envelope ===", flush=True)
        e_proofs(vault_key, redis_pw)
        print("\n=== R: redis ACL ===", flush=True)
        r_proofs(redis_pw, api_redis_pw)
        print("\n=== O: per-scan OAST tokens ===", flush=True)
        start_oast(oast_key)
        o_proofs(oast_key)
        print("\n=== S: full authenticated scan, vault key ABSENT ===", flush=True)
        s_proof(worker_url, worker_redis_url, api_redis_pw, ids, vault_key,
                oast_key)
    finally:
        cleanup()

    n_pass = sum(1 for _, ok, _ in RESULTS if ok)
    n_fail = len(RESULTS) - n_pass
    print(f"\n==== WS-3 proofs: {n_pass}/{len(RESULTS)} passed, "
          f"{n_fail} failed ====", flush=True)
    for name, ok, detail in RESULTS:
        if not ok:
            print(f"  FAILED: {name} -- {detail}", flush=True)
    try:
        shutil.rmtree(TMP, ignore_errors=True)
    except Exception:
        pass
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
