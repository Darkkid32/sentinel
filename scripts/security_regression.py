#!/usr/bin/env python3
"""Permanent adversarial tenant-isolation regression suite (Phase 5).

Boots the demo target + API + OAST service on loopback with a fresh SQLite
DB (own ports, no collision with the dev demo), then runs a systematic
cross-organization attack matrix:

Phase 6: if SENTINEL_DATABASE_URL is set (e.g. real PostgreSQL), it is used
for the API database instead of the scratch SQLite file; if
SENTINEL_OAST_DATABASE_URL is set it is used for the OAST service store.

- Creates Org A and Org B, each with: owner, project, target, completed scan
  row, finding, evidence row, report row, vault credentials, integration,
  schedule, audit events. Org A also gets admin/analyst/viewer users.
- Using Org A's owner token, attempts to touch every Org B resource class:
  project, targets, target, scans, scan, findings, report meta/html/pdf,
  authz matrix, sessions, diff, trends, credentials, integrations, outbox,
  schedules, users, org, audit events, and OAST interactions.
- Mirrors the attack from Org B against Org A.
- Within-org RBAC: Org A viewer is read-only (403 where correct).
- Positive controls: Org A owner CAN reach all Org A resources
  (guards against over-blocking).

Contract under test: cross-org access returns 404 (or 401) — never 200, and
never 403 (which would leak resource existence). See api/app/deps.py.

Prints a pass/fail matrix and exits non-zero on any failure.
"""
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dbshim import connect_db, resolve_database_url  # noqa: E402
from mfa_testutil import login_with_mfa  # noqa: E402  (WS-2: owner/admin MFA)

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="sentinel_secreg_"))
DB = TMP / "secreg.db"
EVID = TMP / "evidence"
EVID.mkdir(parents=True, exist_ok=True)
OAST_DB = TMP / "oast.db"

# Phase 6: honor an explicit SENTINEL_DATABASE_URL (real Postgres) when set.
DB_URL = resolve_database_url(DB)

API_PORT = 8320
TARGET_PORT = 8321
OAST_PORT = 8322

OWNER_A_EMAIL = "ownerA@reg.test"
OWNER_A_PW = "ownerA-pass-123"
TMPB_EMAIL = "tmpb@reg.test"
TMPB_PW = "tmpb-pass-123"
OAST_KEY = "secreg-oast-key"

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = Fernet.generate_key().decode()

ENV = {
    **os.environ,
    "PYTHONPATH": str(ROOT),
    # Phase 6: honor an explicit SENTINEL_DATABASE_URL (real Postgres).
    "SENTINEL_DATABASE_URL": DB_URL,
    "SENTINEL_EVIDENCE_DIR": str(EVID),
    "SENTINEL_ALLOW_PRIVATE_IPS": "true",
    "SENTINEL_TASK_EAGER": "true",
    "SENTINEL_BROWSER_WORKER_URL": "http://127.0.0.1:8199",
    "SENTINEL_OAST_PROVIDER": "real",
    "SENTINEL_OAST_URL": f"http://127.0.0.1:{OAST_PORT}",
    "SENTINEL_OAST_API_KEY": OAST_KEY,
    "SENTINEL_OAST_DB_PATH": str(OAST_DB),
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_A_EMAIL,
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_A_PW,
    "SENTINEL_BOOTSTRAP_ORG_NAME": "RegTest Org A",
    "SENTINEL_VAULT_KEY": VAULT_KEY,
    "SENTINEL_INTEGRATIONS_STUB": "true",
}
for _k in list(ENV):
    if _k.lower().endswith("_proxy") and _k.lower() not in ("no_proxy",):
        ENV.pop(_k, None)

# Phase 6: on Postgres the OAST service stores in a database URL (supplied
# by the caller via SENTINEL_OAST_DATABASE_URL, e.g. security_gate_pg.py)
# instead of the scratch sqlite file.
if os.environ.get("SENTINEL_OAST_DATABASE_URL"):
    ENV.pop("SENTINEL_OAST_DB_PATH", None)

print("rate-limit env:",
      {k: v for k, v in ENV.items() if k.startswith("SENTINEL_RATE_LIMIT")})

LOGIN_COUNT = 0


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


def login_client(base: str, email: str, password: str, timeout: int = 30):
    """Login; fail loudly (not silently) on 429 so a new rate limiter can't
    mask regressions. WS-2: owner/admin logins complete the mandatory TOTP
    enrollment/verification via mfa_testutil."""
    global LOGIN_COUNT
    import httpx
    c = httpx.Client(base_url=base, timeout=timeout, trust_env=False)
    tok = login_with_mfa(c, email, password)
    LOGIN_COUNT += 1
    c.headers["Authorization"] = f"Bearer {tok['access_token']}"
    return c


RESULTS: list[tuple[str, str, int, str]] = []  # name, kind, status, verdict


class _FakeResp:
    """Minimal stand-in for an httpx Response for computed assertions."""

    def __init__(self, status_code: int, text: str = ""):
        self.status_code = status_code
        self.text = text


def _fake(status_code: int, text: str = "") -> _FakeResp:
    return _FakeResp(status_code, text)


def check(name: str, kind: str, resp, expect_blocked: bool = True) -> bool:
    """Record one matrix cell.

    kind: "cross" (must be 401/404, never 200/403), "rbac" (within-org role
    rules), "positive" (must succeed).
    """
    status = resp.status_code
    if kind == "cross":
        ok = status in (401, 404)
        verdict = "PASS" if ok else f"FAIL (got {status}, expected 404/401)"
    elif kind == "rbac":
        ok = (status == (403 if expect_blocked else 200))
        verdict = "PASS" if ok else f"FAIL (got {status})"
    else:  # positive
        ok = 200 <= status < 300
        verdict = "PASS" if ok else f"FAIL (got {status})"
    RESULTS.append((name, kind, status, verdict))
    if not ok:
        body = ""
        try:
            body = resp.text[:300]
        except Exception:
            pass
        print(f"  ✗ {name}: {verdict} :: {body}")
    return ok


def db():
    return connect_db(DB_URL)


def insert_scan_row(target_id: str, status: str = "completed") -> str:
    import uuid
    sid = uuid.uuid4().hex
    con = db()
    con.execute(
        "INSERT INTO scans (id, target_id, profile, status, config, "
        "risk_score, kill_requested) VALUES (?,?,?,?,?,?,FALSE)",
        (sid, target_id, "standard", status, "{}", 0.0))
    con.commit()
    con.close()
    return sid


def insert_finding_row(scan_id: str) -> str:
    import uuid
    fid = uuid.uuid4().hex
    con = db()
    con.execute(
        "INSERT INTO findings (id, scan_id, finding_uid, check_id, title, "
        "category, severity, confidence, asset, description, impact, "
        "remediation, \"references\", dedup_key, fingerprint, risk_points) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (fid, scan_id, "F-regtest", "xss", "RegTest XSS", "A03:2021",
         "High", "detected", "127.0.0.1", "regression fixture", "",
         "", "[]", "dk-reg", "fp-reg", 5.0))
    con.commit()
    con.close()
    return fid


def insert_evidence_row(finding_id: str, tag: str) -> None:
    import uuid
    path = EVID / f"regtest-{tag}.txt"
    path.write_text("regression evidence fixture")
    con = db()
    con.execute(
        "INSERT INTO evidence (id, finding_id, kind, filename, storage_path) "
        "VALUES (?,?,?,?,?)",
        (uuid.uuid4().hex, finding_id, "note", path.name, path.name))
    con.commit()
    con.close()


def insert_report_row(scan_id: str) -> None:
    import uuid
    sys.path.insert(0, str(ROOT))
    from common.evidence import EvidenceStore
    rel = EvidenceStore(str(EVID), scan_id).save_report(
        "report.html", "<html><body>regression report</body></html>")
    con = db()
    con.execute(
        "INSERT INTO reports (id, scan_id, format, storage_path) "
        "VALUES (?,?,?,?)",
        (uuid.uuid4().hex, scan_id, "html", rel))
    con.commit()
    con.close()


def main() -> int:
    procs: list[subprocess.Popen] = []
    try:
        print(f"workspace tmp: {TMP}")
        r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT,
                           env=ENV, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[-3000:], file=sys.stderr)
            return 1
        print("migrated")

        target = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "test_target.app:app",
             "--host", "127.0.0.1", "--port", str(TARGET_PORT)],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        procs.append(target)
        wait_for(f"http://127.0.0.1:{TARGET_PORT}/health")

        oast = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "oast.service:app",
             "--host", "127.0.0.1", "--port", str(OAST_PORT)],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        procs.append(oast)
        wait_for(f"http://127.0.0.1:{OAST_PORT}/health")

        api = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "api.app.main:app",
             "--host", "127.0.0.1", "--port", str(API_PORT)],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        procs.append(api)
        wait_for(f"http://127.0.0.1:{API_PORT}/health")
        print(f"services up: api=:{API_PORT} target=:{TARGET_PORT} oast=:{OAST_PORT}")

        import httpx
        base = f"http://127.0.0.1:{API_PORT}"
        oast_base = f"http://127.0.0.1:{OAST_PORT}"

        # ---------------- setup: Org A ----------------
        ownerA = login_client(base, OWNER_A_EMAIL, OWNER_A_PW)
        orgA = ownerA.get("/auth/me").json()["organization_id"]
        projA = ownerA.post("/projects", json={
            "organization_id": orgA, "name": "ProjA"}).json()
        adminA = ownerA.post("/users", json={
            "email": "adminA@reg.test", "password": "adminA-pass-1",
            "role": "admin"}).json()
        analystA_u = ownerA.post("/users", json={
            "email": "analystA@reg.test", "password": "analystA-pass-1",
            "role": "analyst"}).json()
        viewerA_u = ownerA.post("/users", json={
            "email": "viewerA@reg.test", "password": "viewerA-pass-1",
            "role": "viewer"}).json()
        for u in (adminA, analystA_u, viewerA_u):
            # Fail loudly with the response body (not a bare KeyError) if
            # user creation ever regresses.
            assert "id" in u, f"user creation failed: {u}"
            ownerA.post(f"/projects/{projA['id']}/members",
                        json={"user_id": u["id"]})
        tgtA = ownerA.post("/targets", json={
            "project_id": projA["id"], "name": "targetA",
            "url": f"http://127.0.0.1:{TARGET_PORT}",
            "allowed_domains": ["127.0.0.1"]}).json()
        ownerA.post(f"/targets/{tgtA['id']}/credentials", json={
            "credentials": {"roles": [{"name": "u",
                                       "login": {"type": "basic",
                                                 "username": "alice",
                                                 "password": "regA-secret"}}]}})
        intA = ownerA.post(f"/projects/{projA['id']}/integrations", json={
            "kind": "webhook", "name": "intA",
            "config": {"url": "https://hooks.example.invalid/a"}}).json()
        schedA = ownerA.post(f"/targets/{tgtA['id']}/schedules", json={
            "name": "schedA", "interval_seconds": 86400}).json()
        scanA = insert_scan_row(tgtA["id"])
        fidA = insert_finding_row(scanA)
        insert_evidence_row(fidA, "A")
        insert_report_row(scanA)
        print("org A fixtures ready")

        # ---------------- setup: Org B (via a user who migrates orgs) ----
        tmpb = ownerA.post("/users", json={
            "email": TMPB_EMAIL, "password": TMPB_PW, "role": "viewer"}).json()
        tmpb_c = login_client(base, TMPB_EMAIL, TMPB_PW)
        orgB = tmpb_c.post("/organizations", json={
            "name": "RegTest Org B"}).json()["id"]
        # tmpb is now owner of Org B; re-login for a clean token
        ownerB = login_client(base, TMPB_EMAIL, TMPB_PW)
        assert ownerB.get("/auth/me").json()["organization_id"] == orgB
        projB = ownerB.post("/projects", json={
            "organization_id": orgB, "name": "ProjB"}).json()
        viewerB_u = ownerB.post("/users", json={
            "email": "viewerB@reg.test", "password": "viewerB-pass-1",
            "role": "viewer"}).json()
        tgtB = ownerB.post("/targets", json={
            "project_id": projB["id"], "name": "targetB",
            "url": f"http://127.0.0.1:{TARGET_PORT}",
            "allowed_domains": ["127.0.0.1"]}).json()
        ownerB.post(f"/targets/{tgtB['id']}/credentials", json={
            "credentials": {"roles": [{"name": "u",
                                       "login": {"type": "basic",
                                                 "username": "bob",
                                                 "password": "regB-secret"}}]}})
        intB = ownerB.post(f"/projects/{projB['id']}/integrations", json={
            "kind": "webhook", "name": "intB",
            "config": {"url": "https://hooks.example.invalid/b"}}).json()
        schedB = ownerB.post(f"/targets/{tgtB['id']}/schedules", json={
            "name": "schedB", "interval_seconds": 86400}).json()
        scanB = insert_scan_row(tgtB["id"])
        fidB = insert_finding_row(scanB)
        insert_evidence_row(fidB, "B")
        insert_report_row(scanB)
        print("org B fixtures ready")

        # OAST: register a real token for scanB, then test the unknown-token
        # contract (the cross-org property: without the unguessable token you
        # get 404, never data).
        oast_headers = {"X-OAST-Key": OAST_KEY}
        oast_tok = secrets.token_urlsafe(32)
        ro = httpx.post(f"{oast_base}/api/tokens",
                        json={"token": oast_tok, "scan_id": scanB},
                        headers=oast_headers, timeout=10, trust_env=False)
        assert ro.status_code == 201, ro.text
        r_known = httpx.get(f"{oast_base}/api/interactions",
                            params={"token": oast_tok}, headers=oast_headers,
                            timeout=10, trust_env=False)
        check("OAST known token -> 200", "positive", r_known)
        r_unknown = httpx.get(f"{oast_base}/api/interactions",
                              params={"token": secrets.token_urlsafe(32)},
                              headers=oast_headers, timeout=10, trust_env=False)
        check("OAST unknown token -> 404", "cross", r_unknown)

        # ---------------- attack matrix: A -> B ----------------
        A, B = ownerA, ownerB
        b = {"proj": projB["id"], "tgt": tgtB["id"], "scan": scanB,
             "fid": fidB, "int": intB["id"], "user": viewerB_u["id"],
             "org": orgB}
        cross = [
            ("A->B project", A.get(f"/projects/{b['proj']}")),
            ("A->B project targets", A.get(f"/projects/{b['proj']}/targets")),
            ("A->B target", A.get(f"/targets/{b['tgt']}")),
            ("A->B project scans", A.get(f"/projects/{b['proj']}/scans")),
            ("A->B scan", A.get(f"/scans/{b['scan']}")),
            ("A->B scan findings", A.get(f"/scans/{b['scan']}/findings")),
            ("A->B scan diff", A.get(f"/scans/{b['scan']}/diff")),
            ("A->B report meta", A.get(f"/scans/{b['scan']}/report")),
            ("A->B report html", A.get(f"/scans/{b['scan']}/report.html")),
            ("A->B report pdf", A.get(f"/scans/{b['scan']}/report.pdf")),
            ("A->B authz matrix", A.get(f"/scans/{b['scan']}/authz-matrix")),
            ("A->B sessions", A.get(f"/scans/{b['scan']}/sessions")),
            ("A->B target endpoints", A.get(f"/targets/{b['tgt']}/endpoints")),
            ("A->B finding verifications",
             A.get(f"/findings/{b['fid']}/verifications")),
            ("A->B finding verify-fix",
             A.post(f"/findings/{b['fid']}/verify-fix")),
            ("A->B credentials read", A.get(f"/targets/{b['tgt']}/credentials")),
            ("A->B integrations list",
             A.get(f"/projects/{b['proj']}/integrations")),
            ("A->B outbox", A.get(f"/projects/{b['proj']}/integrations/outbox")),
            ("A->B delete integration",
             A.delete(f"/projects/{b['proj']}/integrations/{b['int']}")),
            ("A->B schedules", A.get(f"/targets/{b['tgt']}/schedules")),
            ("A->B org", A.get(f"/organizations/{b['org']}")),
            ("A->B patch user", A.patch(f"/users/{b['user']}",
                                        json={"role": "viewer"})),
            ("A->B delete target", A.delete(f"/targets/{b['tgt']}")),
            ("A->B create scan on B target",
             A.post("/scans", json={"target_id": b["tgt"]})),
            ("A->B project trends", A.get(f"/projects/{b['proj']}/trends")),
        ]
        for name, resp in cross:
            check(name, "cross", resp)
        # users list + audit log must contain no Org B data
        usersA = A.get("/users")
        # note: the API lowercases emails at write time
        allowed = {e.lower() for e in
                   {OWNER_A_EMAIL, "adminA@reg.test", "analystA@reg.test",
                    "viewerA@reg.test", TMPB_EMAIL}}
        users_clean = all(u["email"] in allowed for u in usersA.json())
        check("A->B users list has no B users", "positive",
              _fake(200 if users_clean else 500))
        auditA = A.get("/audit-log", params={"limit": 1000})
        no_b = all(e.get("organization_id") != orgB for e in auditA.json())
        check("A->B audit log has no B events", "positive",
              _fake(200 if no_b else 500))
        auditB = B.get("/audit-log", params={"limit": 1000})
        b_scoped = (auditB.status_code == 200 and len(auditB.json()) > 0
                    and all(e.get("organization_id") == orgB
                            for e in auditB.json()))
        check("B audit log org-scoped", "positive",
              _fake(200 if b_scoped else 500))

        # ---------------- attack matrix: B -> A ----------------
        a = {"proj": projA["id"], "tgt": tgtA["id"], "scan": scanA,
             "fid": fidA, "int": intA["id"], "user": viewerA_u["id"],
             "org": orgA}
        cross_ba = [
            ("B->A project", B.get(f"/projects/{a['proj']}")),
            ("B->A target", B.get(f"/targets/{a['tgt']}")),
            ("B->A scan", B.get(f"/scans/{a['scan']}")),
            ("B->A scan findings", B.get(f"/scans/{a['scan']}/findings")),
            ("B->A report pdf", B.get(f"/scans/{a['scan']}/report.pdf")),
            ("B->A credentials read", B.get(f"/targets/{a['tgt']}/credentials")),
            ("B->A integrations list",
             B.get(f"/projects/{a['proj']}/integrations")),
            ("B->A schedules", B.get(f"/targets/{a['tgt']}/schedules")),
            ("B->A org", B.get(f"/organizations/{a['org']}")),
            ("B->A patch user", B.patch(f"/users/{a['user']}",
                                        json={"role": "viewer"})),
            ("B->A create scan on A target",
             B.post("/scans", json={"target_id": a["tgt"]})),
        ]
        for name, resp in cross_ba:
            check(name, "cross", resp)

        # ---------------- within-org RBAC: viewerA is read-only ----
        viewerA = login_client(base, "viewerA@reg.test", "viewerA-pass-1")
        check("viewerA reads target", "rbac",
              viewerA.get(f"/targets/{tgtA['id']}"), expect_blocked=False)
        check("viewerA cannot create user", "rbac",
              viewerA.post("/users", json={"email": "evil@reg.test",
                                           "password": "evil-pass-123",
                                           "role": "viewer"}),
              expect_blocked=True)
        check("viewerA cannot create scan", "rbac",
              viewerA.post("/scans", json={"target_id": tgtA["id"]}),
              expect_blocked=True)
        check("viewerA cannot delete target", "rbac",
              viewerA.delete(f"/targets/{tgtA['id']}"), expect_blocked=True)
        check("viewerA cannot read audit log", "rbac",
              viewerA.get("/audit-log"), expect_blocked=True)

        # ---------------- positive controls: A owner CAN access A -
        check("ownerA reads project", "positive",
              A.get(f"/projects/{projA['id']}"))
        check("ownerA reads target", "positive", A.get(f"/targets/{tgtA['id']}"))
        check("ownerA reads scan", "positive", A.get(f"/scans/{scanA}"))
        fl = A.get(f"/scans/{scanA}/findings")
        check("ownerA reads findings (1)", "positive",
              _fake(200 if fl.status_code == 200 and len(fl.json()) == 1
                    else 500))
        check("ownerA reads report html", "positive",
              A.get(f"/scans/{scanA}/report.html"))
        cr = A.get(f"/targets/{tgtA['id']}/credentials")
        check("ownerA reads credentials (redacted)", "positive",
              _fake(200 if cr.status_code == 200 and "regA-secret"
                    not in cr.text else 500))
        check("ownerA reads integrations", "positive",
              A.get(f"/projects/{projA['id']}/integrations"))
        check("ownerA reads schedules", "positive",
              A.get(f"/targets/{tgtA['id']}/schedules"))
        check("ownerA reads audit log", "positive", A.get("/audit-log"))
        created = A.post("/scans", json={
            "target_id": tgtA["id"], "profile": "safe", "max_pages": 1,
            "max_duration_s": 30, "rate_rps": 5})
        check("ownerA creates scan", "positive", _fake(
            201 if created.status_code == 201 else 500))
        if created.status_code == 201:
            check("ownerA kills scan", "positive",
                  A.post(f"/scans/{created.json()['id']}/kill"))

        # ---------------- summary ----------------
        fails = [r for r in RESULTS if r[3] != "PASS"]
        print(f"\nlogins performed: {LOGIN_COUNT}")
        print(f"\n{'check':52s} {'kind':9s} {'http':4s} verdict")
        for name, kind, status, verdict in RESULTS:
            print(f"{name:52s} {kind:9s} {status:<4d} {verdict}")
        print(f"\n{len(RESULTS) - len(fails)}/{len(RESULTS)} checks passed")
        if fails:
            print("SECURITY REGRESSION FAILED ❌")
            return 1
        print("SECURITY REGRESSION PASSED ✅")
        return 0
    finally:
        for p in procs:
            p.terminate()
        print(f"artifacts kept in {TMP}")


if __name__ == "__main__":
    sys.exit(main())
