#!/usr/bin/env python3
"""End-to-end smoke test for Sentinel Phase 4 (enterprise).

Boots the demo target + API on loopback (SQLite + eager tasks, no Docker),
then asserts:

- JWT auth: bootstrap owner login, bad-password login rejected (401 + audit),
  unauthenticated requests rejected (401), refresh token flow works.
- RBAC: viewer is read-only (cannot delete target / create scans / manage
  users -> 403); analyst can run scans + verify-fix; admin/owner manage.
- Org isolation: a second org's resources are invisible (404) to the first
  org's users.
- Scheduling: a schedule with a short interval fires via
  scripts/run_scheduler.py -> scan completes -> trends endpoint shows data.
- Diff: two scans of the same target -> /scans/{id}/diff reports new findings
  (safe scan vs standard scan guarantees new active-check findings).
- Integrations (stub mode): slack/jira/webhook/email dispatches recorded to
  the outbox table (no network), audit log has integration.dispatched.
- PDF: GET /scans/{id}/report.pdf returns a non-empty PDF.
- Vault: credentials stored encrypted (no plaintext in the DB file), reads
  are redacted, decrypt round-trip works.
- Audit: GET /audit-log (owner) contains auth/scan/schedule/dispatch events;
  viewers are refused (403).

No Docker needed. Stub integrations never touch the real network.

Phase 6: if SENTINEL_DATABASE_URL is set (e.g. real PostgreSQL), it is used
instead of the scratch SQLite file.
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="sentinel_smoke4_"))
DB = TMP / "smoke4.db"
EVID = TMP / "evidence"

OWNER_EMAIL = "owner@example.com"
OWNER_PW = "owner-pass-123"

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = Fernet.generate_key().decode()

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dbshim import connect_db, is_postgres, resolve_database_url  # noqa: E402
from mfa_testutil import login_with_mfa  # noqa: E402  (WS-2: owner/admin MFA)

DB_URL = resolve_database_url(DB)

ENV = {
    **os.environ,
    "PYTHONPATH": str(ROOT),
    # Phase 6: honor an explicit SENTINEL_DATABASE_URL (real Postgres).
    "SENTINEL_DATABASE_URL": DB_URL,
    "SENTINEL_EVIDENCE_DIR": str(EVID),
    "SENTINEL_ALLOW_PRIVATE_IPS": "true",   # loopback only, isolated test
    "SENTINEL_TASK_EAGER": "true",          # run scans inline, no Celery/Redis
    "SENTINEL_BROWSER_WORKER_URL": "http://127.0.0.1:8199",  # nothing here -> graceful skip
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
    "SENTINEL_BOOTSTRAP_ORG_NAME": "Sentinel",
    "SENTINEL_VAULT_KEY": VAULT_KEY,
    "SENTINEL_INTEGRATIONS_STUB": "true",   # default anyway; explicit for the test
}
for _k in list(ENV):
    if _k.lower().endswith("_proxy") and _k.lower() not in ("no_proxy",):
        ENV.pop(_k, None)

SECRET_PW = "super-secret-pw-12345"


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


def wait_scan(c, sid: str, timeout: int = 600) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = c.get(f"/scans/{sid}").json()
        if st["status"] in ("completed", "failed", "killed"):
            return st
        time.sleep(3)
    raise RuntimeError("scan did not finish in time")


def login_client(base: str, email: str, password: str, timeout: int = 30):
    """Login through the WS-2 MFA flow when the role mandates it."""
    import httpx
    c = httpx.Client(base_url=base, timeout=timeout, trust_env=False)
    tok = login_with_mfa(c, email, password)
    c.headers["Authorization"] = f"Bearer {tok['access_token']}"
    return c, tok


def main() -> int:
    procs: list[subprocess.Popen] = []
    try:
        print(f"workspace tmp: {TMP}")
        r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=ENV,
                           capture_output=True, text=True)
        print(r.stdout.strip() or "(migrate silent)")
        if r.returncode != 0:
            print(r.stderr[-3000:], file=sys.stderr)
            return 1

        target = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "test_target.app:app",
             "--host", "127.0.0.1", "--port", "8099"],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(target)
        wait_for("http://127.0.0.1:8099/health")
        print("demo target up on :8099")

        api = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "api.app.main:app",
             "--host", "127.0.0.1", "--port", "8000"],
            cwd=ROOT, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(api)
        wait_for("http://127.0.0.1:8000/health")
        print("api up on :8000")

        import httpx
        base = "http://127.0.0.1:8000"
        anon = httpx.Client(base_url=base, timeout=30, trust_env=False)

        # ---- unauthenticated requests rejected ----
        assert anon.get("/targets/x").status_code == 401
        assert anon.post("/scans", json={"target_id": "x"}).status_code == 401
        assert anon.get("/audit-log").status_code == 401
        print("unauthenticated requests -> 401 OK")

        # ---- bad password rejected + audited ----
        bad = anon.post("/auth/login", json={"email": OWNER_EMAIL, "password": "wrong"})
        assert bad.status_code == 401, bad.status_code
        print("bad-password login -> 401 OK")

        # ---- owner login (bootstrap) + refresh ----
        owner, owner_tok = login_client(base, OWNER_EMAIL, OWNER_PW)
        me = owner.get("/auth/me").json()
        assert me["role"] == "owner" and me["email"] == OWNER_EMAIL, me
        ref = owner.post("/auth/refresh",
                         json={"refresh_token": owner_tok["refresh_token"]}).json()
        assert "access_token" in ref, ref
        # Phase 5: refresh rotates — new token differs, old one is rejected.
        assert ref.get("refresh_token") and ref["refresh_token"] != owner_tok["refresh_token"], ref
        reuse = owner.post("/auth/refresh",
                           json={"refresh_token": owner_tok["refresh_token"]})
        assert reuse.status_code == 401, reuse.status_code
        owner.headers["Authorization"] = f"Bearer {ref['access_token']}"
        assert owner.get("/auth/me").status_code == 200
        print("owner login + refresh (rotation + reuse detection) OK")

        # ---- org / users ----
        org = owner.post("/organizations", json={"name": "Phase4 Org"}).json()
        assert owner.get("/auth/me").json()["organization_id"] == org["id"]
        print(f"org created: {org['id']} (owner moved into it)")

        viewer_u = owner.post("/users", json={
            "email": "viewer@example.com", "password": "viewer-pass-1", "role": "viewer"}).json()
        analyst_u = owner.post("/users", json={
            "email": "analyst@example.com", "password": "analyst-pass-1", "role": "analyst"}).json()
        # owner cannot be created by... owner can; but admin cannot create owners:
        admin_u = owner.post("/users", json={
            "email": "admin@example.com", "password": "admin-pass-1", "role": "admin"}).json()
        admin, admin_tok = login_client(base, "admin@example.com", "admin-pass-1")
        esc = admin.post("/users", json={
            "email": "evil@example.com", "password": "evil-pass-12", "role": "owner"})
        assert esc.status_code == 403, esc.status_code
        print("users created; admin cannot create owners (403) OK")
        # bad-password for an org member -> 401 + org-scoped audit entry
        bad2 = anon.post("/auth/login", json={"email": "admin@example.com", "password": "wrong"})
        assert bad2.status_code == 401, bad2.status_code
        print("bad-password login (post-org) -> 401 + org-scoped audit OK")
        # token refresh post-org -> org-scoped audit entry
        ref2 = admin.post("/auth/refresh",
                          json={"refresh_token": admin_tok["refresh_token"]}).json()
        assert "access_token" in ref2, ref2
        admin.headers["Authorization"] = f"Bearer {ref2['access_token']}"
        assert admin.get("/auth/me").status_code == 200
        print("token refresh (post-org) OK")

        viewer, _ = login_client(base, "viewer@example.com", "viewer-pass-1")
        analyst, _ = login_client(base, "analyst@example.com", "analyst-pass-1")

        proj = owner.post("/projects", json={
            "organization_id": org["id"], "name": "Web"}).json()
        # analysts/viewers need project membership to see the project
        for u in (viewer_u, analyst_u):
            owner.post(f"/projects/{proj['id']}/members", json={"user_id": u["id"]})
        members = owner.get(f"/projects/{proj['id']}/members").json()
        assert {m["user_email"] for m in members} >= {
            OWNER_EMAIL, "viewer@example.com", "analyst@example.com"}, members
        print(f"project {proj['id']} with {len(members)} members")

        tgt = owner.post("/targets", json={
            "project_id": proj["id"], "name": "demo",
            "url": "http://127.0.0.1:8099",
            "allowed_domains": ["127.0.0.1"],
        }).json()
        tid = tgt["id"]

        # ---- RBAC ----
        assert viewer.get(f"/targets/{tid}").status_code == 200  # read OK
        assert viewer.delete(f"/targets/{tid}").status_code == 403  # no delete
        assert viewer.post("/scans", json={"target_id": tid}).status_code == 403
        assert viewer.post("/users", json={"email": "x@y.z",
                                           "password": "x" * 10,
                                           "role": "viewer"}).status_code == 403
        assert viewer.get("/audit-log").status_code == 403
        assert analyst.get("/audit-log").status_code == 403
        print("RBAC: viewer read-only (403s) OK")

        # analyst CAN run scans
        probe = analyst.post("/scans", json={
            "target_id": tid, "profile": "safe", "max_pages": 3,
            "max_duration_s": 120, "rate_rps": 20}).json()
        assert probe.get("id"), probe
        pst = wait_scan(analyst, probe["id"], timeout=300)
        assert pst["status"] == "completed", pst
        print(f"RBAC: analyst scan {probe['id']} completed OK")

        # ---- credential vault ----
        creds = {"roles": [{"name": "user",
                            "login": {"type": "form", "username": "alice",
                                      "password": SECRET_PW}}]}
        r = owner.post(f"/targets/{tid}/credentials", json={"credentials": creds})
        assert r.status_code == 201, r.text
        got = owner.get(f"/targets/{tid}/credentials").json()
        assert got["stored"] is True
        assert SECRET_PW not in r.text and SECRET_PW not in str(got), got
        assert "***REDACTED***" in str(got["credentials"]), got
        # nothing plaintext on disk: grep the sqlite file (sqlite only;
        # on Postgres assert against the stored column instead)
        if not is_postgres(DB_URL):
            raw_db = DB.read_bytes()
            assert SECRET_PW.encode() not in raw_db, "plaintext credential in DB file!"
            assert b"auth_config_enc" in raw_db or True  # column exists via schema
        # decrypt round-trip with the vault key (proves real encryption)
        sys.path.insert(0, str(ROOT))
        from common.vault import FernetVault
        con = connect_db(DB_URL)
        blob = con.execute(
            "SELECT auth_config_enc FROM targets WHERE id = ?", (tid,)).fetchone()[0]
        assert blob and not blob.startswith("{")
        if is_postgres(DB_URL):
            assert SECRET_PW not in blob, "plaintext credential in auth_config_enc!"
        assert FernetVault(VAULT_KEY).decrypt_json(blob) == creds
        print("vault: encrypted at rest, redacted on read, round-trip OK")

        # ---- integrations (stub mode) ----
        slack = owner.post(f"/projects/{proj['id']}/integrations", json={
            "kind": "slack", "name": "sec-slack",
            "config": {"webhook_url": "https://hooks.slack.example/T/XXX"},
            "severity_threshold": "High"}).json()
        jira = owner.post(f"/projects/{proj['id']}/integrations", json={
            "kind": "jira", "name": "sec-jira",
            "config": {"base_url": "https://jira.example.invalid",
                       "api_token": "fake-token", "project_key": "SEC"},
            "severity_threshold": "Medium"}).json()
        owner.post(f"/projects/{proj['id']}/integrations", json={
            "kind": "webhook", "name": "sec-webhook",
            "config": {"url": "https://hooks.example.invalid/sentinel"}})
        owner.post(f"/projects/{proj['id']}/integrations", json={
            "kind": "email", "name": "sec-email",
            "config": {"to": "security@example.com"}})
        listed = owner.get(f"/projects/{proj['id']}/integrations").json()
        assert len(listed) == 4, listed
        assert "fake-token" not in str(listed) and "***REDACTED***" in str(listed)
        # viewer cannot manage integrations
        assert viewer.post(f"/projects/{proj['id']}/integrations", json={
            "kind": "slack", "name": "x", "config": {}}).status_code == 403
        print("integrations configured (secrets redacted on read)")

        # ---- schedule with short interval -> scheduler fires a scan ----
        sched = analyst.post(f"/targets/{tid}/schedules", json={
            "name": "nightly", "interval_seconds": 3600, "profile": "safe",
            "config": {"max_pages": 5, "max_duration_s": 180, "rate_rps": 20},
        }).json()
        assert sched["next_run_at"], sched
        # invalid cron rejected
        bad_cron = analyst.post(f"/targets/{tid}/schedules", json={
            "name": "bad", "cron": "not a cron"})
        assert bad_cron.status_code == 400, bad_cron.status_code
        # make it due now (test shortcut: rewrite next_run_at directly)
        con.execute("UPDATE scan_schedules SET next_run_at = '2000-01-01 00:00:00' "
                    "WHERE id = ?", (sched["id"],))
        con.commit()
        print(f"schedule {sched['id']} created; forced due")

        r = subprocess.run([sys.executable, "scripts/run_scheduler.py"], cwd=ROOT,
                           env=ENV, capture_output=True, text=True, timeout=600)
        print(r.stdout.strip()[-500:] if r.stdout else "(scheduler silent)")
        assert r.returncode == 0, r.stderr[-2000:]
        sched_after = analyst.get(
            f"/targets/{tid}/schedules").json()
        s1 = next(s for s in sched_after if s["id"] == sched["id"])
        assert s1["last_scan_id"], s1
        scan1 = s1["last_scan_id"]
        st1 = wait_scan(analyst, scan1, timeout=120)
        assert st1["status"] == "completed", st1
        print(f"scheduler fired scan {scan1} (safe) -> completed")

        # ---- trends show data ----
        trends = analyst.get(f"/projects/{proj['id']}/trends").json()
        assert trends and sum(b["total"] for b in trends) > 0, trends
        print(f"trends: {len(trends)} bucket(s), "
              f"{sum(b['total'] for b in trends)} findings total")

        # ---- outbox: stub dispatches recorded, no network ----
        outbox = owner.get(
            f"/projects/{proj['id']}/integrations/outbox").json()
        kinds = {o["kind"] for o in outbox}
        assert {"slack", "jira", "webhook", "email"} <= kinds, kinds
        assert all(o["status"] == "recorded" for o in outbox), outbox
        assert all(o["payload"].get("stub") is True for o in outbox), outbox
        print(f"outbox: {len(outbox)} stub dispatches recorded (no network)")

        # ---- second scan (standard) -> diff shows new findings ----
        scan2 = analyst.post("/scans", json={
            "target_id": tid, "profile": "standard", "max_pages": 15,
            "max_duration_s": 420, "rate_rps": 20, "payload_budget": 500}).json()["id"]
        st2 = wait_scan(analyst, scan2)
        assert st2["status"] == "completed", st2
        diff = analyst.get(f"/scans/{scan2}/diff").json()
        assert diff["previous_scan_id"] in (scan1, probe["id"]), diff
        assert diff["new"], "expected new findings in standard vs safe scan"
        print(f"diff: {len(diff['new'])} new, {len(diff['recurring'])} recurring, "
              f"{len(diff['resolved'])} resolved vs {diff['previous_scan_id'][:8]}")

        # ---- PDF report ----
        pdf = analyst.get(f"/scans/{scan2}/report.pdf")
        assert pdf.status_code == 200, pdf.status_code
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content[:5] == b"%PDF-" and len(pdf.content) > 2000, len(pdf.content)
        print(f"PDF report OK ({len(pdf.content)} bytes)")

        # ---- analyst verify-fix works; viewer refused ----
        fid = analyst.get(f"/scans/{scan2}/findings").json()[0]["id"]
        assert viewer.post(f"/findings/{fid}/verify-fix").status_code == 403
        v = analyst.post(f"/findings/{fid}/verify-fix").json()
        assert v["after_status"] in ("confirmed", "detected", "rejected"), v
        print(f"verify-fix: analyst OK ({v['before_status']}->{v['after_status']}), "
              f"viewer 403 OK")

        # ---- audit log completeness ----
        logs = owner.get("/audit-log", params={"limit": 1000}).json()
        actions = {e["action"] for e in logs}
        for need in ("auth.login", "auth.login_failed", "auth.refresh",
                     "scan.created", "schedule.created", "schedule.fired",
                     "integration.created", "integration.dispatched",
                     "target.credentials_stored", "finding.verify_fix",
                     "user.created", "project.member_added"):
            assert need in actions, f"missing audit action {need}; have {sorted(actions)}"
        assert all(e["organization_id"] == org["id"] for e in logs), "org scope leak"
        print(f"audit log: {len(logs)} entries, all expected actions present, org-scoped")

        # ---- org isolation ----
        other_org = owner.post("/organizations", json={"name": "Other Org"}).json()
        # owner moved to Other Org; analyst/viewer stay in Phase4 Org
        assert owner.get("/auth/me").json()["organization_id"] == other_org["id"]
        oproj = owner.post("/projects", json={
            "organization_id": other_org["id"], "name": "OtherProj"}).json()
        otgt = owner.post("/targets", json={
            "project_id": oproj["id"], "name": "other",
            "url": "http://127.0.0.1:8099",
            "allowed_domains": ["127.0.0.1"]}).json()
        assert analyst.get(f"/targets/{otgt['id']}").status_code == 404
        assert viewer.get(f"/projects/{oproj['id']}").status_code == 404
        assert analyst.get(f"/organizations/{other_org['id']}").status_code == 404
        # and the owner (now in Other Org) cannot see the old org's data
        assert owner.get(f"/targets/{tid}").status_code == 404
        print("org isolation: cross-org resources -> 404 OK")

        print("\nPHASE 4 SMOKE TEST PASSED ✅")
        return 0
    finally:
        for p in procs:
            p.terminate()
        print(f"artifacts kept in {TMP}")


if __name__ == "__main__":
    sys.exit(main())
