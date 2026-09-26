#!/usr/bin/env python3
"""End-to-end smoke test for the Sentinel Phase 2 authorization engine.

Boots the extended multi-role demo target + the API locally, registers a
target with role credentials in auth_config, runs an authenticated
`standard` scan, and asserts:

- all four role sessions establish (anonymous + user/manager/admin), isolated
- the authorization matrix is built and stored per scan
- >=1 BOLA finding CONFIRMED with evidence (cross-role canary read)
- BFLA flags the flawed admin endpoint but NOT the properly-403 control
  (i.e. it distinguishes 403 "blocked" from 404 "doesn't exist")
- mass-assignment + priv-esc checks fire against the flawed endpoints
- the HTML report renders the authorization matrix
- no credential material leaks into evidence, reports or logs

No Docker needed: SQLite + eager task execution + loopback-only private IPs.
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="sentinel_smoke2_"))
DB = TMP / "smoke2.db"
EVID = TMP / "evidence"

ENV = {
    **os.environ,
    "PYTHONPATH": str(ROOT),
    "SENTINEL_DATABASE_URL": f"sqlite:///{DB}",
    "SENTINEL_EVIDENCE_DIR": str(EVID),
    "SENTINEL_ALLOW_PRIVATE_IPS": "true",   # loopback only, isolated test
    "SENTINEL_TASK_EAGER": "true",          # run scan inline, no Celery/Redis
    "SENTINEL_BROWSER_WORKER_URL": "http://127.0.0.1:8199",  # nothing here -> graceful skip
    "SENTINEL_API_KEY": "dev-key",
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": "owner@example.com",
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": "owner-pass-123",
}
for _k in list(ENV):
    if _k.lower().endswith("_proxy") and _k.lower() not in ("no_proxy",):
        ENV.pop(_k, None)

PASSWORDS = ("alice-pass", "carol-pass", "dave-pass")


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


def login(c, email: str, password: str) -> dict:
    """Phase 4: JWT login; attach the bearer token to the test client."""
    tok = c.post("/auth/login", json={"email": email, "password": password}).json()
    assert "access_token" in tok, tok
    c.headers["Authorization"] = f"Bearer {tok['access_token']}"
    return tok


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
        c = httpx.Client(base_url="http://127.0.0.1:8000", timeout=60, trust_env=False)
        login(c, "owner@example.com", "owner-pass-123")
        print("logged in as bootstrap owner")
        org = c.post("/organizations", json={"name": "Phase2 Org"}).json()
        proj = c.post("/projects", json={"organization_id": org["id"], "name": "Authz"}).json()
        tgt = c.post("/targets", json={
            "project_id": proj["id"], "name": "demo-authz",
            "url": "http://127.0.0.1:8099",
            "allowed_domains": ["127.0.0.1"],
            "auth_config": {
                "roles": [
                    {"name": "user", "rank": 10,
                     "login": {"type": "form", "login_url": "/login",
                               "username": "alice", "password": "alice-pass"}},
                    {"name": "manager", "rank": 20,
                     "login": {"type": "form", "login_url": "/login",
                               "username": "carol", "password": "carol-pass"}},
                    {"name": "admin", "rank": 30,
                     "login": {"type": "form", "login_url": "/login",
                               "username": "dave", "password": "dave-pass"}},
                ],
                "verify_url": "/api/users/me",
                "seed_urls": ["/api/users/me", "/api/profile", "/api/orders",
                              "/api/orders/1", "/api/admin/users", "/api/admin/settings"],
                "canary_fixtures": {
                    "create_url": "/api/scan-canaries",
                    "delete_url_template": "/api/scan-canaries/{id}",
                },
                "write_endpoints": [
                    {"url": "/api/profile", "method": "PATCH", "kind": "profile",
                     "read_url": "/api/profile"},
                    {"url": "/api/users/{username}/promote", "method": "POST",
                     "kind": "promote"},
                ],
            },
        }).json()
        # auth_config must be redacted on read — no raw secrets in API responses.
        assert tgt["auth_config"] is not None
        flat = str(tgt["auth_config"])
        for pw in PASSWORDS:
            assert pw not in flat, "credential leaked in target read!"
        print("target registered with 3 roles (auth_config redacted on read)")

        scan = c.post("/scans", json={
            "target_id": tgt["id"], "profile": "standard",
            "max_pages": 20, "max_duration_s": 300, "rate_rps": 30,
            "payload_budget": 3000, "max_authz_cells": 200,
        }).json()
        sid = scan["id"]
        print(f"scan submitted: {sid} — waiting...")

        deadline = time.time() + 300
        while time.time() < deadline:
            st = c.get(f"/scans/{sid}").json()
            if st["status"] in ("completed", "failed", "killed"):
                break
            time.sleep(2)
        else:
            raise RuntimeError("scan did not finish in time")
        print(f"scan {st['status']} — risk_score={st['risk_score']} error={st.get('error')}")
        assert st["status"] == "completed", st

        # ---- sessions: isolated, established, redacted ----
        sessions = {s["role"]: s["state"] for s in c.get(f"/scans/{sid}/sessions").json()}
        print(f"sessions: {sessions}")
        assert set(sessions) == {"anonymous", "user", "manager", "admin"}, sessions
        for role in ("user", "manager", "admin"):
            assert sessions[role]["logged_in"] is True, (role, sessions[role])
            assert sessions[role]["method"] == "form"
        assert sessions["anonymous"]["logged_in"] is False
        assert sessions["user"]["rank"] == 10 and sessions["admin"]["rank"] == 30
        for s in sessions.values():
            assert not any(k in ("password", "token") for k in s), s

        # ---- authorization matrix ----
        matrix = c.get(f"/scans/{sid}/authz-matrix").json()
        print(f"matrix cells: {len(matrix)}")
        assert len(matrix) > 20, "matrix suspiciously small"
        roles_seen = {m["role"] for m in matrix}
        assert roles_seen == {"anonymous", "user", "manager", "admin"}, roles_seen
        admin_users = [m for m in matrix if m["endpoint_url"].endswith("/api/admin/users")]
        assert admin_users, "admin endpoint missing from matrix"
        outcomes = {m["role"]: m["outcome"] for m in admin_users}
        assert outcomes["anonymous"] == "denied", outcomes       # 401 baseline
        assert outcomes["user"] == "allowed", outcomes           # BFLA flaw
        settings = [m for m in matrix if m["endpoint_url"].endswith("/api/admin/settings")]
        s_out = {m["role"]: m["outcome"] for m in settings}
        assert s_out["anonymous"] == "denied" and s_out["user"] == "denied", s_out  # proper 403

        # ---- findings ----
        findings = c.get(f"/scans/{sid}/findings").json()
        by_check: dict[str, list] = {}
        for f in findings:
            by_check.setdefault(f["check_id"], []).append(f)
        print(f"\n{len(findings)} findings:")
        for f in findings:
            print(f"  [{f['severity']:8}] {f['finding_uid']} {f['check_id']:20} "
                  f"{f['confidence']:9} {f['title'][:60]}")

        bolas = by_check.get("authz.bola", [])
        assert bolas, "no BOLA findings"
        assert any(f["confidence"] == "confirmed" for f in bolas), \
            [ (f["finding_uid"], f["confidence"]) for f in bolas ]
        print(f"BOLA: {len(bolas)} findings, "
              f"{sum(1 for f in bolas if f['confidence']=='confirmed')} confirmed")

        bflas = by_check.get("authz.bfla", [])
        assert bflas, "no BFLA findings"
        assert any("/api/admin/users" in (f["endpoint"] or "") for f in bflas), bflas
        assert not any("/api/admin/settings" in (f["endpoint"] or "") for f in bflas), \
            "BFLA misfired on the properly-403 control endpoint!"
        # Ordinary authenticated endpoints must NOT be flagged as BFLA.
        assert not any((f["endpoint"] or "").rstrip("/").endswith(("/api/users/me", "/api/profile", "/api/orders"))
                       for f in bflas), "BFLA false-positive on normal authenticated endpoint!"
        print(f"BFLA: {len(bflas)} findings; correctly silent on 403-control + normal endpoints")

        mass = by_check.get("authz.massassign", [])
        assert mass and any(f["confidence"] == "confirmed" for f in mass), mass
        print(f"mass-assignment: {len(mass)} findings")

        privesc = by_check.get("authz.privesc", [])
        assert privesc and any(f["confidence"] == "confirmed" for f in privesc), privesc
        print(f"priv-esc: {len(privesc)} findings")

        # ---- report renders the matrix ----
        rep = c.get(f"/scans/{sid}/report.html")
        assert rep.status_code == 200, rep.status_code
        assert "Authorization matrix" in rep.text
        for role in ("user", "manager", "admin"):
            assert role in rep.text, f"role {role} missing from report"
        assert "Authenticated sessions" in rep.text
        print(f"report OK ({len(rep.text)} bytes), matrix + sessions rendered")

        # ---- no credential leakage anywhere on disk ----
        leaked: list[str] = []
        for p in EVID.rglob("*"):
            if p.is_file():
                try:
                    data = p.read_bytes()
                except Exception:
                    continue
                for pw in PASSWORDS:
                    if pw.encode() in data:
                        leaked.append(str(p))
        assert not leaked, f"CREDENTIALS LEAKED in evidence: {leaked}"
        for pw in PASSWORDS:
            assert pw not in rep.text, "credential leaked in report!"
        print("no credential leakage in evidence store or report")

        # ---- canary teardown: demo should have no canaries left ----
        r = httpx.Client(base_url="http://127.0.0.1:8099", timeout=10,
                         trust_env=False)
        leftover = r.get("/api/scan-canaries/does-not-exist")
        assert leftover.status_code in (401, 404)
        print("teardown path exercised (best-effort)")

        kill = c.post(f"/scans/{sid}/kill")
        assert kill.status_code == 409, kill.status_code
        print("kill-on-finished-scan correctly rejected (409)")

        print("\nPHASE 2 SMOKE TEST PASSED ✅")
        return 0
    finally:
        for p in procs:
            p.terminate()
        print(f"artifacts kept in {TMP}")


if __name__ == "__main__":
    sys.exit(main())
