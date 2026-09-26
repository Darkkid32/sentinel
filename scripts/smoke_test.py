#!/usr/bin/env python3
"""End-to-end smoke test for the Sentinel Phase 1 scaffold.

Boots the intentionally-misconfigured demo target + the API locally, submits
a scan through the real HTTP API, waits for the pipeline to finish, asserts
the expected findings exist, and fetches the HTML report.

No Docker needed: SQLite + eager task execution + loopback-only private IPs.
Keeps its temp dir (DB + evidence) for inspection on exit.
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="sentinel_smoke_"))
DB = TMP / "smoke.db"
EVID = TMP / "evidence"

# WS-2: owner login goes through the two-step MFA flow (mandatory for owner).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from mfa_testutil import login_with_mfa  # noqa: E402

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
# The sandbox sets proxy env vars that break localhost clients; the test only
# talks to loopback, and scanner traffic ignores proxies by design (trust_env=False).
for _k in list(ENV):
    if _k.lower().endswith("_proxy") and _k.lower() not in ("no_proxy",):
        ENV.pop(_k, None)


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
    """Phase 4: JWT login; attach the bearer token to the test client.
    WS-2: completes the mandatory owner/admin TOTP flow when required."""
    tok = login_with_mfa(c, email, password)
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
        c = httpx.Client(base_url="http://127.0.0.1:8000", timeout=30, trust_env=False)
        login(c, "owner@example.com", "owner-pass-123")
        print("logged in as bootstrap owner")
        org = c.post("/organizations", json={"name": "Smoke Org"}).json()
        proj = c.post("/projects", json={"organization_id": org["id"], "name": "Smoke"}).json()
        tgt = c.post("/targets", json={
            "project_id": proj["id"], "name": "demo",
            "url": "http://127.0.0.1:8099",
            "allowed_domains": ["127.0.0.1"],
        }).json()
        assert tgt["allowed_domains"] == ["127.0.0.1"], tgt
        assert tgt["auth_config"] is None
        print(f"target registered: {tgt['id']} (allowlist {tgt['allowed_domains']})")

        scan = c.post("/scans", json={
            "target_id": tgt["id"], "profile": "standard",
            "max_pages": 20, "max_duration_s": 240, "rate_rps": 20,
        }).json()
        sid = scan["id"]
        print(f"scan submitted: {sid} — waiting...")

        deadline = time.time() + 240
        while time.time() < deadline:
            st = c.get(f"/scans/{sid}").json()
            if st["status"] in ("completed", "failed", "killed"):
                break
            time.sleep(2)
        else:
            raise RuntimeError("scan did not finish in time")
        print(f"scan {st['status']} — risk_score={st['risk_score']} error={st.get('error')}")
        assert st["status"] == "completed", st

        findings = c.get(f"/scans/{sid}/findings").json()
        by_check: dict[str, list] = {}
        for f in findings:
            by_check.setdefault(f["check_id"], []).append(f)
        print(f"\n{len(findings)} findings:")
        for f in findings:
            print(f"  [{f['severity']:8}] {f['finding_uid']} {f['check_id']:20} {f['title'][:62]}")

        expected = {"headers.security", "cookies.flags", "cors.misconfig",
                    "info.disclosure", "redirect.open"}
        missing = expected - set(by_check)
        assert not missing, f"missing expected checks: {missing}"
        hdrs = {f["title"] for f in by_check["headers.security"]}
        assert any("Content-Security-Policy" in t for t in hdrs), hdrs
        assert any("HttpOnly" in f["title"] for f in by_check["cookies.flags"])
        assert any("credentials" in f["title"] for f in by_check["cors.misconfig"])
        assert any("Open redirect" in f["title"] for f in by_check["redirect.open"])
        assert any("Stack trace" in f["title"] or "banner" in f["title"].lower()
                   for f in by_check["info.disclosure"])

        rep = c.get(f"/scans/{sid}/report.html")
        assert rep.status_code == 200 and "Sentinel" in rep.text, rep.status_code
        out = ROOT / "smoke-report.html"
        out.write_text(rep.text)
        print(f"\nreport OK ({len(rep.text)} bytes) -> {out}")

        # kill-scan seam still works on a finished scan? -> must 409.
        kill = c.post(f"/scans/{sid}/kill")
        assert kill.status_code == 409, kill.status_code
        print("kill-on-finished-scan correctly rejected (409)")

        print("\nSMOKE TEST PASSED ✅")
        return 0
    finally:
        for p in procs:
            p.terminate()
        print(f"artifacts kept in {TMP}")


if __name__ == "__main__":
    sys.exit(main())
