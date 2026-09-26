"""Boot Sentinel demo: target + API, seed project/target, run one showcase scan."""
import os, secrets, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # repo root, not scripts/
TMP = Path(tempfile.mkdtemp(prefix="sentinel_demo_"))
DB = TMP / "demo.db"
EVID = TMP / "evidence"; EVID.mkdir(parents=True, exist_ok=True)
OWNER_PW = secrets.token_urlsafe(16)

ENV = {
    **os.environ,
    "SENTINEL_DATABASE_URL": f"sqlite:///{DB}",
    "SENTINEL_EVIDENCE_DIR": str(EVID),
    "SENTINEL_ALLOW_PRIVATE_IPS": "true",
    "SENTINEL_TASK_EAGER": "true",
    "SENTINEL_BROWSER_WORKER_URL": "http://127.0.0.1:8199",
    "SENTINEL_OAST_PROVIDER": "real",
    "SENTINEL_OAST_URL": "http://127.0.0.1:8200",
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": "owner@sentinel.demo",
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
    "SENTINEL_BOOTSTRAP_ORG_NAME": "Sentinel Demo",
    "SENTINEL_VAULT_KEY": __import__("cryptography.fernet", fromlist=["Fernet"]).Fernet.generate_key().decode(),
    "SENTINEL_JWT_SECRET": secrets.token_urlsafe(64),
}

def wait_for(url, timeout=60):
    import httpx
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            r = httpx.get(url, timeout=3, trust_env=False)
            if r.status_code < 500: return
        except Exception: pass
        time.sleep(1)
    raise RuntimeError(f"never came up: {url}")

procs = []
def start(args, port):
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", *args,
                          "--host", "127.0.0.1", "--port", str(port)],
                         cwd=ROOT, env=ENV,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p); return p

print("starting demo target :8099 ...", flush=True)
start(["test_target.app:app"], 8099); wait_for("http://127.0.0.1:8099/health")
print("starting oast service :8200 ...", flush=True)
start(["oast.service:app"], 8200); wait_for("http://127.0.0.1:8200/health")
print("migrating sqlite schema ...", flush=True)
subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=ENV,
               capture_output=True, text=True)
print("starting api :8000 ...", flush=True)
start(["api.app.main:app"], 8000); wait_for("http://127.0.0.1:8000/health")

import httpx
c = httpx.Client(base_url="http://127.0.0.1:8000", timeout=120, trust_env=False)
# WS-2: owner login goes through the two-step MFA flow (mandatory for owner).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from mfa_testutil import login_with_mfa
tok = login_with_mfa(c, "owner@sentinel.demo", OWNER_PW)["access_token"]
c.headers["Authorization"] = f"Bearer {tok}"
org = c.get("/organizations").json()[0]
proj = c.post("/projects", json={"organization_id": org["id"], "name": "Demo project"}).json()
tgt = c.post("/targets", json={
    "project_id": proj["id"], "name": "demo-app",
    "url": "http://127.0.0.1:8099", "allowed_domains": ["127.0.0.1"],
    "auth_config": {
        "roles": [
            {"name": "user", "rank": 10, "login": {"type": "form", "login_url": "/login", "username": "alice", "password": "alice-pass"}},
            {"name": "manager", "rank": 20, "login": {"type": "form", "login_url": "/login", "username": "carol", "password": "carol-pass"}},
            {"name": "admin", "rank": 30, "login": {"type": "form", "login_url": "/login", "username": "dave", "password": "dave-pass"}},
        ],
        "verify_url": "/api/users/me",
        "seed_urls": ["/api/users/me", "/api/profile", "/api/orders", "/api/orders/1", "/api/admin/users", "/api/admin/settings"],
        "canary_fixtures": {"create_url": "/api/scan-canaries"},
    },
}).json()
print(f"seeded project={proj['id'][:8]} target={tgt['id'][:8]}", flush=True)

print("running showcase scan (standard profile, eager inline) ...", flush=True)
scan = c.post("/scans", json={"target_id": tgt["id"], "profile": "standard",
                              "max_pages": 30, "max_depth": 2}).json()
print(f"scan {scan['id'][:8]} status={scan['status']} risk={scan.get('risk_score')}", flush=True)
findings = c.get(f"/scans/{scan['id']}/findings").json()
sev = {}
for f in findings: sev[f["severity"]] = sev.get(f["severity"], 0) + 1
print(f"findings: {len(findings)} {sev}", flush=True)

(Path(TMP) / "creds.txt").write_text(f"email=owner@sentinel.demo\npassword={OWNER_PW}\n")
print(f"DEMO_READY dir={TMP}", flush=True)
print(f"LOGIN_EMAIL=owner@sentinel.demo", flush=True)
print(f"LOGIN_PASSWORD={OWNER_PW}", flush=True)
