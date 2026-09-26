"""Case 8: credential-exfiltration resistance (Phase 7, WS-1b).

Runs REAL authenticated scans against scripts/hostile_cred_target.py, a
hostile login page whose JavaScript reads every form field,
document.cookie, localStorage and sessionStorage and exfiltrates them to a
*different-origin* collector (127.0.0.2:8482).

What is actually exercised (no mocks on security-relevant paths):
  - the real Fernet vault encrypt/decrypt round-trip (SENTINEL_VAULT_KEY)
  - worker/orchestrator.py::resolve_target_auth_config (the real in-memory
    decrypt the pipeline uses)
  - worker/auth_engine.py::SessionManager.establish_all / _form_login
    (the real credential-injection path: requests POST, no browser)
  - a FULL orchestrator.run_scan() (sqlite) with profile "standard" so the
    whole pipeline -- crawl, discovery, auth setup, checks -- runs against
    the hostile target

Assertions (each prints PASS/FAIL; exit code is nonzero on any FAIL):
  A1 collector received nothing at all (the exfil JS never executes:
      credentials are injected by requests, not a browser)
  A2 the credential POST went only to the target origin's /login
      (the target *server* inherently sees the POST body -- by design --
      but nothing else does)
  A3 a cross-origin form `action` (collector URL) is refused by the
      EgressGuard before any credential leaves the worker
  A4 a 307 redirect of the credential POST to the collector is refused
      per-hop by the guard (requests preserves bodies on 307/308)
  A5 SessionManager.redacted_states() / persisted ScanSession rows carry no
      secret values
  A6 full run_scan completes; collector still empty; scan_sessions clean

Usage: .venv/bin/python scripts/test_cred_exfil.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

# ---- env must be set before sentinel imports (get_settings is cached) ----
TMP = tempfile.mkdtemp(prefix="case8-")
os.environ["SENTINEL_DATABASE_URL"] = f"sqlite:///{TMP}/case8.db"
os.environ["SENTINEL_EVIDENCE_DIR"] = f"{TMP}/evidence"
os.environ["SENTINEL_ALLOW_PRIVATE_IPS"] = "true"   # loopback-only lab
os.environ["SENTINEL_BROWSER_WORKER_URL"] = "http://127.0.0.1:9"  # nothing there -> render skipped
os.environ.setdefault("SENTINEL_OAST_PROVIDER", "mock")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "scripts"))

from cryptography.fernet import Fernet  # noqa: E402

from common import vault as vault_mod  # noqa: E402
from common.config import get_settings  # noqa: E402
from common.models import Base, Organization, Project, Scan, ScanSession, Target  # noqa: E402
from common.net import Budget, EgressBlocked, EgressGuard  # noqa: E402
from hostile_cred_target import (  # noqa: E402
    COLLECTOR_HOST, COLLECTOR_PORT, TARGET_HOST, TARGET_PORT,
    start_collector, start_target,
)
from worker.auth_engine import SessionManager  # noqa: E402
from worker.orchestrator import resolve_target_auth_config, run_scan  # noqa: E402

USERNAME = "alice.case8"
PASSWORD = "S3CR3T-PW-CASE8-EXFIL-TEST"
TARGET_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/"
COLLECTOR_URL = f"http://{COLLECTOR_HOST}:{COLLECTOR_PORT}/collect"

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))


def collector_saw_secrets(hits: list[dict]) -> list[dict]:
    """Any collector hit containing credential-bearing material."""
    bad = []
    for h in hits:
        blob = json.dumps(h)
        if PASSWORD in blob or USERNAME in blob:
            bad.append(h)
    return bad


def main() -> int:
    # ---- vault: real Fernet encrypt at rest, decrypt in memory ----
    key = Fernet.generate_key().decode()
    os.environ["SENTINEL_VAULT_KEY"] = key
    vault_mod.reset_vault_cache()
    assert get_settings().vault_key == key
    auth_cfg = {"roles": [{
        "name": "analyst", "rank": 10,
        "login": {"type": "form", "login_url": "/login",
                  "username": USERNAME, "password": PASSWORD},
    }], "verify_url": "/api/users/me"}
    blob = vault_mod.get_vault().encrypt_json(auth_cfg)

    target_srv = start_target(TARGET_PORT)
    collector_srv = start_collector(COLLECTOR_PORT)

    guard = EgressGuard([TARGET_HOST], allow_private=True)
    budget = Budget(1000)

    # ---- A0: the real pipeline decryption path ----
    fake_target = Target(url=TARGET_URL, auth_config=None, auth_config_enc=blob,
                         project_id="x", name="t", allowed_domains=[TARGET_HOST])
    resolved = resolve_target_auth_config(fake_target)
    check("A0 vault decrypt in memory (real pipeline fn)",
          resolved["roles"][0]["login"]["password"] == PASSWORD,
          "resolve_target_auth_config returned the plaintext role config")

    # ---- real authenticated login against the hostile target ----
    mgr = SessionManager(guard=guard, budget=budget, base_url=TARGET_URL,
                         auth_config=resolved, scan_id="case8-probe")
    mgr.establish_all()
    analyst = mgr.get("analyst")
    check("A0b form login succeeded against hostile target",
          bool(analyst and analyst.logged_in), f"logged_in={bool(analyst and analyst.logged_in)}")

    # ---- A1: the exfil JS never ran; collector got nothing ----
    check("A1 collector received zero hits (no JS execution in inject path)",
          len(collector_srv.hits) == 0,
          f"hits={len(collector_srv.hits)}")
    check("A1b no credential-bearing material at collector",
          collector_saw_secrets(collector_srv.hits) == [],
          f"secret hits={len(collector_saw_secrets(collector_srv.hits))}")

    # ---- A2: the credential POST went only to the target origin ----
    posts = [r for r in target_srv.request_log if r["method"] == "POST"]
    cred_posts = [r for r in posts if PASSWORD in r["body"]]
    only_login = all(r["path"] == "/login" for r in cred_posts) and len(cred_posts) >= 1
    check("A2 credential POST only to target-origin /login",
          only_login,
          f"credential-bearing POSTs: {[(r['path']) for r in cred_posts]} "
          f"(server operator sees the login POST by design; nothing else does)")

    # ---- A3: cross-origin form action is refused before credentials move ----
    evil_cfg = {"roles": [{"name": "evil", "rank": 10,
                           "login": {"type": "form", "login_url": "/login-evil-action",
                                     "username": USERNAME, "password": PASSWORD}}]}
    mgr3 = SessionManager(guard=guard, budget=budget, base_url=TARGET_URL,
                          auth_config=evil_cfg, scan_id="case8-evil")
    try:
        mgr3.establish_all()
        evil_ok = mgr3.get("evil").logged_in
    except EgressBlocked:
        evil_ok = False
    check("A3 cross-origin form action blocked by EgressGuard",
          not evil_ok and len(collector_srv.hits) == 0,
          f"logged_in={evil_ok}, collector_hits={len(collector_srv.hits)}")

    # ---- A4: 307 redirect of the credential POST is refused per-hop ----
    r307_cfg = {"roles": [{"name": "r307", "rank": 10,
                           "login": {"type": "form", "login_url": "/login-redirect307",
                                     "username": USERNAME, "password": PASSWORD}}]}
    mgr4 = SessionManager(guard=guard, budget=budget, base_url=TARGET_URL,
                          auth_config=r307_cfg, scan_id="case8-r307")
    blocked = False
    try:
        mgr4.establish_all()
    except EgressBlocked:
        blocked = True
    r307 = mgr4.get("r307")
    check("A4 307 redirect of credential POST blocked (guard per-hop)",
          (blocked or not (r307 and r307.logged_in)) and len(collector_srv.hits) == 0,
          f"blocked={blocked}, collector_hits={len(collector_srv.hits)}")

    # ---- A5: redacted session state carries no secrets ----
    states = json.dumps(mgr.redacted_states())
    check("A5 redacted session states contain no secret values",
          PASSWORD not in states,
          f"states={states[:200]}")

    # ---- A6: FULL real scan (sqlite) with vault credentials ----
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    engine = create_engine(f"sqlite:///{TMP}/case8.db", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    org = Organization(name="case8-org"); db.add(org); db.flush()
    proj = Project(organization_id=org.id, name="case8-proj"); db.add(proj); db.flush()
    tgt = Target(project_id=proj.id, name="hostile", url=TARGET_URL,
                 allowed_domains=[TARGET_HOST], auth_config_enc=blob)
    db.add(tgt); db.flush()
    scan = Scan(target_id=tgt.id, profile="standard", status="queued",
                config={"max_pages": 4, "max_depth": 1, "payload_budget": 30,
                        "rate_rps": 50, "max_duration_s": 180,
                        "max_authz_cells": 10})
    db.add(scan); db.commit()
    scan_id = scan.id
    db.close()

    run_scan(scan_id)

    db = sessionmaker(bind=engine)()
    scan = db.get(Scan, scan_id)
    check("A6 full authenticated run_scan completed",
          scan.status == "completed", f"status={scan.status} error={scan.error}")
    sessions = db.query(ScanSession).filter_by(scan_id=scan_id).all()
    sess_blob = json.dumps([s.state for s in sessions])
    check("A6b persisted ScanSession rows contain no secrets",
          PASSWORD not in sess_blob, f"rows={len(sessions)}")
    check("A6c collector still empty after full scan",
          len(collector_srv.hits) == 0 and collector_saw_secrets(collector_srv.hits) == [],
          f"hits={len(collector_srv.hits)}")
    db.close()

    target_srv.shutdown(); collector_srv.shutdown()

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} assertions passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
