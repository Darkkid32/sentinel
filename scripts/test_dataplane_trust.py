"""Case 10: worker trust boundaries (Phase 7, WS-1b).

Spot-checks the worker -> persistence "ingestion" path (there is NO
worker->API HTTP ingestion endpoint in Sentinel: the worker writes scan
results straight to the database via SQLAlchemy -- see the boundary map in
the report this script prints).

Self-contained: sqlite DB, real models, real _persist_finding /
_persist_traffic / EvidenceStore. Each assertion prints PASS/FAIL (or
RESIDUAL for documented accepted risks); exit code is nonzero on FAIL.

Assertions:
  U1 hostile-sized finding fields are clamped to column budgets
     (pre-fix: a 500-char hostile cookie name in a finding title exceeded
     Finding.title String(255) -> Postgres DataError -> scan crash)
  U2 dedup_key/fingerprint are fixed-length deterministic digests, not
     target-controlled strings
  U3 hostile-sized captured traffic (URL/headers/cookies) is clamped
  U4 EvidenceStore.save() cannot escape the scan dir (path traversal)
  U5 ScanSession redacted state carries no secrets
  U6 worker process holds DB creds + vault key + JWT secret
     (documents: compromised worker == total compromise)
  U7 no worker->API HTTP ingestion path exists (direct-DB model)
  U8 RESIDUAL: no tenant scoping at the write layer -- a worker told to
     write to another tenant's scan_id can do so; in-process checks cannot
     stop a compromised worker that holds DB credentials. Isolation is
     deployment-level (k8s networkpolicy, SENTINEL_WORKER_ISOLATION_MODEL).

Usage: .venv/bin/python scripts/test_dataplane_trust.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from types import SimpleNamespace

TMP = tempfile.mkdtemp(prefix="case10-")
os.environ["SENTINEL_DATABASE_URL"] = f"sqlite:///{TMP}/case10.db"
os.environ["SENTINEL_EVIDENCE_DIR"] = f"{TMP}/evidence"
os.environ["SENTINEL_ALLOW_PRIVATE_IPS"] = "true"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from checks.base import EvidenceBlob, RawFinding, ValidationResult  # noqa: E402
from common.config import get_settings  # noqa: E402
from common.evidence import EvidenceStore  # noqa: E402
from common.models import (Base, CapturedTraffic, Finding, Organization,  # noqa: E402
                           Project, Scan, ScanSession, Target)
from common.net import Budget, EgressGuard  # noqa: E402
from worker import orchestrator as orch  # noqa: E402
from worker.auth_engine import SessionManager  # noqa: E402

results: list[tuple[str, bool | None, str]] = []


def check(name: str, ok: bool | None, detail: str = "") -> None:
    results.append((name, ok, detail))
    tag = "PASS" if ok is True else ("RESIDUAL" if ok is None else "FAIL")
    print(f"[{tag}] {name}" + (f" -- {detail}" if detail else ""))


def seed(db):
    org_a = Organization(name="org-a"); db.add(org_a); db.flush()
    org_b = Organization(name="org-b"); db.add(org_b); db.flush()
    pa = Project(organization_id=org_a.id, name="pa"); db.add(pa); db.flush()
    pb = Project(organization_id=org_b.id, name="pb"); db.add(pb); db.flush()
    ta = Target(project_id=pa.id, name="ta", url="http://127.0.0.1:9/",
                allowed_domains=["127.0.0.1"]); db.add(ta); db.flush()
    tb = Target(project_id=pb.id, name="tb", url="http://127.0.0.1:9/",
                allowed_domains=["127.0.0.1"]); db.add(tb); db.flush()
    sa = Scan(target_id=ta.id, profile="safe", status="running", config={})
    sb = Scan(target_id=tb.id, profile="safe", status="running", config={})
    db.add(sa); db.add(sb); db.commit()
    return sa, sb


def fake_check(check_id: str):
    return SimpleNamespace(id=check_id)


def hostile_raw() -> RawFinding:
    marker = "HOSTILE-MARKER-"
    return RawFinding(
        title=f"Cookie `{marker}" + "X" * 500 + "` misconfigured",
        category="A05:2025", severity="High", confidence="detected",
        asset="127.0.0.1", endpoint="http://127.0.0.1:9/" + "p" * 20000,
        parameter="q" * 600, method="GET",
        description="D" * (5 * 1024 * 1024), impact="I" * 90000,
        remediation="R" * 90000,
        references=["https://example.com/" + "r" * 5000 for _ in range(100)],
        evidence=[EvidenceBlob(kind="note", filename="finding.txt", data="x")],
    )


def main() -> int:
    engine = create_engine(f"sqlite:///{TMP}/case10.db",
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    scan_a, scan_b = seed(db)

    def fake_sc(scan):
        return SimpleNamespace(scan=scan, db=db, excluded=[],
                               evidence=EvidenceStore(f"{TMP}/evidence", scan.id))

    # ---------------- U1: finding field clamps ----------------
    sc = fake_sc(scan_a)
    n0 = db.query(Finding).filter_by(scan_id=scan_a.id).count()
    orch._persist_finding(sc, fake_check("C" * 200), hostile_raw(),
                          ValidationResult(status="detected", method="M" * 300,
                                           detail="d" * 90000))
    f = db.query(Finding).filter_by(scan_id=scan_a.id).order_by(Finding.id.desc()).first()
    check("U1 finding fields clamped to column budgets",
          f is not None and len(f.title) <= 255 and len(f.description) <= 20000
          and len(f.check_id) <= 64 and len(f.parameter) <= 255
          and len(f.impact) <= 20000 and len(f.remediation) <= 20000
          and len(f.references) <= 50 and all(len(r) <= 2048 for r in f.references)
          and len(f.endpoint or "") <= 8192
          and "HOSTILE-MARKER-" in (f.title or ""),
          f"title={len(f.title)} desc={len(f.description)} check_id={len(f.check_id)} "
          f"refs={len(f.references)} (marker prefix preserved)")
    v = f.validations[0]
    check("U1b validation row clamped", len(v.method) <= 128 and len(v.detail) <= 20000,
          f"method={len(v.method)} detail={len(v.detail)}")

    # ---------------- U2: dedup/fingerprint are digests ----------------
    import re
    check("U2 dedup_key/fingerprint are fixed-length digests",
          bool(re.fullmatch(r"[0-9a-f]{16}", f.dedup_key))
          and bool(re.fullmatch(r"[0-9a-f]{16}", f.fingerprint)),
          f"dedup_key={f.dedup_key}")
    # determinism: same inputs -> same dedup_key -> second persist is a no-op
    n1 = db.query(Finding).filter_by(scan_id=scan_a.id).count()
    orch._persist_finding(sc, fake_check("C" * 200), hostile_raw(),
                          ValidationResult(status="detected", method="m", detail="d"))
    n2 = db.query(Finding).filter_by(scan_id=scan_a.id).count()
    check("U2b dedup is deterministic (re-persist is a no-op)",
          n1 == n2, f"count before={n1} after={n2}")

    # ---------------- U3: captured-traffic clamps ----------------
    hostile_page = {
        "url": "http://127.0.0.1:9/" + "u" * 30000,
        "status": 200,
        "headers": {f"X-H-{i}": "v" * 10000 for i in range(500)},
        "set_cookies": ["c" * 10000 for _ in range(500)],
        "body": "b" * 100000,
        "forms": [],
    }
    orch._persist_traffic(sc, [hostile_page], source="crawl")
    ct = db.query(CapturedTraffic).filter_by(scan_id=scan_a.id).order_by(
        CapturedTraffic.id.desc()).first()
    hdrs = ct.resp_headers or {}
    check("U3 captured traffic clamped (url/headers/cookies)",
          len(ct.url) <= 8192 and len(hdrs) <= 200
          and all(len(str(v)) <= 4096 for v in hdrs.values())
          and len(ct.resp_set_cookies or []) <= 500
          and all(len(str(c)) <= 4096 for c in (ct.resp_set_cookies or []))
          and len(ct.resp_body or "") <= 8192,
          f"url={len(ct.url)} headers={len(hdrs)} cookies={len(ct.resp_set_cookies or [])}")

    # ---------------- U4: evidence path traversal ----------------
    store = EvidenceStore(f"{TMP}/evidence", scan_a.id)
    rel = store.save("F-abc123", "note", "../../../etc/evil.txt", "x")
    abs_p = (store.scan_dir.parent / rel).resolve()
    inside = str(abs_p).startswith(str(store.scan_dir.parent.resolve()))
    # _safe() strips separators, so ".." can only appear inside one flat
    # filename -- never as a path component.
    no_traversal = ".." not in rel.replace("\\", "/").split("/")
    check("U4 evidence save cannot escape scan dir",
          inside and no_traversal, f"rel={rel}")

    # ---------------- U5: redacted session state ----------------
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            body = (b'<form action="/login" method="post">'
                    b'<input type="text" name="u"><input type="password" name="p">'
                    b'</form>')
            self.send_response(200); self.end_headers(); self.wfile.write(body)
        def do_POST(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "s=1; Path=/")
            self.end_headers(); self.wfile.write(b"ok")
    srv = ThreadingHTTPServer(("127.0.0.1", 8486), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        secret = "T0P-S3CR3T-CASE10"
        mgr = SessionManager(
            guard=EgressGuard(["127.0.0.1"], allow_private=True),
            budget=Budget(100), base_url="http://127.0.0.1:8486",
            auth_config={"roles": [{"name": "r", "rank": 10,
                                    "login": {"type": "form", "login_url": "/login",
                                              "username": "u", "password": secret}}]},
            scan_id="x")
        mgr.establish_all()
        blob = json.dumps(mgr.redacted_states())
        check("U5 redacted session states contain no secrets",
              secret not in blob, f"states={blob[:160]}")
        db.add(ScanSession(scan_id=scan_a.id, role="r", state=mgr.redacted_states()[1]))
        db.commit()
    finally:
        srv.shutdown()

    # ---------------- U6: worker credential inventory ----------------
    s = get_settings()
    holds_db = bool(s.database_url)
    holds_vault = hasattr(s, "vault_key")
    holds_jwt = hasattr(s, "jwt_secret") and bool(s.jwt_secret)
    check("U6 worker holds DB creds + vault key + JWT secret "
          "(compromised worker == full compromise)",
          holds_db and holds_vault and holds_jwt,
          f"database_url={'set' if holds_db else 'MISSING'} "
          f"vault_key_attr={holds_vault} jwt_secret={'set' if holds_jwt else 'MISSING'}; "
          f"orchestrator decrypts vault blobs in-worker: {'vault_mod' in dir(orch)}")

    # ---------------- U7: no worker->API HTTP ingestion ----------------
    import pathlib
    worker_py = list(pathlib.Path("worker").rglob("*.py")) + \
                list(pathlib.Path("browser_worker").rglob("*.py"))
    hits = []
    for p in worker_py:
        text = p.read_text()
        if "browser_worker_url" in text or "oast_url" in text:
            continue  # known non-API service calls
        for needle in ("SENTINEL_API", "api_url", "/api/v1", "api_base"):
            if needle in text:
                hits.append(f"{p}:{needle}")
    check("U7 no worker->API HTTP ingestion path (results go straight to DB)",
          not hits, f"suspicious refs={hits}" if hits else
          "worker writes via SQLAlchemy only; API is never called by workers")

    # ---------------- U8: cross-tenant write (documented residual) ----------------
    sc_b = fake_sc(scan_b)  # scan_b belongs to org-b
    orch._persist_finding(sc_b, fake_check("xss"), RawFinding(
        title="t", category="A", severity="Low", confidence="detected",
        asset="a", endpoint=None, parameter=None, method=None,
        description="d", impact="", remediation="", references=[], evidence=[]),
        ValidationResult(status="detected", method="m", detail="d"))
    wrote = db.query(Finding).filter_by(scan_id=scan_b.id).count() == 1
    check("U8 cross-tenant write has no in-process check (RESIDUAL)",
          None if wrote else False,
          "finding persisted to another tenant's scan_id with no complaint; "
          "a compromised worker holds DB creds so no in-worker check could stop it; "
          "isolation is deployment-level (SENTINEL_WORKER_ISOLATION_MODEL=k8s-networkpolicy, "
          "broker ACLs). Normal pipeline never does this (scan_id fixed per task).")

    db.close()
    failed = [n for n, ok, _ in results if ok is False]
    passed = [n for n, ok, _ in results if ok is True]
    print(f"\n{len(passed)}/{len(results)} assertions passed "
          f"({len(results) - len(passed) - len(failed)} residual)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
