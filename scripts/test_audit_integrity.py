"""Audit-chain integrity test (Phase 5).

Self-contained: builds a throwaway SQLite DB via create_all, writes audit
events through common/audit.py, verifies the chain, then tampers with a row
directly via SQL and checks that verify_audit_chain() reports the break at
the right row id.

Phase 6: if SENTINEL_DATABASE_URL is set (e.g. real PostgreSQL), the test
runs against that database instead (tables still created via create_all;
the 007 anti-mutation trigger is NOT installed here, so the direct-UPDATE
tamper step keeps working — trigger prevention is validated separately).

Run: .venv/bin/python scripts/test_audit_integrity.py
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from common.audit import audit, verify_audit_chain
from common.models import AuditLog, Base

ORG_A = "org-aaaa"
ORG_B = "org-bbbb"


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="sentinel_audit_test_")
    # Phase 6: honor an explicit SENTINEL_DATABASE_URL (real Postgres).
    engine = create_engine(
        os.environ.get("SENTINEL_DATABASE_URL") or f"sqlite:///{tmp}/test.db")
    Base.metadata.create_all(engine)

    with Session(engine) as db:
        # Two org chains plus the NULL-org chain.
        audit(db, organization_id=ORG_A, actor="alice", action="scan.start", detail={"target": "t1"})
        audit(db, organization_id=ORG_A, actor="alice", action="scan.finish", detail={"findings": 3})
        audit(db, organization_id=ORG_A, actor="bob", action="finding.triage", detail={"severity": "high"})
        audit(db, organization_id=ORG_B, actor="carol", action="login", detail={"ok": True})
        audit(db, organization_id=None, actor="system", action="boot", detail={})
        db.commit()

        r = verify_audit_chain(db, ORG_A)
        assert r == {"ok": True, "checked": 3, "first_bad_id": None}, r
        print("org A chain ok:", r)
        r = verify_audit_chain(db, ORG_B)
        assert r["ok"] and r["checked"] == 1, r
        print("org B chain ok:", r)
        r = verify_audit_chain(db, None)
        assert r["ok"] and r["checked"] == 1, r
        print("NULL-org chain ok:", r)

        # Cross-check: hashes are linked, not just present.
        rows = (
            db.query(AuditLog).filter(AuditLog.organization_id == ORG_A)
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc()).all()
        )
        assert rows[0].prev_hash == "GENESIS"
        assert rows[1].prev_hash == rows[0].entry_hash
        assert rows[2].prev_hash == rows[1].entry_hash
        print("chain linkage ok (GENESIS -> e1 -> e2 -> e3)")

        tamper_id = rows[1].id

        # Tamper: modify a row's detail directly via SQL, bypassing audit().
        db.execute(
            text("UPDATE audit_log SET detail = :d WHERE id = :i"),
            {"d": '{"findings": 999}', "i": tamper_id},
        )
        db.commit()

        r = verify_audit_chain(db, ORG_A)
        assert r["ok"] is False, r
        assert r["first_bad_id"] == tamper_id, r
        print("tamper detected:", r)

        # Untouched org still verifies.
        r = verify_audit_chain(db, ORG_B)
        assert r["ok"], r
        print("other org unaffected:", r)

    print("ALL AUDIT-INTEGRITY TESTS PASSED")


if __name__ == "__main__":
    main()
