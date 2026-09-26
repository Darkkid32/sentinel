"""Backfill audit_log hash-chain columns for pre-Phase-5 rows.

Idempotent: only rows with entry_hash IS NULL are filled, in (created_at, id)
order per organization_id chain (NULL organization_id is its own chain).
Run against the app database, e.g.:

    SENTINEL_DATABASE_URL=postgresql://... .venv/bin/python scripts/backfill_audit_chain.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from common.audit import GENESIS, _entry_hash, _isoformat, _org_filter
from common.models import AuditLog


def backfill(db: Session) -> int:
    # Distinct org chains, NULL included.
    orgs = [r[0] for r in db.query(AuditLog.organization_id).distinct().all()]
    filled = 0
    for org in orgs:
        rows = (
            db.query(AuditLog)
            .filter(_org_filter(org))
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
            .all()
        )
        prev = GENESIS
        for row in rows:
            if row.entry_hash is not None:
                prev = row.entry_hash  # already chained; continue the link
                continue
            row.prev_hash = prev
            row.entry_hash = _entry_hash(
                organization_id=row.organization_id,
                actor=row.actor,
                action=row.action,
                detail=row.detail or {},
                created_at_iso=_isoformat(row.created_at),
                prev_hash=prev,
            )
            prev = row.entry_hash
            filled += 1
    db.commit()
    return filled


def main() -> None:
    url = os.environ.get("SENTINEL_DATABASE_URL")
    if not url:
        raise SystemExit("SENTINEL_DATABASE_URL is not set")
    engine = create_engine(url)
    with Session(engine) as db:
        n = backfill(db)
    print(f"backfilled {n} audit rows")


if __name__ == "__main__":
    main()
