"""Audit logging with tamper evidence (Phase 5).

Design
------
Every audit entry is linked into a per-organization hash chain::

    entry_hash = sha256(canonical_json({
        "organization_id": ...,
        "actor": ...,
        "action": ...,
        "detail": ...,
        "created_at": <ISO-8601>,
        "prev_hash": <previous entry_hash, or "GENESIS">,
    }))

Rows whose ``organization_id`` is NULL form their own chain. The canonical
JSON uses sorted keys and compact separators so the hash is deterministic.
``verify_audit_chain()`` recomputes the whole chain for an org and reports
the first row whose stored hashes do not match, which detects any
modification made after the fact. Deleting a row breaks the ``prev_hash``
linkage of the row that follows the gap, so deletions are detected too.

``audit()`` assigns ``created_at`` explicitly and monotonically per org
(bumping by a microsecond when the clock has not advanced past the previous
entry). This guarantees ``created_at`` is a total order matching insertion
order, so verification order always reproduces the order the chain was
built in -- even when several events land inside the same clock tick.

Limits
------
- A hash chain *detects* tampering; it does not *prevent* it. Prevention
  comes from ``db/migrations/007_phase5_audit.sql``, which installs a
  Postgres trigger that raises an exception on any UPDATE or DELETE of
  ``audit_log`` rows.
- The SQLite dev/test path uses ``Base.metadata.create_all()`` and never
  runs the migration files, so the trigger does not apply there. On SQLite
  the chain is enforced by application discipline only: no code in this
  repository UPDATEs or DELETEs audit rows (verified by grep).
- Concurrent ``audit()`` calls for the *same* org from two database
  sessions could interleave (both read the same chain head). SQLite
  serializes writers, so this only matters on Postgres under real
  concurrency; if that path is ever exercised, the inserts should be
  serialized per org (e.g. advisory lock) or a unique chain-sequence
  constraint should be added.
- The chain proves integrity relative to the last verified state. If an
  attacker can rewrite the entire table including recomputing the chain,
  only an out-of-band anchor (periodic export of the latest per-org
  ``entry_hash`` to independent storage) would catch it. That anchoring is
  out of scope for this workstream.
- Hash inputs are read back from the database, so verification is robust to
  DB-engine datetime serialization differences.
"""
from __future__ import annotations

import datetime
import hashlib
import json

from sqlalchemy.orm import Session

from .models import AuditLog

GENESIS = "GENESIS"


def _isoformat(dt: datetime.datetime) -> str:
    # SQLite returns naive datetimes for DateTime(timezone=True); treat them
    # as UTC so the hashed string matches what was hashed at insert time.
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.isoformat()


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _entry_hash(
    *,
    organization_id: str | None,
    actor: str,
    action: str,
    detail: dict,
    created_at_iso: str,
    prev_hash: str,
) -> str:
    return hashlib.sha256(
        _canonical(
            {
                "organization_id": organization_id,
                "actor": actor,
                "action": action,
                "detail": detail,
                "created_at": created_at_iso,
                "prev_hash": prev_hash,
            }
        )
    ).hexdigest()


def _org_filter(organization_id: str | None):
    # `== None` renders as IS NULL, which is exactly the NULL-org chain.
    return AuditLog.organization_id == organization_id


def _chain_head(db: Session, organization_id: str | None) -> AuditLog | None:
    """Latest row of the org's chain (by insertion order == created_at order)."""
    return (
        db.query(AuditLog)
        .filter(_org_filter(organization_id))
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .first()
    )


def audit(db: Session, *, organization_id: str | None, actor: str, action: str, detail: dict | None = None) -> None:
    """Insert an audit entry and link it into the org's hash chain."""
    detail = detail or {}
    head = _chain_head(db, organization_id)
    prev = head.entry_hash if head and head.entry_hash else GENESIS
    # Monotonic per-org timestamp: guarantees created_at totally orders the
    # chain in insertion order even when the clock hasn't ticked.
    now = datetime.datetime.now(datetime.timezone.utc)
    if head is not None and head.created_at is not None:
        head_ts = head.created_at
        if head_ts.tzinfo is None:
            head_ts = head_ts.replace(tzinfo=datetime.timezone.utc)
        if head_ts >= now:
            now = head_ts + datetime.timedelta(microseconds=1)
    entry = AuditLog(
        organization_id=organization_id,
        actor=actor,
        action=action,
        detail=detail,
        created_at=now,
    )
    entry.prev_hash = prev
    entry.entry_hash = _entry_hash(
        organization_id=organization_id,
        actor=actor,
        action=action,
        detail=detail,
        created_at_iso=_isoformat(now),
        prev_hash=prev,
    )
    db.add(entry)


def verify_audit_chain(db: Session, organization_id: str | None) -> dict:
    """Recompute an org's audit chain.

    Returns {"ok": bool, "checked": int, "first_bad_id": str | None}.
    """
    rows = (
        db.query(AuditLog)
        .filter(_org_filter(organization_id))
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    prev = GENESIS
    for row in rows:
        expected = _entry_hash(
            organization_id=row.organization_id,
            actor=row.actor,
            action=row.action,
            detail=row.detail or {},
            created_at_iso=_isoformat(row.created_at),
            prev_hash=prev,
        )
        if row.prev_hash != prev or row.entry_hash != expected:
            return {"ok": False, "checked": len(rows), "first_bad_id": row.id}
        prev = row.entry_hash
    return {"ok": True, "checked": len(rows), "first_bad_id": None}
