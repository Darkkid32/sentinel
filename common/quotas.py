"""Per-tenant quotas (Phase 5: production hardening).

Limits are env-driven so operators can tune them without a code change::

    SENTINEL_QUOTA_MAX_CONCURRENT_SCANS   (default 3)
    SENTINEL_QUOTA_MAX_SCANS_PER_DAY      (default 50)
    SENTINEL_QUOTA_MAX_TARGETS            (default 25)

Env values are read at call time (not cached) so tests can change them
between runs by setting the environment before starting the API process.

All counts are computed from existing tables (scans -> targets -> projects,
filtered by organization_id) — no new tables are needed. Enforcement lives in
the scan-creation endpoint (api/app/routers/scans.py); this module only
computes and raises.
"""
from __future__ import annotations

import datetime
import os

from sqlalchemy.orm import Session

from common.models import Project, Scan, Target

#: Quota name -> (env var, default limit)
_QUOTAS: dict[str, tuple[str, int]] = {
    "max_concurrent_scans": ("SENTINEL_QUOTA_MAX_CONCURRENT_SCANS", 3),
    "max_scans_per_day": ("SENTINEL_QUOTA_MAX_SCANS_PER_DAY", 50),
    "max_targets": ("SENTINEL_QUOTA_MAX_TARGETS", 25),
}

#: Scan statuses that occupy a worker slot.
_ACTIVE_STATUSES = ("queued", "running")


class QuotaExceeded(Exception):
    """Raised when a tenant would exceed one of its quotas.

    Attributes:
        quota: the quota name, e.g. "max_concurrent_scans".
        limit: the configured limit for that quota.
        detail: human-readable message naming the quota (suitable as an
            HTTP 429 response body).
    """

    def __init__(self, quota: str, limit: int, detail: str | None = None):
        self.quota = quota
        self.limit = limit
        self.detail = detail or f"quota exceeded: {quota} (limit {limit})"
        super().__init__(self.detail)


def limit_for(quota: str) -> int:
    """Configured limit for ``quota`` (env override, else default)."""
    env_var, default = _QUOTAS[quota]
    raw = os.environ.get(env_var)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(value, 0)


def concurrent_scan_count(db: Session, org_id: str) -> int:
    """Scans in queued/running state belonging to ``org_id``."""
    return (db.query(Scan.id)
            .join(Target, Scan.target_id == Target.id)
            .join(Project, Target.project_id == Project.id)
            .filter(Project.organization_id == org_id,
                    Scan.status.in_(_ACTIVE_STATUSES))
            .count())


def scans_last_24h_count(db: Session, org_id: str) -> int:
    """Scans created in the last 24 hours belonging to ``org_id``."""
    cutoff = (datetime.datetime.now(datetime.timezone.utc)
              - datetime.timedelta(hours=24))
    return (db.query(Scan.id)
            .join(Target, Scan.target_id == Target.id)
            .join(Project, Target.project_id == Project.id)
            .filter(Project.organization_id == org_id,
                    Scan.created_at >= cutoff)
            .count())


def target_count(db: Session, org_id: str) -> int:
    """Targets belonging to ``org_id``."""
    return (db.query(Target.id)
            .join(Project, Target.project_id == Project.id)
            .filter(Project.organization_id == org_id)
            .count())


def check_scan_quota(db: Session, org_id: str) -> None:
    """Enforce all scan-creation quotas for an organization.

    Raises:
        QuotaExceeded: naming the first quota that is over the limit.
    Returns None when every quota is within limits.
    """
    concurrent = concurrent_scan_count(db, org_id)
    max_concurrent = limit_for("max_concurrent_scans")
    if concurrent >= max_concurrent:
        raise QuotaExceeded(
            "max_concurrent_scans", max_concurrent,
            detail=(f"quota exceeded: max_concurrent_scans "
                    f"({concurrent} active scans, limit {max_concurrent})"))

    per_day = scans_last_24h_count(db, org_id)
    max_per_day = limit_for("max_scans_per_day")
    if per_day >= max_per_day:
        raise QuotaExceeded(
            "max_scans_per_day", max_per_day,
            detail=(f"quota exceeded: max_scans_per_day "
                    f"({per_day} scans in the last 24h, limit {max_per_day})"))

    targets = target_count(db, org_id)
    max_targets = limit_for("max_targets")
    if targets >= max_targets:
        raise QuotaExceeded(
            "max_targets", max_targets,
            detail=(f"quota exceeded: max_targets "
                    f"({targets} targets, limit {max_targets})"))
