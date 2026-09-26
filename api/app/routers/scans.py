"""Scan + finding + report endpoints (Phase 4: JWT + RBAC + org isolation).

- Run scans / kill / verify-fix: analyst+.
- Read (scans, findings, reports, diff, trends): viewer+.
- PDF reports generated on demand with reportlab (worker/pdf_report.py).
- GET /scans/{id}/diff: findings new/resolved/recurring vs the previous
  completed scan of the same target (fingerprint-based).
- GET /projects/{id}/trends: finding counts by severity over time per project.
"""
from __future__ import annotations

import datetime
import logging
import threading

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common import quotas as quotas_mod
from common.config import get_settings
from common.models import (AuthzCell, Endpoint, Finding, Organization, Report,
                           Scan, ScanSession, Target)
from common.schemas import (
    AuthzCellOut, DiffFinding, EndpointOut, FindingOut, ReportOut, ScanCreate,
    ScanDiffOut, ScanOut, ScanSessionOut, TrendBucket, VerificationOut,
)

from ..deps import (CurrentUser, get_db, project_for_user, require_min_role,
                    scan_for_user, target_for_user)

router = APIRouter()
_analyst = require_min_role("analyst")
_viewer = require_min_role("viewer")


def _mint_scan_oast_token(scan_id: str) -> str | None:
    """Mint a per-scan OAST API token when the real provider is configured.

    WS-3: the worker must never hold the shared SENTINEL_OAST_API_KEY, so
    the API mints a scan-scoped token and tucks it into the task envelope.
    Returns None when the mock provider is configured or minting fails
    (OAST is auxiliary; the scan proceeds without it).
    """
    import logging

    s = get_settings()
    if s.oast_provider not in ("real", "service", "http") or not s.oast_api_key:
        return None
    try:
        # Central egress primitive: the OAST service URL is
        # operator-configured infrastructure (loopback/cluster-local, so
        # private IPs are allowed); it is resolved once, authorized, and
        # dialed pinned. Fail-soft preserved: OAST is auxiliary.
        from common.net import (EgressCtx, EgressGuard,
                                pinned_httpx_client)
        svc = pinned_httpx_client(
            EgressCtx(EgressGuard.public_only(allow_private=True), None),
            timeout=5)
        try:
            r = svc.post(f"{s.oast_url.rstrip('/')}/api/scan-tokens",
                         json={"scan_id": scan_id, "ttl_seconds": 7200},
                         headers={"X-OAST-Key": s.oast_api_key})
            r.raise_for_status()
            return r.json()["token"]
        finally:
            svc.close()
    except Exception as exc:  # noqa: BLE001 - OAST is auxiliary; scan proceeds
        log = logging.getLogger("sentinel.scans")
        log.warning("scan %s: per-scan OAST token mint failed (%s); "
                    "worker falls back to shared OAST key",
                    scan_id, type(exc).__name__)
        return None


def _dispatch_envelope(db: Session, target: Target,
                       scan_id: str) -> tuple[dict | None, bool]:
    """Build the per-scan credential envelope at dispatch (API side).

    WS-3: the API holds SENTINEL_VAULT_KEY, so it — and only it — decrypts
    the target's stored credential material and re-seals it under a fresh
    per-scan data key. When the real OAST provider is configured, a per-scan
    OAST API token is minted and tucked into the envelope so the worker
    never needs the shared SENTINEL_OAST_API_KEY either — including for
    *anonymous* targets, which get an OAST-only envelope.

    Returns ``(envelope, credentials_expected)``; ``envelope`` is None when
    the target has no credentials AND no OAST token was minted.
    ``credentials_expected`` is True only when the target carries credential
    material (it drives the worker's fail-closed check).
    """
    from common import scan_envelope as envelope_mod

    envelope = envelope_mod.build_envelope_for_target(target)
    credentials_expected = envelope is not None
    oast_token = _mint_scan_oast_token(scan_id)
    if oast_token is not None:
        if envelope is None:
            envelope = {"v": 1, "oast_only": True, "oast_token": oast_token}
        else:
            envelope["oast_token"] = oast_token
    return envelope, credentials_expected


def enqueue_scan(scan_id: str, db: Session, target: Target) -> None:
    """Hand a scan to the worker tier. Eager mode runs it inline (dev/tests).

    WS-3: the credential envelope (if any) is stored in Redis under a
    short-TTL key and fetched+deleted by the worker at task start — it is
    never embedded in the Celery message.
    """
    from common import scan_envelope as envelope_mod

    s = get_settings()
    envelope, credentials_expected = _dispatch_envelope(db, target, scan_id)
    if s.task_eager:
        from worker.orchestrator import run_scan
        threading.Thread(target=run_scan,
                         args=(scan_id,),
                         kwargs={"credential_envelope": envelope,
                                 "credentials_expected": credentials_expected},
                         daemon=True).start()
        return
    if envelope is not None:
        import redis as redis_lib
        r = redis_lib.Redis.from_url(s.redis_url, socket_timeout=5)
        envelope_mod.store_scan_envelope(r, scan_id, envelope)
    from common.celery_app import celery
    celery.send_task("sentinel.run_scan", args=[scan_id],
                     kwargs={"credentials_expected": credentials_expected})


def _org_of_scan(db: Session, scan: Scan) -> str | None:
    target = db.get(Target, scan.target_id)
    if not target:
        return None
    from common.models import Project
    proj = db.get(Project, target.project_id)
    return proj.organization_id if proj else None


@router.post("/scans", response_model=ScanOut, status_code=201)
def create_scan(payload: ScanCreate, db: Session = Depends(get_db),
                user: CurrentUser = Depends(_analyst)):
    target = target_for_user(db, user, payload.target_id)
    if target.url and not target.allowed_domains:
        raise HTTPException(400, "target has no allowlist; refusing to scan")
    # Phase 5: per-tenant quotas — fail with 429 (not 4xx shape guessing)
    # before any scan row is created.
    #
    # Serialize scan creation per organization with a row lock (Postgres;
    # silently ignored on SQLite) so the quota check and the insert below
    # are atomic. Without it, concurrent POST /scans requests all observe
    # the pre-insert active-scan count and over-admit past
    # max_concurrent_scans (Phase 6 finding: 6/6 admitted at limit 2 on
    # PostgreSQL). The lock is held until the commit below.
    db.query(Organization).filter(
        Organization.id == target.project.organization_id
    ).with_for_update().one_or_none()
    try:
        quotas_mod.check_scan_quota(db, target.project.organization_id)
    except quotas_mod.QuotaExceeded as exc:
        raise HTTPException(status_code=429, detail=exc.detail)
    scan = Scan(
        target_id=target.id,
        profile=payload.profile,
        config={"rate_rps": payload.rate_rps, "max_duration_s": payload.max_duration_s,
                "payload_budget": payload.payload_budget, "max_pages": payload.max_pages,
                "max_depth": payload.max_depth, "max_authz_cells": payload.max_authz_cells},
    )
    db.add(scan)
    db.flush()
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="scan.created",
                    detail={"scan_id": scan.id, "target_id": target.id,
                            "profile": scan.profile, "config": scan.config})
    db.commit()
    enqueue_scan(scan.id, db, target)
    db.refresh(scan)
    return scan


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, db: Session = Depends(get_db),
             user: CurrentUser = Depends(_viewer)):
    return scan_for_user(db, user, scan_id)


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def list_scans(project_id: str, db: Session = Depends(get_db),
               user: CurrentUser = Depends(_viewer)):
    proj = project_for_user(db, user, project_id)
    target_ids = [t.id for t in db.query(Target.id)
                  .filter(Target.project_id == proj.id).all()]
    if not target_ids:
        return []
    return (db.query(Scan).filter(Scan.target_id.in_(target_ids))
            .order_by(Scan.created_at.desc()).limit(100).all())


@router.post("/scans/{scan_id}/kill", response_model=ScanOut)
def kill_scan(scan_id: str, db: Session = Depends(get_db),
              user: CurrentUser = Depends(_analyst)):
    scan = scan_for_user(db, user, scan_id)
    if scan.status in ("completed", "failed", "killed"):
        raise HTTPException(409, f"scan already {scan.status}")
    scan.kill_requested = True
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="scan.kill_requested", detail={"scan_id": scan.id})
    db.commit()
    # Belt and suspenders: also revoke the Celery task if it is still queued.
    try:
        from common.celery_app import celery
        celery.control.revoke(f"sentinel.run_scan-{scan_id}", terminate=False)
    except Exception:
        pass
    db.refresh(scan)
    return scan


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def list_findings(scan_id: str, db: Session = Depends(get_db),
                  user: CurrentUser = Depends(_viewer)):
    scan = scan_for_user(db, user, scan_id)
    return (db.query(Finding).filter_by(scan_id=scan.id)
            .order_by(Finding.risk_points.desc()).all())


def _diff_finding(f: Finding) -> DiffFinding:
    return DiffFinding(id=f.id, finding_uid=f.finding_uid, check_id=f.check_id,
                       title=f.title, severity=f.severity,
                       confidence=f.confidence, endpoint=f.endpoint,
                       fingerprint=f.fingerprint or "")


@router.get("/scans/{scan_id}/diff", response_model=ScanDiffOut)
def scan_diff(scan_id: str, db: Session = Depends(get_db),
              user: CurrentUser = Depends(_viewer)):
    """Findings new / recurring / resolved vs the previous completed scan of
    the same target. Comparison is by target-stable fingerprint
    (check_id + title + endpoint + parameter)."""
    scan = scan_for_user(db, user, scan_id)
    prev = (db.query(Scan)
            .filter(Scan.target_id == scan.target_id,
                    Scan.id != scan.id,
                    Scan.status == "completed",
                    Scan.created_at <= scan.created_at)
            .order_by(Scan.created_at.desc()).first())
    current = { (f.fingerprint or f.dedup_key): f
                for f in db.query(Finding).filter_by(scan_id=scan.id).all() }
    prev_map: dict[str, Finding] = {}
    if prev:
        for f in db.query(Finding).filter_by(scan_id=prev.id).all():
            prev_map[f.fingerprint or f.dedup_key] = f
    new = [_diff_finding(f) for fp, f in current.items() if fp not in prev_map]
    recurring = [_diff_finding(f) for fp, f in current.items() if fp in prev_map]
    resolved = [_diff_finding(f) for fp, f in prev_map.items() if fp not in current]
    return ScanDiffOut(scan_id=scan.id,
                       previous_scan_id=prev.id if prev else None,
                       new=new, recurring=recurring, resolved=resolved)


@router.get("/projects/{project_id}/trends", response_model=list[TrendBucket])
def project_trends(project_id: str, db: Session = Depends(get_db),
                   user: CurrentUser = Depends(_viewer),
                   days: int = Query(default=30, ge=1, le=365)):
    """Finding counts by severity over time for a project, bucketed per day
    across completed scans."""
    proj = project_for_user(db, user, project_id)
    since = (datetime.datetime.now(datetime.timezone.utc)
             - datetime.timedelta(days=days))
    target_ids = [t.id for t in proj.targets] if hasattr(proj, "targets") else []
    if not target_ids:
        target_ids = [t.id for t in db.query(Target).filter_by(project_id=proj.id).all()]
    scans = (db.query(Scan)
             .filter(Scan.target_id.in_(target_ids),
                     Scan.status == "completed",
                     Scan.created_at >= since)
             .order_by(Scan.created_at).all())
    buckets: dict[str, dict] = {}
    for scan in scans:
        day = (scan.created_at.date().isoformat()
               if scan.created_at else "unknown")
        b = buckets.setdefault(day, {"scans": 0, "total": 0,
                                     "by_severity": {}})
        b["scans"] += 1
        for f in db.query(Finding).filter_by(scan_id=scan.id).all():
            b["total"] += 1
            sev = b["by_severity"]
            sev[f.severity] = sev.get(f.severity, 0) + 1
    return [TrendBucket(date=d, scans=b["scans"], total=b["total"],
                        by_severity=b["by_severity"])
            for d, b in sorted(buckets.items())]


@router.get("/scans/{scan_id}/report", response_model=ReportOut)
def get_report_meta(scan_id: str, db: Session = Depends(get_db),
                    user: CurrentUser = Depends(_viewer)):
    scan = scan_for_user(db, user, scan_id)
    rep = (db.query(Report).filter_by(scan_id=scan.id, format="html")
           .order_by(Report.created_at.desc()).first())
    if not rep:
        raise HTTPException(404, "report not ready yet")
    return rep


@router.get("/scans/{scan_id}/report.html")
def download_report(scan_id: str, db: Session = Depends(get_db),
                    user: CurrentUser = Depends(_viewer)):
    scan = scan_for_user(db, user, scan_id)
    rep = (db.query(Report).filter_by(scan_id=scan.id, format="html")
           .order_by(Report.created_at.desc()).first())
    if not rep:
        raise HTTPException(404, "report not ready yet")
    path = get_settings().evidence_dir + "/" + rep.storage_path
    return FileResponse(path, media_type="text/html",
                        filename=f"sentinel-report-{scan_id}.html")


@router.get("/scans/{scan_id}/report.pdf")
def download_pdf_report(scan_id: str, db: Session = Depends(get_db),
                        user: CurrentUser = Depends(_viewer)):
    """PDF report, generated on demand from current scan data (reportlab —
    pure Python, no browser/system deps; see worker/pdf_report.py)."""
    from worker.pdf_report import render_pdf
    scan = scan_for_user(db, user, scan_id)
    if scan.status not in ("completed", "failed", "killed"):
        raise HTTPException(409, "report not ready yet: scan still running")
    data = render_pdf(db, scan.id)
    return Response(content=data, media_type="application/pdf",
                    headers={"Content-Disposition":
                             f"attachment; filename=sentinel-report-{scan_id}.pdf"})


@router.get("/scans/{scan_id}/authz-matrix", response_model=list[AuthzCellOut])
def get_authz_matrix(scan_id: str, db: Session = Depends(get_db),
                     user: CurrentUser = Depends(_viewer)):
    scan = scan_for_user(db, user, scan_id)
    return (db.query(AuthzCell).filter_by(scan_id=scan.id)
            .order_by(AuthzCell.endpoint_url, AuthzCell.method, AuthzCell.role).all())


@router.get("/scans/{scan_id}/sessions", response_model=list[ScanSessionOut])
def get_sessions(scan_id: str, db: Session = Depends(get_db),
                 user: CurrentUser = Depends(_viewer)):
    scan = scan_for_user(db, user, scan_id)
    return db.query(ScanSession).filter_by(scan_id=scan.id).all()


@router.get("/targets/{target_id}/endpoints", response_model=list[EndpointOut])
def target_endpoints(target_id: str, db: Session = Depends(get_db),
                     user: CurrentUser = Depends(_viewer)):
    target = target_for_user(db, user, target_id)
    scan_ids = [s.id for s in target.scans]
    if not scan_ids:
        return []
    return db.query(Endpoint).filter(Endpoint.scan_id.in_(scan_ids)).all()


# ---------------------------------------------------------------------------
# Phase 3: verify-fix loop.
# ---------------------------------------------------------------------------

def _verify_fix_context(scan, target):
    """Build a minimal CheckContext for re-running a finding's validate()."""
    from checks import CheckContext
    from common.evidence import EvidenceStore
    from common.net import Budget, EgressGuard, GuardedSession
    from oast import get_oast_provider
    from worker.browser_client import BrowserClient

    s = get_settings()
    guard = EgressGuard(target.allowed_domains or [], allow_private=s.allow_private_ips)
    budget = Budget(50)  # small dedicated budget for a single re-validation
    evidence = EvidenceStore(s.evidence_dir, scan.id + "-verify")
    oast = get_oast_provider(s.oast_provider, guard=guard, budget=budget)
    return CheckContext(
        scan_id=scan.id, asset=target.url.split("//")[-1].split("/")[0],
        target_url=target.url, excluded_paths=list(target.excluded_paths or []),
        guard=guard, http=GuardedSession(guard, budget, kind="passive"),
        active_http=GuardedSession(guard, budget, kind="active"),
        traffic=[], endpoints=[], evidence=evidence,
        browser=BrowserClient(s.browser_worker_url, guard),
        oast=oast, budget=budget)


@router.post("/findings/{finding_id}/verify-fix", response_model=VerificationOut)
def verify_fix(finding_id: str, db: Session = Depends(get_db),
               user: CurrentUser = Depends(_analyst)):
    """Re-run a finding's validate() against the live target (the verify-fix loop).

    Records a Verification row (before/after status, timestamp). When the flaw
    no longer reproduces (``after_status == "rejected"``), the finding is
    marked ``false_positive``, its remediations are flagged verified, the scan
    risk score is recomputed and the HTML report is regenerated so it shows
    the fix-verified status.
    """
    from checks import REGISTRY, RawFinding
    from common.models import Finding, Remediation, Scan, Target, Verification
    from worker.report import render_report

    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "finding not found")
    scan = db.get(Scan, finding.scan_id)
    target = db.get(Target, scan.target_id) if scan else None
    if not scan or not target:
        raise HTTPException(404, "scan/target not found")
    # Org + project-membership scoping: analysts/viewers only touch their own.
    scan_for_user(db, user, scan.id)
    check_cls = next((c for c in REGISTRY if c.id == finding.check_id), None)
    if not check_cls:
        raise HTTPException(400, f"unknown check {finding.check_id!r}")

    ctx = _verify_fix_context(scan, target)
    raw = RawFinding(
        title=finding.title, category=finding.category, severity=finding.severity,  # type: ignore[arg-type]
        confidence="detected", asset=finding.asset, endpoint=finding.endpoint,
        parameter=finding.parameter, method=finding.method,
        description=finding.description, impact=finding.impact,
        remediation=finding.remediation, references=list(finding.references or []))
    check = check_cls()
    try:
        verdict = check.validate(ctx, raw)
    except Exception as exc:
        raise HTTPException(502, f"validation failed: {type(exc).__name__}: {exc}")

    before = finding.confidence
    after = verdict.status
    verified = after == "rejected"
    if verified:
        finding.confidence = "false_positive"
    elif after == "confirmed":
        finding.confidence = "confirmed"
    # Recompute risk points for the (possibly changed) confidence.
    from worker.orchestrator import CONFIDENCE_MULT, SEVERITY_WEIGHTS
    mult = CONFIDENCE_MULT.get(finding.confidence, 0.0)
    finding.risk_points = round(SEVERITY_WEIGHTS.get(finding.severity, 0.0) * mult, 2)

    row = Verification(finding_id=finding.id, before_status=before,
                       after_status=after, verified=verified,
                       method=verdict.method, detail=verdict.detail[:2000])
    # Microsecond-precision timestamp (not the second-precision server
    # default) so "latest verification per finding" is deterministic even
    # for back-to-back verify-fix calls.
    from datetime import datetime, timezone
    row.created_at = datetime.now(timezone.utc)
    db.add(row)
    if verified:
        for r in db.query(Remediation).filter_by(finding_id=finding.id).all():
            r.verified = True
    # Keep the scan risk score consistent with the new confidences.
    scan.risk_score = round(sum(f.risk_points for f in
                                db.query(Finding).filter_by(scan_id=scan.id).all()), 2)
    # Regenerate the HTML report so the fix-verified status is visible.
    shim = type("Shim", (), {"db": db, "scan": scan})()
    html = render_report(shim)  # type: ignore[arg-type]
    from common.evidence import EvidenceStore
    from common.models import Report as ReportModel
    rel = EvidenceStore(get_settings().evidence_dir, scan.id).save_report(
        "report.html", html)
    db.add(ReportModel(scan_id=scan.id, format="html", storage_path=rel))
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="finding.verify_fix",
                    detail={"finding_id": finding.id, "check_id": finding.check_id,
                            "before": before, "after": after, "verified": verified})
    db.commit()
    db.refresh(row)
    return row


@router.get("/findings/{finding_id}/verifications", response_model=list[VerificationOut])
def list_verifications(finding_id: str, db: Session = Depends(get_db),
                       user: CurrentUser = Depends(_viewer)):
    from common.models import Finding, Verification
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "finding not found")
    scan_for_user(db, user, finding.scan_id)
    return (db.query(Verification).filter_by(finding_id=finding_id)
            .order_by(Verification.created_at.desc()).all())
