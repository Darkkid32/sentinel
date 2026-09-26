"""Integration dispatcher: fan out scan-completion + critical-finding events.

Safety model (matches the rest of Sentinel):
- Stub mode (``SENTINEL_INTEGRATIONS_STUB=true``, the default): dispatches are
  recorded to the ``integration_outbox`` table and NO network traffic happens.
  Tests must never accidentally hit real Slack/Jira endpoints.
- Live mode: every outbound request goes through
  ``EgressGuard.public_only()`` — http(s) scheme + private/loopback-IP DNS
  blocking at the transport layer — with ``trust_env=False`` so ambient proxy
  env vars cannot reroute traffic, and a short timeout.
- Secrets (webhook URLs, API tokens) are redacted in logs, audit entries, and
  outbox ``target_label`` (tail-only labels).
- Every dispatch attempt (stub or live, success or failure) is written to the
  audit log and recorded in the outbox table.

Dispatch rules:
- On every completed scan: one summary event per enabled integration.
- Per-finding events only for findings at/above the integration's
  ``severity_threshold`` (Jira creates one issue per such finding).
"""
from __future__ import annotations

import logging
import time

import requests
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common import redact as redact_mod
from common.config import get_settings
from common.models import Finding, Integration, IntegrationOutbox, Project, Scan, Target
from common.net import Budget, EgressGuard, GuardedSession

log = logging.getLogger("sentinel.integrations")

SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

_EMAIL_STUB_MARKER = "[STUB — no email is actually sent]"


def _meets_threshold(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(threshold, 3)


def _finding_summary(f: Finding) -> dict:
    return {"finding_uid": f.finding_uid, "check_id": f.check_id,
            "title": f.title, "severity": f.severity,
            "confidence": f.confidence, "endpoint": f.endpoint}


def _scan_event(scan: Scan, target: Target, findings: list[Finding]) -> dict:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "event": "scan.completed",
        "scan_id": scan.id,
        "target": {"id": target.id, "name": target.name, "url": target.url},
        "profile": scan.profile,
        "status": scan.status,
        "risk_score": scan.risk_score,
        "finding_counts": counts,
        "total_findings": len(findings),
    }


def _record(db: Session, *, project_id: str | None, integration: Integration | None,
            kind: str, target_label: str, payload: dict, status: str,
            error: str | None = None) -> None:
    db.add(IntegrationOutbox(
        project_id=project_id,
        integration_id=integration.id if integration else None,
        kind=kind, target_label=target_label, payload=payload,
        status=status, error=error))
    db.commit()


def _audit(db: Session, *, org_id: str | None, integration: Integration | None,
           kind: str, status: str, detail: dict) -> None:
    audit_mod.audit(
        db, organization_id=org_id, actor="system", action="integration.dispatched",
        detail={"integration_id": integration.id if integration else None,
                "kind": kind, "status": status, **detail})
    db.commit()


def _guarded_post(url: str, *, json: dict, headers: dict | None = None,
                  timeout: float = 10.0) -> requests.Response:
    """POST through the public-only egress guard (scheme + DNS IP blocking)."""
    guard = EgressGuard.public_only(
        allow_private=get_settings().allow_private_ips)
    guard.check_url(url)  # raises EgressBlocked before any traffic
    session = GuardedSession(guard, Budget(10**9), kind="passive", timeout=timeout)
    session.trust_env = False
    resp = session.post(url, json=json, headers=headers or {}, timeout=timeout)
    resp.raise_for_status()
    return resp


# ---------------------------------------------------------------------------
# Per-kind senders. Each returns a short human result string; raises on failure.
# ---------------------------------------------------------------------------

def _send_slack(config: dict, event: dict, notable: list[dict]) -> str:
    url = (config.get("webhook_url") or "").strip()
    if not url:
        raise ValueError("slack integration missing webhook_url")
    lines = [
        f":shield: *Sentinel scan completed* — {event['target']['name']}",
        f"Profile: {event['profile']} · Risk score: {event['risk_score']} · "
        f"Findings: {event['total_findings']}",
    ]
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        n = event["finding_counts"].get(sev, 0)
        if n:
            lines.append(f"• {sev}: {n}")
    for f in notable[:10]:
        lines.append(f"• [{f['severity']}] {f['finding_uid']} {f['title']}")
    _guarded_post(url, json={"text": "\n".join(lines)})
    return f"slack message posted ({len(notable)} notable findings)"


def _send_jira(config: dict, event: dict, notable: list[dict]) -> str:
    base = (config.get("base_url") or "").rstrip("/")
    token = (config.get("api_token") or "").strip()
    project_key = (config.get("project_key") or "").strip()
    if not (base and token and project_key):
        raise ValueError("jira integration needs base_url, api_token, project_key")
    issue_type = config.get("issue_type", "Task")
    created = 0
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    for f in notable:
        body = {
            "fields": {
                "project": {"key": project_key},
                "summary": f"[Sentinel] [{f['severity']}] {f['title']}",
                "description": (
                    f"Finding {f['finding_uid']} ({f['check_id']}) from Sentinel scan "
                    f"{event['scan_id']} against {event['target']['url']}.\n"
                    f"Severity: {f['severity']} · Confidence: {f['confidence']} · "
                    f"Endpoint: {f['endpoint']}"),
                "issuetype": {"name": issue_type},
            }
        }
        _guarded_post(f"{base}/rest/api/2/issue", json=body, headers=headers)
        created += 1
    return f"{created} jira issue(s) created"


def _send_webhook(config: dict, event: dict, notable: list[dict]) -> str:
    url = (config.get("url") or "").strip()
    if not url:
        raise ValueError("webhook integration missing url")
    headers = {}
    if config.get("secret"):
        # Optional HMAC-style shared secret header; the value itself is never logged.
        headers["X-Sentinel-Signature"] = str(config["secret"])
    _guarded_post(url, json={**event, "notable_findings": notable}, headers=headers)
    return "webhook event posted"


def _send_email_stub(config: dict, event: dict, notable: list[dict]) -> str:
    to = config.get("to") or "(no recipient configured)"
    log.warning("%s email to %s: scan %s completed, %d findings (%d notable). "
                "Configure a real mail provider to enable delivery.",
                _EMAIL_STUB_MARKER, to, event["scan_id"],
                event["total_findings"], len(notable))
    return f"{_EMAIL_STUB_MARKER} logged for {to}"


_SENDERS = {"slack": _send_slack, "jira": _send_jira,
            "webhook": _send_webhook, "email": _send_email_stub}


def dispatch_scan_completed(db: Session, scan: Scan) -> list[dict]:
    """Fan out a completed scan to the target's project integrations.

    Returns a list of {integration_id, kind, status, detail} dicts. Never
    raises: per-integration failures are recorded, not propagated (a broken
    webhook must not fail the scan pipeline).
    """
    target = db.get(Target, scan.target_id)
    if not target:
        return []
    project = db.get(Project, target.project_id)
    org_id = project.organization_id if project else None
    findings = (db.query(Finding).filter_by(scan_id=scan.id)
                .order_by(Finding.risk_points.desc()).all())
    event = _scan_event(scan, target, findings)
    integrations = (db.query(Integration)
                    .filter_by(project_id=target.project_id, enabled=True).all())
    stub = get_settings().integrations_stub
    results: list[dict] = []
    for integ in integrations:
        notable = [_finding_summary(f) for f in findings
                   if _meets_threshold(f.severity, integ.severity_threshold)]
        label = _label_for(integ)
        started = time.time()
        try:
            if stub:
                detail = f"[stub] recorded; no network traffic"
                _record(db, project_id=target.project_id, integration=integ,
                        kind=integ.kind, target_label=label,
                        payload={"event": event, "notable_findings": notable,
                                 "stub": True},
                        status="recorded")
            else:
                sender = _SENDERS.get(integ.kind)
                if not sender:
                    raise ValueError(f"unknown integration kind {integ.kind!r}")
                detail = sender(dict(integ.config or {}), event, notable)
                _record(db, project_id=target.project_id, integration=integ,
                        kind=integ.kind, target_label=label,
                        payload={"event": event,
                                 "notable_findings": notable,
                                 "detail": detail},
                        status="sent")
            status = "recorded" if stub else "sent"
        except Exception as exc:  # noqa: BLE001 - record, don't propagate
            detail = f"{type(exc).__name__}: {exc}"
            log.warning("integration %s (%s) dispatch failed: %s",
                        integ.id, integ.kind, redact_mod.redact({"err": str(exc)}))
            _record(db, project_id=target.project_id, integration=integ,
                    kind=integ.kind, target_label=label,
                    payload={"event": event, "notable_findings": notable},
                    status="failed", error=detail[:1000])
            status = "failed"
        _audit(db, org_id=org_id, integration=integ, kind=integ.kind,
               status=status,
               detail={"scan_id": scan.id, "target_id": target.id,
                       "stub": stub, "notable": len(notable),
                       "elapsed_ms": int((time.time() - started) * 1000)})
        results.append({"integration_id": integ.id, "kind": integ.kind,
                        "status": status, "detail": detail})
    return results


def _label_for(integ: Integration) -> str:
    """Redacted destination label for the outbox/audit (no secrets)."""
    cfg = integ.config or {}
    if integ.kind == "slack":
        return "slack:" + redact_mod.redacted_label(cfg.get("webhook_url"))
    if integ.kind == "jira":
        return "jira:" + str(cfg.get("base_url") or "")[:60]
    if integ.kind == "webhook":
        return "webhook:" + redact_mod.redacted_label(cfg.get("url"))
    if integ.kind == "email":
        return "email:" + str(cfg.get("to") or "")
    return integ.kind
