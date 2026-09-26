"""HTML report renderer (Jinja2). Phase 2 adds PDF."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from common.models import (AuthzCell, Endpoint, Finding, Scan, ScanSession, Target,
                           Verification)

_TPL_DIR = Path(__file__).parent / "templates"
_env = Environment(loader=FileSystemLoader(str(_TPL_DIR)),
                   autoescape=select_autoescape(["html"]))

_MATRIX_ROW_CAP = 150  # max matrix rows rendered; the API exposes the full set


def render_report(sc) -> str:
    db = sc.db
    scan = db.get(Scan, sc.scan.id)
    target = db.get(Target, scan.target_id)
    findings = (db.query(Finding).filter_by(scan_id=scan.id)
                .order_by(Finding.risk_points.desc()).all())
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    sessions = db.query(ScanSession).filter_by(scan_id=scan.id).all()
    cells = (db.query(AuthzCell).filter_by(scan_id=scan.id)
             .order_by(AuthzCell.endpoint_url, AuthzCell.method, AuthzCell.role).all())
    # Latest verification per finding (fix-verified status).
    verifications: dict[str, Verification] = {}
    for v in (db.query(Verification)
                .join(Finding, Verification.finding_id == Finding.id)
                .filter(Finding.scan_id == scan.id)
                .order_by(Verification.created_at.desc()).all()):
        verifications.setdefault(v.finding_id, v)
    # GraphQL / WebSocket attack-surface nodes.
    gql_endpoints = (db.query(Endpoint).filter_by(scan_id=scan.id)
                     .filter(Endpoint.discovered_via.in_(["graphql", "websocket"]))
                     .all())
    # Pivot cells into rows: (method, url) -> {role: (outcome, status)}.
    roles: list[str] = []
    rows: list[dict] = []
    row_map: dict[tuple[str, str], dict] = {}
    for c in cells:
        if c.role not in roles:
            roles.append(c.role)
        key = (c.method, c.endpoint_url)
        row = row_map.get(key)
        if row is None:
            row = {"method": c.method, "url": c.endpoint_url, "cells": {}}
            row_map[key] = row
            rows.append(row)
        row["cells"][c.role] = (c.outcome, c.status_code)
    tpl = _env.get_template("report.html")
    return tpl.render(scan=scan, target=target, findings=findings, counts=counts,
                      endpoints=db.query(Endpoint).filter_by(scan_id=scan.id).count(),
                      sessions=sessions, roles=roles,
                      matrix_rows=rows[:_MATRIX_ROW_CAP],
                      matrix_truncated=len(rows) > _MATRIX_ROW_CAP,
                      matrix_cells=len(cells),
                      verifications=verifications,
                      gql_endpoints=gql_endpoints)
