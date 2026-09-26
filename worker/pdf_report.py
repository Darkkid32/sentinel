"""PDF report renderer (Phase 4).

Implementation choice: **reportlab** (pure Python). Rationale, documented
per the Phase 4 brief:
- weasyprint needs system libraries (pango/cairo) that are painful in both
  the docker images and the local smoke-test path;
- headless-chromium print-to-pdf needs the browser worker up and a display
  stack, and couples report generation to a networked service;
- reportlab has zero system dependencies, works identically in docker and
  locally, and is deterministic.

The PDF mirrors the HTML report's structure: scan metadata, severity
summary, then one section per finding (title, severity/confidence,
endpoint, description, remediation, validation method).
"""
from __future__ import annotations

import io

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)
from sqlalchemy.orm import Session

from common.models import Finding, Scan, Target, Verification

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_COLORS = {
    "Critical": colors.HexColor("#b91c1c"),
    "High": colors.HexColor("#c2410c"),
    "Medium": colors.HexColor("#a16207"),
    "Low": colors.HexColor("#1d4ed8"),
    "Info": colors.HexColor("#4b5563"),
}


def _p(text: str, style) -> Paragraph:
    # reportlab Paragraph needs minimal escaping for XML-ish markup.
    safe = (str(text or "").replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))
    return Paragraph(safe, style)


def render_pdf(db: Session, scan_id: str) -> bytes:
    """Render the scan report as PDF bytes."""
    scan = db.get(Scan, scan_id)
    target = db.get(Target, scan.target_id) if scan else None
    findings = (db.query(Finding).filter_by(scan_id=scan_id)
                .order_by(Finding.risk_points.desc()).all())
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    verifications: dict[str, Verification] = {}
    for v in (db.query(Verification)
                .join(Finding, Verification.finding_id == Finding.id)
                .filter(Finding.scan_id == scan_id)
                .order_by(Verification.created_at.desc()).all()):
        verifications.setdefault(v.finding_id, v)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"Sentinel report {scan_id}",
                            author="Sentinel")
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"],
                           fontSize=8, leading=11,
                           textColor=colors.HexColor("#555555"))
    h1, h2, body = (styles["Heading1"], styles["Heading2"],
                    styles["BodyText"])
    story = []

    story.append(_p("Sentinel Security Assessment Report", h1))
    story.append(Spacer(1, 4 * mm))
    meta = [
        ["Scan", scan.id if scan else scan_id],
        ["Target", f"{target.name} — {target.url}" if target else ""],
        ["Profile", scan.profile if scan else ""],
        ["Status", scan.status if scan else ""],
        ["Risk score", str(scan.risk_score) if scan and scan.risk_score is not None else "n/a"],
        ["Findings", str(len(findings))],
    ]
    t = Table(meta, colWidths=[32 * mm, 130 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f4f6")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)
    story.append(Spacer(1, 6 * mm))

    story.append(_p("Severity summary", h2))
    sev_rows = [["Severity", "Count"]] + [
        [sev, str(counts.get(sev, 0))] for sev in SEVERITY_ORDER]
    st = Table(sev_rows, colWidths=[60 * mm, 40 * mm])
    st.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(st)
    story.append(Spacer(1, 6 * mm))

    story.append(_p("Findings", h2))
    for f in findings:
        v = verifications.get(f.id)
        story.append(_p(f"[{f.severity}] {f.finding_uid} — {f.title}", h2))
        story.append(_p(
            f"Check: {f.check_id} · Category: {f.category} · "
            f"Confidence: {f.confidence} · Method: {f.method or ''} · "
            f"Endpoint: {f.endpoint or ''} · Parameter: {f.parameter or ''}",
            small))
        if v and v.verified:
            story.append(_p("Fix verified — flaw no longer reproduces.", small))
        story.append(Spacer(1, 2 * mm))
        story.append(_p("<b>Description.</b> " + f.description, body))
        story.append(Spacer(1, 2 * mm))
        story.append(_p("<b>Impact.</b> " + (f.impact or "—"), body))
        story.append(Spacer(1, 2 * mm))
        story.append(_p("<b>Remediation.</b> " + (f.remediation or "—"), body))
        story.append(Spacer(1, 2 * mm))
        # AI/rule-based annotations are labeled at write time; render as-is.
        if f.ai_summary:
            story.append(_p("<b>Analysis.</b> " + f.ai_summary, body))
            story.append(Spacer(1, 2 * mm))
        story.append(Spacer(1, 4 * mm))

    if not findings:
        story.append(_p("No findings. The target presented no detectable issues "
                        "for the checks in this profile.", body))

    story.append(PageBreak())
    story.append(_p("Scope & safety", h2))
    story.append(_p(
        "This assessment was performed against an explicitly authorized target "
        "only. Proof-of-impact techniques were canary-based and non-destructive: "
        "no data was modified, no real credentials were used, and injection "
        "payloads never touched production systems.", body))

    doc.build(story)
    return buf.getvalue()
