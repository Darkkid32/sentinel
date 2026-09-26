"""Reasoning pipeline stage: correlate, chain, summarize, enrich.

Runs after risk scoring. For each scan:
1. Clusters related findings (asset + path-prefix + family).
2. Derives attack-path chains via rules (LLM may rephrase when enabled).
3. Writes per-finding ``ai_summary`` / ``ai_remediation`` / ``ai_cluster``.
4. Returns stats for the ScanTask detail.

The LLM path only *rephrases and enriches* — it never creates findings, never
sets confidence, and every LLM-produced string is stored with the
``[AI-generated]`` label. Rule-based strings carry ``[Rule-based]``.
"""
from __future__ import annotations

import hashlib
import logging

from common.models import Finding

from . import rules
from .providers import from_settings

log = logging.getLogger("sentinel.reasoning")

_LLM_SYSTEM = (
    "You are a security-assessment assistant. You receive a CLUSTER of related "
    "web-security findings (check id, title, severity, endpoint). Write a short "
    "(2-4 sentence) analyst note: what the cluster means together, the likely "
    "business risk, and which item to fix first. Do NOT invent new findings. "
    "Do NOT state or change confidence levels. Plain text, no markdown."
)


def _cluster_id(key: str) -> str:
    return "RC-" + hashlib.sha256(key.encode()).hexdigest()[:6]


def run_reasoning(sc) -> dict:
    """Execute the reasoning stage for a scan. Never raises."""
    stats: dict = {"clusters": 0, "chains": 0, "llm_used": False,
                   "annotated": 0, "mode": "rule-based"}
    try:
        return _run(sc, stats)
    except Exception as exc:  # noqa: BLE001 - reasoning must never fail a scan
        log.exception("reasoning stage failed: %s", exc)
        stats["error"] = str(exc)[:300]
        return stats


def _run(sc, stats: dict) -> dict:
    findings: list[Finding] = (
        sc.db.query(Finding).filter_by(scan_id=sc.scan.id).all())
    if not findings:
        stats["mode"] = "rule-based (no findings)"
        return stats

    clusters = rules.cluster_findings(findings)
    chains = rules.attack_chains(findings)
    stats["clusters"] = len(clusters)
    stats["chains"] = len(chains)

    llm = from_settings()
    llm_ok = llm.enabled

    for key, members in clusters.items():
        cid = _cluster_id(key)
        brief = "; ".join(
            f"[{m.check_id}/{m.severity}/{m.confidence}] {m.title[:80]}"
            for m in members[:8])
        note: str | None = None
        if llm_ok:
            note = llm.complete(
                _LLM_SYSTEM,
                f"Finding cluster ({len(members)} items): {brief}")
        if note:
            stats["llm_used"] = True
            label, text = "[AI-generated] ", note
        else:
            if llm_ok:
                stats["llm_used"] = False  # LLM failed; rules took over
            label, text = "[Rule-based] ", (
                f"Cluster of {len(members)} related "
                f"{rules.family_of(members[0].check_id)} findings on "
                f"{members[0].asset}. Fix the highest-severity confirmed item "
                f"first; the rest likely share a root cause.")
        for m in members:
            m.ai_cluster = cid
            m.ai_summary = label + text
            m.ai_remediation = label + rules.enrich_remediation(
                m.check_id, m.remediation)
            stats["annotated"] += 1

    # Findings outside clusters still get remediation enrichment.
    clustered_ids = {m.id for members in clusters.values() for m in members}
    for f in findings:
        if f.id in clustered_ids:
            continue
        f.ai_remediation = "[Rule-based] " + rules.enrich_remediation(
            f.check_id, f.remediation)

    # Scan-level summary: persisted on the scan row's config? No — keep the
    # contract stable: stash in the stage detail + report context via chains.
    sc.db.commit()
    stats["mode"] = "llm-assisted" if stats["llm_used"] else "rule-based"
    stats["impact_summary"] = rules.impact_summary(findings)
    stats["chains_detail"] = chains
    return stats
