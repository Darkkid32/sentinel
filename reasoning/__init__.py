"""LLM reasoning layer (Phase 3).

Runs AFTER the deterministic engine (post risk-scoring): finding
correlation/dedup assist, attack-path chaining, business-impact summaries and
remediation enrichment.

Hard rules:
- The LLM NEVER sets finding confidence. Confirmation comes only from
  instrumentation evidence (PoI validations). This module only writes the
  ``ai_*`` annotation columns.
- Every LLM-produced string is labeled ``[AI-generated]`` in the DB and in
  the report. Rule-based fallback strings are labeled ``[Rule-based]``.
- No secrets are ever sent to the LLM: findings carry no credentials by
  construction (recursive redaction), and prompts contain only check IDs,
  titles, endpoints and severities — never evidence blobs.
- Failures (no key, network error, bad response) degrade gracefully to the
  local rule-based fallback; the scan never fails because of reasoning.
"""
from __future__ import annotations

from .engine import run_reasoning

__all__ = ["run_reasoning"]
