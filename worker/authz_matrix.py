"""Authorization matrix: (endpoint x method x role) probing (Phase 2).

After crawl/API discovery, every discovered endpoint is probed once per role
with a controlled, non-destructive request, and the observed outcome is
recorded per cell:

    allowed | denied | redirect | not_found | error | inconclusive | not_tested

Safety rules:
- Every endpoint is probed with GET. The recorded non-GET method is probed
  additionally only in the `pentest` profile, with an empty body. `safe`
  skips probing entirely (passive only).
- All probes honor the scan's rate limiter, payload budget, deadline and kill
  flag; BudgetExceeded stops the matrix gracefully (remaining cells are simply
  absent, and the stage detail records the truncation).
- The matrix is capped at max_cells so a pathological API inventory cannot
  explode scan time. Probing is deterministic (sorted order).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

from checks.base import _is_excluded
from common.net import BudgetExceeded, EgressBlocked

log = logging.getLogger("sentinel.authz")


@dataclass
class Cell:
    endpoint_url: str
    method: str
    role: str
    status_code: int | None
    outcome: str


def outcome_for(status: int | None) -> str:
    if status is None:
        return "inconclusive"
    if 200 <= status < 300:
        return "allowed"
    if 300 <= status < 400:
        return "redirect"
    if status in (401, 403):
        return "denied"
    if status in (404, 405, 501):
        return "not_found"
    if 500 <= status < 600:
        return "error"
    return "inconclusive"


def _canon(url: str) -> str:
    """Canonical URL for probing: path without query/fragment."""
    p = urlparse(url)
    return urlunparse(p._replace(query="", fragment=""))


def _methods_for(recorded: str, profile: str) -> list[str]:
    rec = (recorded or "GET").upper()
    methods = ["GET"]
    # Non-GET probing mutates in the worst case: only in pentest, empty body.
    if rec != "GET" and (rec in ("HEAD", "OPTIONS") or profile == "pentest"):
        methods.append(rec)
    return methods


def build_matrix(*, endpoints, sessions, excluded: list[str], max_cells: int,
                 profile: str, check_alive) -> tuple[list[Cell], dict]:
    cells: list[Cell] = []
    stats: dict = {"cells": 0, "truncated": False, "skipped": profile == "safe",
                   "budget_exhausted": False}
    if profile == "safe":
        return cells, stats

    roles = sessions.roles  # anonymous first, then configured roles
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for ep in endpoints:
        url = _canon(ep.url)
        if _is_excluded(url, excluded):
            continue
        for method in _methods_for(ep.method, profile):
            key = (url, method)
            if key not in seen:
                seen.add(key)
                pairs.append(key)
    pairs.sort()

    budget_hit = False
    for url, method in pairs:
        for role in roles:
            check_alive()
            if len(cells) >= max_cells:
                stats["truncated"] = True
                break
            try:
                if method == "GET":
                    resp = sessions.request(role, "GET", url)
                else:
                    resp = sessions.request(role, method, url, json={})
                code: int | None = resp.status_code
            except BudgetExceeded:
                budget_hit = True
                break
            except EgressBlocked:
                log.warning("matrix probe blocked by egress guard: %s", url)
                code = None
            except Exception as exc:  # noqa: BLE001 - one bad probe -> inconclusive cell
                log.debug("matrix probe %s %s as %s failed: %s",
                          method, url, role, type(exc).__name__)
                code = None
            cells.append(Cell(endpoint_url=url, method=method, role=role,
                              status_code=code, outcome=outcome_for(code)))
        if budget_hit or len(cells) >= max_cells:
            break

    stats["cells"] = len(cells)
    stats["budget_exhausted"] = budget_hit
    stats["truncated"] = stats["truncated"] or len(cells) >= max_cells
    stats["roles"] = roles
    log.info("authz matrix: %d cells, %d roles (truncated=%s budget_hit=%s)",
             len(cells), len(roles), stats["truncated"], budget_hit)
    return cells, stats
