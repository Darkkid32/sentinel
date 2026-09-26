"""BFLA — broken function-level authorization (OWASP API5:2023).

Uses the authorization matrix as the baseline: endpoints the anonymous
session cannot reach (401/403) are re-probed with each authenticated role. A
2xx for a role *below* the top privilege rank is confirmed broken
function-level authorization.

Deliberately not flagged:
- anonymous 404 -> role 200: the endpoint is hidden from anonymous users,
  which is a different (less severe) issue, not BFLA.
- the top-ranked role (e.g. admin) reaching the endpoint: expected behavior.
"""
from __future__ import annotations

from urllib.parse import urlparse

from .authz_common import http_evidence, summarize_response
from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

# Path hints that suggest a privileged (admin/management) function. Automated
# BFLA detection cannot know an endpoint's *intended* audience, so it only
# flags endpoints that look privileged AND are denied to anonymous callers.
# Ordinary authenticated endpoints (/api/users/me, /api/profile, ...) are
# deliberately excluded — the full matrix in the report still shows them.
_PRIVILEGED_HINTS = {"admin", "manage", "config", "setting", "promote", "grant",
                     "permission", "audit", "billing", "tenant", "internal",
                     "impersonate", "superuser"}


def _looks_privileged(path: str) -> bool:
    import re
    segments = set(re.split(r"[/\-_.]+", path.lower()))
    return bool(segments & _PRIVILEGED_HINTS)


class BflaCheck(SecurityCheck):
    id = "authz.bfla"
    name = "BFLA (lower-privilege role reaches admin endpoint)"
    owasp = "API5:2023"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        if ctx.auth is None:
            return []
        cands: list[Candidate] = []
        seen: set[tuple[str, str]] = set()
        for cell in ctx.authz_cells or []:
            # Baseline: anonymous is denied (401/403) — the endpoint exists but
            # is meant to be restricted. 404-baseline endpoints are excluded so
            # the check distinguishes "blocked" from "doesn't exist". Only
            # privileged-looking paths are flagged: ordinary authenticated
            # endpoints are every logged-in user's business, not BFLA.
            if cell.get("role") != "anonymous" or cell.get("outcome") != "denied":
                continue
            path = urlparse(cell["endpoint_url"]).path or ""
            if not _looks_privileged(path):
                continue
            key = (cell["endpoint_url"], cell["method"])
            if key in seen:
                continue
            seen.add(key)
            cands.append(Candidate(
                url=cell["endpoint_url"], method=cell["method"],
                parameter=None,
                meta={"baseline_status": cell.get("status_code"),
                      "baseline_outcome": cell.get("outcome")}))
        return cands

    def _probe_role(self, ctx: CheckContext, role: str, url: str, method: str):
        return ctx.auth.request(role, method, url)

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        if ctx.auth is None:
            return []
        top = ctx.auth.top_rank()
        findings: list[RawFinding] = []
        path = urlparse(candidate.url).path or candidate.url
        for role in ctx.roles:
            if role == "anonymous" or ctx.auth.rank(role) >= top:
                continue  # top-ranked role reaching it is expected, not a finding
            if role not in ctx.auth.logged_in_roles():
                continue
            try:
                r = self._probe_role(ctx, role, candidate.url, candidate.method)
            except Exception:
                continue
            if 200 <= r.status_code < 300:
                findings.append(RawFinding(
                    title=f"BFLA: role '{role}' reaches restricted endpoint {path}",
                    category=self.owasp, severity="High", confidence="detected",
                    asset=ctx.asset, endpoint=candidate.url,
                    parameter=role, method=candidate.method,
                    description=(f"Baseline: anonymous gets HTTP "
                                 f"{candidate.meta['baseline_status']} (denied). Authenticated as "
                                 f"'{role}' (rank {ctx.auth.rank(role)} < top rank {top}), "
                                 f"{candidate.method} {path} returned HTTP {r.status_code}: the "
                                 f"endpoint checks authentication but not the caller's privilege level."),
                    impact=("Privilege boundary bypass: lower-privilege users can invoke "
                            "admin/manager-only functions (user management, configuration, "
                            "data export, etc.)."),
                    remediation=("Enforce function-level authorization server-side on every "
                                 "endpoint: check the caller's role against the required "
                                 "privilege for *that function*, not just authentication. "
                                 "Centralize the check in middleware; never rely on UI hiding."),
                    references=["https://owasp.org/API-Security/editions/2023/en/0x11-t10/"],
                    evidence=[http_evidence(
                        f"bfla-{role}", candidate.method, candidate.url,
                        r.status_code, dict(r.request.headers), r.text,
                        {"role": role, "rank": ctx.auth.rank(role),
                         "anonymous_baseline": candidate.meta["baseline_status"]})],
                ))
        return findings

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        # raw.parameter carries the role that reached the endpoint.
        if ctx.auth is None:
            return ValidationResult(status="detected", method="role-reprobe",
                                    detail="No session manager available for re-validation.")
        role = raw.parameter or ""
        try:
            r = self._probe_role(ctx, role, raw.endpoint or "", raw.method or "GET")
        except Exception as exc:
            return ValidationResult(status="detected", method="role-reprobe",
                                    detail=f"Re-probe failed: {type(exc).__name__}")
        if 200 <= r.status_code < 300:
            return ValidationResult(
                status="confirmed", method="role-reprobe",
                detail=(f"Second observation: role '{role}' re-reached {raw.endpoint} "
                        f"({summarize_response(r)}); anonymous baseline remains denied."))
        return ValidationResult(status="detected", method="role-reprobe",
                                detail=f"Re-probe as '{role}' returned {summarize_response(r)}; "
                                       f"not reproduced.")
