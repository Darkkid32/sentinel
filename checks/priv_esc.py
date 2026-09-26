"""Privilege-escalation spot checks (OWASP API5:2023).

Probes customer-authorized role-change endpoints (`auth_config["write_endpoints"]`
entries with kind "promote") with a lower-privilege session, attempting to set
the *attacker's own* test account to a canary role value. Escalation is
verified by re-reading the session's role via verify_url; the original role is
restored afterwards on a best-effort basis.

PoI framing: canary role values only (`sentinel-canary-*`, inert strings that
grant nothing), self-targeted, immediately reverted. Never touches other users.
"""
from __future__ import annotations

import uuid
from urllib.parse import urljoin, urlparse

from .authz_common import http_evidence, summarize_response
from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult


class PrivEscCheck(SecurityCheck):
    id = "authz.privesc"
    name = "Privilege escalation (role-change endpoint)"
    owasp = "API5:2023"
    passive = False
    profiles = {"standard", "pentest"}

    def _targets(self, ctx: CheckContext) -> list[dict]:
        if ctx.auth is None:
            return []
        eps = (ctx.auth.auth_config or {}).get("write_endpoints", []) or []
        return [e for e in eps if e.get("kind") == "promote" and e.get("url")]

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands = []
        for w in self._targets(ctx):
            url = urljoin(ctx.target_url.rstrip("/") + "/", w["url"].lstrip("/"))
            cands.append(Candidate(url=url, method=str(w.get("method", "POST")).upper(),
                                   parameter="role", meta={"raw": w}))
        return cands

    def _current_role(self, ctx: CheckContext, role: str) -> str | None:
        """Read the session's effective role via verify_url."""
        if not ctx.auth.verify_url:
            return None
        url = urljoin(ctx.target_url.rstrip("/") + "/", ctx.auth.verify_url.lstrip("/"))
        try:
            r = ctx.auth.request(role, "GET", url)
            data = r.json()
            if isinstance(data, dict):
                for key in ("role", "roles", "is_admin"):
                    if key in data:
                        v = data[key]
                        return ",".join(v) if isinstance(v, list) else str(v)
        except Exception:
            return None
        return None

    def _attempt(self, ctx: CheckContext, role: str, cand: Candidate,
                 token: str) -> tuple[bool, str | None, object]:
        """Try to escalate own role to a canary value. Returns (escalated, original, resp)."""
        username = ctx.auth.username(role)
        if not username:
            return False, None, None
        url = cand.url.replace("{username}", username).replace("{id}", username)
        original = self._current_role(ctx, role)
        canary = f"sentinel-canary-{token}"
        try:
            w = ctx.auth.request(role, cand.method, url,
                                 json={"username": username, "role": canary})
        except Exception:
            return False, original, None
        now = self._current_role(ctx, role)
        escalated = now == canary
        # Best-effort revert of our own test account, whatever happened.
        if original is not None:
            try:
                ctx.auth.request(role, cand.method, url,
                                 json={"username": username, "role": original})
            except Exception:
                pass
        return escalated, original, w

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        if ctx.auth is None:
            return []
        findings: list[RawFinding] = []
        top = ctx.auth.top_rank()
        path = urlparse(candidate.url).path
        for role in ctx.auth.logged_in_roles():
            if role == "anonymous" or ctx.auth.rank(role) >= top:
                continue
            escalated, original, w = self._attempt(ctx, role, candidate, uuid.uuid4().hex[:12])
            if not escalated:
                continue
            findings.append(RawFinding(
                title=f"Privilege escalation: role '{role}' can change its own role",
                category=self.owasp, severity="Critical", confidence="detected",
                asset=ctx.asset, endpoint=candidate.url,
                parameter="role", method=candidate.method,
                description=(f"Authenticated as '{role}' (rank {ctx.auth.rank(role)}), "
                             f"{candidate.method} {path} changed the caller's own role from "
                             f"'{original}' to a canary value with no authorization check, and "
                             f"the new role was observable via the session verify endpoint. "
                             f"The role was reverted afterwards. Any authenticated user can "
                             f"grant themselves an arbitrary role (e.g. admin)."),
                impact=("Full privilege escalation: any authenticated user can become admin, "
                        "bypassing every role-based control in the application."),
                remediation=("Remove client-controlled role assignment entirely: role changes "
                             "must require an already-privileged session, go through an approval "
                             "workflow, and be audit-logged. Never accept a `role` field from "
                             "the request body on self-service endpoints."),
                references=["https://owasp.org/API-Security/editions/2023/en/0x11-t10/"],
                evidence=[http_evidence(
                    f"privesc-{role}", candidate.method, candidate.url,
                    getattr(w, "status_code", None), {},
                    f"role changed {original} -> canary (verified), then reverted\n"
                    f"{summarize_response(w) if w is not None else 'no response'}",
                    {"role": role, "original_role": original})],
            ))
        return findings

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        if ctx.auth is None:
            return ValidationResult(status="detected", method="role-change-replay",
                                    detail="No session manager available for re-validation.")
        for w in self._targets(ctx):
            url = urljoin(ctx.target_url.rstrip("/") + "/", w["url"].lstrip("/"))
            if url != raw.endpoint:
                continue
            cand = Candidate(url=url, method=str(w.get("method", "POST")).upper())
            for role in ctx.auth.logged_in_roles():
                if role == "anonymous" or ctx.auth.rank(role) >= ctx.auth.top_rank():
                    continue
                escalated, _original, resp = self._attempt(ctx, role, cand, uuid.uuid4().hex[:12])
                if escalated:
                    return ValidationResult(
                        status="confirmed", method="role-change-replay",
                        detail=(f"Second observation: role '{role}' re-escalated its own role "
                                f"to a fresh canary ({summarize_response(resp)}); reverted "
                                f"afterwards."))
        return ValidationResult(status="detected", method="role-change-replay",
                                detail="Role-change escalation did not reproduce on re-validation.")
