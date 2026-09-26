"""Active check stub: open redirect (OWASP A01:2025-adjacent / CWE-601).

Proves the *active* path works end-to-end: the check injects a unique,
harmless, non-resolving canary URL and observes whether the application
reflects it in a redirect Location header. No destructive payloads, no
real-world navigation — the canary domain `.invalid` can never resolve
(RFC 2606), so even a "successful" redirect is inert.

Runs only in `standard` / `pentest` profiles; every request is counted
against the scan's payload budget.
"""
from __future__ import annotations

import uuid
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

_REDIRECT_PARAMS = {"next", "url", "redirect", "redirect_url", "return", "returnurl",
                    "return_url", "dest", "destination", "continue", "target", "to", "r"}


class OpenRedirectCheck(SecurityCheck):
    id = "redirect.open"
    name = "Open redirect (canary)"
    owasp = "A01:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            # Redirect endpoints are exactly where open-redirect params live.
            if t.method != "GET" or t.status not in (200, 301, 302, 303, 307, 308, None):
                continue
            q = dict(parse_qsl(urlparse(t.url).query))
            for name in q:
                if name.lower() in _REDIRECT_PARAMS:
                    cands.append(Candidate(url=t.url, parameter=name,
                                           meta={"base_query": q}))
                    break
        # de-duplicate by (path, parameter)
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        token = uuid.uuid4().hex[:12]
        canary = f"https://open-redirect-canary-{token}.invalid/sentinel"
        parts = urlparse(candidate.url)
        q = dict(candidate.meta["base_query"])
        q[candidate.parameter or ""] = canary
        probe = urlunparse(parts._replace(query=urlencode(q)))
        try:
            r = ctx.active_http.get(probe, allow_redirects=False)
        except Exception:
            return []
        location = r.headers.get("Location", "")
        if r.status_code in (301, 302, 303, 307, 308) and f"open-redirect-canary-{token}.invalid" in location:
            return [RawFinding(
                title="Open redirect (canary reflected in Location)",
                category=self.owasp, severity="Medium", confidence="detected",
                asset=ctx.asset, endpoint=candidate.url, parameter=candidate.parameter,
                method="GET",
                description=(f"Parameter `{candidate.parameter}` reflected the inert canary URL "
                             f"into the redirect Location header ({r.status_code} -> {location[:120]})."),
                impact="Attackers abuse open redirects for phishing and OAuth-token theft; "
                       "canary domain is non-resolving so this probe was inert.",
                remediation="Validate redirect targets against an allowlist of relative paths or "
                            "known-good hosts; never redirect to arbitrary user input.",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
                evidence=[],
            )]
        return []

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        # Phase 1: the Location-header reflection IS the controlled validation.
        # Browser-confirmed navigation moves to Phase 2 (needs isolated context policy).
        return ValidationResult(status="detected", method="canary-location-reflection",
                                detail="Inert canary URL reflected in Location header. "
                                       "Browser-execution confirmation is a Phase 2 PoI upgrade.")
