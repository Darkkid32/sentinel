"""Passive check: cookie flags — Secure / HttpOnly / SameSite (OWASP A02:2025)."""
from __future__ import annotations

from http.cookies import SimpleCookie

from .base import Candidate, CheckContext, RawFinding, SecurityCheck


def _parse_set_cookies(raw: list[str]) -> list[SimpleCookie]:
    out: list[SimpleCookie] = []
    for header in raw:
        jar = SimpleCookie()
        try:
            jar.load(header)
        except Exception:
            continue
        out.append(jar)
    return out


class CookieFlagsCheck(SecurityCheck):
    id = "cookies.flags"
    name = "Cookie security flags"
    owasp = "A02:2025"
    passive = True

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.resp_set_cookies:
                cands.append(Candidate(url=t.url, meta={"set_cookies": t.resp_set_cookies}))
        return cands

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        findings: list[RawFinding] = []
        is_https = candidate.url.startswith("https://")
        for jar in _parse_set_cookies(candidate.meta["set_cookies"]):
            for name, morsel in jar.items():
                # Morsel.keys() lists every reserved attribute (unset ones are "");
                # only truthy values count as actually set.
                flags = {k.lower() for k in morsel.keys() if morsel[k]}
                issues: list[tuple[str, str, str]] = []
                if is_https and "secure" not in flags:
                    issues.append(("Low", "missing Secure flag",
                                   "Set the Secure attribute so the cookie is never sent over plain HTTP."))
                if "httponly" not in flags:
                    issues.append(("Medium", "missing HttpOnly flag",
                                   "Set HttpOnly so JavaScript cannot read the cookie; this bounds XSS session theft."))
                samesite = (morsel.get("samesite") or "").lower()
                if samesite not in ("lax", "strict"):
                    issues.append(("Low", f"weak SameSite attribute ({samesite or 'absent'})",
                                   "Set SameSite=Lax (minimum) or Strict to reduce CSRF exposure."))
                for severity, issue, remediation in issues:
                    findings.append(RawFinding(
                        title=f"Cookie `{name}` {issue}", category=self.owasp,
                        severity=severity,  # type: ignore[arg-type]
                        confidence="detected", asset=ctx.asset, endpoint=candidate.url,
                        parameter=name, method="GET",
                        description=f"Set-Cookie for `{name}` was observed without the expected flag: {issue}.",
                        impact="Session cookies without HttpOnly are exfiltratable via XSS; without Secure they "
                               "can leak over HTTP; weak SameSite eases CSRF.",
                        remediation=remediation,
                        references=["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"],
                    ))
        return findings
