"""Passive check: missing / weak security headers (OWASP A02:2025)."""
from __future__ import annotations

from urllib.parse import urlparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck

# header -> (severity, title, remediation)
REQUIRED: dict[str, tuple[str, str, str]] = {
    "content-security-policy": (
        "Medium", "Missing Content-Security-Policy",
        "Deploy a restrictive Content-Security-Policy (start with default-src 'self', "
        "add nonces/hashes for inline scripts) to bound XSS impact.",
    ),
    "x-frame-options": (
        "Low", "Missing X-Frame-Options",
        "Send X-Frame-Options: DENY (or SAMEORIGIN) or use frame-ancestors in CSP to prevent clickjacking.",
    ),
    "x-content-type-options": (
        "Low", "Missing X-Content-Type-Options",
        "Send X-Content-Type-Options: nosniff so browsers don't MIME-sniff responses into executable content.",
    ),
    "referrer-policy": (
        "Info", "Missing Referrer-Policy",
        "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter) to limit URL leakage via Referer.",
    ),
    "permissions-policy": (
        "Info", "Missing Permissions-Policy",
        "Send Permissions-Policy to disable powerful browser features (camera, mic, geolocation) the app doesn't need.",
    ),
}
HTTPS_ONLY: dict[str, tuple[str, str, str]] = {
    "strict-transport-security": (
        "Medium", "Missing Strict-Transport-Security",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains to force HTTPS and block SSL-stripping.",
    ),
}


class SecurityHeadersCheck(SecurityCheck):
    id = "headers.security"
    name = "Security headers"
    owasp = "A02:2025"
    passive = True

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        # One candidate per distinct (scheme, host): headers are a site-wide property.
        seen: dict[str, Candidate] = {}
        for t in ctx.traffic:
            if t.status != 200 or not t.url.startswith(("http://", "https://")):
                continue
            p = urlparse(t.url)
            key = f"{p.scheme}://{p.netloc}"
            if key not in seen:
                seen[key] = Candidate(url=f"{key}/", meta={"scheme": p.scheme})
        return list(seen.values())

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        is_https = candidate.meta.get("scheme") == "https"
        required = dict(REQUIRED)
        if is_https:
            required.update(HTTPS_ONLY)
        # Merge headers across all captured responses for this origin (case-insensitive).
        present: set[str] = set()
        for t in ctx.traffic:
            if t.url.startswith(candidate.url.rstrip("/")):
                present.update(k.lower() for k in t.resp_headers)
        findings: list[RawFinding] = []
        for header, (severity, title, remediation) in required.items():
            if header in present:
                continue
            findings.append(RawFinding(
                title=title, category=self.owasp, severity=severity,  # type: ignore[arg-type]
                confidence="detected", asset=ctx.asset, endpoint=candidate.url,
                parameter=None, method="GET",
                description=f"Response headers observed across the site do not include `{header}`.",
                impact="Weakens defense-in-depth; increases exploitability of XSS, clickjacking, "
                       "protocol-downgrade and MIME-confusion attacks.",
                remediation=remediation,
                references=["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"],
            ))
        return findings
