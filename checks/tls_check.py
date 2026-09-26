"""Passive check: TLS basics for https targets (OWASP A04:2025).

Best-effort: opens one TLS handshake to the target host (already allowlisted),
inspects negotiated version and certificate expiry. Skipped for http targets.
"""
from __future__ import annotations

import datetime
import ssl
from urllib.parse import urlparse

from common.net import pinned_tls_socket, resolve_and_authorize_target

from .base import Candidate, CheckContext, RawFinding, SecurityCheck


class TlsCheck(SecurityCheck):
    id = "tls.basics"
    name = "TLS configuration basics"
    owasp = "A04:2025"
    passive = True

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        p = urlparse(ctx.target_url)
        if p.scheme != "https" or not p.hostname:
            return []
        return [Candidate(url=f"https://{p.hostname}:{p.port or 443}/",
                          meta={"host": p.hostname, "port": p.port or 443})]

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        host, port = candidate.meta["host"], candidate.meta["port"]
        # Egress through the central primitive: the guard's policy is
        # evaluated against the pinned DNS answer and the handshake dials
        # that same answer (no check/connect race). SNI + cert verification
        # still use the original hostname. EgressBlocked propagates, exactly
        # like the old bare guard.check_url() call did.
        target = resolve_and_authorize_target(candidate.url, scan_ctx=ctx)
        findings: list[RawFinding] = []
        try:
            tls = pinned_tls_socket(target, timeout=10)
        except OSError as exc:
            return [RawFinding(
                title="TLS endpoint unreachable", category=self.owasp, severity="Info",
                confidence="detected", asset=ctx.asset, endpoint=candidate.url,
                parameter=None, method=None,
                description=f"Could not complete a TCP connection to {host}:{port}: {exc}.",
                impact="TLS posture could not be assessed.",
                remediation="Ensure the TLS endpoint is reachable from the scanner.",
                references=[],
            )]
        try:
            with tls:
                version = tls.version() or "unknown"
                cert = tls.getpeercert() or {}
        except ssl.SSLError as exc:
            return [RawFinding(
                title="TLS handshake failed", category=self.owasp, severity="Medium",
                confidence="detected", asset=ctx.asset, endpoint=candidate.url,
                parameter=None, method=None,
                description=f"TLS handshake with {host}:{port} failed: {exc}.",
                impact="Clients may fail to connect securely or fall back to insecure behavior.",
                remediation="Review the server TLS configuration and certificate chain.",
                references=["https://owasp.org/Top10/A04_2025-Cryptographic_Failures/"],
            )]
        if version in ("TLSv1", "TLSv1.1"):
            findings.append(RawFinding(
                title=f"Weak TLS version negotiated ({version})", category=self.owasp,
                severity="High", confidence="confirmed", asset=ctx.asset, endpoint=candidate.url,
                parameter=None, method=None,
                description=f"The server negotiated {version}, which has known cryptographic weaknesses.",
                impact="Traffic may be decryptable by network attackers.",
                remediation="Disable TLS 1.0/1.1; require TLS 1.2+ with strong cipher suites.",
                references=["https://owasp.org/Top10/A04_2025-Cryptographic_Failures/"],
            ))
        not_after = cert.get("notAfter")
        if not_after:
            try:
                expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc)
                days = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
                if days < 0:
                    findings.append(self._cert("Expired TLS certificate", "High",
                                              f"Certificate expired {abs(days)} days ago.", ctx, candidate))
                elif days < 30:
                    findings.append(self._cert("TLS certificate expiring soon", "Medium",
                                              f"Certificate expires in {days} days.", ctx, candidate))
            except ValueError:
                pass
        return findings

    @staticmethod
    def _cert(title: str, severity: str, description: str, ctx: CheckContext, candidate: Candidate) -> RawFinding:
        return RawFinding(
            title=title, category="A04:2025", severity=severity,  # type: ignore[arg-type]
            confidence="confirmed", asset=ctx.asset, endpoint=candidate.url,
            parameter=None, method=None, description=description,
            impact="Certificate problems break trust and can cause outages or MITM exposure.",
            remediation="Renew the certificate and automate renewal/monitoring.",
            references=["https://owasp.org/Top10/A04_2025-Cryptographic_Failures/"],
        )
