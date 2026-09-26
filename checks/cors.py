"""Passive check: CORS misconfiguration (OWASP A02:2025)."""
from __future__ import annotations

from .base import Candidate, CheckContext, RawFinding, SecurityCheck


class CorsCheck(SecurityCheck):
    id = "cors.misconfig"
    name = "CORS misconfiguration"
    owasp = "A02:2025"
    passive = True

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            acao = {k.lower(): v for k, v in t.resp_headers.items()}.get("access-control-allow-origin")
            if acao:
                cands.append(Candidate(url=t.url, meta={"acao": acao,
                                                        "acac": {k.lower(): v for k, v in t.resp_headers.items()}.get(
                                                            "access-control-allow-credentials", "")}))
        return cands

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        acao = candidate.meta["acao"].strip()
        acac = candidate.meta["acac"].strip().lower() == "true"
        if acao == "*" and acac:
            severity, title = "High", "CORS allows any origin with credentials"
            impact = ("Any website can make credentialed cross-origin requests and read the responses, "
                      "exposing authenticated data to attackers.")
        elif acao == "*":
            severity, title = "Low", "CORS allows any origin (no credentials)"
            impact = ("Any origin may read responses. Low risk without credentials, but review whether "
                      "public cross-origin reads are intended.")
        else:
            return []
        return [RawFinding(
            title=title, category=self.owasp, severity=severity,  # type: ignore[arg-type]
            confidence="detected", asset=ctx.asset, endpoint=candidate.url,
            parameter=None, method="GET",
            description=f"Response includes Access-Control-Allow-Origin: {acao}"
                        + (" with Access-Control-Allow-Credentials: true." if acac else "."),
            impact=impact,
            remediation="Reflect only allowlisted origins, add Vary: Origin, and never combine `*` with credentials.",
            references=["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"],
        )]
