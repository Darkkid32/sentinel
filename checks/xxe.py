"""XML External Entity check (OWASP A03:2025 / CWE-611) — OAST-validated only.

The check only runs where the attack surface shows XML handling (POST
endpoints whose discovered form/path hints at XML import, or traffic with an
XML content type). The payload defines an external entity pointing at the
per-scan OAST callback URL and references it in the body.

Hard rules:
- Entities point ONLY at the scanner-controlled OAST callback URL.
- ``file://`` (and any local-file exfiltration technique) is never used.
- Confirmation comes ONLY from the OAST service observing the inbound
  request attributed to this scan's token — never from reflected file
  contents.

Active check: ``standard``/``pentest`` only; budget-counted.
"""
from __future__ import annotations

import logging
import time
from urllib.parse import urlparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.xxe")

_XML_HINTS = ("xml", "import", "upload", "feed", "soap", "document")


def _xxe_payload(callback: str) -> str:
    # Benign: one external entity to scanner infrastructure, referenced once.
    # Entity name is \w+-safe so naive server-side regexes match it.
    return (f'<?xml version="1.0"?>\n<!DOCTYPE sentinel '
            f'[<!ENTITY xxeCanary SYSTEM "{callback}">]>\n'
            f'<import><item>&xxeCanary;</item></import>')


class XxeCheck(SecurityCheck):
    id = "xxe.entity"
    name = "XXE (OAST entity callback)"
    owasp = "A03:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.method not in ("POST", "PUT"):
                continue
            ctype = ({k.lower(): v for k, v in t.req_headers.items()}
                     .get("content-type", "") or "").lower()
            if "xml" in ctype:
                cands.append(Candidate(url=t.url, method=t.method,
                                       meta={"via": "xml-traffic"}))
        for ep in ctx.endpoints:
            if (ep.get("method") or "GET").upper() not in ("POST", "PUT"):
                continue
            path = urlparse(ep.get("url", "")).path.lower()
            params = [str(p).lower() for p in ep.get("params", []) or []]
            if (any(h in path for h in _XML_HINTS)
                    or any(p in ("xml", "data", "file", "content") for p in params)):
                cands.append(Candidate(url=ep["url"], method=ep.get("method", "POST"),
                                       meta={"via": ep.get("discovered_via")}))
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.method)
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique[:10]

    def _fire(self, ctx: CheckContext, url: str, method: str, callback: str) -> bool:
        headers = {"Content-Type": "application/xml"}
        try:
            if method.upper() == "PUT":
                ctx.active_http.put(url, data=_xxe_payload(callback), headers=headers)
            else:
                ctx.active_http.post(url, data=_xxe_payload(callback), headers=headers)
            return True
        except Exception:
            return False

    def _await_hit(self, ctx: CheckContext, token: str, timeout_s: float) -> list:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            hits = ctx.oast.poll(ctx.scan_id, token)
            if hits:
                return hits
            time.sleep(1.0)
        return []

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        try:
            token = ctx.oast.issue_identifier(ctx.scan_id)
        except Exception as exc:
            log.warning("xxe: cannot issue OAST token: %s", exc)
            return []
        callback = ctx.oast.callback_url(ctx.scan_id, token)
        if not self._fire(ctx, candidate.url, candidate.method or "POST", callback):
            return []
        self._await_hit(ctx, token, timeout_s=4.0)  # early evidence; validate() re-waits
        return [RawFinding(
            title="XML External Entity (OAST entity callback requested)",
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=None,
            method=candidate.method,
            description=(f"{candidate.method} {urlparse(candidate.url).path} was sent "
                         f"an XML document defining one external entity pointing "
                         f"at the scanner-controlled OAST callback. No file:// "
                         f"entities were used; no file contents were requested."),
            impact=("XXE can lead to local file disclosure and SSRF. This probe "
                    "only tested whether external entities are resolved."),
            remediation=("Disable external entity resolution and DTD processing "
                         "in the XML parser; use a hardened parser configuration "
                         "and validate uploads server-side."),
            references=["https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        try:
            token = ctx.oast.issue_identifier(ctx.scan_id)
        except Exception as exc:
            return ValidationResult(status="detected", method="oast-entity-callback",
                                    detail=f"OAST unavailable: {exc}")
        if not self._fire(ctx, raw.endpoint or "", raw.method or "POST",
                          ctx.oast.callback_url(ctx.scan_id, token)):
            return ValidationResult(status="detected", method="oast-entity-callback",
                                    detail="Could not re-fire the XXE probe.")
        hits = self._await_hit(ctx, token, timeout_s=15.0)
        if hits:
            return ValidationResult(
                status="confirmed", method="oast-entity-callback",
                detail=(f"OAST observed the external-entity fetch for this scan's "
                        f"token from {hits[0].source_ip or 'unknown'}. XXE "
                        f"confirmed; no file exfiltration was attempted."))
        return ValidationResult(status="rejected", method="oast-entity-callback",
                                detail="No OAST callback observed within 15s; "
                                       "external entities appear not to resolve.")

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation
