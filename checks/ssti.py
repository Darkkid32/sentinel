"""Server-Side Template Injection check (OWASP A03:2025).

Sends a harmless arithmetic canary (``{{<a>*<b>}}`` with random operands) and
confirms SSTI only when the response contains the *computed product* while NOT
containing the literal expression.

False-positive discipline (echo pages):
- The operands are random per probe, so the product cannot appear by chance.
- A control probe (plain unique marker text) must be reflected verbatim —
  if the page doesn't reflect input at all, we don't claim SSTI.
- ``validate()`` repeats with two fresh operand pairs; both must evaluate.

The canary can only do integer arithmetic — even against a truly vulnerable
engine it cannot execute code, read files, or cause damage.

Active check: ``standard``/``pentest`` only; budget-counted.
"""
from __future__ import annotations

import logging
import random
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.ssti")

_LIKELY_PARAMS = {"name", "q", "query", "search", "msg", "message", "text",
                  "title", "template", "tpl", "view", "page", "user", "input"}


def _set_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


class SstiCheck(SecurityCheck):
    id = "ssti.template"
    name = "SSTI (arithmetic canary)"
    owasp = "A03:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.method != "GET" or t.status not in (200, None):
                continue
            ctype = ({k.lower(): v for k, v in t.resp_headers.items()}
                     .get("content-type", "") or "").lower()
            if "html" not in ctype:
                # Body may be truncated/unknown; still consider param pages.
                pass
            q = dict(parse_qsl(urlparse(t.url).query))
            for name in q:
                if name.lower() in _LIKELY_PARAMS:
                    cands.append(Candidate(url=t.url, parameter=name,
                                           meta={"base_query": q}))
                    break
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique[:20]

    def _evaluated(self, ctx: CheckContext, url: str, param: str,
                   a: int, b: int) -> bool | None:
        """True when ``{{a*b}}`` renders as the product (and not literally)."""
        expr = f"{{{{{a}*{b}}}}}"
        try:
            r = ctx.active_http.get(_set_param(url, param, expr))
        except Exception:
            return None
        body = r.text or ""
        return str(a * b) in body and expr not in body

    def _reflects(self, ctx: CheckContext, url: str, param: str, marker: str) -> bool:
        try:
            r = ctx.active_http.get(_set_param(url, param, marker))
        except Exception:
            return False
        return marker in (r.text or "")

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        url, param = candidate.url, candidate.parameter or ""
        marker = f"sstictl{random.randint(100000, 999999)}"
        if not self._reflects(ctx, url, param, marker):
            return []  # page doesn't reflect input; nothing to evaluate
        a, b = random.randint(500, 999), random.randint(500, 999)
        ev = self._evaluated(ctx, url, param, a, b)
        if ev is not True:
            return []
        return [RawFinding(
            title="Server-Side Template Injection (arithmetic canary evaluated)",
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=param, method="GET",
            description=(f"Parameter `{param}` on {urlparse(url).path}: the "
                         f"harmless arithmetic canary `{{{{{a}*{b}}}}}` rendered "
                         f"as `{a * b}` instead of literally. A control marker "
                         f"was reflected verbatim, ruling out a plain echo page."),
            impact=("SSTI can escalate to remote code execution on real template "
                    "engines. This probe used arithmetic only and executed "
                    "nothing."),
            remediation=("Never render user input as a template. Use logic-less "
                         "templates with autoescaping, or sandbox the engine and "
                         "treat all user data as plain strings."),
            references=["https://portswigger.net/web-security/cross-site-scripting/server-side-template-injection"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        """Two fresh arithmetic pairs must both evaluate; else rejected."""
        url = raw.endpoint or ""
        param = raw.parameter or ""
        if not url or not param:
            return ValidationResult(status="rejected", method="arithmetic-canary",
                                    detail="missing endpoint/parameter")
        results = [self._evaluated(ctx, url, param,
                                   random.randint(500, 999), random.randint(500, 999))
                   for _ in range(2)]
        if all(r is True for r in results):
            return ValidationResult(
                status="confirmed", method="arithmetic-canary-x2",
                detail=("Two independent arithmetic canaries both evaluated "
                        "server-side. SSTI confirmed; the canary performed "
                        "integer arithmetic only."))
        if any(r is None for r in results):
            return ValidationResult(status="detected", method="arithmetic-canary",
                                    detail="Probe incomplete (network error).")
        return ValidationResult(status="rejected", method="arithmetic-canary-x2",
                                detail="Arithmetic canary did not evaluate on "
                                       "re-test; treating as false positive.")

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation
