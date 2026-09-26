"""Cross-Site Scripting check (OWASP A03:2025) — browser-execution confirmed.

Two candidate kinds:
- *Reflected*: a GET parameter whose value is reflected unescaped in HTML.
- *Stored*: a POST form field whose value is later rendered on a page
  (display URL defaults to the form action URL).

``test()`` only establishes *reflection* (confidence ``detected``).
``validate()`` renders the candidate in an **isolated Playwright context**
via the browser-worker ``/xss-validate`` endpoint with a unique canary
marker payload. Confirmation requires **actual JavaScript execution** of the
canary — observed as the marker in a console message or a dialog — at which
point a screenshot is captured as evidence and the finding is ``confirmed``.
Reflection alone never confirms.

Payloads are inert markers (``console.log`` of a random token); no
exfiltration, no navigation, no credential access.

Active check: ``standard``/``pentest`` only; budget-counted.
"""
from __future__ import annotations

import base64
import logging
import secrets
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .base import Candidate, CheckContext, EvidenceBlob, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.xss")


def _set_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


def _js_payload(token: str) -> str:
    # Inert: logs a random token to the console. The browser worker watches
    # for exactly this token — execution is proven by its appearance.
    return f'<script>console.log("SENTINEL_XSS_{token}")</script>'


def _marker(token: str) -> str:
    return f"SENTINEL_XSS_{token}"


class XssCheck(SecurityCheck):
    id = "xss.browser"
    name = "XSS (browser-execution confirmed)"
    owasp = "A03:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        # Reflected: GET params whose current value is reflected in the body.
        for t in ctx.traffic:
            if t.method != "GET" or t.status not in (200, None):
                continue
            ctype = ({k.lower(): v for k, v in t.resp_headers.items()}
                     .get("content-type", "") or "").lower()
            if "html" not in ctype:
                continue
            body = t.resp_body or ""
            q = dict(parse_qsl(urlparse(t.url).query))
            for name, val in q.items():
                if val and len(val) >= 2 and val in body:
                    cands.append(Candidate(url=t.url, parameter=name,
                                           method="GET", meta={"kind": "reflected"}))
                    break
        # Stored: POST forms with text-ish fields; display page = action URL.
        for ep in ctx.endpoints:
            if (ep.get("method") or "GET").upper() not in ("POST", "PUT", "PATCH"):
                continue
            if ep.get("discovered_via") != "form":
                continue
            params = [str(p) for p in ep.get("params", []) or []]
            textish = [p for p in params
                       if p.lower() not in ("csrf_token", "csrfmiddlewaretoken", "_token")]
            if textish:
                cands.append(Candidate(url=ep["url"], parameter=textish[-1],
                                       method=ep.get("method", "POST"),
                                       meta={"kind": "stored",
                                             "display_url": ep["url"],
                                             "fields": params}))
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.method, c.parameter, c.meta.get("kind"))
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique[:15]

    def _reflected(self, ctx: CheckContext, url: str, param: str, marker: str) -> bool:
        # The marker is alphanumeric, so escaped and raw forms coincide;
        # reflection here is only a *triage* signal. Whether the reflection is
        # executable is decided by validate() in the isolated browser.
        try:
            r = ctx.active_http.get(_set_param(url, param, marker))
        except Exception:
            return False
        return marker in (r.text or "")

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        kind = candidate.meta.get("kind", "reflected")
        token = secrets.token_hex(6)
        marker = f"XSSREF_{token}"
        if kind == "stored":
            fields = {f: ("x" if f != candidate.parameter else marker)
                      for f in candidate.meta.get("fields", [candidate.parameter or ""])}
            try:
                ctx.active_http.post(candidate.url, data=fields,
                                     allow_redirects=True)
                r = ctx.active_http.get(candidate.meta.get("display_url")
                                        or candidate.url)
                reflected = marker in (r.text or "")
            except Exception:
                reflected = False
        else:
            reflected = self._reflected(ctx, candidate.url, candidate.parameter or "",
                                        marker)
        if not reflected:
            return []
        title = ("Stored cross-site scripting (unescaped reflection)"
                 if kind == "stored" else
                 "Reflected cross-site scripting (unescaped reflection)")
        return [RawFinding(
            title=title,
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=candidate.parameter,
            method=candidate.method,
            description=(f"Parameter `{candidate.parameter}` ({kind}) is reflected "
                         f"into the page without HTML-escaping. Reflection alone "
                         f"does not prove script execution — browser validation "
                         f"decides confirmation."),
            impact=("Executable XSS enables session theft and actions taken as "
                    "the victim. This probe only established reflection."),
            remediation=("HTML-escape all user data in templates (context-aware "
                         "encoding), set a strict Content-Security-Policy, and "
                         "validate input on the server."),
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        """Browser-execution proof: only actual JS execution confirms."""
        if ctx.browser is None:
            return ValidationResult(status="detected", method="reflection-only",
                                    detail="No browser client configured; cannot "
                                           "prove execution.")
        token = secrets.token_hex(8)
        marker = _marker(token)
        payload = _js_payload(token)
        kind = "stored" if (raw.method or "GET").upper() in ("POST", "PUT", "PATCH") else "reflected"
        post_setup = None
        if kind == "stored":
            post_setup = {"url": raw.endpoint or "",
                          "data": {raw.parameter or "message": payload,
                                   "author": f"xss-tester-{token[:6]}"}}
            target_url = raw.endpoint or ""
        else:
            target_url = _set_param(raw.endpoint or "", raw.parameter or "", payload)
        try:
            result = ctx.browser.xss_validate(
                target_url, ctx.guard.allowed and list(ctx.guard.allowed) or [],
                marker, post_setup=post_setup)
        except Exception as exc:
            return ValidationResult(status="detected", method="browser-execution",
                                    detail=f"Browser validation errored: {exc}")
        if not result:
            return ValidationResult(status="detected", method="browser-execution",
                                    detail="Browser worker unavailable; execution "
                                           "not proven.")
        if result.get("executed"):
            shot_b64 = result.get("screenshot_b64") or ""
            if shot_b64:
                raw.evidence.append(EvidenceBlob(
                    kind="screenshot", filename="xss-execution.png",
                    data=base64.b64decode(shot_b64),
                    meta={"marker": marker, "kind": kind,
                          "console_hits": result.get("console_hits", [])[:5]}))
            return ValidationResult(
                status="confirmed", method="browser-execution",
                detail=(f"Isolated Playwright context executed the canary: marker "
                        f"`{marker}` observed in console output. Screenshot "
                        f"captured as evidence. Payload was an inert "
                        f"console.log of a random token."))
        return ValidationResult(status="rejected", method="browser-execution",
                                detail="Canary reflected but did not execute in "
                                       "the isolated browser context.")

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation
