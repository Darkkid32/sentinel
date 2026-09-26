"""Server-Side Request Forgery check (OWASP A10:2025-adjacent / CWE-918).

The check induces the application to request a per-scan OAST callback URL and
confirms the flaw only when the OAST service actually observes the inbound
hit attributed to this scan's unguessable token.

Canary discipline:
- The ONLY outbound target the scanner asks the application to fetch is the
  OAST callback URL (scanner-controlled infrastructure) or a ``.invalid``
  canary domain (non-resolving, RFC 2606). No internal-metadata endpoints
  (169.254.169.254 etc.) are ever probed.
- The OAST token is per-scan and unguessable (``secrets.token_urlsafe``).

Active check: ``standard``/``pentest`` only; budget-counted.
"""
from __future__ import annotations

import logging
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.ssrf")

_SSRF_PARAMS = {"url", "uri", "link", "href", "src", "redirect", "callback",
                "webhook", "webhook_url", "callback_url", "fetch", "feed",
                "image", "img", "file_url", "target_url", "dest", "u", "image_url"}


def _set_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


class SsrfCheck(SecurityCheck):
    id = "ssrf.callback"
    name = "SSRF (OAST callback)"
    owasp = "A10:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.method not in ("GET", "POST"):
                continue
            if t.method == "GET":
                q = dict(parse_qsl(urlparse(t.url).query))
                for name in q:
                    if name.lower() in _SSRF_PARAMS:
                        cands.append(Candidate(url=t.url, parameter=name,
                                               method="GET", meta={"base_query": q}))
                        break
        # Form-discovered endpoints (method/params from the attack-surface graph).
        for ep in ctx.endpoints:
            if (ep.get("method") or "GET").upper() not in ("POST", "PUT", "PATCH"):
                continue
            for pname in ep.get("params", []) or []:
                if str(pname).lower() in _SSRF_PARAMS:
                    cands.append(Candidate(url=ep["url"], parameter=str(pname),
                                           method=ep.get("method", "POST"),
                                           meta={"via": ep.get("discovered_via")}))
                    break
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.method, c.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique[:10]

    def _fire(self, ctx: CheckContext, cand: Candidate, callback: str) -> bool:
        """Ask the app to fetch the callback URL. Returns True if sent.

        POST candidates are tried both form-encoded and as JSON (two cheap
        requests) since SSRF sinks vary; the callback token is identical so
        either hit attributes to the same validation.
        """
        param = cand.parameter or "url"
        try:
            if (cand.method or "GET").upper() == "POST":
                ctx.active_http.post(cand.url, data={param: callback})
                ctx.active_http.post(cand.url, json={param: callback})
            else:
                ctx.active_http.get(_set_param(cand.url, param, callback))
            return True
        except Exception:
            return False

    def _await_hit(self, ctx: CheckContext, token: str,
                   timeout_s: float = 12.0) -> bool:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if ctx.oast.poll(ctx.scan_id, token):
                return True
            time.sleep(1.0)
        return False

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        try:
            token = ctx.oast.issue_identifier(ctx.scan_id)
        except Exception as exc:
            log.warning("ssrf: cannot issue OAST token: %s", exc)
            return []
        callback = ctx.oast.callback_url(ctx.scan_id, token)
        if not self._fire(ctx, candidate, callback):
            return []
        # test() only records the attempt; validate() does the OAST wait so a
        # finding exists even if the callback is slow — but we do one quick
        # poll here to attach early evidence either way.
        hit = self._await_hit(ctx, token, timeout_s=4.0)
        return [RawFinding(
            title="Server-Side Request Forgery (OAST callback requested)",
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=candidate.parameter,
            method=candidate.method,
            description=(f"Parameter `{candidate.parameter}` caused the server to "
                         f"be asked to fetch the scanner-controlled OAST callback "
                         f"{callback[:80]}…. The only outbound target used was "
                         f"scanner infrastructure; no internal endpoints probed."),
            impact=("SSRF can expose internal services and cloud metadata. This "
                    "probe only verified whether the server performs the fetch."),
            remediation=("Validate and allowlist outbound fetch targets; block "
                         "private/loopback/metadata IP ranges at the egress "
                         "layer; require authentication for fetch features."),
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        """Fresh OAST token, re-fire, wait for the attributed callback."""
        try:
            token = ctx.oast.issue_identifier(ctx.scan_id)
        except Exception as exc:
            return ValidationResult(status="detected", method="oast-callback",
                                    detail=f"OAST unavailable for re-validation: {exc}")
        cand = Candidate(url=raw.endpoint or "", parameter=raw.parameter,
                         method=raw.method or "GET")
        if not self._fire(ctx, cand, ctx.oast.callback_url(ctx.scan_id, token)):
            return ValidationResult(status="detected", method="oast-callback",
                                    detail="Could not re-fire the SSRF probe.")
        hits = []
        deadline = time.time() + 15.0
        while time.time() < deadline:
            hits = ctx.oast.poll(ctx.scan_id, token)
            if hits:
                break
            time.sleep(1.0)
        if hits:
            h = hits[0]
            return ValidationResult(
                status="confirmed", method="oast-callback",
                detail=(f"OAST service observed an inbound {h.raw.get('method')} "
                        f"request for this scan's token from "
                        f"{h.source_ip or 'unknown'} at path "
                        f"{h.raw.get('path', '')[:80]}. Server-side fetch confirmed; "
                        f"no internal targets were probed."))
        return ValidationResult(status="rejected", method="oast-callback",
                                detail="No OAST callback observed within 15s of "
                                       "re-firing; the server did not fetch the "
                                       "canary URL.")
