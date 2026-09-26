"""Path traversal check (OWASP A01:2025 / CWE-22) — scan-planted canary only.

The check NEVER probes real system files (no ``/etc/passwd``, no
``win.ini``). Instead it:

1. Plants a per-scan canary file through the target's fixture protocol
   (``POST {base}/scan-fixtures`` — the demo target implements it; on targets
   without the fixture endpoint the check skips itself safely), OR falls back
   to a canary the scan itself created via another check.
2. Requests the canary through traversal payloads (``../``, encoded and
   double-encoded variants, absolute-path variant).
3. Confirms only when the *exact planted marker* is returned in the response.

If the marker never comes back, there is no finding — a 404/403/400 on the
probes is not evidence of anything.

Active check: ``standard``/``pentest`` only; budget-counted.
"""
from __future__ import annotations

import logging
import secrets
from urllib.parse import quote, urlparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.traversal")

_PATH_PARAMS = {"file", "path", "name", "page", "include", "template", "tpl",
                "dir", "folder", "document", "doc", "filename", "view", "load"}


def _payloads(scan_id: str) -> list[str]:
    base = f"canaries/{scan_id}.txt"
    variants = [
        f"../{base}",
        f"..\\{base}",
        f"....//{base}",
        f"..%2f{base}",
        f"..%252f{base}",
        f"/{base}",
        f"static/../../{base}",
    ]
    # quote() the whole thing for one fully-encoded variant
    variants.append(quote(f"../{base}", safe=""))
    return variants


class PathTraversalCheck(SecurityCheck):
    id = "traversal.path"
    name = "Path traversal (planted canary)"
    owasp = "A01:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.method != "GET" or t.status not in (200, None):
                continue
            from urllib.parse import parse_qsl
            q = dict(parse_qsl(urlparse(t.url).query))
            for name in q:
                if name.lower() in _PATH_PARAMS:
                    cands.append(Candidate(url=t.url, parameter=name,
                                           meta={"base": t.url.split("?")[0]}))
                    break
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique[:10]

    def _plant(self, ctx: CheckContext, marker: str) -> bool:
        """Plant the canary via the target's fixture protocol (demo target).

        Returns False when the target has no fixture endpoint — the check
        then skips itself rather than guessing at real files.
        """
        url = ctx.target_url.rstrip("/") + "/scan-fixtures"
        try:
            r = ctx.active_http.post(url, json={"scan_id": ctx.scan_id,
                                                "marker": marker})
            return r.status_code in (200, 201)
        except Exception:
            return False

    def _try_read(self, ctx: CheckContext, base_url: str, param: str,
                  scan_id: str, marker: str) -> str | None:
        """Return the payload that returned the planted marker, else None."""
        from urllib.parse import parse_qsl, urlencode, urlunparse
        for payload in _payloads(scan_id):
            parts = urlparse(base_url)
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            q[param] = payload
            probe = urlunparse(parts._replace(query=urlencode(q)))
            try:
                r = ctx.active_http.get(probe)
            except Exception:
                continue
            if marker and marker in (r.text or ""):
                return payload
        return None

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        marker = f"traversal-{secrets.token_hex(8)}"
        if not self._plant(ctx, marker):
            log.info("traversal: no fixture endpoint; skipping %s", candidate.url)
            return []
        base = candidate.meta.get("base") or candidate.url.split("?")[0]
        hit = self._try_read(ctx, base, candidate.parameter or "", ctx.scan_id, marker)
        if not hit:
            return []
        return [RawFinding(
            title="Path traversal (planted canary file read)",
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=candidate.parameter,
            method="GET",
            description=(f"Parameter `{candidate.parameter}` on {urlparse(base).path} "
                         f"returned the scan-planted canary marker via payload "
                         f"`{hit[:60]}`. Only the canary file the scan itself "
                         f"created was read — no system files were probed."),
            impact=("Traversal can expose application source, configs and "
                    "secrets. This probe read only its own planted canary."),
            remediation=("Canonicalize and validate file paths server-side; "
                         "resolve against a base directory and reject any path "
                         "that escapes it; prefer indirect file references "
                         "(IDs) over user-supplied paths."),
            references=["https://owasp.org/www-community/attacks/Path_Traversal"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        """Plant a FRESH marker and read it back via the simplest payload."""
        marker = f"traversal-{secrets.token_hex(8)}"
        if not self._plant(ctx, marker):
            return ValidationResult(status="detected", method="planted-canary",
                                    detail="Fixture endpoint unavailable on "
                                           "re-validation.")
        base = (raw.endpoint or "").split("?")[0]
        hit = self._try_read(ctx, base, raw.parameter or "", ctx.scan_id, marker)
        if hit:
            return ValidationResult(
                status="confirmed", method="planted-canary",
                detail=(f"Fresh canary marker read back via `{hit[:60]}`. Path "
                        f"traversal confirmed against a scan-created file only."))
        return ValidationResult(status="rejected", method="planted-canary",
                                detail="Planted canary could not be read back; "
                                       "treating as false positive.")

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation
