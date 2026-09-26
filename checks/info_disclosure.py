"""Passive check: information disclosure (OWASP A02:2025).

Covers server banners, stack traces / debug output in captured bodies,
source-map references, robots.txt/sitemap exposure, and safe GET probes for
well-known sensitive files (/.git/HEAD, /.env). All probes are read-only.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from .base import Candidate, CheckContext, RawFinding, SecurityCheck

_STACK_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"[A-Za-z_][\w.]*Exception(:|\s+at\s+)"),
    re.compile(r"\bstack trace\b", re.IGNORECASE),
    re.compile(r"at\s+[\w.$]+\s*\([^)]*:\d+:\d+\)"),  # JS/Java style frames
    re.compile(r"DEBUG\s*=\s*True"),
]
_SOURCEMAP = re.compile(r"sourceMappingURL\s*=\s*(\S+)", re.IGNORECASE)
_SENSITIVE_PROBES = ["/.git/HEAD", "/.env", "/.DS_Store"]


class InfoDisclosureCheck(SecurityCheck):
    id = "info.disclosure"
    name = "Information disclosure"
    owasp = "A02:2025"
    passive = True

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands = [Candidate(url=t.url, meta={"traffic": t}) for t in ctx.traffic if t.status == 200]
        for probe in _SENSITIVE_PROBES:
            cands.append(Candidate(url=urljoin(ctx.target_url, probe), meta={"probe": probe}))
        return cands

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        if "probe" in candidate.meta:
            return self._probe(ctx, candidate)
        t = candidate.meta["traffic"]
        findings: list[RawFinding] = []
        headers = {k.lower(): v for k, v in t.resp_headers.items()}
        banner = headers.get("server") or headers.get("x-powered-by")
        if banner:
            findings.append(self._mk(ctx, candidate, "Info", f"Server banner disclosed (`{banner}`)",
                                     f"Response exposes software/version details via headers: `{banner}`.",
                                     "Attackers use banners for targeted exploit selection.",
                                     "Strip or genericize Server / X-Powered-By headers at the edge."))
        body = t.resp_body or ""
        if any(p.search(body) for p in _STACK_PATTERNS):
            findings.append(self._mk(ctx, candidate, "Medium", "Stack trace / debug output exposed",
                                     "Response body contains what looks like a stack trace or debug output.",
                                     "Leaks code paths, library versions and internal structure.",
                                     "Disable debug mode in production; return generic error pages; "
                                     "log details server-side only."))
        m = _SOURCEMAP.search(body)
        if m or candidate.url.endswith(".map"):
            findings.append(self._mk(ctx, candidate, "Low", "JavaScript source map exposed",
                                     f"Source map reference found: `{m.group(1) if m else candidate.url}`.",
                                     "Source maps ship original source, aiding reverse engineering.",
                                     "Don't deploy .map files to production, or restrict them to authenticated devs."))
        if candidate.url.rstrip("/").endswith(("robots.txt", "sitemap.xml")) and body.strip():
            findings.append(self._mk(ctx, candidate, "Info", "robots.txt / sitemap enumerated",
                                     "robots.txt or sitemap.xml is publicly readable; review Disallow entries "
                                     "for sensitive paths.",
                                     "Can reveal hidden/admin paths to attackers.",
                                     "Keep Disallow lists minimal; don't rely on robots.txt for access control."))
        return findings

    def _probe(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        probe = candidate.meta["probe"]
        try:
            r = ctx.http.get(candidate.url)  # read-only GET; egress-guarded
        except Exception:
            return []
        body = r.text[:200]
        exposed = (probe == "/.git/HEAD" and r.status_code == 200 and "ref:" in body) or \
                  (probe == "/.env" and r.status_code == 200 and ("=" in body and len(body) > 4)) or \
                  (probe == "/.DS_Store" and r.status_code == 200 and len(r.content) > 0)
        if not exposed:
            return []
        return [self._mk(ctx, candidate, "High", f"Sensitive file exposed ({probe})",
                         f"GET {probe} returned HTTP 200 with plausible sensitive content.",
                         "May leak source history, secrets or internal file layout.",
                         f"Block {probe} (and similar dotfiles) at the web server / WAF layer.")]

    @staticmethod
    def _mk(ctx: CheckContext, candidate: Candidate, severity: str, title: str,
            description: str, impact: str, remediation: str) -> RawFinding:
        return RawFinding(
            title=title, category="A02:2025", severity=severity,  # type: ignore[arg-type]
            confidence="detected", asset=ctx.asset, endpoint=candidate.url,
            parameter=None, method="GET", description=description, impact=impact,
            remediation=remediation,
            references=["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"],
        )
