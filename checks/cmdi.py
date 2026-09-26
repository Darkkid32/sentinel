"""OS command injection check (OWASP A03:2025 / CWE-78) — time-differential only.

SAFETY CONTRACT (non-negotiable):
- **Pentest profile only.** Never runs in ``safe`` or ``standard``.
- **Detection-only.** Confidence is ALWAYS ``detected`` — never ``confirmed``.
  Every finding is explicitly flagged "requires manual review".
- **Time-differential canaries only.** The payload appends a benign delay
  (``; sleep N`` style) and the check measures response time. No command
  output is ever requested, no destructive command is ever sent, and the
  scanner itself executes nothing.
- **Conservative thresholds**: baseline = median of 3 clean requests; the
  delay must exceed ``max(2.5s, baseline + 2.0s)`` on TWO independent
  repetitions. A single slow response is never enough.

Active check: ``pentest`` only; budget-counted.
"""
from __future__ import annotations

import logging
import statistics
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.cmdi")

_CMDI_PARAMS = {"host", "ip", "cmd", "command", "exec", "ping", "target",
                "domain", "hostname", "address", "query", "input", "arg"}

_DELAY_S = 3.0          # injected delay the canary asks the server to take
_MIN_ABSOLUTE_S = 2.5   # delay must reach at least this (absolute floor)
_MIN_DELTA_S = 2.0      # ... and exceed baseline by at least this
_REPS = 2               # independent confirmations required


def _set_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


def _timed_get(ctx: CheckContext, url: str) -> float | None:
    start = time.monotonic()
    try:
        ctx.active_http.get(url)
    except Exception:
        return None
    return time.monotonic() - start


class CommandInjectionCheck(SecurityCheck):
    id = "cmdi.time"
    name = "OS command injection (time differential)"
    owasp = "A03:2025"
    passive = False
    profiles = {"pentest"}  # pentest-only, per safety contract

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.method != "GET" or t.status not in (200, None):
                continue
            q = dict(parse_qsl(urlparse(t.url).query))
            for name in q:
                if name.lower() in _CMDI_PARAMS:
                    cands.append(Candidate(url=t.url, parameter=name))
                    break
        seen, unique = set(), []
        for c in cands:
            key = (urlparse(c.url).path, c.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique[:10]

    def _delayed(self, ctx: CheckContext, url: str, param: str, baseline: float) -> bool:
        """True when the time-canary delays the response beyond thresholds."""
        payload = f"127.0.0.1; sleep {_DELAY_S}"
        dt = _timed_get(ctx, _set_param(url, param, payload))
        if dt is None:
            return False
        return dt >= _MIN_ABSOLUTE_S and dt >= baseline + _MIN_DELTA_S

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        url, param = candidate.url, candidate.parameter or ""
        base_q = _set_param(url, param, "127.0.0.1")
        samples = [t for t in (_timed_get(ctx, base_q) for _ in range(3)) if t is not None]
        if len(samples) < 2:
            return []
        baseline = statistics.median(samples)
        reps = [self._delayed(ctx, url, param, baseline) for _ in range(_REPS)]
        if not all(reps):
            return []
        return [RawFinding(
            title="Possible OS command injection (time differential) — REQUIRES MANUAL REVIEW",
            category=self.owasp, severity="Critical", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=param, method="GET",
            description=(f"Parameter `{param}` on {urlparse(url).path}: a benign "
                         f"time canary (`; sleep {_DELAY_S}`) delayed the response "
                         f"to >= {_MIN_ABSOLUTE_S}s on {_REPS} independent runs "
                         f"(baseline median {baseline:.2f}s). The scanner executed "
                         f"nothing and requested no command output. Confidence is "
                         f"capped at DETECTED — this requires manual review by a "
                         f"tester to confirm."),
            impact=("Confirmed command injection yields remote code execution. "
                    "This is a timing signal only, not proof of execution."),
            remediation=("Never pass user input to a shell. Use allowlisted "
                         "arguments with subprocess (shell=False), or avoid "
                         "shelling out entirely; validate input against a strict "
                         "allowlist (e.g. IP/hostname format)."),
            references=["https://owasp.org/www-community/attacks/Command_Injection"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        # Deliberately never "confirmed": a timing signal alone is not proof of
        # command execution, and re-running delays adds no new information.
        return ValidationResult(
            status="detected", method="time-differential",
            detail=("Time-differential signal reproduced during the scan; "
                    "confidence stays DETECTED per the safety contract — "
                    "manual review required before treating as a true positive."))

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation
