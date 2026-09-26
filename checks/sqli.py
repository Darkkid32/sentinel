"""SQL injection check (OWASP A03:2025) — differential + error-based, canary-only.

Strategy (all payloads benign, non-destructive):
  1. *Error-based probe*: a lone quote canary. A simulated/real DB syntax
     error mentioning SQL is a detection signal — never exfiltrated data.
  2. *Boolean differential*: ``' AND '1'='1`` vs ``' AND '1'='2`` must flip
     the response in a controlled way (row count, status, or content marker).
     No stacked queries, no UNION data extraction, no timing tricks.

``validate()`` re-runs the boolean differential with fresh canary markers and
requires the flip to reproduce identically twice (tight threshold: both reps
must agree, otherwise the finding stays ``detected`` or is rejected).

Active check: runs in ``standard``/``pentest`` only; every request is counted
against the scan's payload budget via ``ctx.active_http``.
"""
from __future__ import annotations

import logging
import random
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

log = logging.getLogger("sentinel.checks.sqli")

_SQL_ERROR_MARKERS = (
    "sql syntax", "sqlite", "mysql", "postgresql", "psql", "ora-",
    "odbc", "jdbc", "unclosed quotation", "quoted string not properly terminated",
)

# Only probe parameters that look like they reach a query layer; keeps the
# check focused and avoids burning budget on e.g. CSRF tokens.
_LIKELY_PARAMS = {"q", "query", "search", "keyword", "keywords", "term", "name",
                  "id", "uid", "user", "category", "cat", "filter", "sort", "order",
                  "page", "p", "s"}


def _set_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


def _response_signature(resp) -> tuple:
    """Cheap structural signature: status + row count (when JSON) + length
    bucket + SQL-error presence. The count makes boolean differentials robust
    even when bodies are similar in size."""
    body = (resp.text or "")[:20000]
    lowered = body.lower()
    has_sql_error = any(m in lowered for m in _SQL_ERROR_MARKERS)
    count = None
    try:
        data = resp.json()
        if isinstance(data, dict) and "count" in data:
            count = data["count"]
    except Exception:
        pass
    return (resp.status_code, count, len(body) // 64, has_sql_error)


class SqlInjectionCheck(SecurityCheck):
    id = "inject.sqli"
    name = "SQL injection (canary differential)"
    owasp = "A03:2025"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands: list[Candidate] = []
        for t in ctx.traffic:
            if t.method != "GET" or t.status not in (200, None):
                continue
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

    def _boolean_flip(self, ctx: CheckContext, url: str, param: str) -> bool | None:
        """Return True if the TRUE/FALSE canary pair flips the response.

        Returns None when the probe could not be completed (network error).
        """
        marker = f"sqli{random.randint(100000, 999999)}"
        true_payload = f"{marker}' AND '1'='1"
        false_payload = f"{marker}' AND '1'='2"
        try:
            r_true = ctx.active_http.get(_set_param(url, param, true_payload))
            r_false = ctx.active_http.get(_set_param(url, param, false_payload))
        except Exception:
            return None
        return _response_signature(r_true) != _response_signature(r_false)

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        url, param = candidate.url, candidate.parameter or ""
        # 1) error-based canary: a lone quote must never produce a DB error page.
        try:
            r_err = ctx.active_http.get(_set_param(url, param, "'"))
            err_body = (r_err.text or "").lower()
            error_based = r_err.status_code >= 500 and any(
                m in err_body for m in _SQL_ERROR_MARKERS)
        except Exception:
            error_based = False
        # 2) boolean differential with a fresh marker.
        flip = self._boolean_flip(ctx, url, param)
        if not error_based and not flip:
            return []
        signals = []
        if error_based:
            signals.append("error-based (DB syntax error on quote canary)")
        if flip:
            signals.append("boolean differential ('1'='1 vs '1'='2 flipped the response)")
        return [RawFinding(
            title="SQL injection (" + ", ".join(signals) + ")",
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url, parameter=param, method="GET",
            description=(f"Parameter `{param}` on {urlparse(url).path} shows SQL "
                         f"injection signals: {'; '.join(signals)}. Probes used "
                         f"benign canary payloads only — no stacked queries, no "
                         f"UNION extraction, no data access."),
            impact=("An injectable query parameter can lead to authentication "
                    "bypass or full database compromise. This probe stopped at "
                    "detection; it extracted no data."),
            remediation=("Use parameterized queries / prepared statements for "
                         "every database call; never interpolate user input into "
                         "SQL. Apply least-privilege DB accounts and validate "
                         "input types server-side."),
            references=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
            evidence=[],
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        """Controlled boolean differential, reproduced twice with fresh markers.

        Tight threshold: BOTH repetitions must show the flip, otherwise the
        finding is rejected as noise.
        """
        url = raw.endpoint or ""
        param = raw.parameter or ""
        if not url or not param:
            return ValidationResult(status="rejected", method="boolean-differential",
                                    detail="missing endpoint/parameter; cannot re-validate")
        flips = [self._boolean_flip(ctx, url, param) for _ in range(2)]
        if all(f is True for f in flips):
            return ValidationResult(
                status="confirmed", method="boolean-differential-x2",
                detail=("Two independent TRUE/FALSE canary pairs both flipped the "
                        "response deterministically. SQL injection confirmed; no "
                        "data was extracted during validation."))
        if any(f is None for f in flips):
            return ValidationResult(status="detected", method="boolean-differential",
                                    detail="Probe incomplete (network error); "
                                           "leaving as detected.")
        return ValidationResult(status="rejected", method="boolean-differential-x2",
                                detail="Boolean differential did not reproduce; "
                                       "treating as noise/false positive.")

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation
