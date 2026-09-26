"""Shared helpers for authorization checks (Phase 2).

All evidence produced here is scrubbed of secrets: Authorization/Cookie/
Set-Cookie header *values* are replaced before anything is written to the
evidence store, so session material can never leak into findings or reports.
"""
from __future__ import annotations

from .base import EvidenceBlob

_SENSITIVE = {"authorization", "cookie", "set-cookie", "x-api-key", "apikey", "proxy-authorization"}


def redact_headers(headers: dict | None) -> dict:
    """Return a copy of headers with sensitive values replaced."""
    return {k: ("***REDACTED***" if str(k).lower() in _SENSITIVE else v)
            for k, v in (headers or {}).items()}


def http_evidence(tag: str, method: str, url: str, status: int | None,
                  req_headers: dict | None, resp_body: str | None,
                  meta: dict | None = None) -> EvidenceBlob:
    """Build a request/response evidence blob with secrets redacted."""
    body = (resp_body or "")[:4000]
    text = (f"[{tag}] {method} {url}\n"
            f"status: {status}\n"
            f"request_headers: {redact_headers(req_headers)}\n"
            f"response_body (truncated to 4000 chars):\n{body}\n")
    safe_tag = "".join(c if c.isalnum() or c in "-_" else "_" for c in tag)[:40]
    return EvidenceBlob(kind="request", filename=f"{safe_tag}.txt",
                        data=text, meta=meta or {})


def summarize_response(resp) -> str:
    """One-line, secret-free summary for validation detail strings."""
    return f"HTTP {resp.status_code} ({len(resp.content or b'')} bytes)"
