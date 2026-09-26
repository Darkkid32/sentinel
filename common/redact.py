"""Recursive secret redaction for API reads.

Secret-*looking* values (password/token/secret/api_key/...) are replaced with
``***REDACTED***`` at any nesting depth. Used for target auth_config,
credential metadata, and integration config reads. Raw secrets are never
returned by the API, never logged, never written to the audit log.

Redaction works two ways (both applied by :func:`redact`):
1. key-name hints (``password=``, ``api_key=``, ...), and
2. value-shape scrubbing (:func:`scrub_value`) for secret material that lands
   under an innocent key — e.g. a webhook URL embedded in an exception string,
   or a JWT pasted into a free-text field.
"""
from __future__ import annotations

import re

_SECRET_HINTS = ("password", "passwd", "secret", "token", "api_key", "apikey",
                 "private", "client_secret", "webhook")


def is_secret_key(key: str) -> bool:
    kl = key.lower().replace("-", "_").replace(" ", "_")
    return any(h in kl for h in _SECRET_HINTS)


# --- value-shape patterns (additive to key-hint redaction) ---
# A real JWT: header.payload.signature, each a base64url segment.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
# Fernet tokens always start with gAAAAA (version byte 0x80) and are long.
_FERNET_RE = re.compile(r"\bgAAAAA[A-Za-z0-9_-]{70,}\b")
# Credential schemes in raw header-ish strings: "Bearer abc123", "token xyz".
_CRED_SCHEME_RE = re.compile(
    r"(?i)\b(bearer|basic|token|api-key|apikey)\s+([A-Za-z0-9\-._~+/=]{8,})")
# Webhook URLs whose path IS the secret (Slack/Teams/Discord style).
_WEBHOOK_URL_RE = re.compile(
    r"https?://(?:hooks\.slack\.com/services|outlook\.office\.com/webhook|"
    r"discord(?:app)?\.com/api/webhooks)[A-Za-z0-9/_\-.?=&%]*")
# Secret-ish query parameters in any URL: ?token=abc&x=1
_SECRET_PARAM_RE = re.compile(
    r"([?&](?:token|key|secret|signature|auth|password|passwd|api_key|apikey|"
    r"access_token|client_secret)=)([^&#\s]*)", re.IGNORECASE)


def scrub_value(text: str) -> str:
    """Replace secret-*shaped* substrings inside a free-text string."""
    s = _JWT_RE.sub("***REDACTED***", text)
    s = _FERNET_RE.sub("***REDACTED***", s)
    s = _CRED_SCHEME_RE.sub(lambda m: f"{m.group(1)} ***REDACTED***", s)
    s = _WEBHOOK_URL_RE.sub("***REDACTED***", s)
    s = _SECRET_PARAM_RE.sub(lambda m: f"{m.group(1)}***REDACTED***", s)
    return s


def redact(obj):
    """Recursively redact secret values in dicts/lists.

    Key-hint redaction as before; additionally, any remaining string value
    is passed through :func:`scrub_value` so secret-shaped material cannot
    leak under an innocent key.
    """
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if is_secret_key(str(k)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return scrub_value(obj)
    return obj


def redacted_label(value: str | None, *, keep: int = 4) -> str:
    """A safe destination label for logs/outbox (e.g. last chars of a URL)."""
    if not value:
        return ""
    tail = str(value)[-keep:]
    return f"…{tail}" if len(str(value)) > keep else tail
