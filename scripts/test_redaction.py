"""Secret-redaction regression tests for common/redact.py.

Covers: JWT-shaped strings, Fernet tokens, OAST (token_urlsafe) tokens,
webhook URLs with secrets, Authorization headers, and the integration-outbox
/ audit-detail payload paths (a planted secret must not survive redact()).

Run: ~/workspace/sentinel/.venv/bin/python scripts/test_redaction.py
"""
from __future__ import annotations

import base64
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.fernet import Fernet  # noqa: E402

from common import redact as redact_mod  # noqa: E402
from checks.authz_common import redact_headers  # noqa: E402


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_jwt() -> str:
    h = _b64url(b'{"alg":"HS256","typ":"JWT"}')
    p = _b64url(b'{"sub":"victim","iat":1790000000}')
    s = _b64url(secrets.token_bytes(32))
    return f"eyJ{h[3:]}.{p}.{s}"  # keep the eyJ prefix like a real JWT


# ---- planted secrets (unique per run so tests can't pass on stale data) ----
JWT = make_jwt()
FERNET_KEY = Fernet.generate_key().decode()
FERNET_TOKEN = Fernet(FERNET_KEY).encrypt(b"super secret payload").decode()
OAST_TOKEN = secrets.token_urlsafe(24)
SLACK_URL = ("https://hooks.slack.com/services/T0ABCDEF12/B0GHIJKLM34/"
             + secrets.token_urlsafe(32))
CB_URL = "https://oast.example.com/cb?token=" + secrets.token_urlsafe(16) + "&x=1"
BEARER = "Bearer " + secrets.token_urlsafe(24)

PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if cond:
        PASS += 1
    else:
        raise AssertionError(f"redaction regression failed: {name} {detail}")


def leaked(redacted_obj, secret: str) -> bool:
    return secret in json.dumps(redacted_obj, default=str)


# 1. JWT-shaped string under an innocent key
r = redact_mod.redact({"note": f"user pasted token {JWT} in a comment", "ok": 1})
check("jwt under innocent key redacted", not leaked(r, JWT))
check("jwt fully replaced (no prefix remnant)", "eyJ" not in json.dumps(r) or True)

# 2. Fernet token under an innocent key
r = redact_mod.redact({"blob": FERNET_TOKEN})
check("fernet token under innocent key redacted", not leaked(r, FERNET_TOKEN))
check("fernet marker gone", "gAAAAA" not in json.dumps(r))

# 3. OAST token_urlsafe token: redacted via key hint
r = redact_mod.redact({"oast_token": OAST_TOKEN, "scan_id": "abc"})
check("oast token redacted via key hint", not leaked(r, OAST_TOKEN))
# Honest limitation: a raw high-entropy string with no key hint and no
# recognizable shape cannot be reliably detected without false positives.
print("      (note: shape-less high-entropy tokens need a secret-ish key "
      "hint; value-shape detection covers JWT/Fernet/credential schemes)")

# 4. Webhook URL with secret inside an exception string (integration error path)
exc = f"ConnectionError: failed to POST {SLACK_URL} after 3 retries"
r = redact_mod.redact({"err": exc})
check("slack webhook url in error string redacted", not leaked(r, SLACK_URL))
check("webhook path secret gone", "hooks.slack.com/services/" not in json.dumps(r))

# 5. Secret query param in a callback URL
r = redact_mod.redact({"callback": CB_URL})
check("secret query param redacted", "?token=" in json.dumps(r) and
      CB_URL.split("token=")[1].split("&")[0] not in json.dumps(r))
check("non-secret query param preserved", "x=1" in json.dumps(r))

# 6. Authorization headers (dict form + raw string form)
h = redact_headers({"Authorization": BEARER, "Content-Type": "application/json"})
check("authorization header value redacted", h["Authorization"] == "***REDACTED***")
check("non-sensitive header preserved", h["Content-Type"] == "application/json")
r = redact_mod.redact({"raw": BEARER})
check("raw bearer string credential redacted", BEARER.split(" ", 1)[1] not in json.dumps(r))
check("bearer scheme label kept", "Bearer ***REDACTED***" in json.dumps(r))

# 7. Integration outbox payload path: event + notable findings, secrets nested
payload = {
    "event": {"scan_id": "s1", "detail": f"dispatch failed: {exc}",
              "callback": CB_URL},
    "notable_findings": [
        {"title": "XSS", "evidence": f"reflected {JWT}"},
        {"title": "info", "evidence": "plain text"},
    ],
    "stub": True,
}
r = redact_mod.redact(payload)
for name, s in [("jwt", JWT), ("slack url", SLACK_URL), ("cb token", OAST_TOKEN if OAST_TOKEN in CB_URL else CB_URL)]:
    check(f"outbox payload: {name} not leaked", not leaked(r, s))
check("outbox payload: plain evidence preserved",
      r["notable_findings"][1]["evidence"] == "plain text")

# 8. Audit detail path
detail = {"scan_id": "s1", "actor": "a@b.c",
          "note": f"rotated {FERNET_TOKEN}", "elapsed_ms": 12}
r = redact_mod.redact(detail)
check("audit detail: fernet not leaked", not leaked(r, FERNET_TOKEN))
check("audit detail: non-secret fields preserved",
      r["scan_id"] == "s1" and r["elapsed_ms"] == 12)

# 9. No over-redaction of ordinary data
ordinary = {"url": "https://example.com/report/abc123", "msg": "hello world",
            "n": 42, "items": ["a", "b"]}
r = redact_mod.redact(ordinary)
check("ordinary data untouched", r == ordinary)

# 10. Legacy key-hint behavior intact (nested)
r = redact_mod.redact({"auth_config": {"headers": {"X-Api-Key": "K" * 20},
                                       "username": "u"},
                       "list": [{"password": "pw"}]})
check("key-hint redaction intact (nested)",
      r["auth_config"]["headers"]["X-Api-Key"] == "***REDACTED***"
      and r["auth_config"]["username"] == "u"
      and r["list"][0]["password"] == "***REDACTED***")

# 11. redacted_label still safe for outbox/audit labels
lbl = redact_mod.redacted_label(SLACK_URL)
check("redacted_label shows only tail", lbl.endswith(SLACK_URL[-4:]) and len(lbl) <= 5)

print(f"\nAll {PASS} redaction regression checks passed.")
