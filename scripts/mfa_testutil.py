"""Test helper: log in through the WS-2 two-step MFA flow.

The gate/regression scripts log in as owner/admin, for whom MFA is
mandatory: the first login returns ``mfa_setup_required`` (no session).
This helper completes TOTP enrollment on first use (start -> confirm,
computing codes with ``common.mfa.totp_at`` as the authenticator-app
stand-in) and verifies TOTP on later logins. Analyst/viewer users without
MFA log in directly, unchanged.

Secrets are kept per (process, email); each gate stage runs in its own
process, so every stage enrolls fresh against its own scratch API.
"""
from __future__ import annotations

import sys
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent.parent
if str(_PROJECT) not in sys.path:
    sys.path.insert(0, str(_PROJECT))

from common.mfa import totp_at  # noqa: E402

_SECRETS: dict[str, str] = {}


def login_with_mfa(c, email: str, password: str) -> dict:
    """POST /auth/login, completing MFA enrollment/verification as needed.

    Returns the final token dict (always contains access_token /
    refresh_token on success). Raises AssertionError on unexpected
    responses so gate scripts fail loudly.
    """
    r = c.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, f"login failed: {r.status_code} {r.text[:200]}"
    body = r.json()
    if body.get("mfa_setup_required"):
        # Mandatory MFA, first login: enroll now via the enroll-purpose
        # pending token (proves the fresh password step).
        pt = body["mfa_pending_token"]
        s = c.post("/auth/mfa/enroll/start", json={"mfa_pending_token": pt})
        assert s.status_code == 200, f"enroll/start failed: {s.text[:200]}"
        secret = s.json()["secret"]
        rc = c.post("/auth/mfa/enroll/confirm",
                    json={"mfa_pending_token": pt, "totp_code": totp_at(secret)})
        assert rc.status_code == 200, f"enroll/confirm failed: {rc.text[:200]}"
        _SECRETS[email] = secret
        r = c.post("/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, f"re-login failed: {r.text[:200]}"
        body = r.json()
    if body.get("mfa_required"):
        secret = _SECRETS.get(email)
        assert secret, f"no enrolled TOTP secret cached for {email}"
        v = c.post("/auth/mfa/verify",
                   json={"mfa_pending_token": body["mfa_pending_token"],
                         "totp_code": totp_at(secret)})
        assert v.status_code == 200, f"mfa verify failed: {v.text[:200]}"
        body = v.json()
    assert body.get("access_token") and body.get("refresh_token"), \
        f"no tokens after login: {str(body)[:200]}"
    return body
