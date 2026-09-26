"""TOTP-based MFA for Sentinel (Phase 8, WS-2; closes ASVS 4.3.1 gap).

Scope is deliberately TOTP-only (RFC 6238 / RFC 4226). WebAuthn/passkeys
are explicitly out of scope. Implemented with the Python standard library
only (hmac/hashlib/base64/secrets) — no new third-party dependency, so the
supply-chain surface does not grow for the auth path. Correctness is proven
against the RFC 6238 Appendix B test vectors (see scripts/test_mfa.py).

Design:
- Per-user TOTP secret: 20 random bytes (160 bits, RFC 4226 minimum),
  base32-encoded for authenticator-app import. Stored ENCRYPTED at rest
  via the Fernet vault (common/vault.py) in users.totp_secret_enc —
  the same mechanism that protects target credentials.
- Verification window: +/-1 step (30s steps) to tolerate clock skew.
  Comparison is constant-time (hmac.compare_digest).
- Login is two-step for MFA-enrolled users: password verification issues a
  short-lived MFA-pending JWT (type "mfa_pending", purpose "verify" or
  "enroll", default 5 min) — NEVER a full session. The pending token only
  authorizes the MFA step (verify TOTP / enroll TOTP); it cannot mint
  access/refresh tokens and is rejected by every other endpoint.
- Recovery codes: N random codes (default 10); only SHA-256 hashes are
  stored (mfa_recovery_codes), each single-use via used_at. Exhaustion is
  defined: when zero unused codes remain, TOTP login still works; new codes
  must be generated from an authenticated session.
- Brute-force protection reuses the distributed login limiter
  (common/rate_limit.py) with mfa:-prefixed keys and the same fail-closed
  semantics (Redis down => 503, attempt refused).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
import uuid

import jwt

from .config import get_settings

# ---------------------------------------------------------------------------
# TOTP (RFC 6238: TOTP = HOTP(K, T) with T = floor((time - T0) / X)).
# ---------------------------------------------------------------------------

TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_WINDOW_STEPS = 1  # accept +/-1 step for clock skew


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Return a fresh random TOTP secret, base32-encoded (no padding)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _hotp(secret: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    """HOTP per RFC 4226 §5.3 (dynamic truncation), zero-padded to `digits`."""
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp_at(secret_b32: str, for_time: float | None = None,
            step: int = TOTP_STEP_SECONDS, digits: int = TOTP_DIGITS) -> str:
    """The TOTP code valid at `for_time` (now by default)."""
    if for_time is None:
        for_time = time.time()
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    secret = base64.b32decode(padded)
    counter = int(for_time // step)
    return _hotp(secret, counter, digits)


def verify_totp(secret_b32: str, code: str,
                for_time: float | None = None,
                window: int = TOTP_WINDOW_STEPS) -> bool:
    """Verify `code` against the current step plus/minus `window` steps.

    Constant-time comparison per candidate. Non-digit input is rejected
    without touching the secret.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return False
    if for_time is None:
        for_time = time.time()
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    try:
        secret = base64.b32decode(padded)
    except Exception:
        return False
    step = TOTP_STEP_SECONDS
    base_counter = int(for_time // step)
    for delta in range(-window, window + 1):
        candidate = _hotp(secret, base_counter + delta)
        if hmac.compare_digest(candidate, code):
            return True
    return False


def provisioning_uri(secret_b32: str, account: str,
                     issuer: str = "Sentinel") -> str:
    """otpauth:// URI for authenticator-app enrollment (QR source)."""
    label = f"{issuer}:{account}"
    params = {"secret": secret_b32, "issuer": issuer,
              "digits": str(TOTP_DIGITS), "period": str(TOTP_STEP_SECONDS)}
    return ("otpauth://totp/" + urllib.parse.quote(label, safe="") + "?"
            + urllib.parse.urlencode(params))


# ---------------------------------------------------------------------------
# Recovery codes.
# ---------------------------------------------------------------------------

_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I


def generate_recovery_codes(count: int = 10) -> list[str]:
    """Return `count` human-typable recovery codes, e.g. 'K7Q2-9XMD-4PLZ'.

    The plaintext is returned ONLY here — callers must show it once and
    store only hashes (see hash_recovery_code).
    """
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(12))
        codes.append(f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}")
    return codes


def normalize_recovery_code(code: str) -> str:
    """Canonical form for hashing/comparison: uppercase, no separators."""
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def hash_recovery_code(code: str) -> str:
    """SHA-256 of the normalized code. Only hashes are persisted."""
    return hashlib.sha256(normalize_recovery_code(code).encode("ascii")).hexdigest()


# ---------------------------------------------------------------------------
# MFA-pending tokens: the "second step" carrier after password verification.
#
# A pending token is a short-lived JWT (default 5 min) that authorizes ONLY
# the MFA step. It never becomes a session: no AuthSession row is created,
# and endpoints that mint/refresh tokens reject it (wrong token type).
# purpose="verify": authorize POST /auth/mfa/verify (TOTP or recovery code).
# purpose="enroll": authorize POST /auth/mfa/enroll/start|confirm (used when
#   an admin/owner without MFA must enroll at first login).
# ---------------------------------------------------------------------------

_PENDING_TYPE = "mfa_pending"
PURPOSE_VERIFY = "verify"
PURPOSE_ENROLL = "enroll"


def create_mfa_pending_token(*, user_id: str, purpose: str) -> tuple[str, str]:
    """Return (token, jti). TTL = SENTINEL_MFA_PENDING_MINUTES (default 5)."""
    if purpose not in (PURPOSE_VERIFY, PURPOSE_ENROLL):
        raise ValueError(f"unknown mfa pending purpose: {purpose!r}")
    s = get_settings()
    jti = uuid.uuid4().hex
    now = datetime.datetime.now(datetime.timezone.utc)
    exp = now + datetime.timedelta(minutes=s.mfa_pending_minutes)
    payload = {"type": _PENDING_TYPE, "sub": user_id, "purpose": purpose,
               "jti": jti, "iat": now, "exp": exp}
    return jwt.encode(payload, s.jwt_secret, algorithm=s.jwt_algorithm), jti


def decode_mfa_pending_token(token: str, *, expected_purpose: str) -> dict:
    """Decode + verify; raises jwt.PyJWTError on bad signature/expiry/type,
    ValueError on purpose mismatch."""
    s = get_settings()
    payload = jwt.decode(token, s.jwt_secret, algorithms=[s.jwt_algorithm])
    if payload.get("type") != _PENDING_TYPE:
        raise jwt.InvalidTokenError(
            f"wrong token type: {payload.get('type')!r} (not an MFA-pending token)")
    if payload.get("purpose") != expected_purpose:
        raise ValueError(
            f"wrong MFA purpose: {payload.get('purpose')!r} "
            f"(expected {expected_purpose!r})")
    return payload


# ---------------------------------------------------------------------------
# Encrypted secret storage (via the Fernet vault, same as target creds).
# ---------------------------------------------------------------------------

def encrypt_totp_secret(secret_b32: str) -> str:
    """Encrypt a TOTP secret for at-rest storage. Raises VaultNotConfigured
    when SENTINEL_VAULT_KEY is unset (fail closed — enrollment refuses)."""
    from . import vault as vault_mod
    return vault_mod.get_vault().encrypt_json({"totp_secret": secret_b32})


def decrypt_totp_secret(blob: str) -> str:
    from . import vault as vault_mod
    return vault_mod.get_vault().decrypt_json(blob)["totp_secret"]
