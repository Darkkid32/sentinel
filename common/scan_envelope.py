"""Per-scan credential envelopes (WS-3: worker least-privilege).

Blast-radius problem: the scan worker historically held ``SENTINEL_VAULT_KEY``
(the master key for every target's encrypted credentials) plus god-mode DB
credentials. A compromised worker could decrypt *every* tenant's stored
credentials.

This module replaces that with a capability model:

- The API (which legitimately holds ``SENTINEL_VAULT_KEY``) decrypts the
  target's credential material at dispatch time and re-encrypts it under a
  fresh, random **per-scan data key**. The resulting *envelope* is a bearer
  capability: whoever holds it can recover *that scan's* credentials, and
  nothing else. The master vault key is never in the envelope and never
  leaves the API tier.
- Delivery is via a short-TTL Redis key ``sentinel:scanenv:<scan_id>`` with
  GETDEL semantics (fetch-and-delete at task start). Credential material
  therefore never sits in the Celery broker payload, in result-backend rows,
  or in task-failure logs.
- The worker side (``open_scan_envelope``) needs no vault key, no settings,
  and no DB access — it is pure cryptography.

What this does NOT cover (see docs/WORKER_CAPABILITY_MODEL.md):
- Anyone who can read the worker's Redis queue/keys (or the API's Redis)
  during the TTL window can grab the envelope. The Redis ACL
  (deploy/redis-worker.acl) narrows who that is, but the broker is still a
  trust boundary — encrypt the broker volume / use a private network.
- The envelope is bearer: a compromised worker *for that scan* gets that
  scan's target credentials. That is inherent — the worker must log in to
  the target to do its job. What it can no longer do is pivot to any other
  target's credentials or decrypt the at-rest vault blobs.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

log = logging.getLogger("sentinel.envelope")

ENVELOPE_VERSION = 1
ENVELOPE_REDIS_PREFIX = "sentinel:scanenv:"
ENVELOPE_TTL_SECONDS = 3600  # 1h: dispatch -> worker pickup window


class EnvelopeError(Exception):
    """The envelope is missing, malformed, or fails authentication."""


def envelope_redis_key(scan_id: str) -> str:
    return f"{ENVELOPE_REDIS_PREFIX}{scan_id}"


def resolve_env_refs(obj: Any) -> Any:
    """Resolve legacy ``{"env": "VAR"}`` indirections against the *API* env.

    Historically the worker resolved these against its own environment at
    login time (worker/auth_engine._resolve_secret). In the envelope model
    the API resolves them at dispatch, so the worker never needs the
    referenced variables either.
    """
    if isinstance(obj, dict):
        if set(obj.keys()) == {"env"}:
            return os.environ.get(str(obj["env"]))
        return {k: resolve_env_refs(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [resolve_env_refs(v) for v in obj]
    return obj


def build_scan_envelope(auth_config: dict) -> dict:
    """Seal ``auth_config`` under a fresh per-scan data key (API side).

    Returns a JSON-serializable dict. The data key is embedded in the
    envelope itself — the envelope is a bearer capability, not a wrapping
    scheme. Its security property is *scope*, not *secrecy from the holder*:
    it decrypts exactly one scan's credentials, and knowledge of it reveals
    nothing about the master vault key or any other scan's credentials.
    """
    if not isinstance(auth_config, dict) or not auth_config:
        raise EnvelopeError("cannot build an envelope for empty auth_config")
    data_key = Fernet.generate_key()  # 32 random bytes, single use
    blob = Fernet(data_key).encrypt(
        json.dumps(auth_config, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return {
        "v": ENVELOPE_VERSION,
        "alg": "fernet",
        "key": data_key.decode("ascii"),
        "blob": blob,
    }


def open_scan_envelope(envelope: dict) -> dict:
    """Recover the scan's auth_config from an envelope (worker side).

    Pure cryptography: needs no vault key, no settings, no DB. Raises
    EnvelopeError on tampering or version mismatch.
    """
    if not isinstance(envelope, dict) or envelope.get("v") != ENVELOPE_VERSION:
        raise EnvelopeError("unsupported or missing envelope version")
    if envelope.get("alg") != "fernet":
        raise EnvelopeError(f"unsupported envelope alg {envelope.get('alg')!r}")
    try:
        raw = Fernet(envelope["key"].encode("ascii")).decrypt(
            envelope["blob"].encode("ascii"))
    except (InvalidToken, KeyError, ValueError, TypeError) as exc:
        raise EnvelopeError(f"envelope failed authentication: {exc}") from exc
    try:
        cfg = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise EnvelopeError(f"envelope payload is not JSON: {exc}") from exc
    if not isinstance(cfg, dict):
        raise EnvelopeError("envelope payload is not an object")
    return cfg


def build_envelope_for_target(target) -> dict | None:
    """API-side: resolve a target's full credential material into an envelope.

    Merges the legacy plaintext ``auth_config`` (with ``{"env"}`` refs
    resolved against the API environment) and the Fernet-encrypted
    ``auth_config_enc`` blob (decrypted with ``SENTINEL_VAULT_KEY``), exactly
    like the worker's legacy ``resolve_target_auth_config`` did — then seals
    the merged result under a per-scan data key.

    Returns None when the target carries no credential material (no envelope
    needed). Fail-closed: raises when an encrypted blob exists but the vault
    key is unavailable.
    """
    from . import vault as vault_mod  # local import: worker never imports this path

    merged: dict = dict(resolve_env_refs(target.auth_config or {}) or {})
    if getattr(target, "auth_config_enc", None):
        merged.update(vault_mod.get_vault().decrypt_json(target.auth_config_enc))
    if not merged:
        return None
    return build_scan_envelope(merged)


def store_scan_envelope(redis_client, scan_id: str, envelope: dict,
                        ttl_seconds: int = ENVELOPE_TTL_SECONDS) -> None:
    """Write the envelope JSON to Redis with a short TTL (API side)."""
    redis_client.set(envelope_redis_key(scan_id),
                     json.dumps(envelope, separators=(",", ":")),
                     ex=ttl_seconds)


def fetch_scan_envelope(redis_client, scan_id: str) -> dict | None:
    """GETDEL the envelope (worker side). Returns None when absent/expired.

    Deletion on read means a redelivered task cannot replay the credential
    capability, and the TTL bounds the at-rest exposure window.
    """
    raw = redis_client.getdel(envelope_redis_key(scan_id))
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        envelope = json.loads(raw)
    except ValueError as exc:
        raise EnvelopeError(f"stored envelope is not JSON: {exc}") from exc
    return envelope


def mint_envelope_id() -> str:
    """Correlation id for envelope store/fetch logging (not a secret)."""
    return secrets.token_hex(8)


def b64_data_key_hint(envelope: dict) -> str:
    """First 8 chars of the envelope's data key — for logs, never the key."""
    key = str(envelope.get("key", ""))
    return key[:8] if len(key) >= 8 else "<invalid>"
