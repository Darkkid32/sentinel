"""Credential vault (Phase 4).

Replaces the Phase 2 JSON ``auth_config`` / ``{"env": ...}`` seam with real
encrypted-at-rest storage. Design:

- ``VaultProvider`` is the seam: ``encrypt_json`` / ``decrypt_json``.
- ``FernetVault`` is the built-in implementation, keyed by
  ``SENTINEL_VAULT_KEY`` (a Fernet key: base64 urlsafe 32 bytes).
- ``get_vault()`` returns the configured provider, raising
  ``VaultNotConfigured`` when no key is set (fail closed on write paths).

Safety rules:
- Ciphertext is what's stored (``Target.auth_config_enc``); plaintext exists
  only in memory at scan time and is never logged, never persisted, never
  returned by the API (reads are redacted).
- To swap in HashiCorp Vault / a cloud KMS, implement ``VaultProvider``
  against that backend and change ``get_vault()`` — see docs/DEPLOYMENT.md.
  The rest of the codebase only touches the provider interface.

Key rotation: generate a new key, then run ``scripts/rotate_vault_key.py``
with ``SENTINEL_VAULT_KEY_OLD`` / ``SENTINEL_VAULT_KEY`` set; it re-encrypts
every stored blob.
"""
from __future__ import annotations

import json
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings


class VaultNotConfigured(Exception):
    pass


class VaultProvider(Protocol):
    """Seam for the encrypted credential store."""

    def encrypt_json(self, obj: dict) -> str:
        """Encrypt a JSON-serializable dict; return the opaque token string."""
        ...

    def decrypt_json(self, token: str) -> dict:
        """Decrypt a token produced by ``encrypt_json``. Raises on tampering."""
        ...


class FernetVault:
    """AES-128-CBC + HMAC authenticated encryption via Fernet."""

    def __init__(self, key: str):
        try:
            self._fernet = Fernet(key.encode("ascii"))
        except Exception as exc:
            raise VaultNotConfigured(f"invalid SENTINEL_VAULT_KEY: {exc}") from exc

    def encrypt_json(self, obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return self._fernet.encrypt(raw).decode("ascii")

    def decrypt_json(self, token: str) -> dict:
        try:
            raw = self._fernet.decrypt(token.encode("ascii"))
        except InvalidToken as exc:
            raise ValueError("vault blob failed authentication (wrong key or tampered)") from exc
        return json.loads(raw.decode("utf-8"))


def vault_configured() -> bool:
    return bool(get_settings().vault_key)


_vault: FernetVault | None = None


def get_vault() -> VaultProvider:
    """Return the configured vault provider (fail closed when unconfigured)."""
    global _vault
    key = get_settings().vault_key
    if not key:
        raise VaultNotConfigured(
            "SENTINEL_VAULT_KEY is not set; credential storage is unavailable")
    if _vault is None:
        _vault = FernetVault(key)
    return _vault


def reset_vault_cache() -> None:
    """Test/rotation helper: drop the cached provider so a new key takes effect."""
    global _vault
    _vault = None
