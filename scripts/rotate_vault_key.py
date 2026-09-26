#!/usr/bin/env python3
"""Rotate the credential-vault key (Phase 4).

Re-encrypts every stored ``targets.auth_config_enc`` blob from the old key
to the new key. Usage:

    SENTINEL_VAULT_KEY_OLD=<old> SENTINEL_VAULT_KEY=<new> \\
        python scripts/rotate_vault_key.py

Steps for a production rotation:
1. Generate the new key: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
2. Run this script with OLD + NEW key env vars (DB must be reachable).
3. Update SENTINEL_VAULT_KEY everywhere (api + worker) and restart.
4. Destroy the old key material.

The script verifies the round-trip (decrypt new blob with the NEW key)
before committing each row.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common.vault import FernetVault  # noqa: E402


def _db_session():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from common.config import get_settings
    s = get_settings()
    connect_args = {"check_same_thread": False} if s.database_url.startswith("sqlite") else {}
    engine = create_engine(s.database_url, connect_args=connect_args)
    return sessionmaker(bind=engine)()


def main() -> int:
    old_key = os.environ.get("SENTINEL_VAULT_KEY_OLD", "")
    new_key = os.environ.get("SENTINEL_VAULT_KEY", "")
    if not old_key or not new_key:
        print("need SENTINEL_VAULT_KEY_OLD and SENTINEL_VAULT_KEY", file=sys.stderr)
        return 2
    if old_key == new_key:
        print("old and new keys are identical; nothing to do")
        return 0
    old_vault = FernetVault(old_key)
    new_vault = FernetVault(new_key)

    from common.models import Target
    db = _db_session()
    try:
        rows = db.query(Target).filter(Target.auth_config_enc.is_not(None)).all()
        rotated = 0
        for t in rows:
            plain = old_vault.decrypt_json(t.auth_config_enc)  # raises on wrong old key
            new_blob = new_vault.encrypt_json(plain)
            assert new_vault.decrypt_json(new_blob) == plain  # round-trip check
            t.auth_config_enc = new_blob
            rotated += 1
        db.commit()
        print(f"rotated {rotated} credential blob(s)")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
