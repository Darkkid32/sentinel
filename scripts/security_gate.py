#!/usr/bin/env python3
"""Sentinel security regression gate (Phase 5).

Runs the full pre-deployment gate in sequence:

    unit/auth tests
      + secret-default tests (production boot refuses)
      + rate-limit tests
      + token-rotation / reuse-detection tests
      + session + password-reset tests
      + OAST persistence tests
      + audit-integrity (hash chain) tests
      + secret-redaction tests
      + tenant-isolation attack matrix
      + quota enforcement tests
      + Phase 4 product smoke test
      v
    production deploy allowed

Every sub-script is self-contained (own ports, own temp DBs) and exits
non-zero on failure. This gate exits non-zero if any stage fails.
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable  # caller should be the project .venv python

STAGES = [
    ("auth: secrets fail-closed, rate limits, rotation, sessions, reset",
     "scripts/test_phase5_auth.py"),
    ("auth: TOTP MFA enrollment, two-step login, recovery, admin reset, throttle",
     "scripts/test_mfa.py"),
    ("oast: restart-safe evidence persistence",
     "scripts/test_oast_persistence.py"),
    ("audit: hash-chain integrity + tamper detection",
     "scripts/test_audit_integrity.py"),
    ("hygiene: secret redaction",
     "scripts/test_redaction.py"),
    ("isolation: cross-tenant attack matrix + quotas",
     "scripts/security_regression.py"),
    ("product: Phase 4 end-to-end smoke",
     "scripts/smoke_test_phase4.py"),
]


def run_stage(name: str, script: str) -> bool:
    print(f"\n{'=' * 70}\nGATE STAGE: {name}\n  {script}\n{'=' * 70}")
    t0 = time.time()
    r = subprocess.run([PY, script], cwd=ROOT)
    dt = time.time() - t0
    print(f"--- {'PASS' if r.returncode == 0 else 'FAIL'} ({dt:.1f}s): {name}")
    return r.returncode == 0


def main() -> int:
    print("Sentinel security regression gate — starting")
    results = [(name, run_stage(name, script)) for name, script in STAGES]
    print(f"\n{'=' * 70}\nGATE SUMMARY")
    failed = [name for name, ok in results if not ok]
    for name, ok in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if failed:
        print(f"\nGATE FAILED: {len(failed)} stage(s) failed — deploy NOT allowed")
        return 1
    print("\nGATE GREEN: all stages passed — production deploy allowed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
