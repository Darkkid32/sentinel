"""Render deploy/redis-worker.acl with generated API + worker passwords (WS-3).

Usage:
    .venv/bin/python scripts/setup_worker_redis.py [--out PATH]

Generates two strong random passwords, substitutes them for
API_REDIS_PASSWORD_PLACEHOLDER / WORKER_REDIS_PASSWORD_PLACEHOLDER in
deploy/redis-worker.acl, writes the rendered file (default:
deploy/redis-worker.acl.rendered — never commit this), and prints both
the privileged SENTINEL_REDIS_URL (api user) and the restricted
SENTINEL_WORKER_REDIS_URL (worker user) for the operator to store.

Security model: the ``default`` Redis user is DISABLED (``user default
off``). The ``api`` user (API + scheduler/beat tier) is unrestricted and
authenticates with its own password; the ``worker`` user is restricted to
celery/kombu keys, scan-envelope keys and worker namespaced keys (see the
ACL file). Start Redis with e.g.:
    redis-server --port 6379 --aclfile deploy/redis-worker.acl.rendered
"""
from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "deploy" / "redis-worker.acl"
WORKER_PLACEHOLDER = "WORKER_REDIS_PASSWORD_PLACEHOLDER"
API_PLACEHOLDER = "API_REDIS_PASSWORD_PLACEHOLDER"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "deploy" / "redis-worker.acl.rendered"),
                    help="where to write the rendered ACL file")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", default="6379")
    ap.add_argument("--db", default="0")
    args = ap.parse_args()

    template = TEMPLATE.read_text()
    for ph in (WORKER_PLACEHOLDER, API_PLACEHOLDER):
        if ph not in template:
            sys.exit(f"placeholder {ph} not found in {TEMPLATE}")
    worker_password = secrets.token_urlsafe(32)
    api_password = secrets.token_urlsafe(32)
    rendered = template.replace(WORKER_PLACEHOLDER, worker_password)
    rendered = rendered.replace(API_PLACEHOLDER, api_password)
    # Redis ACL files accept ONLY `user ...` lines — no comments or blanks.
    # Join backslash-continued lines first, then drop non-user lines.
    import re
    joined = re.sub(r"\\\n\s*", " ", rendered)
    lines = [ln.strip() for ln in joined.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    rendered = "\n".join(lines) + "\n"
    out = Path(args.out)
    out.write_text(rendered)
    out.chmod(0o600)
    print(f"rendered ACL -> {out} (mode 0600; do not commit)")
    print()
    print("Privileged tier Redis URL (API/beat secret manager):")
    print(f"  SENTINEL_REDIS_URL=redis://api:{api_password}"
          f"@{args.host}:{args.port}/{args.db}")
    print()
    print("Worker tier Redis URL (store in the worker's secret manager):")
    print(f"  SENTINEL_WORKER_REDIS_URL=redis://worker:{worker_password}"
          f"@{args.host}:{args.port}/{args.db}")


if __name__ == "__main__":
    main()
