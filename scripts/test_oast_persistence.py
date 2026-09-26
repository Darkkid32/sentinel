"""OAST persistence regression test (Phase 5).

Starts the OAST callback service, registers a token, ingests callbacks,
KILLS and RESTARTS the service process, then verifies the evidence survived
and is still attributable to the right scan/token.

Also asserts:
- raw tokens are never stored at rest (only sha256 digests in the DB file),
- unknown tokens still 404 on ingest and on the query API,
- token<->scan_id binding is enforced (callback under a different scan_id 404s),
- /api/debug/state reports the durable store,
- finding correlation survives the restart.

Uses port 8210 to avoid the demo services (8000/8099/8200).

Phase 6: if SENTINEL_OAST_DATABASE_URL is set (e.g. real PostgreSQL), the
OAST service stores there instead of the scratch sqlite file; the raw-token
at-rest checks then query the database instead of grepping files.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV_PY = os.path.join(ROOT, ".venv", "bin", "python")
PORT = 8210
BASE = f"http://127.0.0.1:{PORT}"
API_KEY = "test-oast-key-" + secrets.token_hex(8)

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def http(method: str, path: str, body=None, headers=None, key: bool = True):
    req_headers = dict(headers or {})
    if key:
        req_headers["X-OAST-Key"] = API_KEY
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read().decode() or "{}")
        except Exception:
            payload = {}
        return e.code, payload


def start_service(env: dict) -> subprocess.Popen:
    p = subprocess.Popen(
        [VENV_PY, "-m", "uvicorn", "oast.service:app",
         "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=ROOT, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            st, _ = http("GET", "/health", key=False)
            if st == 200:
                return p
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("service never came up")


def stop_service(p: subprocess.Popen) -> None:
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=10)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="oast_persist_")
    db_path = os.path.join(tmp, "oast.db")
    # Phase 6: an explicit SENTINEL_OAST_DATABASE_URL (real Postgres) takes
    # precedence over the scratch sqlite file.
    oast_pg_url = os.environ.get("SENTINEL_OAST_DATABASE_URL")
    env = dict(os.environ,
               SENTINEL_OAST_API_KEY=API_KEY)
    if not oast_pg_url:
        env["SENTINEL_OAST_DB_PATH"] = db_path

    scan_id = "scan-persist-001"
    token = secrets.token_urlsafe(32)

    # ---- boot #1 ---------------------------------------------------------
    svc = start_service(env)
    try:
        st, body = http("GET", "/health")
        check("health ok", st == 200)

        st, reg = http("POST", "/api/tokens",
                       {"scan_id": scan_id, "token": token})
        check("register token 201", st == 201, f"got {st}: {reg}")
        check("register echoes scan", reg.get("scan_id") == scan_id)

        # ingest two callbacks before restart
        st, h1 = http("GET", f"/{scan_id}/{token}/ping", key=False)
        check("callback GET accepted", st == 200 and h1.get("ok") is True, f"{st} {h1}")
        st, h2 = http("POST", f"/{scan_id}/{token}/submit?x=1",
                      body={"probe": "data"}, headers={"X-Custom": "yes"},
                      key=False)
        check("callback POST accepted", st == 200 and h2.get("ok") is True, f"{st} {h2}")
        id1, id2 = h1["interaction_id"], h2["interaction_id"]

        # unknown token: 404 on ingest and on query
        st, _ = http("GET", f"/{scan_id}/{'A'*32}/noise", key=False)
        check("unknown token ingest 404", st == 404, f"got {st}")
        st, _ = http("GET", f"/api/interactions?token={'B'*32}")
        check("unknown token query 404", st == 404, f"got {st}")

        # wrong scan binding: 404
        st, _ = http("GET", f"/other-scan/{token}/noise", key=False)
        check("mismatched scan_id ingest 404", st == 404, f"got {st}")

        # correlate a finding to hit #1
        st, corr = http("POST", f"/api/interactions/{id1}/correlate", "finding-xyz")
        check("correlate finding", st == 200, f"{st} {corr}")

        st, payload = http("GET", f"/api/interactions?token={token}&since_id=0")
        check("query before restart", st == 200 and len(payload["interactions"]) == 2,
              f"{st} {len(payload.get('interactions', [])) if isinstance(payload, dict) else payload}")
        check("scan attribution", payload.get("scan_id") == scan_id)
        check("raw token redacted from stored paths",
              all(token not in h["path"] and token not in h["query"]
                  for h in payload["interactions"]))
    finally:
        stop_service(svc)

    # raw token must not be at rest in the DB (check db + wal files, or
    # query the database when the store is Postgres)
    raw = token.encode()
    digest = hashlib.sha256(raw).hexdigest().encode()
    if oast_pg_url:
        from sqlalchemy import create_engine, text as sa_text
        eng = create_engine(oast_pg_url)
        with eng.connect() as c:
            stored = b" ".join(
                r[0].encode() for r in
                c.execute(sa_text("SELECT token_sha256 FROM oast_tokens")))
            stored += b" ".join(
                (r[0] or "").encode() + b" " + (r[1] or "").encode()
                for r in c.execute(
                    sa_text("SELECT path, \"query\" FROM oast_interactions")))
        check("raw token absent from DB", raw not in stored)
        check("sha256 digest present in DB", digest in stored)
    else:
        blob = b""
        for f in (db_path, db_path + "-wal"):
            if os.path.exists(f):
                with open(f, "rb") as fh:
                    blob += fh.read()
        check("raw token absent from DB files", raw not in blob)
        check("sha256 digest present in DB files", digest in blob)

    # ---- boot #2 (restart) -----------------------------------------------
    svc = start_service(env)
    try:
        st, state = http("GET", "/api/debug/state")
        check("debug state after restart", st == 200, f"{st}")
        check("store is sqlalchemy", state.get("store") == "sqlalchemy", str(state))
        check("counts survived restart",
              state.get("tokens") == 1 and state.get("interactions") == 2,
              str(state))

        st, payload = http("GET", f"/api/interactions?token={token}&since_id=0")
        hits = payload.get("interactions", []) if st == 200 else []
        check("interactions queryable after restart", st == 200 and len(hits) == 2,
              f"{st} {len(hits)}")
        ids = [h["id"] for h in hits]
        check("interaction ids stable across restart", ids == [id1, id2], str(ids))
        check("attribution after restart",
              all(h["scan_id"] == scan_id for h in hits))
        check("finding correlation survived",
              hits[0].get("finding_id") == "finding-xyz",
              str([h.get("finding_id") for h in hits]))
        check("source IP recorded", all(h.get("source_ip") for h in hits),
              str([h.get("source_ip") for h in hits]))
        check("protocol recorded", all(h.get("protocol") == "http" for h in hits))

        # token still works for NEW callbacks after restart
        st, h3 = http("GET", f"/{scan_id}/{token}/after-restart", key=False)
        check("ingest works after restart", st == 200 and h3.get("ok") is True)
        st, payload = http("GET", f"/api/interactions?token={token}&since_id={id2}")
        check("since_id cursor works",
              st == 200 and len(payload["interactions"]) == 1
              and payload["interactions"][0]["id"] == h3["interaction_id"])

        # retention prune endpoint (key-protected)
        st, _ = http("POST", "/api/maintenance/prune", {}, key=False)
        check("prune requires key", st == 401, f"got {st}")
        st, pruned = http("POST", "/api/maintenance/prune", {})
        check("prune endpoint ok", st == 200 and pruned.get("ok") is True, str(pruned))
    finally:
        stop_service(svc)

    print()
    if failures:
        print(f"{len(failures)} FAILURES: {failures}")
        return 1
    print("all OAST persistence checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
