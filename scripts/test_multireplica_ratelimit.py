#!/usr/bin/env python3
"""WS-C: multi-replica auth test for Sentinel (Phase 6).

Self-contained: brings up ONE real Postgres (pgserver wheel binaries) and
ONE real Redis, launches 2-3 real API replicas (same code, different
loopback ports, same SENTINEL_DATABASE_URL / SENTINEL_REDIS_URL / secrets),
then proves:

  T1. The login rate limit is GLOBAL across replicas (round-robin failed
      logins; total 401s before the first 429 ~= configured limit, not
      limit-per-replica).
  T2. Refresh-token rotation + reuse detection works when the client bounces
      between replicas (login A -> refresh B -> replay old token C -> 401 +
      family revoked -> current token on A -> 401). Plus a concurrent-refresh
      race across two replicas: exactly one must win.
  T3. A second, independent client's login budget is unaffected by the first
      client's throttle (documents the exact keying semantics observed).

Cleanup: best effort — every process this script starts is terminated at the
end; processes that were already running are left alone.

Notes:
  * The Phase 5 limiter is in-memory per process. WS-B is building the
    Redis-backed distributed limiter; this script AUTO-DETECTS whether a
    shared limiter is present (source check on common/rate_limit.py) and
    reports T1 PASS/FAIL accordingly. T2/T3 exercise Postgres-shared state
    and pass either way.
  * Uses httpx with trust_env=False so proxy env vars never leak into
    loopback requests. Distinct 127.0.0.0/8 source addresses per test client
    (httpx local_address) so the IP-keyed limiter can be reasoned about.
  * Run:  ~/workspace/sentinel/.venv/bin/python scripts/test_multireplica_ratelimit.py
"""

from __future__ import annotations

import atexit
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
VENV_PY = PROJECT / ".venv" / "bin" / "python"
sys.path.insert(0, str(PROJECT))  # for the shared-limiter source check only

# --- coordinate-friendly scratch ports (84xx-87xx) ---------------------------
PG_PORT = int(os.environ.get("WSC_PG_PORT", "8455"))
REDIS_PORT = int(os.environ.get("WSC_REDIS_PORT", "8479"))
REPLICA_PORTS = [int(p) for p in
                 os.environ.get("WSC_REPLICA_PORTS", "8461,8462,8463").split(",")]

PG_BIN = Path("/tmp/pgscratch/pgserver/pginstall/bin")
PG_DATA = Path("/tmp/pgdata/data")
PG_SOCK = Path("/tmp/pgrun")
PG_URL = f"postgresql+psycopg://sentinel@127.0.0.1:{PG_PORT}/sentinel_test"
REDIS_URL = f"redis://127.0.0.1:{REDIS_PORT}/0"
REDIS_BIN = PROJECT / ".infra" / "redis" / "redis-server"
REDIS_TARBALL = Path("/tmp/redis-7.4.0.tar.gz")

OWNER_EMAIL = "owner-wsc@example.com"
OWNER_PASSWORD = secrets.token_urlsafe(24)  # >= 12 chars, generated per run

BASE_ENV = {
    "SENTINEL_ENVIRONMENT": "dev",
    "SENTINEL_DATABASE_URL": PG_URL,
    "SENTINEL_REDIS_URL": REDIS_URL,  # legacy/general redis url (unused by limiter)
    # Phase 6 shared login limiter: replicas use the Redis backend when set.
    "SENTINEL_RATE_LIMIT_REDIS_URL": REDIS_URL,
    "SENTINEL_TASK_EAGER": "true",
    "SENTINEL_JWT_SECRET": secrets.token_urlsafe(64),
    "SENTINEL_OAST_API_KEY": secrets.token_urlsafe(32),
    "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
    "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PASSWORD,
    "SENTINEL_BOOTSTRAP_ORG_NAME": "WSC Test Org",
}

_started: list[subprocess.Popen] = []   # procs we must terminate
_pg_we_started = False
_redis_we_started = False
_redis_proc: subprocess.Popen | None = None


def log(msg: str) -> None:
    print(f"[wsc] {msg}", flush=True)


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_for_port(port: int, timeout: float = 30.0, what: str = "") -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if port_open(port):
            return
        time.sleep(0.2)
    raise RuntimeError(f"timeout waiting for {what or port} on 127.0.0.1:{port}")


# --------------------------------------------------------------------------
# Infrastructure
# --------------------------------------------------------------------------

def ensure_postgres() -> None:
    """Reuse a Postgres on PG_PORT if present, else start the pgserver one."""
    global _pg_we_started
    if port_open(PG_PORT):
        log(f"postgres already listening on {PG_PORT}; reusing")
        return
    if not (PG_BIN / "pg_ctl").exists():
        raise RuntimeError(f"pgserver binaries missing at {PG_BIN}")
    PG_DATA.mkdir(parents=True, exist_ok=True)
    PG_SOCK.mkdir(parents=True, exist_ok=True)
    log(f"starting scratch postgres on 127.0.0.1:{PG_PORT} ...")
    # postgres refuses to run as root -> run as the 'pg' user.
    r = subprocess.run(
        ["su", "pg", "-c",
         f"{PG_BIN}/pg_ctl -D {PG_DATA} -l /tmp/pgdata/logfile "
         f"-o '-p {PG_PORT} -k {PG_SOCK} -c listen_addresses=127.0.0.1' start"],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"pg_ctl start failed: {r.stderr[-2000:]}")
    _pg_we_started = True
    wait_for_port(PG_PORT, what="postgres")
    # ensure the test database exists
    subprocess.run(
        ["su", "pg", "-c",
         f"{PG_BIN}/psql -h {PG_SOCK} -p {PG_PORT} -U sentinel -d postgres "
         f"-tc \"SELECT 1 FROM pg_database WHERE datname='sentinel_test'\""],
        capture_output=True, text=True, check=True)
    log("postgres ready")


def _build_redis_server() -> None:
    """Compile redis-server from the tarball into .infra/redis (fallback)."""
    dest = PROJECT / ".infra" / "redis"
    dest.mkdir(parents=True, exist_ok=True)
    build = Path("/tmp/redis-build-wsc")
    if build.exists():
        shutil.rmtree(build)
    build.mkdir(parents=True)
    log(f"building redis-server from {REDIS_TARBALL.name} (takes a few minutes) ...")
    subprocess.run(["tar", "-xzf", str(REDIS_TARBALL), "-C", str(build)],
                   check=True, timeout=120)
    src = next(build.glob("redis-*"))
    subprocess.run(["make", f"-j{os.cpu_count() or 2}"], cwd=src, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=1200)
    shutil.copy(src / "src" / "redis-server", dest / "redis-server")
    shutil.copy(src / "src" / "redis-cli", dest / "redis-cli")
    log("redis-server built")


def ensure_redis() -> None:
    """Reuse a Redis on REDIS_PORT if present, else start one."""
    global _redis_we_started
    if port_open(REDIS_PORT):
        log(f"redis already listening on {REDIS_PORT}; reusing")
        return
    if not REDIS_BIN.exists():
        if REDIS_TARBALL.exists():
            _build_redis_server()
        else:
            raise RuntimeError("no redis-server binary and no tarball to build from")
    log(f"starting scratch redis on 127.0.0.1:{REDIS_PORT} ...")
    proc = subprocess.Popen(
        [str(REDIS_BIN), "--port", str(REDIS_PORT),
         "--bind", "127.0.0.1", "--protected-mode", "yes",
         "--save", "", "--appendonly", "no"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _started.append(proc)
    global _redis_proc
    _redis_proc = proc
    _redis_we_started = True
    wait_for_port(REDIS_PORT, what="redis")
    log("redis ready")


def stop_redis() -> None:
    """Stop the scratch redis WE started (for the fail-closed test)."""
    global _redis_proc
    if _redis_proc is not None:
        if _redis_proc in _started:
            _started.remove(_redis_proc)
        try:
            _redis_proc.terminate()
            _redis_proc.wait(timeout=10)
        except Exception:
            try:
                _redis_proc.kill()
            except Exception:
                pass
        _redis_proc = None
        # make sure the port is actually closed
        t0 = time.time()
        while port_open(REDIS_PORT) and time.time() - t0 < 15:
            time.sleep(0.2)


def start_redis() -> None:
    """(Re)start the scratch redis WE manage."""
    global _redis_proc
    if port_open(REDIS_PORT):
        return
    proc = subprocess.Popen(
        [str(REDIS_BIN), "--port", str(REDIS_PORT),
         "--bind", "127.0.0.1", "--protected-mode", "yes",
         "--save", "", "--appendonly", "no"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _started.append(proc)
    _redis_proc = proc
    wait_for_port(REDIS_PORT, what="redis")


# --------------------------------------------------------------------------
# Replicas
# --------------------------------------------------------------------------

def shared_limiter_present() -> bool:
    """Detect whether common/rate_limit.py actually uses a shared (Redis)
    backend. A bare docstring mention of Redis does NOT count."""
    src = (PROJECT / "common" / "rate_limit.py").read_text()
    code = "\n".join(
        ln for ln in src.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", '"""', "'''")))
    return any(tok in code for tok in
               ("redis_url", "import redis", "from redis", "Redis(",
                "redis.asyncio", "get_redis"))


def start_replicas(extra_env: dict[str, str]) -> list[subprocess.Popen]:
    procs: list[subprocess.Popen] = []
    env = dict(os.environ)
    env.update(BASE_ENV)
    env.update(extra_env)
    # Never let a stray .env or proxy vars interfere.
    env.pop("http_proxy", None); env.pop("https_proxy", None)
    env.pop("HTTP_PROXY", None); env.pop("HTTPS_PROXY", None)
    for i, port in enumerate(REPLICA_PORTS):
        logf = open(f"/tmp/wsc-replica-{port}.log", "w")
        proc = subprocess.Popen(
            [str(VENV_PY), "-m", "uvicorn", "api.app.main:app",
             "--host", "127.0.0.1", "--port", str(port)],
            cwd=PROJECT, env=env, stdout=logf, stderr=subprocess.STDOUT)
        procs.append(proc)
        _started.append(proc)
        if i == 0:
            # Let the first replica finish bootstrap before the others boot
            # (rolling-deploy style; avoids the bootstrap INSERT race).
            wait_for_port(port, what=f"replica {port}")
            time.sleep(1.0)
    for port in REPLICA_PORTS[1:]:
        wait_for_port(port, what=f"replica {port}")
    # /health on each
    import httpx
    with httpx.Client(trust_env=False, timeout=10) as c:
        for port in REPLICA_PORTS:
            for _ in range(30):
                try:
                    r = c.get(f"http://127.0.0.1:{port}/health")
                    if r.status_code == 200:
                        break
                except Exception:
                    time.sleep(0.5)
            else:
                raise RuntimeError(f"replica {port} never healthy")
    log(f"{len(procs)} replicas healthy on {REPLICA_PORTS}")
    return procs


def stop_replicas(procs: list[subprocess.Popen]) -> None:
    for p in procs:
        if p in _started:
            _started.remove(p)
        try:
            p.terminate()
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(timeout=10)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass


def cleanup() -> None:
    for p in list(_started):
        try:
            p.terminate()
        except Exception:
            pass
    for p in list(_started):
        try:
            p.wait(timeout=8)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    if _pg_we_started:
        log("stopping scratch postgres")
        subprocess.run(
            ["su", "pg", "-c", f"{PG_BIN}/pg_ctl -D {PG_DATA} stop -m fast"],
            capture_output=True, timeout=60)


atexit.register(cleanup)


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------

def client_for(src_ip: str):
    import httpx
    transport = httpx.HTTPTransport(local_address=src_ip)
    return httpx.Client(trust_env=False, timeout=15, transport=transport)


def login(base: str, c, email: str, password: str):
    return c.post(f"{base}/auth/login",
                  json={"email": email, "password": password})


def refresh(base: str, c, refresh_token: str):
    return c.post(f"{base}/auth/refresh",
                  json={"refresh_token": refresh_token})


# --------------------------------------------------------------------------
# T1: global login rate limit across replicas
# --------------------------------------------------------------------------

def test_global_login_limit() -> dict:
    log("T1: global login limit across replicas")
    shared = shared_limiter_present()
    log(f"    shared (Redis) limiter present in product code: {shared}")
    LIMIT = 5
    procs = start_replicas({
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": str(LIMIT),
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_BLOCK_MINUTES": "15",
    })
    try:
        bases = [f"http://127.0.0.1:{p}" for p in REPLICA_PORTS]
        per_replica = {b: {"401": 0, "429": 0, "other": 0} for b in bases}
        total_401 = 0
        first_429_at: int | None = None
        c = client_for("127.0.0.11")
        MAX_ATTEMPTS = 40
        for i in range(MAX_ATTEMPTS):
            base = bases[i % len(bases)]
            r = login(base, c, OWNER_EMAIL, "definitely-wrong-password")
            if r.status_code == 401:
                total_401 += 1
                per_replica[base]["401"] += 1
            elif r.status_code == 429:
                per_replica[base]["429"] += 1
                first_429_at = i + 1  # 1-indexed attempt number
                break
            else:
                per_replica[base]["other"] += 1
                log(f"    unexpected status {r.status_code}: {r.text[:120]}")
                break
        c.close()
        dist = {b.split(":")[-1]: v for b, v in per_replica.items()}
        log(f"    per-replica (port -> counts): {json.dumps(dist)}")
        log(f"    total 401s before first 429: {total_401}; "
            f"first 429 at attempt #{first_429_at} (limit={LIMIT})")
        if first_429_at is None:
            verdict = "FAIL (no 429 observed — limiter not engaging?)"
            ok = False
        elif LIMIT - 1 <= total_401 <= LIMIT + 1 and first_429_at == total_401 + 1:
            verdict = ("PASS — global limit enforced across replicas "
                       f"({total_401} total 401s, first 429 at attempt "
                       f"#{first_429_at}, limit {LIMIT})")
            ok = True
        elif total_401 < LIMIT - 1:
            verdict = (f"FAIL — limiter fired too early "
                       f"({total_401} total 401s, first 429 at attempt "
                       f"#{first_429_at}; limit={LIMIT}; "
                       f"suspect stale limiter state in shared Redis)")
            ok = False
        else:
            verdict = (f"FAIL — limit is per-replica, not global "
                       f"({total_401} total 401s >> limit {LIMIT}; "
                       f"~{LIMIT} allowed per replica x{len(bases)} replicas)")
            ok = False
        log(f"    T1 {verdict}")
        return {"ok": ok, "verdict": verdict, "total_401": total_401,
                "first_429_at": first_429_at, "limit": LIMIT,
                "per_replica": dist, "shared_limiter": shared}
    finally:
        stop_replicas(procs)
        time.sleep(1.0)  # let sockets drain

# --------------------------------------------------------------------------
# T2: refresh rotation + reuse detection across replicas (+ concurrent race)
# --------------------------------------------------------------------------

def test_refresh_rotation_cross_replica() -> dict:
    log("T2: refresh rotation / reuse detection across replicas")
    procs = start_replicas({
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "10000",
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "10000",
    })
    results: dict = {"steps": []}
    try:
        bases = [f"http://127.0.0.1:{p}" for p in REPLICA_PORTS]
        A, B, C = bases[0], bases[1], bases[2 % len(bases)]
        c = client_for("127.0.0.12")

        # 1. login on A
        r = login(A, c, OWNER_EMAIL, OWNER_PASSWORD)
        assert r.status_code == 200, f"login on A failed: {r.status_code} {r.text[:200]}"
        rt0 = r.json()["refresh_token"]
        results["steps"].append(("login on A", r.status_code, "ok"))

        # 2. refresh on B -> must rotate (200 + new tokens)
        r = refresh(B, c, rt0)
        assert r.status_code == 200, f"refresh on B failed: {r.status_code} {r.text[:200]}"
        body = r.json()
        rt1 = body["refresh_token"]
        assert rt1 != rt0, "refresh did not rotate the token"
        results["steps"].append(("refresh on B (rotate)", r.status_code,
                                 "rotated" if rt1 != rt0 else "NOT rotated"))

        # 3. replay OLD token on C -> must 401 and revoke the family
        r = refresh(C, c, rt0)
        results["steps"].append(("replay old token on C", r.status_code,
                                 "reuse detected" if r.status_code == 401 else "UNEXPECTED"))
        replay_ok = (r.status_code == 401)

        # 4. current token on A -> must 401 (family revoked by reuse detection)
        r = refresh(A, c, rt1)
        results["steps"].append(("current token on A after reuse", r.status_code,
                                 "family revoked" if r.status_code == 401 else "UNEXPECTED"))
        revoked_ok = (r.status_code == 401)

        # 5. concurrent refresh race: same family refreshed on two replicas
        #    at once -> exactly one must win.
        r = login(A, c, OWNER_EMAIL, OWNER_PASSWORD)
        assert r.status_code == 200
        rt_race = r.json()["refresh_token"]
        barrier = threading.Barrier(3)  # 2 workers + main
        outcomes: dict[str, tuple[int, str | None]] = {}

        def racer(name: str, base: str):
            import httpx
            cc = httpx.Client(trust_env=False, timeout=15,
                              transport=httpx.HTTPTransport(local_address="127.0.0.12"))
            try:
                barrier.wait(timeout=15)
                rr = cc.post(f"{base}/auth/refresh",
                             json={"refresh_token": rt_race})
                tok = rr.json().get("refresh_token") if rr.status_code == 200 else None
                outcomes[name] = (rr.status_code, tok)
            except Exception as e:  # noqa: BLE001
                outcomes[name] = (-1, repr(e))
            finally:
                cc.close()

        t1 = threading.Thread(target=racer, args=("B", B))
        t2 = threading.Thread(target=racer, args=("C", C))
        t1.start(); t2.start()
        barrier.wait(timeout=15)  # release both racers simultaneously
        t1.join(30); t2.join(30)
        winners = [n for n, (st, _) in outcomes.items() if st == 200]
        statuses = {n: st for n, (st, _) in outcomes.items()}
        results["steps"].append(("concurrent refresh race B vs C", statuses,
                                 f"{len(winners)} winner(s)"))
        race_ok = (len(winners) == 1)

        # Post-race forensics: the loser blocked on FOR UPDATE until the winner
        # committed, then followed the designed reuse path (401 + family
        # revoked). So the winner's new token must now 401 as well — the
        # family is dead by design, not by accident.
        forensic = "skipped"
        if race_ok:
            wtok = outcomes[winners[0]][1]
            r = refresh(A, c, wtok)
            forensic = (f"winner token after race -> {r.status_code} "
                        f"(expected 401: family revoked by reuse path)")
            race_ok = race_ok and (r.status_code == 401)
        elif len(winners) == 2:
            # Both won: whichever committed last owns the family; using the
            # earlier winner's token now must 401 (reuse -> family revoked).
            tok_b, tok_c = outcomes["B"][1], outcomes["C"][1]
            r1 = refresh(A, c, tok_b)
            r2 = refresh(A, c, tok_c)
            forensic = (f"double-win forensics: B-token -> {r1.status_code}, "
                        f"C-token -> {r2.status_code}")
        results["steps"].append(("race forensics", forensic, ""))
        c.close()

        ok = replay_ok and revoked_ok and race_ok
        verdict = ("PASS" if ok else "FAIL") + (
            f" (replay401={replay_ok}, revoked401={revoked_ok}, "
            f"race_single_winner={race_ok})")
        log(f"    T2 {verdict}")
        for name, st, note in results["steps"]:
            log(f"      - {name}: {st} {note}")
        results.update({"ok": ok, "verdict": verdict})
        return results
    finally:
        stop_replicas(procs)
        time.sleep(1.0)


# --------------------------------------------------------------------------
# T3: independent client budget (keying semantics)
# --------------------------------------------------------------------------

def test_independent_client_budget() -> dict:
    log("T3: independent client's login budget vs throttled client")
    LIMIT = 5
    procs = start_replicas({
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": str(LIMIT),
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "1000",
        "SENTINEL_RATE_LIMIT_BLOCK_MINUTES": "15",
    })
    results: dict = {"steps": []}
    try:
        bases = [f"http://127.0.0.1:{p}" for p in REPLICA_PORTS]
        ATTACK_IP, VICTIM_IP = "127.0.0.13", "127.0.0.14"
        atk = client_for(ATTACK_IP)

        # 1. throttle client A (attacker): nonexistent account, wrong password,
        #    round-robin across replicas until 429.
        attempts = 0
        saw_429 = False
        for i in range(60):
            r = login(bases[i % len(bases)], atk,
                      "attacker-client-a@example.com", "wrong")
            attempts += 1
            if r.status_code == 429:
                saw_429 = True
                break
            assert r.status_code == 401, f"unexpected {r.status_code}"
        results["steps"].append(
            ("attacker throttled", f"429 after {attempts} attempts", saw_429))
        assert saw_429, "attacker never throttled"

        # 2. independent client B: different IP, different account, CORRECT
        #    password -> must succeed (budget unaffected).
        vic = client_for(VICTIM_IP)
        r = login(bases[0], vic, OWNER_EMAIL, OWNER_PASSWORD)
        b_ok = (r.status_code == 200)
        results["steps"].append(
            ("independent client (other IP+account) login", r.status_code,
             "unaffected" if b_ok else "BLOCKED - cross-account bleeding!"))

        # 3. same-IP client C: attacker's IP, owner's CORRECT password ->
        #    documents the IP-key semantics (expected 429: the ip: key is
        #    blocked even though the account key is clean).
        r = login(bases[0], atk, OWNER_EMAIL, OWNER_PASSWORD)
        results["steps"].append(
            (f"same-IP client ({ATTACK_IP}) correct-password login",
             r.status_code,
             "429 expected: throttle key = ip AND account" if r.status_code == 429
             else "200: no IP-key bleeding observed"))
        same_ip_blocked = (r.status_code == 429)
        atk.close(); vic.close()

        ok = b_ok  # core assertion: independent client unaffected
        verdict = ("PASS" if ok else "FAIL") + (
            f" (independent login 200={b_ok}; same-IP correct login "
            f"{'429 (IP key blocks it)' if same_ip_blocked else '200 (no IP bleed)'})")
        log(f"    T3 {verdict}")
        for name, st, note in results["steps"]:
            log(f"      - {name}: {st} {note}")
        results.update({"ok": ok, "verdict": verdict,
                        "same_ip_correct_login_blocked": same_ip_blocked})
        return results
    finally:
        stop_replicas(procs)
        time.sleep(1.0)


# --------------------------------------------------------------------------
# T4: fail-closed when the shared limiter is unreachable
# --------------------------------------------------------------------------

def test_fail_closed_redis_down() -> dict:
    log("T4: fail-closed login behavior when Redis is down")
    if not _redis_we_started:
        log("    SKIP — redis was already running; not ours to stop")
        return {"ok": True, "verdict": "SKIP (redis not managed by this script)"}
    procs = start_replicas({
        "SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES": "1000",
        "SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN": "10000",
        "SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN": "10000",
    })
    results: dict = {"steps": []}
    try:
        base = f"http://127.0.0.1:{REPLICA_PORTS[0]}"
        c = client_for("127.0.0.15")

        r = login(base, c, OWNER_EMAIL, OWNER_PASSWORD)
        results["steps"].append(("baseline login (redis up)", r.status_code))
        assert r.status_code == 200, f"baseline login failed: {r.status_code}"

        stop_redis()
        log("    redis stopped; attempting logins (expect 503, not 200/401)")
        r_ok = login(base, c, OWNER_EMAIL, OWNER_PASSWORD)
        r_bad = login(base, c, OWNER_EMAIL, "wrong-password")
        results["steps"].append(("correct-password login (redis down)", r_ok.status_code))
        results["steps"].append(("wrong-password login (redis down)", r_bad.status_code))
        down_ok = (r_ok.status_code == 503 and r_bad.status_code == 503)

        start_redis()
        time.sleep(0.5)
        r = login(base, c, OWNER_EMAIL, OWNER_PASSWORD)
        results["steps"].append(("login after redis recovery", r.status_code))
        up_ok = (r.status_code == 200)
        c.close()

        ok = down_ok and up_ok
        down_note = (" (redis down -> 503/503 fail-closed" if down_ok
                     else f" (redis down -> {r_ok.status_code}/{r_bad.status_code},"
                           " NOT fail-closed)")
        up_note = ", recovery 200" if up_ok else ", recovery FAILED"
        verdict = ("PASS" if ok else "FAIL") + down_note + up_note
        log(f"    T4 {verdict}")
        results.update({"ok": ok, "verdict": verdict})
        return results
    finally:
        # make sure redis is back up for cleanup accounting
        if not port_open(REDIS_PORT):
            start_redis()
        stop_replicas(procs)
        time.sleep(1.0)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def reset_test_db() -> None:
    """Empty the scratch database so bootstrap + tests start from a clean
    slate on every run (the owner password is generated per run)."""
    import psycopg
    with psycopg.connect(f"postgresql://sentinel@127.0.0.1:{PG_PORT}/sentinel_test",
                         autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT tablename FROM pg_tables "
                "WHERE schemaname='public' AND tablename <> 'schema_migrations'")
            tables = [r[0] for r in cur.fetchall()]
            if tables:
                cur.execute(
                    "TRUNCATE " + ", ".join(tables) + " RESTART IDENTITY CASCADE")
    log(f"test db truncated ({len(tables)} tables)")


def clear_limiter_keys() -> None:
    """Delete only Sentinel's rate-limit keys (sentinel:rl:*) so T1 starts
    from a clean slate even when reusing a Redis we didn't start. Targeted:
    never flushes the whole DB."""
    import redis as _r
    r = _r.Redis.from_url(REDIS_URL, socket_timeout=5)
    n = 0
    for key in r.scan_iter("sentinel:rl:*", count=500):
        r.delete(key)
        n += 1
    log(f"cleared {n} sentinel:rl:* limiter keys")


def flush_redis() -> None:
    """Clear limiter state between tests. Only when the redis is ours —
    never flush a redis we didn't start."""
    if not _redis_we_started:
        return
    import redis as _r
    _r.Redis.from_url(REDIS_URL, socket_timeout=5).flushdb()
    log("redis FLUSHDB (limiter state reset between tests)")


def main() -> int:
    log(f"project: {PROJECT}")
    ensure_postgres()
    ensure_redis()
    reset_test_db()
    log(f"shared-limiter detection: {shared_limiter_present()} "
        f"(WS-B redis limiter {'merged' if shared_limiter_present() else 'NOT merged'})")

    summary: dict[str, dict] = {}
    try:
        clear_limiter_keys()
        summary["T1_global_login_limit"] = test_global_login_limit()
        clear_limiter_keys()  # also clears the owner-account key T1 blocked
        summary["T2_refresh_rotation"] = test_refresh_rotation_cross_replica()
        clear_limiter_keys()
        summary["T3_independent_budget"] = test_independent_client_budget()
        clear_limiter_keys()
        summary["T4_fail_closed"] = test_fail_closed_redis_down()
    finally:
        cleanup()

    print("\n================ WSC SUMMARY ================")
    all_ok = True
    for name, res in summary.items():
        ok = res.get("ok", False)
        all_ok = all_ok and ok
        print(f"{name}: {res.get('verdict','')}")
    print("=============================================")
    print("OVERALL:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
