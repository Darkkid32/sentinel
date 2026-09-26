#!/usr/bin/env python3
"""Phase 6 tests: Redis-backed distributed login rate limiting, fail-closed.

Proves against REAL services (no mocks):
  (a) single API instance throttles at the configured limit (exact counts);
  (b) killing redis-server mid-run fails CLOSED: no unlimited login attempts
      (no 200s minted, no 401s flowing — 503 "try again" instead);
  (c) unknown-account vs known-account throttle responses are identical
      (no account-enumeration oracle);
  (d) restarting Redis resumes the limiter (counters re-created, no stuck-closed);
  (e) production boot WITHOUT a Redis URL still boots, with a loud warning,
      and keeps the in-memory limiter (never unlimited).

Boots scratch API instances on loopback (SQLite + eager) and a real
redis-server built from source in .infra/redis. Ports 8470-8473.
"""
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REDIS_SERVER = ROOT / ".infra" / "redis" / "redis-server"
REDIS_CLI = ROOT / ".infra" / "redis" / "redis-cli"
REDIS_PORT = 8470
API1_PORT = 8471  # tests (a), (b), (d)
API2_PORT = 8472  # test (c)
API3_PORT = 8473  # test (e) production-without-redis
OWNER_EMAIL = "owner6@example.com"
OWNER_PW = "owner-pass-123456"
UNKNOWN_EMAIL = "Ghost-Unknown-6@Example.com"  # mixed case on purpose

from cryptography.fernet import Fernet  # noqa: E402
VAULT_KEY = Fernet.generate_key().decode()
STRONG_JWT = secrets.token_urlsafe(64)
STRONG_OAST = secrets.token_urlsafe(32)

FAILED = []


def check(name: str, cond: bool, extra: str = ""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra else ""))
    if not cond:
        FAILED.append(name)


def base_env(tmp: Path, **overrides):
    DB = tmp / "p6.db"
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "SENTINEL_DATABASE_URL": f"sqlite:///{DB}",
        "SENTINEL_EVIDENCE_DIR": str(tmp / "evidence"),
        "SENTINEL_ALLOW_PRIVATE_IPS": "true",
        "SENTINEL_TASK_EAGER": "true",
        "SENTINEL_BOOTSTRAP_OWNER_EMAIL": OWNER_EMAIL,
        "SENTINEL_BOOTSTRAP_OWNER_PASSWORD": OWNER_PW,
        "SENTINEL_VAULT_KEY": VAULT_KEY,
        "SENTINEL_INTEGRATIONS_STUB": "true",
        "SENTINEL_JWT_SECRET": STRONG_JWT,
        "SENTINEL_OAST_API_KEY": STRONG_OAST,
    }
    env.update(overrides)
    for k in list(env):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            env.pop(k, None)
    return env


def wait_for(url: str, timeout: int = 30) -> bool:
    import httpx
    start = time.time()
    with httpx.Client(trust_env=False) as client:
        while time.time() - start < timeout:
            try:
                r = client.get(url, timeout=2)
                if r.status_code < 500:
                    return True
            except Exception:
                pass
            time.sleep(0.5)
    return False


def redis_up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
            s.sendall(b"*1\r\n$4\r\nPING\r\n")
            return b"PONG" in s.recv(64)
    except OSError:
        return False


def wait_redis(port: int, want_up: bool, timeout: int = 15) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        if redis_up(port) == want_up:
            return True
        time.sleep(0.2)
    return False


def start_redis(port: int):
    # A stale redis from an earlier run (or another worker) may hold the
    # port. Shut it down gracefully, wait for the port to free, then start
    # OUR instance and prove it with a canary round-trip (so we never
    # silently test against someone else's server).
    subprocess.run([str(REDIS_CLI), "-p", str(port), "shutdown", "nosave"],
                   capture_output=True, timeout=10)
    assert wait_redis(port, False, timeout=10), f"port {port} never freed"
    p = subprocess.Popen(
        [str(REDIS_SERVER), "--port", str(port),
         "--save", "", "--appendonly", "no", "--dir", "/tmp"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait_redis(port, True), "redis did not come up"
    canary = secrets.token_hex(8)
    r = subprocess.run([str(REDIS_CLI), "-p", str(port), "set", "p6canary", canary],
                       capture_output=True, text=True, timeout=10)
    assert r.returncode == 0 and "OK" in r.stdout, "canary SET failed"
    r = subprocess.run([str(REDIS_CLI), "-p", str(port), "get", "p6canary"],
                       capture_output=True, text=True, timeout=10)
    assert canary in r.stdout, "canary round-trip failed: not our redis"
    subprocess.run([str(REDIS_CLI), "-p", str(port), "flushdb"],
                   capture_output=True, timeout=10)
    return p


def redis_flushdb(port: int):
    r = subprocess.run([str(REDIS_CLI), "-p", str(port), "flushdb"],
                       capture_output=True, text=True, timeout=10)
    assert r.returncode == 0, "FLUSHDB failed"


def start_api(env, port: int, stderr_path: Path | None = None):
    (Path(env["SENTINEL_DATABASE_URL"].replace("sqlite:///", "")).parent).mkdir(parents=True, exist_ok=True)
    Path(env["SENTINEL_EVIDENCE_DIR"]).mkdir(parents=True, exist_ok=True)
    r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    err = open(stderr_path, "w") if stderr_path else subprocess.DEVNULL
    p = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "api.app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=err)
    return p


def login(client, email, password):
    return client.post("/auth/login", json={"email": email, "password": password})


def main() -> int:
    import httpx
    assert REDIS_SERVER.exists(), f"redis-server missing at {REDIS_SERVER}"
    procs = []
    redis_proc = None
    try:
        # ---- redis up ----
        redis_proc = start_redis(REDIS_PORT)
        procs.append(redis_proc)
        print("redis-server running on", REDIS_PORT)

        # ================= (a) exact throttle counts, single instance =========
        tmp = Path(tempfile.mkdtemp(prefix="sentinel_p6a_"))
        env1 = base_env(
            tmp,
            SENTINEL_RATE_LIMIT_REDIS_URL=f"redis://127.0.0.1:{REDIS_PORT}/0",
            SENTINEL_RATE_LIMIT_REDIS_TIMEOUT="0.5",
            SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN="3",
            SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN="1000",
            SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES="100",
            SENTINEL_RATE_LIMIT_BLOCK_MINUTES="15",
        )
        api1 = start_api(env1, API1_PORT)
        procs.append(api1)
        assert wait_for(f"http://127.0.0.1:{API1_PORT}/health", timeout=25), "api1 did not start"
        c1 = httpx.Client(base_url=f"http://127.0.0.1:{API1_PORT}", timeout=10, trust_env=False)

        statuses = [login(c1, OWNER_EMAIL, "wrong-password").status_code for _ in range(10)]
        print("(a) statuses:", statuses)
        check("(a) exact throttle: 3x401 then 7x429",
              statuses == [401, 401, 401] + [429] * 7, str(statuses))
        r429 = login(c1, OWNER_EMAIL, "wrong-password")
        check("(a) 429 carries Retry-After", r429.status_code == 429 and "retry-after" in r429.headers)
        check("(a) 429 detail text", r429.json().get("detail") == "too many login attempts; try again later",
              r429.json().get("detail"))

        # ================= (b) kill redis -> FAIL CLOSED =====================
        redis_proc.terminate()
        assert wait_redis(REDIS_PORT, False), "redis did not go down"
        print("redis killed; firing logins (correct AND wrong passwords)...")
        mixed = []
        for i in range(10):
            pw = OWNER_PW if i % 2 == 0 else "wrong-password"
            mixed.append(login(c1, OWNER_EMAIL, pw).status_code)
        print("(b) statuses after redis kill:", mixed)
        check("(b) all refused with 503 (fail closed)", all(s == 503 for s in mixed), str(mixed))
        check("(b) no 200 minted (no unlimited attempts)", 200 not in mixed)
        check("(b) no 401s flowing freely", 401 not in mixed)
        r503 = login(c1, OWNER_EMAIL, OWNER_PW)
        body = r503.json()
        check("(b) 503 detail is generic try-again",
              body.get("detail") == "login temporarily unavailable; try again", str(body))
        check("(b) 503 carries Retry-After", "retry-after" in r503.headers)
        # unknown account gets the IDENTICAL closed response (no oracle even in outage)
        ru = login(c1, UNKNOWN_EMAIL, "wrong-password")
        check("(b) unknown account identical 503 under outage",
              ru.status_code == 503 and ru.json() == body, f"{ru.status_code} {ru.json()}")

        # ================= (d) restart redis -> limiter resumes ==============
        redis_proc = start_redis(REDIS_PORT)
        procs.append(redis_proc)
        print("redis restarted (empty DB: no persistence configured)")
        statuses_d = [login(c1, OWNER_EMAIL, "wrong-password").status_code for _ in range(4)]
        print("(d) statuses after restart:", statuses_d)
        check("(d) counters re-created: 3x401 then 429",
              statuses_d == [401, 401, 401, 429], str(statuses_d))
        check("(d) not stuck closed: no 503 after restart", 503 not in statuses_d)

        # ================= (c) known vs unknown identical ====================
        # Flush: (a)/(d) left window keys for OWNER_EMAIL that would pollute
        # this phase's exact counts.
        redis_flushdb(REDIS_PORT)
        tmp2 = Path(tempfile.mkdtemp(prefix="sentinel_p6c_"))
        env2 = base_env(
            tmp2,
            SENTINEL_RATE_LIMIT_REDIS_URL=f"redis://127.0.0.1:{REDIS_PORT}/0",
            SENTINEL_RATE_LIMIT_REDIS_TIMEOUT="0.5",
            SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN="3",
            SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN="1000",
            SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES="1000",
            SENTINEL_RATE_LIMIT_BLOCK_MINUTES="15",
        )
        api2 = start_api(env2, API2_PORT)
        procs.append(api2)
        assert wait_for(f"http://127.0.0.1:{API2_PORT}/health", timeout=25), "api2 did not start"
        c2 = httpx.Client(base_url=f"http://127.0.0.1:{API2_PORT}", timeout=10, trust_env=False)

        def attempt_series(email):
            out = []
            for _ in range(5):
                r = login(c2, email, "wrong-password")
                out.append((r.status_code, r.json().get("detail"),
                            "retry-after" in r.headers))
            return out

        known = attempt_series(OWNER_EMAIL)
        unknown = attempt_series(UNKNOWN_EMAIL)
        print("(c) known:  ", known)
        print("(c) unknown:", unknown)
        check("(c) known throttled 3x401 then 2x429",
              [s for s, _, _ in known] == [401, 401, 401, 429, 429], str(known))
        check("(c) unknown throttled identically (no enumeration oracle)",
              known == unknown, f"known={known} unknown={unknown}")

        # ============ (e) production w/o redis URL: boots, warns ============
        tmp3 = Path(tempfile.mkdtemp(prefix="sentinel_p6e_"))
        env3 = base_env(tmp3, SENTINEL_ENVIRONMENT="production")
        assert "SENTINEL_RATE_LIMIT_REDIS_URL" not in env3
        err_path = tmp3 / "api3.stderr.log"
        api3 = start_api(env3, API3_PORT, stderr_path=err_path)
        procs.append(api3)
        booted = wait_for(f"http://127.0.0.1:{API3_PORT}/health", timeout=25)
        check("(e) production boots without Redis URL (warn, not refuse)", booted)
        logged = err_path.read_text(errors="replace") if err_path.exists() else ""
        check("(e) loud warning about missing SENTINEL_RATE_LIMIT_REDIS_URL logged",
              "SENTINEL_RATE_LIMIT_REDIS_URL" in logged)
        if booted:
            c3 = httpx.Client(base_url=f"http://127.0.0.1:{API3_PORT}", timeout=10, trust_env=False)
            r = login(c3, OWNER_EMAIL, "wrong-password")
            check("(e) in-memory limiter still active (401, not unlimited)", r.status_code == 401,
                  str(r.status_code))

        print()
        if FAILED:
            print(f"{len(FAILED)} FAILURES:", FAILED)
            return 1
        print("ALL PHASE 6 REDIS RATE-LIMIT TESTS PASSED")
        return 0
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
