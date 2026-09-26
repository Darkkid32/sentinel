"""Task lease / heartbeat primitive (WS-1: stale-scan reaper).

Problem: a Celery worker that dies mid-scan (SIGKILL, host crash, Redis
loss) leaves the scan row stuck in ``running`` forever — there was no
stale-scan reaper (see scripts/test_failure_modes.py T1 note). This module
provides the liveness half of the fix; the detection half lives in
worker/reaper.py.

Mechanism
---------
While a scan runs, the worker holds a short-TTL lease in Redis:

    key   = "sentinel:worker:heartbeat:<scan_id>"
    value = "<hostname>:<pid>:<task-run-uuid>"   (the lease owner)

- Acquire: unconditional ``SET key owner PX ttl`` at task start. The worker
  picking up the task IS the owner by construction (one runner per scan at
  a time; a redelivered task overwrites the key, which is exactly the
  ownership transfer we want).
- Refresh: every ``interval_s`` (default 10s, TTL default 30s) a daemon
  thread runs a Lua script that extends the TTL **only if the stored value
  still equals our owner id**. The ownership check is the fencing: if the
  reaper (or a redelivered task on another worker) took the lease, our
  refresh returns 0 and the worker stops instead of writing findings into
  a scan that no longer belongs to it.
- Verify: ``_ScanCtx.check_alive()`` throttles an ownership check (at most
  once per 5s). A positive owner mismatch (or a missing key while Redis is
  reachable) raises ``_Killed`` — the worker fences itself. Redis being
  unreachable is treated as *unknown*, not as lease loss: the reaper also
  cannot see Redis in that case, so neither side acts (fail closed on both
  ends, no false-positive reap, no false-positive suicide).

Redis ACL note: the restricted ``worker`` Redis user (deploy/redis-worker.acl)
may only touch ``sentinel:worker:*`` among the sentinel keyspaces, so the
heartbeat key lives under that prefix. The reaper runs with the privileged
``api`` user and may read/write anything.

Durability note: heartbeat keys are ephemeral by design (TTL 30s). They are
AOF-logged like everything else, so a SIGTERM restart replays them. Since
Redis 7.0 expirations are persisted as ABSOLUTE timestamps (PEXPIREAT in the
AOF), a replayed key keeps its original expiry deadline — it does NOT get
a fresh TTL window. That is the safe direction: a dead worker's key expires
at (or before) its pre-crash deadline and the reaper fires; a live worker
resumes refreshing after reconnect and the key stays alive. The reaper
therefore treats "key present" as "alive" only transiently — which it does,
because only continuous refresh keeps the key alive past its TTL.
"""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
import uuid

log = logging.getLogger("sentinel.task_lease")

HEARTBEAT_KEY_PREFIX = "sentinel:worker:heartbeat:"
REAPER_CLAIM_PREFIX = "sentinel:reaper:claim:"

#: Lua: extend TTL only if we still own the key. Returns 1 on success.
_LUA_REFRESH = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("PEXPIRE", KEYS[1], ARGV[2])
else
    return 0
end
"""

#: Lua: delete only if we own the key (release must not drop a successor's lease).
_LUA_RELEASE = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
else
    return 0
end
"""


def heartbeat_key(scan_id: str) -> str:
    return f"{HEARTBEAT_KEY_PREFIX}{scan_id}"


def claim_key(scan_id: str) -> str:
    return f"{REAPER_CLAIM_PREFIX}{scan_id}"


def mint_owner() -> str:
    """Unique owner id for one task run: host:pid:uuid."""
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:12]}"


class TaskLease:
    """A short-TTL Redis lease proving "this scan is actively being worked"."""

    def __init__(self, redis_client, scan_id: str, owner: str,
                 ttl_s: int = 30, interval_s: int = 10,
                 verify_throttle_s: float = 5.0):
        self._r = redis_client
        self.scan_id = scan_id
        self.owner = owner
        self.ttl_ms = int(ttl_s * 1000)
        self.interval_s = interval_s
        self._verify_throttle_s = verify_throttle_s
        self._key = heartbeat_key(scan_id)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_verify = 0.0
        self._lost = False  # latched once we positively observe lease loss

    # -- lifecycle ------------------------------------------------------
    def acquire(self) -> None:
        """Take the lease at task start. Raises the redis error on failure."""
        self._r.set(self._key, self.owner, px=self.ttl_ms)
        log.info("scan %s: heartbeat lease acquired (owner %s, ttl %ds)",
                 self.scan_id, self.owner, self.ttl_ms // 1000)

    def start_heartbeat(self) -> None:
        """Refresh the lease on a tight interval in a daemon thread."""
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._beat, name=f"heartbeat-{self.scan_id[:8]}",
            daemon=True)
        self._thread.start()

    def _beat(self) -> None:
        while not self._stop.wait(self.interval_s):
            try:
                if not self.refresh():
                    log.warning("scan %s: heartbeat refresh lost ownership "
                                "(owner %s); stopping heartbeat",
                                self.scan_id, self.owner)
                    self._lost = True
                    return
            except Exception as exc:  # noqa: BLE001 - heartbeat must never kill the scan
                # Redis down: keep the scan running; the reaper also cannot
                # see Redis, so it will not reap (fail closed on both ends).
                log.warning("scan %s: heartbeat refresh failed (%s); retrying",
                            self.scan_id, type(exc).__name__)

    def refresh(self) -> bool:
        """Extend the TTL iff we still own the key. False => ownership lost."""
        ok = self._r.eval(_LUA_REFRESH, 1, self._key, self.owner, self.ttl_ms)
        return bool(ok)

    def stop(self) -> None:
        """Stop the heartbeat thread (does not release the key)."""
        self._stop.set()
        t, self._thread = self._thread, None
        if t is not None:
            t.join(timeout=self.interval_s + 2)

    def release(self) -> None:
        """Best-effort release at task end (ownership-checked)."""
        self.stop()
        try:
            self._r.eval(_LUA_RELEASE, 1, self._key, self.owner)
        except Exception as exc:  # noqa: BLE001 - release is best-effort
            log.warning("scan %s: lease release failed: %s",
                        self.scan_id, type(exc).__name__)

    # -- fencing ----------------------------------------------------------
    @property
    def lost(self) -> bool:
        return self._lost

    def verify_ownership(self) -> bool | None:
        """Throttled ownership check for the scan hot path.

        Returns True (owned), False (positively lost), or None (unknown —
        Redis unreachable or throttled; caller must NOT treat as loss).
        """
        if self._lost:
            return False
        now = time.monotonic()
        if now - self._last_verify < self._verify_throttle_s:
            return None  # throttled: no new information
        self._last_verify = now
        try:
            current = self._r.get(self._key)
        except Exception as exc:  # noqa: BLE001 - unknown, not lost
            log.debug("scan %s: lease verify: redis unreachable (%s)",
                      self.scan_id, type(exc).__name__)
            return None
        if isinstance(current, bytes):
            current = current.decode("utf-8", "replace")
        if current == self.owner:
            return True
        # Key absent or owned by someone else while Redis IS reachable:
        # positive lease loss (expiry, reaper claim, or task redelivery).
        log.warning("scan %s: lease ownership lost (owner %s, key holds %r)",
                    self.scan_id, self.owner,
                    (current[:24] + "…") if current else None)
        self._lost = True
        return False


def read_owner(redis_client, scan_id: str) -> str | None:
    """Current lease owner for diagnostics (reaper side)."""
    try:
        v = redis_client.get(heartbeat_key(scan_id))
    except Exception:
        return None
    if isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    return v
