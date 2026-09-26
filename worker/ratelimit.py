"""Rate limiting: token-bucket per scan backed by Redis, in-memory fallback.

Also a tiny scan-deadline helper. The orchestrator checks the deadline at
every stage/page boundary so `kill` and time limits are honored promptly.
"""
from __future__ import annotations

import threading
import time


class ScanTimeout(Exception):
    pass


class RateLimiter:
    def __init__(self, rps: float, redis_client=None, key: str = "sentinel:ratelimit"):
        self.rps = max(rps, 0.1)
        self.redis = redis_client
        self.key = key
        self._lock = threading.Lock()
        self._tokens = self.rps
        self._last = time.monotonic()

    def wait(self) -> None:
        if self.redis is not None:
            # Redis token bucket via simple fixed-window-ish decrement; good enough for Phase 1.
            try:
                pipe = self.redis.pipeline()
                now_ms = int(time.time() * 1000)
                window = f"{self.key}:{now_ms // 1000}"
                pipe.incr(window)
                pipe.expire(window, 2)
                count = pipe.execute()[0]
                if count > self.rps:
                    time.sleep(1.0 / self.rps)
                return
            except Exception:
                pass  # fall through to in-memory
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self.rps, self._tokens + (now - self._last) * self.rps)
            self._last = now
            if self._tokens < 1:
                time.sleep((1 - self._tokens) / self.rps)
                self._tokens = 0.0
                self._last = time.monotonic()
            else:
                self._tokens -= 1


class Deadline:
    def __init__(self, max_duration_s: int):
        self.ends_at = time.monotonic() + max_duration_s

    def check(self) -> None:
        if time.monotonic() > self.ends_at:
            raise ScanTimeout("scan exceeded max_duration_s")
