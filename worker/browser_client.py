"""Thin HTTP client for the browser-worker service.

The browser-worker re-validates every URL against the scan allowlist itself
(defense in depth); this client additionally pre-checks with the local guard.
Service calls go through the central egress primitive (pinned_httpx_client):
the service URL is resolved once and authorized, then dialed pinned -- no
check/connect race, and ambient proxy env vars are never consulted
(trust_env=False, as before). Returns None when the service is unreachable
so scans degrade gracefully.
"""
from __future__ import annotations

import httpx

from common.net import EgressBlocked, EgressCtx, EgressGuard, pinned_httpx_client


class BrowserClient:
    def __init__(self, base_url: str, guard: EgressGuard, timeout: float = 90.0,
                 pin=None):
        self.base_url = base_url.rstrip("/")
        self.guard = guard
        self.timeout = timeout
        # The scan's DnsPin. Its snapshot is shipped inside every render /
        # xss-validate request (dns_pin) so the browser worker seeds its
        # per-render pin with the scan's pinned answers: Chromium dials the
        # scan's pinned IPs for already-resolved hosts instead of consulting
        # its own resolver. None => the worker uses a fresh per-render pin
        # (still resolve-once + policy-on-pinned-IP per render).
        self.pin = pin
        # The service URL is operator-configured infrastructure, not a scan
        # target: it is authorized by its own guard (http(s) scheme + DNS
        # policy; private IPs allowed because it is typically loopback or
        # cluster-local) and dialed through the pinned transport. `guard`
        # is still used for the per-call target-URL pre-checks below.
        svc_ctx = EgressCtx(EgressGuard.public_only(allow_private=True), pin)
        self._client = pinned_httpx_client(svc_ctx, timeout=timeout)

    def _post(self, path: str, payload: dict) -> httpx.Response:
        return self._client.post(f"{self.base_url}{path}", json=payload)

    def _payload(self, extra: dict) -> dict:
        # Ship the scan's pinned DNS table with every browser-worker call
        # (cross-process pin handoff; see browser_worker/service._render_pin).
        if self.pin is not None:
            try:
                extra["dns_pin"] = self.pin.snapshot()
            except Exception:
                pass
        return extra

    def render(self, url: str, allowed_domains: list[str], timeout_ms: int = 30000) -> dict | None:
        try:
            self.guard.check_url(url)
        except EgressBlocked:
            return None
        try:
            r = self._post("/render",
                           self._payload({"url": url,
                                          "allowed_domains": allowed_domains,
                                          "timeout_ms": timeout_ms}))
            r.raise_for_status()
            return r.json()
        except Exception:
            return None

    def healthy(self) -> bool:
        try:
            r = self._client.get(f"{self.base_url}/health")
            return r.status_code == 200
        except Exception:
            return False

    def xss_validate(self, url: str, allowed_domains: list[str], marker: str,
                     timeout_ms: int = 30000, post_setup: dict | None = None) -> dict | None:
        """Ask the browser-worker to prove JS execution of the canary marker.

        Returns the worker's verdict dict (executed/console_hits/dialogs/
        screenshot_b64) or None when the service is unreachable or the URL is
        out of scope. Never raises for transport problems.
        """
        try:
            self.guard.check_url(url)
        except EgressBlocked:
            return None
        try:
            r = self._post(
                "/xss-validate",
                self._payload({"url": url, "allowed_domains": allowed_domains,
                               "marker": marker, "timeout_ms": timeout_ms,
                               "post_setup": post_setup}))
            r.raise_for_status()
            return r.json()
        except Exception:
            return None
