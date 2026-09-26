"""Canary fixture system (Phase 2).

Scan setup creates clearly-marked, inert test objects — one per role — via a
target-provided fixture endpoint. Authorization checks then use those objects
as cross-access targets (controlled Proof-of-Impact, non-destructive), and
teardown deletes them afterwards.

Fixture protocol (declared in auth_config["canary_fixtures"]):
    {
      "create_url": "/api/scan-canaries",                 # POST {name, marker} -> {id, url, marker}
      "delete_url_template": "/api/scan-canaries/{id}"    # DELETE
    }

Safe profile: fixtures are never created (no writes); canary-dependent checks
then have nothing to test against and stay silent. Teardown is best-effort and
never fails the scan.
"""
from __future__ import annotations

import logging
from urllib.parse import urljoin

log = logging.getLogger("sentinel.canary")


class CanaryManager:
    def __init__(self, sessions, scan_id: str, profile: str, check_alive=None):
        self.sessions = sessions
        self.scan_id = scan_id
        self.profile = profile
        self.check_alive = check_alive or (lambda: None)
        self.canaries: dict[str, list[dict]] = {}
        cfg = (sessions.auth_config or {}).get("canary_fixtures") or {}
        self.create_url: str | None = cfg.get("create_url")
        self.delete_tmpl: str | None = cfg.get("delete_url_template")

    @property
    def available(self) -> bool:
        return bool(self.create_url) and self.profile != "safe"

    def marker(self, role: str) -> str:
        """Unique, obviously-synthetic marker embedded in each canary."""
        return f"sentinel-canary-{self.scan_id[:8]}-{role}"

    def setup(self) -> dict[str, list[dict]]:
        """Create one canary object per logged-in role. Returns role -> objects."""
        if not self.available:
            log.info("canary fixtures disabled (safe profile or no fixture config)")
            return {}
        base = self.sessions.base_url
        url = urljoin(base + "/", self.create_url.lstrip("/"))
        for role in self.sessions.roles:
            if role == "anonymous" or role not in self.sessions.logged_in_roles():
                continue
            self.check_alive()
            body = {"name": self.marker(role), "marker": self.marker(role), "role": role}
            try:
                r = self.sessions.request(role, "POST", url, json=body)
            except Exception as exc:  # noqa: BLE001 - fixtures are best-effort
                log.warning("canary create failed for role %s: %s", role, type(exc).__name__)
                continue
            if r.status_code not in (200, 201):
                log.warning("canary create for role %s -> HTTP %s", role, r.status_code)
                continue
            try:
                data = r.json()
            except Exception:
                log.warning("canary create for role %s returned non-JSON", role)
                continue
            cid = data.get("id")
            raw_url = data.get("url")
            if raw_url and "://" not in raw_url:
                # Fixture endpoints may return a path; resolve against the target base.
                raw_url = urljoin(base + "/", raw_url.lstrip("/"))
            curl = raw_url or (f"{url.rstrip('/')}/{cid}" if cid else None)
            if cid and curl:
                self.canaries.setdefault(role, []).append(
                    {"id": cid, "url": curl, "marker": self.marker(role),
                     "name": self.marker(role)})
                log.info("canary created for role %s: id=%s", role, cid)
        return self.canaries

    def teardown(self) -> dict:
        """Delete all canaries created by this scan. Best-effort."""
        if not self.delete_tmpl or self.profile == "safe":
            return {"deleted": 0, "failed": 0, "skipped": True}
        base = self.sessions.base_url
        deleted = failed = 0
        for role, items in list(self.canaries.items()):
            for c in items:
                try:
                    self.check_alive()
                except Exception:
                    break
                url = urljoin(base + "/", self.delete_tmpl.format(id=c["id"]).lstrip("/"))
                try:
                    r = self.sessions.request(role, "DELETE", url)
                    if r.status_code < 400:
                        deleted += 1
                    else:
                        failed += 1
                except Exception:
                    failed += 1
        self.canaries.clear()
        log.info("canary teardown: deleted=%d failed=%d", deleted, failed)
        return {"deleted": deleted, "failed": failed, "skipped": False}
