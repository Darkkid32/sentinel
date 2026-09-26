"""OAST (out-of-band application security testing) interface + providers.

Phase 3 ships the real callback service (``oast/service.py``) behind this
same interface. Checks only ever touch ``OASTProvider``:

    token = oast.issue_identifier(scan_id)      # unguessable per-scan token
    url   = oast.callback_url(scan_id, token)  # URL the target is induced to fetch
    hits  = oast.poll(scan_id, token)          # interactions observed so far

Safety notes:
- Tokens are minted with ``secrets.token_urlsafe`` and registered with the
  service before use; the service 404s unknown tokens, so stray traffic can
  never pollute a scan's evidence.
- The provider's HTTP calls to the OAST service go through the scan's
  ``EgressGuard`` when one is supplied (the orchestrator always supplies it),
  so even OAST polling cannot exfiltrate anywhere outside the scan scope.
  The OAST service host must therefore be inside the target's allowlist
  (loopback in the lab).
- DNS capture is intentionally out of scope for the bundled service (it would
  need a public wildcard nameserver); HTTP(S) callbacks are the supported
  channel. The interface stays protocol-agnostic for a future DNS provider.
"""
from __future__ import annotations

import logging
import secrets
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

log = logging.getLogger("sentinel.oast")


@dataclass
class OASTInteraction:
    protocol: str  # dns|http|https
    identifier: str
    source_ip: str | None = None
    raw: dict = field(default_factory=dict)


class OASTProvider(ABC):
    @abstractmethod
    def issue_identifier(self, scan_id: str) -> str:
        """Mint a unique callback identifier for a scan."""

    @abstractmethod
    def poll(self, scan_id: str, identifier: str) -> list[OASTInteraction]:
        """Return interactions observed for the identifier since last poll."""

    def callback_url(self, scan_id: str, identifier: str) -> str:
        """Full callback URL the target should be induced to request.

        Default is the mock's non-resolving form; the real provider returns
        the service URL.
        """
        return f"https://{identifier}/"


class MockOASTProvider(OASTProvider):
    """Deterministic stand-in: records identifiers, never observes anything."""

    def __init__(self) -> None:
        self._issued: dict[str, str] = {}

    def issue_identifier(self, scan_id: str) -> str:
        ident = f"scan-{scan_id[:8]}.oast.sentinel.invalid"
        self._issued[scan_id] = ident
        return ident

    def poll(self, scan_id: str, identifier: str) -> list[OASTInteraction]:
        return []  # mock: no interaction observed


class RealOASTProvider(OASTProvider):
    """Provider backed by the real callback service (``oast/service.py``).

    ``issue_identifier`` mints an unguessable token and registers it with the
    service; ``poll`` uses a per-token ``since_id`` cursor so each interaction
    is reported exactly once.
    """

    def __init__(self, base_url: str, api_key: str, guard=None, budget=None,
                 timeout: float = 10.0, pin=None, api_token: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        # WS-3: per-scan API token (minted by the API at dispatch, delivered
        # in the credential envelope). When set it REPLACES the shared
        # master api_key for every service call, so the worker never needs
        # SENTINEL_OAST_API_KEY. The token is scoped to one scan_id and
        # short-lived (see oast/service.py).
        self.api_token = api_token
        self.timeout = timeout
        self._cursors: dict[tuple[str, str], int] = {}
        if guard is not None and budget is not None:
            from common.net import GuardedSession
            # OAST polling is bookkeeping, not payloads: passive budget class.
            self._http = GuardedSession(guard, budget, kind="passive", timeout=timeout,
                                        pin=pin)
        else:
            from common.net import (EgressCtx, EgressGuard, pinned_httpx_client)
            # Standalone (no scan guard): still through the central egress
            # primitive -- http(s) scheme + private-IP DNS policy with
            # resolve-once pinning. The OAST base URL is operator config, so
            # private IPs are allowed here (cluster-local OAST is normal).
            self._http = pinned_httpx_client(
                EgressCtx(EgressGuard.public_only(allow_private=True), pin),
                timeout=timeout)

    def _headers(self) -> dict:
        # Per-scan token wins: the shared master key never leaves the API.
        return {"X-OAST-Key": self.api_token or self.api_key}

    def issue_identifier(self, scan_id: str) -> str:
        token = secrets.token_urlsafe(32)
        try:
            r = self._http.post(f"{self.base_url}/api/tokens",
                                json={"scan_id": scan_id, "token": token},
                                headers=self._headers())
            r.raise_for_status()
        except Exception as exc:
            # Fail closed: without a registered token the check cannot prove
            # anything out-of-band. Surface the error so the check skips.
            raise RuntimeError(f"OAST token registration failed: {exc}") from exc
        self._cursors[(scan_id, token)] = 0
        log.info("oast: issued token for scan %s", scan_id)
        return token

    def callback_url(self, scan_id: str, identifier: str) -> str:
        return f"{self.base_url}/{scan_id}/{identifier}/"

    def poll(self, scan_id: str, identifier: str) -> list[OASTInteraction]:
        cursor = self._cursors.get((scan_id, identifier), 0)
        try:
            r = self._http.get(
                f"{self.base_url}/api/interactions",
                params={"token": identifier, "since_id": cursor},
                headers=self._headers())
            r.raise_for_status()
            payload = r.json()
        except Exception as exc:
            log.warning("oast poll failed for scan %s: %s", scan_id, exc)
            return []
        out: list[OASTInteraction] = []
        for hit in payload.get("interactions", []):
            cursor = max(cursor, int(hit.get("id", cursor)))
            out.append(OASTInteraction(
                protocol=hit.get("protocol", "http"),
                identifier=identifier,
                source_ip=hit.get("source_ip"),
                raw=hit))
        self._cursors[(scan_id, identifier)] = cursor
        return out


def get_oast_provider(name: str, guard=None, budget=None, pin=None,
                      api_token: str | None = None) -> OASTProvider:
    """Instantiate an OAST provider by name.

    ``guard``/``budget`` wire the real provider's service calls through the
    scan's EgressGuard + payload budget (passive class). ``pin`` is the
    scan's DnsPin, closing the DNS-rebinding TOCTOU for OAST service calls.
    ``api_token`` is a per-scan service token (WS-3); when set it replaces
    the shared master key for all service calls.
    """
    if name == "mock":
        return MockOASTProvider()
    if name in ("real", "service", "http"):
        from common.config import get_settings
        s = get_settings()
        return RealOASTProvider(base_url=s.oast_url, api_key=s.oast_api_key,
                                guard=guard, budget=budget, pin=pin,
                                api_token=api_token)
    raise ValueError(f"unknown OAST provider {name!r}")
