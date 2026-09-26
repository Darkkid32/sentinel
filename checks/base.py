"""SecurityCheck plugin interface.

Every check is a small, independent plugin with four lifecycle hooks:

    discover(ctx) -> candidates     # where could this issue exist?
    test(ctx, candidate) -> findings # probe it (passive checks read captured traffic)
    validate(ctx, raw) -> verdict    # Proof-of-Impact: confirm, don't just detect
    remediate_text(raw) -> str       # developer-facing fix guidance

Phase 1 rule: checks use unique harmless canary values only. No destructive
payloads, no arbitrary command execution. Active checks (passive=False) only
run in the `standard` and `pentest` profiles.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal

from common.evidence import EvidenceStore
from common.net import Budget, DnsPin, EgressGuard, GuardedSession

Severity = Literal["Critical", "High", "Medium", "Low", "Info"]
Confidence = Literal["detected", "confirmed", "false_positive"]


@dataclass
class TrafficSample:
    """One captured HTTP exchange (truncated bodies)."""
    method: str
    url: str
    status: int | None
    req_headers: dict
    resp_headers: dict
    resp_set_cookies: list[str]
    resp_body: str | None
    source: str


@dataclass
class Candidate:
    url: str
    method: str = "GET"
    parameter: str | None = None
    meta: dict = field(default_factory=dict)


@dataclass
class EvidenceBlob:
    kind: str  # request|response|note|screenshot
    filename: str
    data: bytes | str
    meta: dict = field(default_factory=dict)


@dataclass
class RawFinding:
    title: str
    category: str  # e.g. "A05:2025", "API1:2023"
    severity: Severity
    confidence: Confidence
    asset: str
    endpoint: str | None
    parameter: str | None
    method: str | None
    description: str
    impact: str
    remediation: str
    references: list[str] = field(default_factory=list)
    evidence: list[EvidenceBlob] = field(default_factory=list)


@dataclass
class ValidationResult:
    status: Literal["confirmed", "detected", "rejected"]
    method: str
    detail: str = ""


@dataclass
class CheckContext:
    scan_id: str
    asset: str
    target_url: str
    excluded_paths: list[str]
    guard: EgressGuard
    http: GuardedSession          # passive, budget-counted traffic
    active_http: GuardedSession   # active checks; payload budget enforced
    traffic: list[TrafficSample]  # captured during crawl/render/discovery
    evidence: EvidenceStore
    browser: Any | None           # BrowserClient or None when unavailable
    oast: Any                    # OASTProvider (mock in Phase 1)
    budget: Budget
    # --- Phase 3: attack-surface endpoints (url/method/params/discovered_via) ---
    endpoints: list[dict] = field(default_factory=list)
    # --- Phase 2: authorization testing ---
    roles: list[str] = field(default_factory=list)          # e.g. ["anonymous", "user", "manager", "admin"]
    canaries: dict[str, list[dict]] = field(default_factory=dict)  # role -> canary objects
    authz_cells: list[dict] = field(default_factory=list)  # probed (endpoint, method, role, outcome)
    auth: Any = None             # SessionManager or None when auth not configured
    # --- WS-2: per-scan DNS pin for the central egress primitive ------------
    # (resolve-once; None => the primitive uses a per-call pin, which still
    # closes the check/connect race for that call).
    dns_pin: DnsPin | None = None


class SecurityCheck(ABC):
    id: ClassVar[str] = "base"
    name: ClassVar[str] = "Base check"
    owasp: ClassVar[str] = ""
    passive: ClassVar[bool] = True
    profiles: ClassVar[set[str]] = {"safe", "standard", "pentest"}

    @abstractmethod
    def discover(self, ctx: CheckContext) -> list[Candidate]:
        ...

    @abstractmethod
    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        ...

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        return ValidationResult(status="detected", method="passive-observation",
                                detail="No separate PoI validator in Phase 1; finding rests on observed evidence.")

    def remediate_text(self, raw: RawFinding) -> str:
        return raw.remediation


def _is_excluded(url: str, excluded_paths: list[str]) -> bool:
    from urllib.parse import urlparse
    path = urlparse(url).path or "/"
    return any(path.startswith(p) for p in excluded_paths)
