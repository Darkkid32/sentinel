"""Plugin registry. Add new checks here (and only here) to extend the engine."""
from __future__ import annotations

from .base import (
    Budget,
    Candidate,
    CheckContext,
    Confidence,
    EvidenceBlob,
    EvidenceStore,
    RawFinding,
    SecurityCheck,
    Severity,
    TrafficSample,
    ValidationResult,
)
from .authz_fields import MassAssignmentCheck
from .bfla import BflaCheck
from .bola import BolaCheck
from .cmdi import CommandInjectionCheck
from .cookies import CookieFlagsCheck
from .cors import CorsCheck
from .headers import SecurityHeadersCheck
from .info_disclosure import InfoDisclosureCheck
from .open_redirect import OpenRedirectCheck
from .path_traversal import PathTraversalCheck
from .priv_esc import PrivEscCheck
from .sqli import SqlInjectionCheck
from .ssrf import SsrfCheck
from .ssti import SstiCheck
from .tls_check import TlsCheck
from .xxe import XxeCheck
from .xss import XssCheck

__all__ = [
    "Budget", "Candidate", "CheckContext", "Confidence", "EvidenceBlob", "EvidenceStore",
    "RawFinding", "SecurityCheck", "Severity", "TrafficSample", "ValidationResult",
    "REGISTRY", "get_checks",
]

REGISTRY: list[type[SecurityCheck]] = [
    SecurityHeadersCheck,
    CookieFlagsCheck,
    CorsCheck,
    TlsCheck,
    InfoDisclosureCheck,
    OpenRedirectCheck,
    # Phase 2: authorization engine
    BolaCheck,
    BflaCheck,
    MassAssignmentCheck,
    PrivEscCheck,
    # Phase 3: injection checks (canary-only PoI)
    SqlInjectionCheck,
    SsrfCheck,
    SstiCheck,
    PathTraversalCheck,
    XxeCheck,
    XssCheck,
    CommandInjectionCheck,  # pentest profile only; detected-never-confirmed
]


def get_checks(profile: str) -> list[SecurityCheck]:
    """Instantiate checks allowed in the given scan profile."""
    return [cls() for cls in REGISTRY if profile in cls.profiles]
