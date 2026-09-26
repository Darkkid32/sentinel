"""SQLAlchemy data model. Portable across Postgres (prod) and SQLite (dev/tests).

IDs are uuid4 hex strings generated in Python so the schema needs no
database-specific defaults. Request/response bodies are truncated in the DB;
full evidence lives in the EvidenceStore (object storage / local dir).
"""
from __future__ import annotations

import datetime
import uuid

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Integer, String,
                        Text, UniqueConstraint, func)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _uid() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    pass


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    projects: Mapped[list["Project"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    organization: Mapped["Organization"] = relationship(back_populates="projects")
    targets: Mapped[list["Target"]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Target(Base):
    """An authorized assessment target. Scope + credentials are fixed at creation."""
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    allowed_domains: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    excluded_paths: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # JSON vault seam (Phase 2); TODO(phase3): move to Vault/KMS-backed credential vault.
    # Never log raw values; API reads are recursively redacted.
    auth_config: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Phase 4: Fernet-encrypted credential blob (see common/vault.py). Takes
    # precedence over auth_config when both are set; auth_config is kept for
    # backward compatibility (read old format, write new).
    auth_config_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    project: Mapped["Project"] = relationship(back_populates="targets")
    scans: Mapped[list["Scan"]] = relationship(back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    target_id: Mapped[str] = mapped_column(String(36), ForeignKey("targets.id"), nullable=False)
    profile: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")  # safe|standard|pentest
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")  # queued|running|completed|failed|killed
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    kill_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    target: Mapped["Target"] = relationship(back_populates="scans")
    tasks: Mapped[list["ScanTask"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    endpoints: Mapped[list["Endpoint"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class ScanTask(Base):
    """Pipeline stage bookkeeping for one scan."""
    __tablename__ = "scan_tasks"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    stage: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running")
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    scan: Mapped["Scan"] = relationship(back_populates="tasks")


class Endpoint(Base):
    """One node of the attack-surface graph."""
    __tablename__ = "endpoints"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    discovered_via: Mapped[str] = mapped_column(String(64), nullable=False, default="crawl")
    params: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # Phase 3: discovery-specific metadata (e.g. GraphQL schema summary,
    # WebSocket banner). Nullable JSON.
    meta: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    scan: Mapped["Scan"] = relationship(back_populates="endpoints")


class CapturedTraffic(Base):
    """Truncated HTTP traffic observed during crawl/render/discovery. Bodies capped."""
    __tablename__ = "captured_traffic"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    endpoint_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("endpoints.id"), nullable=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    req_headers: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    req_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    resp_headers: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    resp_set_cookies: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    resp_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="crawl")
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ScanSession(Base):
    """Per-role session state. `state` is REDACTED metadata only (role, method,
    logged_in, rank) — secret values are never persisted."""
    __tablename__ = "scan_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    role: Mapped[str] = mapped_column(String(64), nullable=False, default="anonymous")
    state: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class AuthzCell(Base):
    """One probed cell of the authorization matrix: (endpoint x method x role).

    outcome: allowed|denied|redirect|not_found|error|inconclusive|not_tested
    """
    __tablename__ = "authz_cells"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    endpoint_url: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    role: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Finding(Base):
    """The system contract (spec §17). One row per deduplicated finding."""
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    finding_uid: Mapped[str] = mapped_column(String(16), nullable=False)  # e.g. F-3f9a21
    check_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)  # e.g. A05:2025, API1:2023
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # Critical|High|Medium|Low|Info
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)  # detected|confirmed|false_positive
    asset: Mapped[str] = mapped_column(String(255), nullable=False)
    endpoint: Mapped[str | None] = mapped_column(Text, nullable=True)
    parameter: Mapped[str | None] = mapped_column(String(255), nullable=True)
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    dedup_key: Mapped[str] = mapped_column(String(64), nullable=False)
    # Phase 4: target-stable finding fingerprint (same inputs as dedup_key,
    # which is already scan-independent). Used for "new since last scan"
    # diffing across scans of the same target.
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    risk_points: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # Phase 3: reasoning-layer annotations. ai_summary/ai_remediation are
    # labeled at write time ("[AI-generated] " vs "[Rule-based] "); the LLM
    # never writes confidence or any other assessment field.
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_cluster: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    scan: Mapped["Scan"] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    validations: Mapped[list["Validation"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    remediations: Mapped[list["Remediation"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    verifications: Mapped[list["Verification"]] = relationship(back_populates="finding", cascade="all, delete-orphan")


class Evidence(Base):
    """Pointer to a blob in the EvidenceStore + metadata."""
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("findings.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)  # request|response|screenshot|note
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_path: Mapped[str] = mapped_column(Text, nullable=False)  # relative to evidence dir
    meta: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finding: Mapped["Finding"] = relationship(back_populates="evidence")


class Validation(Base):
    """Proof-of-Impact record: how a finding was validated, and the outcome."""
    __tablename__ = "validations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("findings.id"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # confirmed|detected|rejected
    method: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finding: Mapped["Finding"] = relationship(back_populates="validations")


class Remediation(Base):
    __tablename__ = "remediations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("findings.id"), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # verify-fix loop (Phase 2+)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finding: Mapped["Finding"] = relationship(back_populates="remediations")


class Verification(Base):
    """Verify-fix loop record (Phase 3).

    Re-running a finding's ``validate()`` against the live target produces one
    row: the confidence before/after, whether the fix is verified
    (``after_status == "rejected"`` means the flaw no longer reproduces), the
    validation method used, and when it ran.
    """
    __tablename__ = "verifications"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("findings.id"), nullable=False)
    before_status: Mapped[str] = mapped_column(String(32), nullable=False)
    after_status: Mapped[str] = mapped_column(String(32), nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    method: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finding: Mapped["Finding"] = relationship(back_populates="verifications")


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="html")
    storage_path: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    organization_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Phase 5: tamper-evidence hash chain, per organization_id (NULL org rows
    # form their own chain). prev_hash links to the previous entry_hash in the
    # org's chain ("GENESIS" for the first entry).
    prev_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    entry_hash: Mapped[str | None] = mapped_column(Text, nullable=True)


# ---------------------------------------------------------------------------
# Phase 4: identity, scheduling, integrations.
# ---------------------------------------------------------------------------

#: Role hierarchy, lowest to highest privilege.
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3, "owner": 4}


class User(Base):
    """A Sentinel login. Single-org membership: a user belongs to exactly one
    organization with one role in it. Creating an organization moves the
    creator into it as owner (documented in docs/API.md)."""
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id"), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)  # bcrypt
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="viewer")  # owner|admin|analyst|viewer
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Phase 8 (WS-2): TOTP MFA. The secret is stored Fernet-encrypted at rest
    # (common/mfa.py encrypt_totp_secret); the plaintext exists only in
    # memory during enrollment/verification and is never logged or returned
    # by the API after enrollment completes. pending_totp_secret_enc holds
    # the in-progress enrollment secret until the user confirms it with a
    # valid TOTP code (enrollment is a two-step: start -> confirm).
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_enrolled_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    pending_totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    pending_enrollment_expires_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    organization: Mapped["Organization"] = relationship()


class ProjectMember(Base):
    """Explicit per-project access list.

    Access rule: org owners/admins see every project in their org; analysts
    and viewers only see projects they are members of. The project creator is
    auto-added as a member.
    """
    __tablename__ = "project_members"
    __table_args__ = (UniqueConstraint("project_id", "user_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ScanSchedule(Base):
    """Recurring scan for a target. Either ``interval_seconds`` or ``cron``
    (standard 5-field cron expression, evaluated with croniter) must be set."""
    __tablename__ = "scan_schedules"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    target_id: Mapped[str] = mapped_column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cron: Mapped[str | None] = mapped_column(String(128), nullable=True)
    profile: Mapped[str] = mapped_column(String(32), nullable=False, default="standard")
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)  # scan config overrides
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)  # user id
    last_run_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    target: Mapped["Target"] = relationship()


class Integration(Base):
    """Per-project notification integration. ``config`` holds endpoint
    secrets (webhook URLs, API tokens) — redacted on every API read and never
    written to the audit log."""
    __tablename__ = "integrations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # slack|jira|webhook|email
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # Minimum severity that triggers per-finding dispatch (scan-completion
    # summaries always dispatch). One of Critical|High|Medium|Low|Info.
    severity_threshold: Mapped[str] = mapped_column(String(16), nullable=False, default="High")
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    project: Mapped["Project"] = relationship()


# ---------------------------------------------------------------------------
# Phase 5: server-side session lifecycle (refresh-token rotation, reuse
# detection, revocation) + password reset.
# ---------------------------------------------------------------------------

class AuthSession(Base):
    """A token family: all refresh tokens descended from one login.

    The refresh JWT carries ``fam`` (this row's id) and ``jti`` (the id of the
    specific token). Only the SHA-256 of the latest valid ``jti`` is stored
    (``current_token_hash``) — raw refresh tokens never touch the database.
    Rotation: each /auth/refresh mints a new jti and overwrites
    ``current_token_hash``. Presenting a validly-signed token whose jti does
    NOT match ``current_token_hash`` means the token was already rotated =>
    reuse detected => the whole family is revoked immediately.
    """
    __tablename__ = "auth_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    current_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # sha256 hex of latest jti
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)  # logout|reuse_detected|password_reset|admin
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    user: Mapped["User"] = relationship()


class PasswordResetToken(Base):
    """Single-use, expiring password-reset token. Only the SHA-256 hash is
    stored; the raw token is delivered out-of-band (email integration, or the
    dev-seam response field outside production)."""
    __tablename__ = "password_reset_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)  # sha256 hex
    expires_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    user: Mapped["User"] = relationship()


class IntegrationOutbox(Base):
    """Dispatch record. In stub mode (SENTINEL_INTEGRATIONS_STUB=true, the
    default) dispatches are *recorded* here instead of hitting the network;
    in live mode each attempt is also recorded (sent/failed)."""
    __tablename__ = "integration_outbox"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    project_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    integration_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    target_label: Mapped[str] = mapped_column(String(255), nullable=False, default="")  # redacted destination label
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="recorded")  # recorded|sent|failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ---------------------------------------------------------------------------
# Phase 8 (WS-2): TOTP MFA recovery codes.
# ---------------------------------------------------------------------------

class MfaRecoveryCode(Base):
    """Single-use TOTP recovery code. Only the SHA-256 of the normalized code
    is stored (``code_hash``); plaintext codes are shown to the user exactly
    once at generation time and never persisted, never logged. A code is
    consumed by setting ``used_at`` — the row stays for auditability."""
    __tablename__ = "mfa_recovery_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)  # sha256 hex, globally unique
    used_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    user: Mapped["User"] = relationship()
