"""Pydantic request/response schemas for the API."""
from __future__ import annotations

import datetime

from pydantic import BaseModel, ConfigDict, Field


class OrgCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)


class OrgOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str


class ProjectCreate(BaseModel):
    organization_id: str
    name: str = Field(min_length=1, max_length=255)


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str
    name: str


class TargetCreate(BaseModel):
    project_id: str
    name: str = Field(min_length=1, max_length=255)
    url: str = Field(min_length=8, description="Authorized target base URL")
    allowed_domains: list[str] = Field(default_factory=list, description="Egress allowlist; defaults to the URL host")
    excluded_paths: list[str] = Field(default_factory=list, description="Path prefixes the scanner must never touch")
    auth_config: dict | None = Field(default=None, description="Roles/credentials (JSON vault seam; Phase 3: Vault/KMS)")
    notes: str | None = None


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    name: str
    url: str
    allowed_domains: list[str]
    excluded_paths: list[str]
    auth_config: dict | None = None  # redacted on read


class ScanCreate(BaseModel):
    target_id: str
    profile: str = Field(default="standard", pattern="^(safe|standard|pentest)$")
    rate_rps: float = Field(default=5.0, gt=0, le=50)
    max_duration_s: int = Field(default=600, gt=0, le=7200)
    payload_budget: int = Field(default=200, ge=0, le=5000)
    max_pages: int = Field(default=50, gt=0, le=2000)
    max_depth: int = Field(default=3, ge=0, le=10)
    max_authz_cells: int = Field(default=200, ge=0, le=5000,
                                 description="Cap on (endpoint x role x method) matrix probes")


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    target_id: str
    profile: str
    status: str
    risk_score: float | None
    error: str | None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str  # DB id (used by verify-fix); finding_uid is the human reference
    finding_uid: str
    check_id: str
    title: str
    category: str
    severity: str
    confidence: str
    asset: str
    endpoint: str | None
    parameter: str | None
    method: str | None
    description: str
    impact: str
    remediation: str
    references: list[str]
    risk_points: float


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    url: str
    method: str
    discovered_via: str
    params: list[str]


class AuthzCellOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    endpoint_url: str
    method: str
    role: str
    status_code: int | None
    outcome: str


class ScanSessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    role: str
    state: dict  # redacted metadata only — never contains secrets


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    scan_id: str
    format: str
    storage_path: str


class VerificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    finding_id: str
    before_status: str
    after_status: str
    verified: bool
    method: str
    detail: str


# ---------------------------------------------------------------------------
# Phase 4: auth, users, schedules, integrations, trends, diff.
# ---------------------------------------------------------------------------

class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=72)  # bcrypt 72-byte limit


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=10)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class AccessTokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class MeOut(BaseModel):
    id: str
    email: str
    organization_id: str
    role: str


class LogoutIn(BaseModel):
    refresh_token: str = Field(min_length=10)


class SessionOut(BaseModel):
    id: str
    created_at: datetime.datetime | None = None
    last_used_at: datetime.datetime | None = None
    revoked_at: datetime.datetime | None = None
    revoked_reason: str | None = None
    ip: str | None = None
    user_agent: str | None = None


class PasswordResetRequestIn(BaseModel):
    email: str = Field(min_length=3, max_length=255)


class PasswordResetRequestOut(BaseModel):
    ok: bool = True
    # Present ONLY outside production (dev seam). In production the token is
    # delivered via the configured email integration / outbox.
    reset_token: str | None = None
    note: str | None = None


class PasswordResetConfirmIn(BaseModel):
    token: str = Field(min_length=10)
    new_password: str = Field(min_length=8, max_length=72)


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=72)
    role: str = Field(pattern="^(owner|admin|analyst|viewer)$")


class UserUpdate(BaseModel):
    role: str | None = Field(default=None, pattern="^(owner|admin|analyst|viewer)$")
    is_active: bool | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: str
    organization_id: str
    role: str
    is_active: bool


class ProjectMemberAdd(BaseModel):
    user_id: str


class ProjectMemberOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    user_id: str
    user_email: str | None = None


class ScheduleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    # Either interval_seconds or cron must be set (validated in the router).
    interval_seconds: int | None = Field(default=None, ge=60,
                                         description="Run every N seconds (>= 60)")
    cron: str | None = Field(default=None, max_length=128,
                             description="5-field cron expression, e.g. '0 */6 * * *'")
    enabled: bool = True
    profile: str = Field(default="standard", pattern="^(safe|standard|pentest)$")
    config: dict = Field(default_factory=dict,
                         description="Scan config overrides (rate_rps, max_pages, ...)")


class ScheduleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    enabled: bool | None = None
    interval_seconds: int | None = Field(default=None, ge=60)
    cron: str | None = Field(default=None, max_length=128)
    profile: str | None = Field(default=None, pattern="^(safe|standard|pentest)$")
    config: dict | None = None


class ScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    target_id: str
    name: str
    enabled: bool
    interval_seconds: int | None
    cron: str | None
    profile: str
    config: dict
    last_run_at: str | None = None
    next_run_at: str | None = None
    last_scan_id: str | None


class IntegrationCreate(BaseModel):
    kind: str = Field(pattern="^(slack|jira|webhook|email)$")
    name: str = Field(min_length=1, max_length=255)
    enabled: bool = True
    config: dict = Field(default_factory=dict,
                         description="Endpoint config incl. secrets (redacted on read)")
    severity_threshold: str = Field(default="High",
                                    pattern="^(Critical|High|Medium|Low|Info)$")


class IntegrationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    enabled: bool | None = None
    config: dict | None = None
    severity_threshold: str | None = Field(default=None,
                                           pattern="^(Critical|High|Medium|Low|Info)$")


class IntegrationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    kind: str
    name: str
    enabled: bool
    config: dict  # redacted on read
    severity_threshold: str


class OutboxOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str | None
    integration_id: str | None
    kind: str
    target_label: str
    payload: dict
    status: str
    error: str | None


class TrendBucket(BaseModel):
    date: str
    scans: int
    total: int
    by_severity: dict[str, int]


class DiffFinding(BaseModel):
    id: str
    finding_uid: str
    check_id: str
    title: str
    severity: str
    confidence: str
    endpoint: str | None
    fingerprint: str


class ScanDiffOut(BaseModel):
    scan_id: str
    previous_scan_id: str | None
    new: list[DiffFinding]
    recurring: list[DiffFinding]
    resolved: list[DiffFinding]


class CredentialsIn(BaseModel):
    credentials: dict = Field(description="Credential material; encrypted at rest")


# ---------------------------------------------------------------------------
# Phase 8 (WS-2): TOTP MFA.
# ---------------------------------------------------------------------------

class LoginOut(BaseModel):
    """POST /auth/login response.

    Behavior change (WS-2): login is two-step for MFA-enrolled users.
    - No MFA: access_token/refresh_token as before.
    - MFA enrolled: mfa_required=true + mfa_pending_token (NOT a session);
      the client must call POST /auth/mfa/verify with a TOTP or recovery
      code to obtain tokens.
    - MFA mandatory for the role but not enrolled (owner/admin first
      login): mfa_setup_required=true + mfa_pending_token (purpose=enroll);
      the client must complete POST /auth/mfa/enroll/start|confirm before
      any session can be issued.
    """
    mfa_required: bool = False
    mfa_setup_required: bool = False
    mfa_pending_token: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None
    recovery_codes_remaining: int | None = None
    recovery_codes_exhausted: bool = False


class MfaEnrollStartIn(BaseModel):
    # One of the two credentials must be present:
    # - mfa_pending_token (purpose=enroll): fresh-password login, first login
    #   or re-enrollment after the password step;
    # - (no body token) + Bearer access token header: opt-in / re-enrollment
    #   from an active session.
    mfa_pending_token: str | None = Field(default=None, min_length=10)


class MfaEnrollStartOut(BaseModel):
    # Returned ONCE. The API never returns the secret/URI again.
    otpauth_uri: str
    secret: str
    expires_in: int  # seconds until the pending enrollment expires


class MfaEnrollConfirmIn(BaseModel):
    mfa_pending_token: str | None = Field(default=None, min_length=10)
    totp_code: str = Field(min_length=6, max_length=6)


class MfaEnrollConfirmOut(BaseModel):
    ok: bool = True
    # Returned ONCE — the user must store these securely.
    recovery_codes: list[str]


class MfaVerifyIn(BaseModel):
    mfa_pending_token: str = Field(min_length=10)
    totp_code: str | None = Field(default=None, min_length=6, max_length=8)
    recovery_code: str | None = Field(default=None, min_length=8, max_length=32)


class MfaDisableIn(BaseModel):
    # Possession proof: exactly one required. Password-only disable is
    # REFUSED (account-takeover guard — see docs/MFA.md).
    totp_code: str | None = Field(default=None, min_length=6, max_length=8)
    recovery_code: str | None = Field(default=None, min_length=8, max_length=32)


class MfaStatusOut(BaseModel):
    mfa_enabled: bool
    enrolled_at: datetime.datetime | None = None
    recovery_codes_remaining: int = 0
    recovery_codes_exhausted: bool = False
    mfa_required_for_role: bool = False


class MfaRecoveryCodesOut(BaseModel):
    ok: bool = True
    # Returned ONCE.
    recovery_codes: list[str]


class AuditQueryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    organization_id: str | None
    actor: str
    action: str
    detail: dict
    created_at: str | None = None
