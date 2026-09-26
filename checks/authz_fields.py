"""Mass assignment / object-property authorization (OWASP API6:2023).

Attempts to write restricted fields (`role`, `is_admin`, ...) through
customer-authorized write endpoints (`auth_config["write_endpoints"]`) using
harmless canary values, then re-reads to see whether the value persisted.

Scope discipline: writes use inert canary strings, target only the *attacker's
own* test-account record (the roles in auth_config are customer-provisioned
test users), and the original value is restored afterwards on a best-effort
basis. Runs in standard/pentest profiles, never in safe.

write_endpoints entry shape:
    {"url": "/api/profile", "method": "PATCH", "kind": "profile",
     "read_url": "/api/profile"}   # read_url defaults to a GET on url
"""
from __future__ import annotations

import uuid
from urllib.parse import urljoin, urlparse

from .authz_common import http_evidence, summarize_response
from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult

_CANARY_FIELDS = ("role", "is_admin", "isAdmin", "admin", "privilege")


class MassAssignmentCheck(SecurityCheck):
    id = "authz.massassign"
    name = "Mass assignment (restricted field writable)"
    owasp = "API6:2023"
    passive = False
    profiles = {"standard", "pentest"}

    def _write_targets(self, ctx: CheckContext) -> list[dict]:
        if ctx.auth is None:
            return []
        eps = (ctx.auth.auth_config or {}).get("write_endpoints", []) or []
        return [e for e in eps if e.get("kind", "profile") == "profile" and e.get("url")]

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        cands = []
        for w in self._write_targets(ctx):
            url = urljoin(ctx.target_url.rstrip("/") + "/", w["url"].lstrip("/"))
            read_url = urljoin(ctx.target_url.rstrip("/") + "/",
                               (w.get("read_url") or w["url"]).lstrip("/"))
            cands.append(Candidate(url=url, method=str(w.get("method", "PATCH")).upper(),
                                   parameter=None,
                                   meta={"read_url": read_url, "raw": w}))
        return cands

    def _attempt(self, ctx: CheckContext, role: str, cand: Candidate,
                 token: str) -> tuple[str | None, object, object]:
        """Try each canary field; return (field, write_resp, read_resp) on persistence."""
        read_url = cand.meta["read_url"]
        try:
            baseline = ctx.auth.request(role, "GET", read_url)
            base_text = baseline.text or ""
        except Exception:
            return None, None, None
        for field in _CANARY_FIELDS:
            value = f"sentinel-canary-{token}"
            try:
                w = ctx.auth.request(role, cand.method, cand.url, json={field: value})
            except Exception:
                continue
            try:
                r = ctx.auth.request(role, "GET", read_url)
            except Exception:
                continue
            if value in (r.text or ""):
                # Best-effort revert of our own test account's field.
                self._revert(ctx, role, cand, field, base_text)
                return field, w, r
        return None, None, None

    def _revert(self, ctx: CheckContext, role: str, cand: Candidate,
                field: str, base_text: str) -> None:
        try:
            import json as _json
            base = _json.loads(base_text) if base_text.strip().startswith("{") else {}
            original = base.get(field)
            ctx.auth.request(role, cand.method, cand.url, json={field: original})
        except Exception:
            pass

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        if ctx.auth is None:
            return []
        findings: list[RawFinding] = []
        path = urlparse(candidate.url).path
        for role in ctx.auth.logged_in_roles():
            if role == "anonymous":
                continue
            token = uuid.uuid4().hex[:12]
            field, w, r = self._attempt(ctx, role, candidate, token)
            if field is None:
                continue
            findings.append(RawFinding(
                title=f"Mass assignment: role '{role}' can set restricted field '{field}'",
                category=self.owasp, severity="High", confidence="detected",
                asset=ctx.asset, endpoint=candidate.url,
                parameter=field, method=candidate.method,
                description=(f"Authenticated as '{role}', {candidate.method} {path} accepted "
                             f"the restricted field `{field}` with canary value "
                             f"`sentinel-canary-{token}`, and a subsequent read-back showed the "
                             f"value persisted. The endpoint binds client-supplied fields without "
                             f"an allowlist."),
                impact=("Privilege/data-integrity impact: attackers can escalate their own "
                        "privileges (e.g. set role=admin) or tamper with protected object "
                        "properties, depending on which fields the endpoint binds."),
                remediation=("Bind only an explicit allowlist of writable fields per endpoint; "
                             "never mass-bind the request body onto the model. Keep sensitive "
                             "fields (role, is_admin, tenant_id) server-controlled and reject "
                             "unknown fields."),
                references=["https://owasp.org/API-Security/editions/2023/en/0x11-t10/"],
                evidence=[http_evidence(
                    f"massassign-{role}-{field}", candidate.method, candidate.url,
                    getattr(w, "status_code", None), {},
                    f"write {field}=sentinel-canary-{token}\nread-back persisted: yes\n"
                    f"{summarize_response(r)}",
                    {"role": role, "field": field})],
            ))
        return findings

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        if ctx.auth is None:
            return ValidationResult(status="detected", method="write-readback",
                                    detail="No session manager available for re-validation.")
        for w in self._write_targets(ctx):
            url = urljoin(ctx.target_url.rstrip("/") + "/", w["url"].lstrip("/"))
            if url != raw.endpoint:
                continue
            cand = Candidate(url=url, method=str(w.get("method", "PATCH")).upper(),
                             meta={"read_url": urljoin(
                                 ctx.target_url.rstrip("/") + "/",
                                 (w.get("read_url") or w["url"]).lstrip("/"))})
            for role in ctx.auth.logged_in_roles():
                if role == "anonymous":
                    continue
                field, _w, r = self._attempt(ctx, role, cand, uuid.uuid4().hex[:12])
                if field == raw.parameter:
                    return ValidationResult(
                        status="confirmed", method="write-readback",
                        detail=(f"Second observation: role '{role}' re-wrote restricted field "
                                f"'{field}' with a fresh canary and it persisted "
                                f"({summarize_response(r)})."))
        return ValidationResult(status="detected", method="write-readback",
                                detail="Restricted-field write did not reproduce on re-validation.")
