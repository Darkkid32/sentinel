"""BOLA / IDOR via cross-role canary objects (OWASP API1:2023).

Scan setup creates one inert canary object per role (see worker/canary.py).
This check has every *other* role request each role's canary: an HTTP 200
containing the victim's unique marker is controlled proof of broken
object-level authorization — the endpoint performs no ownership check.

PoI framing: canaries are synthetic marker objects created for the scan and
deleted at teardown. No real user data is ever used as a cross-access target.
Without canary fixtures (no fixture config, or safe profile) the check stays
silent rather than guessing at ownership.
"""
from __future__ import annotations

from .authz_common import http_evidence, summarize_response
from .base import Candidate, CheckContext, RawFinding, SecurityCheck, ValidationResult


class BolaCheck(SecurityCheck):
    id = "authz.bola"
    name = "BOLA / IDOR (cross-role canary)"
    owasp = "API1:2023"
    passive = False
    profiles = {"standard", "pentest"}

    def discover(self, ctx: CheckContext) -> list[Candidate]:
        if ctx.auth is None:
            return []
        cands: list[Candidate] = []
        roles = [r for r in ctx.roles if r != "anonymous"]
        for victim, items in (ctx.canaries or {}).items():
            for canary in items:
                for attacker in roles:
                    if attacker == victim:
                        continue
                    cands.append(Candidate(
                        url=canary["url"], method="GET",
                        parameter=f"canary:{canary['id']}",
                        meta={"attacker": attacker, "victim": victim,
                              "marker": canary["marker"], "canary_id": canary["id"]}))
        return cands

    def _cross_read(self, ctx: CheckContext, attacker: str, url: str, marker: str):
        """Attacker reads the victim's canary. Returns (response, marker_present)."""
        r = ctx.auth.request(attacker, "GET", url)
        return r, (r.status_code == 200 and marker in (r.text or ""))

    def test(self, ctx: CheckContext, candidate: Candidate) -> list[RawFinding]:
        if ctx.auth is None:
            return []
        m = candidate.meta
        attacker, victim, marker = m["attacker"], m["victim"], m["marker"]
        try:
            r, hit = self._cross_read(ctx, attacker, candidate.url, marker)
        except Exception:
            return []
        if not hit:
            return []
        evidence = [http_evidence(
            f"attacker-{attacker}", "GET", candidate.url, r.status_code,
            dict(r.request.headers), r.text,
            {"attacker_role": attacker, "victim_role": victim,
             "note": f"role '{attacker}' read role '{victim}'s canary object"})]
        # Control: the owner reads their own canary (proves the object/marker are valid).
        try:
            rc = ctx.auth.request(victim, "GET", candidate.url)
            evidence.append(http_evidence(
                f"owner-control-{victim}", "GET", candidate.url, rc.status_code,
                dict(rc.request.headers), rc.text,
                {"role": victim, "note": "owner control: victim reads own canary"}))
        except Exception:
            pass
        return [RawFinding(
            title=f"BOLA: role '{attacker}' can read '{victim}' object {m['canary_id']}",
            category=self.owasp, severity="High", confidence="detected",
            asset=ctx.asset, endpoint=candidate.url,
            parameter=candidate.parameter, method="GET",
            description=(f"Authenticated as '{attacker}', GET {candidate.url} returned "
                         f"HTTP 200 containing '{victim}'s unique canary marker. The endpoint "
                         f"enforces no object-level ownership check: any authenticated user can "
                         f"read any other user's object by identifier."),
            impact=("Cross-tenant data exposure. Object identifiers are enumerable and "
                    "unprotected: an attacker can harvest other users' records at scale."),
            remediation=("Enforce object-level authorization on every read path: verify the "
                         "requested object belongs to the caller's tenant/user *before* "
                         "returning it (deny with 403, or 404 to avoid oracle). Prefer "
                         "non-enumerable, indirect object references."),
            references=["https://owasp.org/API-Security/editions/2023/en/0x11-t10/"],
            evidence=evidence,
        )]

    def validate(self, ctx: CheckContext, raw: RawFinding) -> ValidationResult:
        # Independent second observation: re-run the cross-role read.
        if ctx.auth is None:
            return ValidationResult(status="detected", method="cross-role-canary",
                                    detail="No session manager available for re-validation.")
        for victim, items in (ctx.canaries or {}).items():
            for canary in items:
                if canary["url"] != raw.endpoint:
                    continue
                for attacker in ctx.roles:
                    if attacker in ("anonymous", victim):
                        continue
                    try:
                        r, hit = self._cross_read(ctx, attacker, canary["url"], canary["marker"])
                    except Exception:
                        continue
                    if hit:
                        return ValidationResult(
                            status="confirmed", method="cross-role-canary-reread",
                            detail=(f"Second observation: role '{attacker}' re-read "
                                    f"'{victim}'s canary ({summarize_response(r)}); "
                                    f"unique marker present in body."))
        return ValidationResult(status="detected", method="cross-role-canary-reread",
                                detail="Cross-role read did not reproduce on re-validation.")
