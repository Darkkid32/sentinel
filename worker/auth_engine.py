"""Multi-role session manager (Phase 2).

The customer declares test roles in the target's `auth_config`; this engine
establishes and maintains one isolated HTTP session per role (anonymous +
configured roles). Every role session is a GuardedSession, so the EgressGuard
and the payload budget still apply to authenticated traffic.

Credential handling rules (hard requirements):
- Secret values (passwords, tokens) live only in memory for the scan's
  lifetime. They are never written to logs, evidence, audit records or the DB.
- ScanSession rows and stage details carry redacted state only:
  {role, logged_in, method, username, rank}.
- Each role owns its cookie jar / auth headers; sessions never
  cross-contaminate. Anonymous traffic never carries a role's session.

Supported login types:
- form:  GET the login page, detect the login form (password input), POST
          credentials. Works for standard server-rendered logins; SPA/JS-heavy
          logins are a known limitation (Playwright interactive login is a
          Phase 3 upgrade).
- token: static bearer/API token -> Authorization header (or custom header).
- basic: HTTP Basic auth.

auth_config shape (documented in README):
    {
      "roles": [
        {"name": "user", "rank": 10,
         "login": {"type": "form", "login_url": "/login",
                   "username": "alice", "password": "s3cret"}},
        {"name": "admin", "rank": 30,
         "login": {"type": "token", "token": "abc", "scheme": "Bearer"}}
      ],
      "verify_url": "/api/users/me",          # optional: proves the session works
      "seed_urls": ["/api/users/me", ...],    # optional: extra crawl seeds
      "canary_fixtures": {...},               # see worker/canary.py
      "write_endpoints": [...]                # customer-authorized write targets
    }

Secret handling (Phase 4): the preferred store is the encrypted credential
vault (``POST /targets/{id}/credentials`` → Fernet-encrypted at rest via
``common/vault.py``); the orchestrator decrypts it in memory before the
SessionManager ever sees it. Backward compatibility: a legacy plaintext
``auth_config`` JSON is still honored, and any secret field in it may use
``{"env": "VAR_NAME"}`` to pull the value from the environment instead of
the stored JSON (resolved by ``_resolve_secret`` below).

Secret handling (WS-3, current): the worker SHOULD NOT hold
``SENTINEL_VAULT_KEY`` at all. The API decrypts the vault blob at dispatch
and re-seals the plaintext under a per-scan data key
(``common/scan_envelope.py``); the worker receives only that envelope and
``open_scan_envelope`` recovers the plaintext ``auth_config`` dict that this
module consumes. ``{"env": ...}`` refs are resolved by the API at dispatch
in envelope mode. The vault-direct path in
``worker/orchestrator.resolve_target_auth_config`` and the ``_resolve_secret``
env seam below remain ONLY for backward compatibility (dev/tests); they
fail closed under the restricted worker DB role.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin

import requests

from common.net import Budget, EgressGuard, GuardedSession

log = logging.getLogger("sentinel.auth")


def open_scan_envelope(envelope: dict) -> dict:
    """WS-3: decrypt the per-scan credential envelope (worker side).

    Thin seam over ``common.scan_envelope.open_scan_envelope`` — the only
    place the worker recovers credential material from an envelope. Pure
    cryptography: needs no vault key, no settings, no DB. Raises
    ``common.scan_envelope.EnvelopeError`` on tampering/version mismatch.
    """
    from common import scan_envelope as envelope_mod
    return envelope_mod.open_scan_envelope(envelope)


class _FormParser(HTMLParser):
    """Collect HTML forms and their inputs for login-form detection."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {str(k).lower(): v for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action") or "",
                         "method": (a.get("method") or "get").upper(),
                         "inputs": []}
        elif tag == "input" and self._cur is not None and a.get("name"):
            self._cur["inputs"].append(
                {"name": a["name"], "type": (a.get("type") or "text").lower()})

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _pick_login_form(html: str) -> dict | None:
    """Find the login form: the first form containing a password input."""
    parser = _FormParser()
    try:
        parser.feed(html or "")
    except Exception:
        return None
    for form in parser.forms:
        pw = [i for i in form["inputs"] if i["type"] == "password"]
        if not pw:
            continue
        users = [i for i in form["inputs"]
                 if i["type"] in ("text", "email")
                 and any(k in i["name"].lower()
                         for k in ("user", "login", "email", "name", "account"))]
        if not users:
            users = [i for i in form["inputs"] if i["type"] in ("text", "email")][:1]
        if not users:
            continue
        return {"action": form["action"], "method": form["method"],
                "username_field": users[0]["name"],
                "password_field": pw[0]["name"]}
    return None


def _resolve_secret(value: Any) -> Any:
    """Legacy seam: {"env": "VAR"} pulls from the environment.

    Kept for backward compatibility with plaintext ``auth_config`` JSON.
    New credentials should go through the Phase 4 encrypted vault instead.
    """
    if isinstance(value, dict) and set(value.keys()) == {"env"}:
        return os.environ.get(str(value["env"]))
    return value


@dataclass
class RoleSession:
    name: str
    session: GuardedSession
    logged_in: bool = False
    method: str = "none"            # none|form|token|basic
    username: str | None = None     # display name only — never a secret
    rank: int = 0                   # privilege rank; higher == more privileged

    def redacted_state(self) -> dict:
        return {"role": self.name, "logged_in": self.logged_in,
                "method": self.method, "username": self.username,
                "rank": self.rank}


class SessionManager:
    """Owns one isolated GuardedSession per role for a scan."""

    def __init__(self, *, guard: EgressGuard, budget: Budget, base_url: str,
                 auth_config: dict | None, scan_id: str,
                 check_alive=None, rate=None, pin=None):
        self.guard = guard
        self.budget = budget
        self.base_url = base_url.rstrip("/")
        self.auth_config = auth_config or {}
        self.scan_id = scan_id
        self.check_alive = check_alive or (lambda: None)
        self.rate = rate
        self.pin = pin  # per-scan DnsPin: closes the DNS-rebinding TOCTOU
        self._roles: dict[str, RoleSession] = {}
        self._role_cfg: dict[str, dict] = {}
        self.verify_url: str | None = self.auth_config.get("verify_url")

    # ------------------------------------------------------------------ introspection
    @property
    def roles(self) -> list[str]:
        return list(self._roles)

    def get(self, role: str) -> RoleSession | None:
        return self._roles.get(role)

    def logged_in_roles(self) -> list[str]:
        return [n for n, rs in self._roles.items() if rs.logged_in]

    def username(self, role: str) -> str | None:
        rs = self._roles.get(role)
        return rs.username if rs else None

    def rank(self, role: str) -> int:
        rs = self._roles.get(role)
        return rs.rank if rs else 0

    def top_rank(self) -> int:
        return max((rs.rank for rs in self._roles.values()), default=0)

    def redacted_states(self) -> list[dict]:
        return [rs.redacted_state() for rs in self._roles.values()]

    # ------------------------------------------------------------------ establishment
    def establish_all(self) -> dict[str, RoleSession]:
        """Create the anonymous session and log in every configured role."""
        anon = RoleSession(name="anonymous",
                           session=GuardedSession(self.guard, self.budget, kind="active",
                                                  pin=self.pin),
                           logged_in=False, method="none", rank=0)
        self._roles["anonymous"] = anon
        for i, rcfg in enumerate(self.auth_config.get("roles", []) or []):
            name = str(rcfg.get("name") or f"role-{i}")
            if name == "anonymous":
                log.warning("ignoring reserved role name 'anonymous' in auth_config")
                continue
            self.check_alive()
            login = rcfg.get("login", {}) or {}
            ltype = str(login.get("type", "form")).lower()
            rank = int(rcfg.get("rank", (i + 1) * 10))
            rs = RoleSession(name=name,
                             session=GuardedSession(self.guard, self.budget, kind="active",
                                                    pin=self.pin),
                             rank=rank, method=ltype,
                             username=login.get("username"))
            self._role_cfg[name] = rcfg
            try:
                rs.logged_in = self._login(name, rs, login, ltype)
            except Exception as exc:  # noqa: BLE001 - one bad role must not kill the scan
                log.warning("role %s login failed: %s", name, type(exc).__name__)
                rs.logged_in = False
            self._roles[name] = rs
            # NOTE: username is a non-secret display name; secrets are never logged.
            log.info("role %s (rank %d): login %s via %s",
                     name, rank, "ok" if rs.logged_in else "FAILED", ltype)
        return self._roles

    def _login(self, name: str, rs: RoleSession, login: dict, ltype: str) -> bool:
        if ltype == "token":
            token = _resolve_secret(login.get("token"))
            if not token:
                log.warning("role %s: token login has no token value", name)
                return False
            header = str(login.get("header", "Authorization"))
            scheme = str(login.get("scheme", "Bearer"))
            rs.session.headers[header] = f"{scheme} {token}" if scheme else str(token)
            return self._verify(rs)
        if ltype == "basic":
            user = login.get("username")
            pw = _resolve_secret(login.get("password"))
            if not user or pw is None:
                log.warning("role %s: basic login missing username/password", name)
                return False
            rs.session.auth = requests.auth.HTTPBasicAuth(str(user), str(pw))
            return self._verify(rs)
        if ltype == "form":
            return self._form_login(rs, login)
        log.warning("role %s: unknown login type %r", name, ltype)
        return False

    def _form_login(self, rs: RoleSession, login: dict) -> bool:
        username = login.get("username")
        password = _resolve_secret(login.get("password"))
        if username is None or password is None:
            log.warning("form login missing username/password")
            return False
        login_url = urljoin(self.base_url + "/", str(login.get("login_url") or "/login").lstrip("/"))
        self.guard.check_url(login_url)
        if self.rate:
            self.rate.wait()
        page = rs.session.get(login_url)
        form = _pick_login_form(page.text or "")
        if not form:
            log.warning("no login form detected at %s", login_url)
            return False
        action = urljoin(login_url, form["action"] or "")
        self.guard.check_url(action)
        payload = {form["username_field"]: str(username),
                   form["password_field"]: str(password)}
        if self.rate:
            self.rate.wait()
        if (form["method"] or "POST").upper() == "GET":
            resp = rs.session.get(action, params=payload)
        else:
            resp = rs.session.post(action, data=payload)
        # Success heuristics: a session cookie appeared, or the login form is gone.
        # verify_url (when configured) is the authoritative check.
        looks_ok = bool(rs.session.cookies) or _pick_login_form(resp.text or "") is None
        if looks_ok and self.verify_url:
            return self._verify(rs)
        return looks_ok

    def _verify(self, rs: RoleSession) -> bool:
        """Authoritative session check against verify_url (when configured)."""
        if not self.verify_url:
            return True
        url = urljoin(self.base_url + "/", self.verify_url.lstrip("/"))
        try:
            self.guard.check_url(url)
            if self.rate:
                self.rate.wait()
            r = rs.session.get(url, allow_redirects=False)
            return r.status_code < 400
        except Exception:
            return False

    # ------------------------------------------------------------------ request path
    def request(self, role: str, method: str, url: str, **kwargs):
        """Send a request as `role`, with one re-login retry on 401.

        Every request goes through the role's own GuardedSession (its own
        cookie jar / auth headers) — roles never share session state.
        """
        rs = self._roles[role]  # KeyError on unknown role: caller bug, fail loud
        kwargs.setdefault("allow_redirects", False)
        if self.rate:
            self.rate.wait()
        resp = rs.session.request(method, url, **kwargs)
        if resp.status_code == 401 and role != "anonymous" and rs.logged_in:
            cfg = self._role_cfg.get(role, {})
            login = cfg.get("login", {}) or {}
            log.info("role %s got 401; attempting re-login", role)
            if self._login(role, rs, login, str(login.get("type", "form")).lower()):
                if self.rate:
                    self.rate.wait()
                resp = rs.session.request(method, url, **kwargs)
            else:
                rs.logged_in = False
        return resp
