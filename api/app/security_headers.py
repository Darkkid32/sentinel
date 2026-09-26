"""HTTP security headers for the Sentinel API/dashboard.

Pure Starlette middleware. Deliberately NOT wired into ``api/app/main.py``
(the auth workstream owns that); import and add it there::

    from api.app.security_headers import SecurityHeadersMiddleware
    app.add_middleware(SecurityHeadersMiddleware)

Header set:
- Content-Security-Policy: restrictive, but allows the dashboard's inline
  <script> block and inline <style>/style="" attributes (the dashboard is a
  single-file SPA with no external resources; see dashboard/index.html).
  Same-origin fetch() calls work via ``connect-src 'self'``.
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY (matches CSP frame-ancestors 'none')
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: camera=(), microphone=(), geolocation=()
- Strict-Transport-Security: only when SENTINEL_ENVIRONMENT=production,
  so local HTTP demos are not bricked by a cached HSTS policy.
"""
from __future__ import annotations

import os

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# The dashboard (dashboard/index.html) is a single-file SPA: one inline
# <script> block, one inline <style> block plus style="" attributes, and
# same-origin fetch() calls. No external scripts, styles, fonts, or frames.
CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

_HSTS = "max-age=31536000; includeSubDomains"


def build_headers(*, environment: str | None = None) -> dict[str, str]:
    """Return the header mapping for the given environment name."""
    env = (environment or os.environ.get("SENTINEL_ENVIRONMENT", "")).lower()
    headers = {
        "Content-Security-Policy": CSP,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }
    if env == "production":
        headers["Strict-Transport-Security"] = _HSTS
    return headers


class SecurityHeadersMiddleware:
    """Starlette middleware factory adding the Sentinel security headers."""

    def __init__(self, app: ASGIApp, *, csp: str | None = None,
                 extra: dict[str, str] | None = None) -> None:
        self.app = app
        self.headers = build_headers()
        if csp is not None:
            self.headers["Content-Security-Policy"] = csp
        if extra:
            self.headers.update(extra)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(raw=message.setdefault("headers", []))
                for name, value in self.headers.items():
                    if name.lower() not in headers:
                        headers.append(name, value)
                message["headers"] = headers.raw
            await send(message)

        await self.app(scope, receive, send_with_headers)
