"""Browser-worker: Playwright render service.

POST /render {url, allowed_domains, timeout_ms} -> captured traffic, DOM links,
forms, cookies, storage keys and console errors.

POST /xss-validate {url, allowed_domains, marker, timeout_ms, post_setup} ->
renders the URL in an isolated browser context and reports whether the
canary marker was *executed* as JavaScript (console message or dialog).
On execution a screenshot is captured. Only actual execution counts —
reflection alone never validates.

The service re-validates every URL against the caller-supplied allowlist
(defense in depth: the worker tier already enforces it via EgressGuard).
Each render uses an isolated browser context.

Environment:
  SENTINEL_CHROMIUM_EXECUTABLE — path to a Chromium binary (defaults to the
      Playwright-bundled browser; the smoke-test lab sets this explicitly).
  SENTINEL_ALLOW_PRIVATE_IPS   — when "true", the worker may render
      loopback/private URLs (loopback-only lab; never in production).
"""
from __future__ import annotations

import base64
import os

from playwright.sync_api import sync_playwright
from pydantic import BaseModel, Field

from common.config import get_settings
from common.net import (DnsPin, EgressBlocked, EgressCtx, EgressGuard,
                        pinned_httpx_client)

from browser_worker.egress_proxy import EgressProxy

from fastapi import FastAPI, HTTPException

app = FastAPI(title="Sentinel browser-worker", version="0.4.0")

_BODY_SNIPPET = 4096
# Response bodies bigger than this are not read into the worker at all (the
# render only keeps a 4KB snippet anyway). Stops a hostile page from making
# the worker buffer a 100MB+ body just to truncate it.
_BODY_SKIP_BYTES = 5_000_000


def _install_egress_route(ctx, guard, pin=None):
    """Abort every browser request that fails the scan's EgressGuard.

    The entry URL is checked by the caller, but Chromium follows
    server-side redirects and loads attacker-controlled subresources on its
    own. The old on_response filter only hid out-of-scope responses from
    the captured results — it did NOT stop the request from being made,
    so a hostile page could still make the worker fetch internal/metadata
    URLs (classic SSRF via the browser). Intercepting at request time
    closes that: blocked targets are never fetched.

    The route check runs against the render's DnsPin (same pin the egress
    proxy dials with), so the route-time policy answer and the proxy's
    connect-time answer cannot diverge. Routing fires before proxying, so
    this stays effective with the egress proxy in place (verified by
    scripts/test_browser_dns_pinning.py).
    """

    def _on_route(route):
        try:
            guard.check_url(route.request.url, pin=pin)
        except EgressBlocked:
            try:
                route.abort()
            except Exception:
                pass
            return
        try:
            route.continue_()
        except Exception:
            pass

    ctx.route("**/*", _on_route)


def _render_pin(req) -> DnsPin:
    """Per-render DnsPin, seeded with the scan worker's pinned answers.

    Hosts the scan already resolved (crawl/discovery/checks) reuse the
    scan's pinned IPs verbatim; hosts first seen by the browser (redirects,
    subresources, JS-discovered URLs) are resolved once here and pinned for
    the render's lifetime. resolve_and_authorize_target() evaluates the
    egress policy on the pinned answer and dials that same answer, so there
    is no check-time/connect-time TOCTOU in the browser stack.
    """
    pin = DnsPin()
    pin.seed(req.dns_pin)  # fail closed (EgressBlocked) on malformed seeds
    return pin


def _read_snippet(resp):
    try:
        clen = resp.headers.get("content-length")
        if clen and int(clen) > _BODY_SKIP_BYTES:
            return ""
        return resp.text()[:_BODY_SNIPPET]
    except Exception:
        return ""


def _chromium_kwargs() -> dict:
    exe = os.environ.get("SENTINEL_CHROMIUM_EXECUTABLE", "").strip()
    if exe:
        return {"executable_path": exe}
    return {}


def _allow_private() -> bool:
    try:
        return bool(get_settings().allow_private_ips)
    except Exception:
        return False


class RenderRequest(BaseModel):
    url: str
    allowed_domains: list[str] = Field(default_factory=list)
    timeout_ms: int = Field(default=30000, le=120000)
    # Cross-process pin handoff: host -> pinned IPs from the scan worker's
    # DnsPin. The browser worker seeds its per-render pin with these, so
    # Chromium dials the scan's pinned answers for already-resolved hosts
    # instead of consulting its own resolver.
    dns_pin: dict[str, list[str]] | None = None


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinel-browser-worker"}


@app.post("/render")
def render(req: RenderRequest):
    guard = EgressGuard(req.allowed_domains, allow_private=_allow_private())
    try:
        pin = _render_pin(req)
    except EgressBlocked as exc:
        # Malformed cross-process pin seed: client error, fail closed.
        raise HTTPException(status_code=400, detail=f"bad dns_pin seed: {exc}")
    try:
        # Pinned entry check: the same pin the proxy dials with, so the
        # entry-URL policy answer cannot diverge from the connect answer.
        guard.check_url(req.url, pin=pin)
    except EgressBlocked as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    captured: list[dict] = []
    console_errors: list[str] = []
    try:
        # WS-1: every Chromium connection goes through the scan's egress
        # proxy (loopback-only, per-render lifetime). The proxy enforces the
        # DnsPin + egress policy on every request/CONNECT and dials the
        # pinned IP; Chromium's own resolver is never consulted for a dial
        # target. --disable-quic keeps all browser traffic on TCP through
        # the proxy (no UDP/QUIC side channel around it).
        with EgressProxy(guard, pin) as proxy:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    proxy={"server": proxy.url},
                    args=["--no-sandbox", "--disable-dev-shm-usage",
                          "--disable-quic"],
                    **_chromium_kwargs())
                return _render_with_browser(browser, req, guard, pin,
                                            captured, console_errors)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"render failed: {exc}")


def _render_with_browser(browser, req: RenderRequest, guard: EgressGuard,
                         pin: DnsPin, captured: list[dict],
                         console_errors: list[str]) -> dict:
    try:
        ctx = browser.new_context(ignore_https_errors=False)
        _install_egress_route(ctx, guard, pin)
        page = ctx.new_page()

        def on_response(resp):
            try:
                url = resp.url
                if not url.startswith(("http://", "https://")):
                    return
                # Pinned: the capture filter must not consult DNS outside
                # the render's pin (a flipped answer here would be a
                # check-time/connect-time divergence of its own).
                guard.check_url(url, pin=pin)
                body = _read_snippet(resp)
                captured.append({
                    "method": resp.request.method, "url": url,
                    "status": resp.status,
                    "req_headers": dict(resp.request.headers),
                    "resp_headers": dict(resp.headers),
                    "body_snippet": body,
                })
            except EgressBlocked:
                pass
            except Exception:
                pass

        page.on("response", on_response)
        page.on("console", lambda m: console_errors.append(m.text[:500]) if m.type == "error" else None)
        page.on("pageerror", lambda e: console_errors.append(str(e)[:500]))
        try:
            resp = page.goto(req.url, wait_until="networkidle", timeout=req.timeout_ms)
            status = resp.status if resp else None
            final_url = page.url
        except Exception as exc:
            return {"url": req.url, "error": str(exc)[:500], "requests": []}

        links = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
        forms = page.evaluate(
            """() => Array.from(document.forms).map(f => ({
                action: f.action, method: (f.method || 'GET').toUpperCase(),
                inputs: Array.from(f.elements).map(e => e.name).filter(Boolean)
            }))""")
        cookies = ctx.cookies()
        try:
            local_keys = page.evaluate("() => Object.keys(localStorage)")
            session_keys = page.evaluate("() => Object.keys(sessionStorage)")
        except Exception:
            local_keys, session_keys = [], []
    finally:
        try:
            browser.close()
        except Exception:
            pass

    return {
        "url": req.url, "final_url": final_url, "status": status,
        "requests": captured, "links": links, "forms": forms,
        "cookies": [{"name": c["name"], "secure": c.get("secure"),
                     "httpOnly": c.get("httpOnly"), "sameSite": c.get("sameSite")} for c in cookies],
        "storage": {"localStorage": local_keys, "sessionStorage": session_keys},
        "console_errors": console_errors[:20],
    }


class XssValidateRequest(BaseModel):
    """Render a candidate page and prove whether the canary marker executed.

    marker: the exact token the payload logs (e.g. SENTINEL_XSS_<hex>).
    post_setup: optional {"url": ..., "data": {...}} form-POST performed first
        (stored-XSS flow: plant the payload, then render the display page).
    """
    url: str
    allowed_domains: list[str] = Field(default_factory=list)
    marker: str = Field(min_length=8, max_length=128)
    timeout_ms: int = Field(default=30000, le=120000)
    post_setup: dict | None = None
    # Cross-process pin handoff (see RenderRequest.dns_pin).
    dns_pin: dict[str, list[str]] | None = None


@app.post("/xss-validate")
def xss_validate(req: XssValidateRequest):
    guard = EgressGuard(req.allowed_domains, allow_private=_allow_private())
    # One pin per xss-validate call, seeded with the scan worker's pinned
    # answers, shared by the entry/setup checks, the plant step and the
    # browser phase.
    try:
        pin = _render_pin(req)
    except EgressBlocked as exc:
        raise HTTPException(status_code=400, detail=f"bad dns_pin seed: {exc}")
    try:
        guard.check_url(req.url, pin=pin)
    except EgressBlocked as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    setup_url = (req.post_setup or {}).get("url", "")
    if setup_url:
        try:
            guard.check_url(setup_url, pin=pin)
        except EgressBlocked as exc:
            raise HTTPException(status_code=403, detail=f"post_setup blocked: {exc}")

    console_hits: list[str] = []
    dialogs: list[str] = []
    # Stored-XSS plant step: plain HTTP POST, no JS needed. Goes through the
    # central egress primitive (NOT Playwright's resolver): the guard's
    # policy is evaluated against the pinned DNS answer and the POST dials
    # that same answer -- no check/connect race. Redirects are not followed
    # (fail closed), matching the old max_redirects=0 behavior.
    if setup_url:
        setup_client = pinned_httpx_client(
            EgressCtx(guard, pin), timeout=req.timeout_ms / 1000.0)
        try:
            setup_client.post(setup_url,
                              data=(req.post_setup or {}).get("data", {}))
        except Exception:
            pass
        finally:
            setup_client.close()
    try:
        # WS-1: the browser phase runs behind the scan's egress proxy, same
        # as /render (see above): pinned DNS + egress policy on every
        # request/CONNECT, TLS end-to-end through blind CONNECT tunnels.
        with EgressProxy(guard, pin) as proxy:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    proxy={"server": proxy.url},
                    args=["--no-sandbox", "--disable-dev-shm-usage",
                          "--disable-quic"],
                    **_chromium_kwargs())
                return _xss_validate_with_browser(browser, req, guard, pin,
                                                  console_hits, dialogs)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"xss-validate failed: {exc}")


def _xss_validate_with_browser(browser, req: XssValidateRequest,
                               guard: EgressGuard, pin: DnsPin,
                               console_hits: list[str],
                               dialogs: list[str]) -> dict:
    try:
        ctx = browser.new_context(ignore_https_errors=False)
        _install_egress_route(ctx, guard, pin)
        page = ctx.new_page()
        # Deterministic execution signals: the canary marker appearing in
        # a console message, or inside a dialog (alert/confirm/prompt).
        page.on("console", lambda m: console_hits.append(m.text[:500])
                if req.marker in m.text else None)

        def on_dialog(d):
            try:
                dialogs.append(d.message[:500])
            finally:
                try:
                    d.dismiss()
                except Exception:
                    pass

        page.on("dialog", on_dialog)
        try:
            page.goto(req.url, wait_until="networkidle", timeout=req.timeout_ms)
            page.wait_for_timeout(1500)  # let deferred handlers/event code run
        except Exception as exc:
            return {"url": req.url, "executed": False,
                    "error": str(exc)[:500], "console_hits": [], "dialogs": []}
        executed = bool(console_hits) or any(req.marker in d for d in dialogs)
        shot_b64 = ""
        if executed:
            try:
                shot_b64 = base64.b64encode(page.screenshot()).decode("ascii")
            except Exception:
                shot_b64 = ""
    finally:
        try:
            browser.close()
        except Exception:
            pass

    return {
        "url": req.url, "executed": executed,
        "console_hits": console_hits[:10], "dialogs": dialogs[:10],
        "screenshot_b64": shot_b64,
    }
