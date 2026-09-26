"""Reconnaissance: crawler + API discovery.

Builds the attack-surface graph: crawls same-allowlist links (BFS, bounded),
extracts forms/params, then hunts for API surface (OpenAPI/Swagger, robots,
sitemaps, JS endpoint patterns). Everything goes through the EgressGuard.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urlunparse

from common.net import EgressBlocked, GuardedSession

_BODY_CAP = 8192

_JS_ENDPOINT = re.compile(r"""["'`](/(?:api|graphql|v\d+|rest)[A-Za-z0-9_\-/{}.$]*?)["'`]""")
_WELL_KNOWN = [
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json",
    "/api/openapi.json", "/api-docs", "/docs/openapi.json",
    "/robots.txt", "/sitemap.xml",
]


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.links.append(a["src"])
        elif tag == "link" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": []}
        elif tag == "input" and self._form is not None and a.get("name"):
            self._form["inputs"].append(a["name"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _strip_fragment(url: str) -> str:
    return urlunparse(urlparse(url)._replace(fragment=""))


class CrawlResult:
    def __init__(self) -> None:
        self.pages: list[dict] = []      # {url, status, headers, set_cookies, body, forms}
        self.js_hints: set[str] = set()  # endpoint-ish strings found in JS


def crawl(start_url: str, guard, session: GuardedSession, excluded_paths: list[str],
          max_pages: int, max_depth: int, deadline_check) -> CrawlResult:
    """Breadth-first crawl bounded by pages, depth, deadline and the allowlist."""
    result = CrawlResult()
    seen: set[str] = set()
    queue: list[tuple[str, int]] = [(start_url, 0)]
    base_netloc = urlparse(start_url).netloc.lower()

    def excluded(url: str) -> bool:
        path = urlparse(url).path or "/"
        return any(path.startswith(p) for p in excluded_paths)

    while queue and len(result.pages) < max_pages:
        deadline_check()
        url, depth = queue.pop(0)
        url = _strip_fragment(url)
        if url in seen or excluded(url):
            continue
        seen.add(url)
        if urlparse(url).netloc.lower() != base_netloc:
            continue  # stay on the target host for the crawler; subdomains via allowlist config
        try:
            r = session.get(url)
        except Exception:
            continue
        # Record every hop of the redirect chain: a 302 with attacker-controlled
        # query params (e.g. open redirects) is itself part of the attack surface.
        chain = list(r.history) + [r]
        final_page: dict | None = None
        for resp in chain:
            ctype = resp.headers.get("Content-Type", "")
            is_final = resp is r
            body = resp.text[:_BODY_CAP] if (is_final and (
                "text" in ctype or "json" in ctype or "javascript" in ctype)) else ""
            try:
                set_cookies = resp.raw.headers.getlist("Set-Cookie")  # type: ignore[attr-defined]
            except Exception:
                set_cookies = []
            page = {"url": resp.url, "status": resp.status_code, "headers": dict(resp.headers),
                    "set_cookies": set_cookies, "body": body, "forms": []}
            result.pages.append(page)
            if is_final:
                final_page = page
        if final_page is None:
            continue
        page = final_page
        ctype = r.headers.get("Content-Type", "")
        if "html" not in ctype or depth >= max_depth:
            continue
        ext = _LinkExtractor()
        try:
            ext.feed(page["body"])
        except Exception:
            continue
        page["forms"] = ext.forms
        for href in ext.links:
            nxt = _strip_fragment(urljoin(r.url, href))
            p = urlparse(nxt)
            if p.scheme in ("http", "https") and nxt not in seen and not excluded(nxt):
                try:
                    guard.check_url(nxt)
                except EgressBlocked:
                    continue
                if p.netloc.lower() == base_netloc:
                    queue.append((nxt, depth + 1))
    return result


def discover_apis(base_url: str, session: GuardedSession, guard, deadline_check) -> list[dict]:
    """Probe well-known API descriptors + robots/sitemap. Returns endpoint dicts."""
    found: list[dict] = []
    for path in _WELL_KNOWN:
        deadline_check()
        url = urljoin(base_url, path)
        try:
            guard.check_url(url)
            r = session.get(url)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        body = r.text[:65536]
        entry: dict = {"url": url, "status": 200, "headers": dict(r.headers),
                       "set_cookies": [], "body": body, "forms": []}
        found.append(entry)
        if path.endswith(".json"):
            for ep in _parse_openapi(body, base_url):
                found.append(ep)
    return found


def _parse_openapi(body: str, base_url: str) -> list[dict]:
    try:
        doc = json.loads(body)
    except Exception:
        return []
    out: list[dict] = []
    paths = doc.get("paths", {}) if isinstance(doc, dict) else {}
    servers = [s.get("url") for s in doc.get("servers", []) if isinstance(s, dict) and s.get("url")]
    prefix = servers[0].rstrip("/") if servers else base_url.rstrip("/")
    if not prefix.startswith("http"):
        prefix = urljoin(base_url, prefix)
    for path, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete"):
            if method in ops:
                out.append({"url": prefix + path, "method": method.upper(),
                            "discovered_via": "openapi", "params": []})
    return out


def extract_js_hints(pages: list[dict]) -> set[str]:
    hints: set[str] = set()
    for p in pages:
        for m in _JS_ENDPOINT.finditer(p.get("body") or ""):
            hints.add(m.group(1))
    return hints


# ---------------------------------------------------------------------------
# Phase 3: GraphQL + WebSocket discovery.
# ---------------------------------------------------------------------------

_GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/graphql/", "/v1/graphql",
                  "/query", "/api/query"]
_INTROSPECTION_QUERY = (
    "query SentinelIntrospection { __schema {"
    " queryType { name fields { name } }"
    " mutationType { name fields { name } }"
    " types { name kind } } }"
)


def _graphql_schema_summary(doc: dict) -> dict:
    """Extract queries/mutations/types from an introspection response."""
    try:
        schema = doc["data"]["__schema"]
    except (KeyError, TypeError):
        return {}
    def _fields(node):
        if not isinstance(node, dict):
            return []
        return [f.get("name") for f in node.get("fields", []) or []
                if isinstance(f, dict) and f.get("name")]
    return {
        "queries": _fields(schema.get("queryType")),
        "mutations": _fields(schema.get("mutationType")),
        "types": [t.get("name") for t in schema.get("types", []) or []
                  if isinstance(t, dict) and t.get("name")][:50],
        "introspection": True,
    }


def discover_graphql(base_url: str, session: GuardedSession, guard,
                     deadline_check) -> list[dict]:
    """Detect GraphQL endpoints via common paths, then run a non-destructive
    introspection query and fold the schema into the attack-surface graph.

    All requests are plain HTTP through the EgressGuard (same enforcement as
    the rest of discovery); introspection only reads the schema. Probes are
    issued through the caller's session, so passing the scan's *active*
    session charges them against the payload budget.
    """
    found: list[dict] = []
    for path in _GRAPHQL_PATHS:
        deadline_check()
        url = urljoin(base_url, path)
        try:
            guard.check_url(url)
        except EgressBlocked:
            continue
        try:
            r = session.post(url, json={"query": "{__typename}"}, timeout=10)
        except Exception:
            continue
        if r.status_code != 200 or "__typename" not in r.text:
            continue
        summary: dict = {"introspection": False}
        params: list[str] = []
        try:
            ri = session.post(url, json={"query": _INTROSPECTION_QUERY}, timeout=15)
            if ri.status_code == 200:
                summary = _graphql_schema_summary(ri.json())
                params = list(summary.get("queries", [])) + list(summary.get("mutations", []))
        except Exception:
            pass
        found.append({
            "url": url, "status": 200, "headers": dict(r.headers),
            "set_cookies": [], "body": r.text[:4096], "forms": [],
            "method": "POST", "discovered_via": "graphql",
            "params": params,
            "meta": {"graphql_schema": summary},
        })
        break  # one GraphQL endpoint per target is the common case
    return found


_WS_PATHS = ["/ws", "/ws/echo", "/socket", "/socket.io/", "/ws/chat",
             "/ws/notifications", "/realtime"]


def discover_websockets(base_url: str, guard, budget, deadline_check,
                        pin=None) -> list[dict]:
    """Detect WebSocket endpoints: connect to common paths and exchange one
    benign ping message. Each probe is charged against the payload budget
    (active class) so probing stays capped.

    Every probe goes through the central egress primitive
    (resolve_and_authorize_target + pinned_websocket_connect): the guard's
    policy is evaluated against the pinned DNS answer and the handshake
    dials that same answer -- no check/connect race. For wss, TLS SNI and
    certificate verification use the original hostname.

    Non-destructive: a single ``{"type":"ping"}``-style message, no auth
    bypass attempts, short timeouts.
    """
    from urllib.parse import urlparse as _up
    try:
        import websockets.sync.client  # noqa: F401 -- optional dependency probe
    except ImportError:
        return []
    from common.net import (EgressBlocked, EgressCtx, pinned_websocket_connect,
                            resolve_and_authorize_target)
    found: list[dict] = []
    parsed = _up(base_url)
    host = parsed.hostname or ""
    tls = parsed.scheme == "https"
    scheme = "wss" if tls else "ws"
    port = parsed.port or (443 if tls else 80)
    for path in _WS_PATHS:
        deadline_check()
        ws_url = f"{scheme}://{host}:{port}{path}"
        try:
            target = resolve_and_authorize_target(ws_url,
                                                  scan_ctx=EgressCtx(guard, pin))
        except EgressBlocked:
            continue
        try:
            budget.charge("active")
        except Exception:
            break  # budget spent: stop probing
        banner = ""
        try:
            with pinned_websocket_connect(target, open_timeout=5,
                                          close_timeout=5) as ws:
                ws.send('{"type":"sentinel-ping","marker":"ws-probe"}')
                try:
                    banner = str(ws.recv(timeout=5))[:300]
                except Exception:
                    banner = ""
        except Exception:
            continue
        found.append({
            "url": ws_url, "status": 101, "headers": {}, "set_cookies": [],
            "body": banner, "forms": [], "method": "WS",
            "discovered_via": "websocket", "params": [],
            "meta": {"ws_banner": banner},
        })
    return found
