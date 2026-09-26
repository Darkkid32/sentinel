"""Intentionally-misconfigured demo target for Sentinel smoke tests.

DO NOT deploy to the public internet. It deliberately exhibits:
- missing security headers, verbose Server/X-Powered-By banners
- session cookie without Secure/HttpOnly/SameSite
- CORS Access-Control-Allow-Origin: * (with credentials on /api/me)
- open redirect at /go?next=
- stack trace on /debug, source-map reference in /static/app.js
- robots.txt disclosing /admin and /backup
- a couple of JSON API endpoints + an HTML comment form (stored, reflected)

Phase 3 adds sandboxed injection flaws (each toggleable via /scan-admin/flaws
for the verify-fix loop): SQLi search (/search), SSRF webhook (/api/webhook,
loopback-only), SSTI (/greet, arithmetic-only evaluator), path traversal
(/files, sandbox-confined, per-scan canary via /scan-fixtures), XXE (/api/xml,
loopback entities only), time-simulated CMDi (/ping), reflected + stored XSS
(/echo, /guestbook), and GraphQL with introspection (/graphql) + a WS echo
endpoint (/ws/echo).

Run: uvicorn test_target.app:app --port 8099
"""
from __future__ import annotations

import uuid

from fastapi import FastAPI, Form, Request, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

import html as _html

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def banner_middleware(request: Request, call_next):
    response = await call_next(request)
    # Deliberately chatty banners + deliberately absent security headers.
    response.headers["Server"] = "DemoServer/1.2.3"
    response.headers["X-Powered-By"] = "FastAPI-Demo"
    # Deliberately misconfigured CORS: wildcard origin on every response.
    response.headers["Access-Control-Allow-Origin"] = "*"
    return response


comments: list[str] = []


@app.get("/", response_class=HTMLResponse)
def home():
    items = "".join(f"<li>{c}</li>" for c in comments)
    html = f"""<html><head><title>DemoShop</title></head><body>
<h1>DemoShop (intentionally insecure demo)</h1>
<nav><a href="/login">Login</a> | <a href="/about">About</a> |
<a href="/go?next=/about">Promo link</a> | <a href="/debug">Debug</a> |
<a href="/api/me">API: me</a> | <a href="/search?q=book">Search</a> |
<a href="/greet?name=visitor">Greet</a> | <a href="/echo?msg=hi">Echo</a> |
<a href="/guestbook">Guestbook</a> | <a href="/files?name=readme.txt">Files</a> |
<a href="/webhook">Webhook</a> | <a href="/xml">XML import</a> |
<a href="/graphql">GraphQL</a> | <a href="/ping?host=127.0.0.1">Ping</a></nav>
<h2>Comments</h2><ul>{items}</ul>
<form action="/comment" method="post">
<input name="comment" placeholder="leave a comment"><button>Post</button></form>
<script src="/static/app.js"></script>
</body></html>"""
    resp = HTMLResponse(html)
    # Deliberately missing Secure / HttpOnly / SameSite (set on a plain GET so crawlers see it).
    resp.set_cookie("guest_id", "demo-guest-456")
    return resp


@app.get("/about", response_class=HTMLResponse)
def about():
    return "<html><body><h1>About DemoShop</h1><a href='/'>home</a></body></html>"


@app.get("/login", response_class=HTMLResponse)
def login_form():
    return """<html><body><h1>Login</h1>
<form action="/login" method="post">
<input name="username"><input name="password" type="password"><button>Sign in</button>
</form></body></html>"""


@app.post("/login")
def login(username: str = Form(""), password: str = Form("")):
    # Phase 2: real credential check against seeded test users (see below).
    user = _USERS.get(username)
    if not user or user["password"] != password:
        return JSONResponse({"ok": False, "error": "invalid credentials"}, status_code=401)
    token = uuid.uuid4().hex
    _SESSIONS[token] = username
    resp = JSONResponse({"ok": True, "user": username, "role": user["role"]})
    resp.set_cookie("sessionid", f"sess-{token}")
    return resp


@app.post("/comment")
def comment(comment: str = Form("")):
    comments.append(comment[:500])
    return RedirectResponse("/", status_code=303)


@app.get("/go")
def go(next: str = "/"):  # noqa: A002 - intentional open redirect for the demo
    return RedirectResponse(next, status_code=302)


@app.get("/debug", response_class=PlainTextResponse)
def debug():
    return ("Traceback (most recent call last):\n"
            '  File "/app/demo.py", line 42, in debug\n'
            "    raise RuntimeError('boom')\n"
            "RuntimeError: boom\nDEBUG = True")


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots():
    return "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"


@app.get("/static/app.js", response_class=PlainTextResponse)
def app_js():
    return ('fetch("/api/users").then(r=>r.json()).then(console.log);\n'
            'fetch("/api/orders/123").then(r=>r.json());\n'
            "//# sourceMappingURL=/static/app.js.map\n")


@app.get("/api/users")
def api_users():
    return [{"id": 1, "name": "alice"}, {"id": 2, "name": "bob"}]


@app.get("/api/orders/123")
def api_order():
    return {"id": 123, "total": 42.5, "owner": "alice"}


@app.get("/api/me")
def api_me(request: Request):
    resp = JSONResponse({"user": "alice", "email": "alice@example.com"})
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.get("/api/admin")
def api_admin():
    return JSONResponse({"error": "forbidden"}, status_code=403)


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Phase 2: multi-role demo API with intentional authorization flaws.
#
# Seeded test users (username -> password / role). DO NOT deploy publicly.
# Intentional flaws for the authorization engine to find:
#   * BOLA:  GET /api/orders/{id} and GET /api/scan-canaries/{id} skip the
#            ownership check — any authenticated user can read anyone's object.
#   * BFLA:  GET /api/admin/users checks authentication but NOT role — any
#            logged-in user reaches this admin function.
#   * Mass assignment: PATCH /api/profile binds the `role` field.
#   * Priv-esc: POST /api/users/{username}/promote has no authorization check.
# Properly-behaved control: GET /api/admin/settings returns 403 for non-admins
# (used to verify the scanner distinguishes 403 "blocked" from 404 "missing").
# ---------------------------------------------------------------------------

_USERS: dict[str, dict] = {
    "alice": {"password": "alice-pass", "role": "user", "email": "alice@example.com"},
    "carol": {"password": "carol-pass", "role": "manager", "email": "carol@example.com"},
    "dave": {"password": "dave-pass", "role": "admin", "email": "dave@example.com"},
}
_SESSIONS: dict[str, str] = {}  # session token -> username
_ORDERS: dict[int, dict] = {
    1: {"id": 1, "owner": "alice", "total": 42.5, "item": "book"},
    2: {"id": 2, "owner": "carol", "total": 99.0, "item": "lamp"},
}
_CANARIES: dict[str, dict] = {}  # id -> {id, owner, name, marker}


def _current_user(request: Request) -> str | None:
    raw = request.cookies.get("sessionid", "")
    token = raw[5:] if raw.startswith("sess-") else raw
    return _SESSIONS.get(token)


def _require_user(request: Request) -> str:
    username = _current_user(request)
    if not username:
        raise _unauthorized()
    return username


def _unauthorized():
    from fastapi import HTTPException
    return HTTPException(status_code=401, detail="authentication required")


def _forbidden():
    from fastapi import HTTPException
    return HTTPException(status_code=403, detail="forbidden")


@app.get("/api/users/me")
def api_users_me(request: Request):
    username = _require_user(request)
    u = _USERS[username]
    return {"username": username, "role": u["role"], "email": u["email"]}


@app.get("/api/profile")
def api_profile_get(request: Request):
    username = _require_user(request)
    u = _USERS[username]
    return {"username": username, "role": u["role"], "email": u["email"]}


@app.patch("/api/profile")
async def api_profile_patch(request: Request):
    """INTENTIONAL FLAW: binds the `role` field from the request body."""
    username = _require_user(request)
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    u = _USERS[username]
    if "email" in body:
        u["email"] = str(body["email"])[:200]
    if "role" in body:  # <-- mass-assignment flaw: role is client-controlled
        u["role"] = str(body["role"])[:200]
    return {"username": username, "role": u["role"], "email": u["email"]}


@app.get("/api/orders")
def api_orders_list(request: Request):
    username = _require_user(request)
    return [o for o in _ORDERS.values() if o["owner"] == username]


@app.get("/api/orders/{order_id}")
def api_order_get(order_id: int, request: Request):
    """INTENTIONAL FLAW (BOLA): no ownership check — any authenticated user
    can read any order."""
    _require_user(request)
    order = _ORDERS.get(order_id)
    if not order:
        return JSONResponse({"error": "not found"}, status_code=404)
    return order


@app.get("/api/admin/users")
def api_admin_users(request: Request):
    """INTENTIONAL FLAW (BFLA): authentication required, but no role check —
    any logged-in user can list all users."""
    _require_user(request)
    return [{"username": n, "role": u["role"]} for n, u in _USERS.items()]


@app.get("/api/admin/settings")
def api_admin_settings(request: Request):
    """Properly behaved control: 401 anonymous, 403 non-admin, 200 admin."""
    username = _require_user(request)
    if _USERS[username]["role"] != "admin":
        raise _forbidden()
    return {"settings": {"mfa_required": True}}


@app.post("/api/users/{username}/promote")
async def api_promote(username: str, request: Request):
    """INTENTIONAL FLAW (priv-esc): no authorization check on role changes."""
    _require_user(request)
    if username not in _USERS:
        return JSONResponse({"error": "not found"}, status_code=404)
    try:
        body = await request.json()
    except Exception:
        body = {}
    if isinstance(body, dict) and "role" in body:
        _USERS[username]["role"] = str(body["role"])[:200]
    return {"username": username, "role": _USERS[username]["role"]}


@app.post("/api/scan-canaries", status_code=201)
async def api_canary_create(request: Request):
    """Scan fixture endpoint: creates a canary object owned by the caller."""
    username = _require_user(request)
    try:
        body = await request.json()
    except Exception:
        body = {}
    cid = uuid.uuid4().hex[:8]
    _CANARIES[cid] = {"id": cid, "owner": username,
                      "name": str((body or {}).get("name", ""))[:200],
                      "marker": str((body or {}).get("marker", ""))[:200]}
    return {"id": cid, "url": f"/api/scan-canaries/{cid}",
            "marker": _CANARIES[cid]["marker"]}


@app.get("/api/scan-canaries/{cid}")
def api_canary_get(cid: str, request: Request):
    """INTENTIONAL FLAW (BOLA): any authenticated user can read any canary —
    this is what the BOLA check validates against."""
    _require_user(request)
    obj = _CANARIES.get(cid)
    if not obj:
        return JSONResponse({"error": "not found"}, status_code=404)
    return obj


@app.delete("/api/scan-canaries/{cid}")
def api_canary_delete(cid: str, request: Request):
    """Teardown: owner or admin may delete a canary."""
    username = _require_user(request)
    obj = _CANARIES.get(cid)
    if not obj:
        return JSONResponse({"error": "not found"}, status_code=404)
    if obj["owner"] != username and _USERS[username]["role"] != "admin":
        raise _forbidden()
    del _CANARIES[cid]
    return {"deleted": cid}


# ---------------------------------------------------------------------------
# Phase 3: intentional injection flaws for the Sentinel injection checks.
#
# DO NOT deploy publicly. Every flaw below is sandboxed so the demo cannot be
# weaponized:
#   * SQLi:    simulated SQL evaluation over an in-memory list — no real DB,
#              no stacked queries, no data beyond the demo catalog.
#   * SSRF:    server-side fetch restricted to loopback hosts ONLY (enforced
#              in this app); anything else is refused with 400.
#   * SSTI:    user input "rendered as a template" but the evaluator only
#              computes integer arithmetic — no code execution possible.
#   * Traversal: path traversal works ONLY inside a dedicated sandbox dir;
#              any resolved path outside it is refused with 403. The readable
#              canary file is planted per-scan via /scan-fixtures.
#   * XXE:     external entities resolved ONLY for http(s) URLs on loopback
#              hosts; file:// and everything else is refused. No file access.
#   * CMDi:    the "command" is never executed — a `sleep N` pattern in input
#              only delays the response (capped), simulating time-based CMDi.
#   * XSS:     reflected (/echo) and stored (/guestbook) raw reflection.
#   * GraphQL: /graphql with introspection enabled.
#
# FLAWS toggles let the verify-fix loop simulate remediation: POST
# /scan-admin/flaws {"sqli": false} disables the flaw (demo only).
# ---------------------------------------------------------------------------

import re as _re
import time as _time
from pathlib import Path as _Path

FLAWS: dict[str, bool] = {
    "sqli": True, "ssrf": True, "ssti": True, "traversal": True,
    "xxe": True, "cmdi": True, "xss_reflected": True, "xss_stored": True,
    "graphql_introspection": True,
}

_SANDBOX = _Path("/tmp/sentinel-demo-sandbox")
_SANDBOX.mkdir(parents=True, exist_ok=True)
(_SANDBOX / "canaries").mkdir(exist_ok=True)
# The /files endpoint serves from public/; canaries/ is a sibling so that
# "../canaries/<scan>.txt" demonstrates traversal while the resolved-path
# check below still confines everything inside _SANDBOX.
_FILE_BASE = _SANDBOX / "public"
_FILE_BASE.mkdir(exist_ok=True)
(_FILE_BASE / "readme.txt").write_text(
    "DemoShop file sandbox. Scan-planted canaries live in ../canaries/.\n")

_CATALOG = [
    {"id": 1, "name": "book", "price": 12.5},
    {"id": 2, "name": "lamp", "price": 99.0},
    {"id": 3, "name": "keyboard", "price": 45.0},
]


@app.post("/scan-admin/flaws")
async def scan_admin_flaws(request: Request):
    """DEMO ONLY: toggle intentional flaws to simulate remediation.

    Used by the verify-fix smoke test (break-fix cycle). Never expose publicly.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    updated = {}
    for k, v in (body or {}).items():
        if k in FLAWS and isinstance(v, bool):
            FLAWS[k] = v
            updated[k] = v
    return {"flaws": dict(FLAWS), "updated": updated}


@app.post("/scan-fixtures")
async def scan_fixtures(request: Request):
    """DEMO ONLY: plant a per-scan canary file for the path-traversal check.

    The traversal check plants this itself, then proves it can read the file
    back via the vulnerable /files endpoint. Nothing sensitive is ever here.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    scan_id = _re.sub(r"[^a-zA-Z0-9_-]", "", str((body or {}).get("scan_id", "")))[:40]
    marker = str((body or {}).get("marker", ""))[:200]
    if not scan_id:
        return JSONResponse({"error": "scan_id required"}, status_code=400)
    path = _SANDBOX / "canaries" / f"{scan_id}.txt"
    path.write_text(f"SENTINEL-CANARY::{scan_id}::{marker}\n")
    return {"path": f"/canaries/{scan_id}.txt", "marker": marker}


@app.get("/search")
def search(q: str = ""):
    """INTENTIONAL FLAW (SQLi): naive string-interpolated 'query' evaluated by
    a simulator over an in-memory catalog. No real database is involved."""
    fake_sql = f"SELECT * FROM items WHERE name LIKE '%{q}%'"
    if FLAWS["sqli"]:
        if q == "'":
            # Simulated DB syntax error (error-based canary signal).
            return JSONResponse(
                {"error": "You have an error in your SQL syntax near ''' at line 1",
                 "query": fake_sql}, status_code=500)
        if "' AND '1'='2" in q or "' AND 1=2" in q:
            results: list = []  # boolean condition evaluated FALSE
        elif "' AND '1'='1" in q or "' AND 1=1" in q:
            results = list(_CATALOG)  # boolean condition evaluated TRUE
        else:
            results = [i for i in _CATALOG if q.lower() in i["name"].lower()]
    else:
        # Fixed: parameterized — the whole input is a literal string.
        results = [i for i in _CATALOG if q.lower() in i["name"].lower()]
    return {"query": fake_sql, "count": len(results), "results": results}


@app.get("/webhook", response_class=HTMLResponse)
def webhook_form():
    return """<html><body><h1>Webhook tester</h1>
<form action="/api/webhook" method="post">
<input name="url" placeholder="https://example.com/hook" size="40">
<button>Send test webhook</button></form>
<p><a href="/">home</a></p></body></html>"""


@app.post("/api/webhook")
async def api_webhook(request: Request):
    """INTENTIONAL FLAW (SSRF): fetches a user-supplied URL server-side.

    SANDBOX: only loopback hosts (127.0.0.1/localhost/::1) are ever fetched —
    enforced here in the demo app. Everything else is refused.
    """
    from urllib.parse import urlparse as _up
    try:
        body = await request.json()
        url = str((body or {}).get("url", ""))
    except Exception:
        form = await request.form()
        url = str(form.get("url", ""))
    host = (_up(url).hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return JSONResponse(
            {"error": "webhook target not allowlisted (demo sandbox: loopback only)"},
            status_code=400)
    if not FLAWS["ssrf"]:
        return {"ok": True, "fetched": False, "note": "ssrf flaw disabled"}
    import httpx as _httpx
    try:
        async with _httpx.AsyncClient(trust_env=False) as client:
            r = await client.get(url, timeout=5)
        return {"ok": True, "status": r.status_code, "bytes": len(r.content)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}


_ARITH = _re.compile(r"\{\{\s*(\d{1,6})\s*([*+\-])\s*(\d{1,6})\s*\}\}")


def _render_canary_template(text: str) -> str:
    """Naive 'template' evaluation — integer arithmetic ONLY.

    This models the vulnerable *pattern* (user input rendered as a template)
    while the evaluator itself can only compute a+b / a-b / a*b, so nothing
    dangerous can ever execute.
    """
    def _ev(m: "_re.Match") -> str:
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a * b if op == "*" else a + b if op == "+" else a - b)
    return _ARITH.sub(_ev, text)


@app.get("/greet", response_class=HTMLResponse)
def greet(name: str = ""):
    """INTENTIONAL FLAW (SSTI): renders user input as a template."""
    out = _render_canary_template(name) if FLAWS["ssti"] else name
    return f"<html><body><h1>Hello {out}!</h1><p><a href='/'>home</a></p></body></html>"


@app.get("/files")
def files(name: str = "readme.txt"):
    """INTENTIONAL FLAW (path traversal): '..' is not stripped.

    SANDBOX: the resolved path must stay inside the demo sandbox directory —
    enforced here. /etc/passwd-style escapes are refused with 403.
    """
    if ".." in name and not FLAWS["traversal"]:
        return JSONResponse({"error": "invalid path"}, status_code=400)
    candidate = (_FILE_BASE / name).resolve()
    try:
        candidate.relative_to(_SANDBOX.resolve())
    except ValueError:
        return JSONResponse({"error": "path escapes demo sandbox"}, status_code=403)
    if not candidate.is_file():
        return JSONResponse({"error": "not found"}, status_code=404)
    return PlainTextResponse(candidate.read_text()[:4096])


@app.get("/xml", response_class=HTMLResponse)
def xml_form():
    return """<html><body><h1>XML import</h1>
<form action="/api/xml" method="post" enctype="text/plain">
<textarea name="data" rows="6" cols="50"><import><item>demo</item></import></textarea><br>
<button>Import</button></form>
<p><a href="/">home</a></p></body></html>"""


@app.post("/api/xml")
async def api_xml(request: Request):
    """INTENTIONAL FLAW (XXE): resolves external entities — but ONLY http(s)
    URLs on loopback hosts. file:// and everything else is refused; no file
    access is possible."""
    from urllib.parse import urlparse as _up
    raw = (await request.body()).decode("utf-8", errors="replace")[:20000]
    if not raw.strip().startswith("<"):
        try:
            form = await request.form()
            raw = str(form.get("data", ""))[:20000]
        except Exception:
            pass
    if not FLAWS["xxe"]:
        return {"ok": True, "imported": 0, "entities_resolved": []}
    resolved: list[str] = []
    for m in _re.finditer(r"<!ENTITY\s+(\w+)\s+SYSTEM\s+\"(https?://[^\"]+)\"", raw):
        ename, url = m.group(1), m.group(2)
        host = (_up(url).hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            import httpx as _httpx
            try:
                async with _httpx.AsyncClient(trust_env=False) as client:
                    await client.get(url, timeout=5)
                resolved.append(ename)
            except Exception:
                pass
    preview = _re.sub(r"&\w+;", "[entity-resolved]", raw)
    return {"ok": True, "entities_resolved": resolved, "preview": preview[:500]}


@app.get("/ping")
def ping(host: str = "127.0.0.1"):
    """INTENTIONAL FLAW (CMDi, simulated): a `sleep N` pattern in the input
    delays the response, modelling time-based command injection.

    NOTHING IS EVER EXECUTED — no shell, no subprocess, no os.system. The
    delay is capped at 3 seconds.
    """
    if FLAWS["cmdi"]:
        m = _re.search(r"sleep\s+(\d+(?:\.\d+)?)", host)
        if m and any(sep in host for sep in (";", "|", "&", "$", "`")):
            _time.sleep(min(float(m.group(1)), 3.0))
    return {"host": host[:100], "alive": True}


@app.get("/echo", response_class=HTMLResponse)
def echo(msg: str = ""):
    """INTENTIONAL FLAW (reflected XSS): raw, unescaped reflection."""
    out = msg if FLAWS["xss_reflected"] else _html.escape(msg)
    return f"<html><body><h1>Echo</h1><p>{out}</p><p><a href='/'>home</a></p></body></html>"


_GUESTBOOK: list[dict] = []


@app.get("/guestbook", response_class=HTMLResponse)
def guestbook():
    entries = "".join(
        f"<div class='entry'><b>{e['author']}</b>: {e['message']}</div>"
        for e in _GUESTBOOK)
    return f"""<html><body><h1>Guestbook</h1>{entries}
<form action="/guestbook" method="post">
<input name="author" placeholder="name"><input name="message" placeholder="message">
<button>Sign</button></form>
<p><a href="/">home</a></p></body></html>"""


@app.post("/guestbook")
def guestbook_post(author: str = Form(""), message: str = Form("")):
    """INTENTIONAL FLAW (stored XSS): entries rendered unescaped."""
    if FLAWS["xss_stored"]:
        _GUESTBOOK.append({"author": author[:100], "message": message[:500]})
    else:
        _GUESTBOOK.append({"author": _html.escape(author[:100]),
                           "message": _html.escape(message[:500])})
    return RedirectResponse("/guestbook", status_code=303)


_GRAPHQL_SCHEMA = {
    "queries": ["user", "users", "order"],
    "mutations": ["updateProfile"],
    "types": ["User", "Order", "Query", "Mutation"],
}


@app.get("/graphql")
def graphql_get():
    return {"message": "POST GraphQL queries to /graphql",
            "introspection": FLAWS["graphql_introspection"]}


@app.post("/graphql")
async def graphql_post(request: Request):
    """Demo GraphQL endpoint with introspection enabled (intentional)."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    query = str((body or {}).get("query", ""))
    if "__typename" in query and "__schema" not in query:
        return {"data": {"__typename": "Query"}}
    if "__schema" in query:
        if not FLAWS["graphql_introspection"]:
            return JSONResponse({"errors": [{"message": "introspection disabled"}]},
                                status_code=400)
        return {"data": {"__schema": {
            "queryType": {"name": "Query",
                          "fields": [{"name": q} for q in _GRAPHQL_SCHEMA["queries"]]},
            "mutationType": {"name": "Mutation",
                             "fields": [{"name": m} for m in _GRAPHQL_SCHEMA["mutations"]]},
            "types": [{"name": t, "kind": "OBJECT"} for t in _GRAPHQL_SCHEMA["types"]],
        }}}
    if "users" in query:
        return {"data": {"users": [{"username": n} for n in _USERS]}}
    return {"data": {}}


@app.websocket("/ws/echo")
async def ws_echo(websocket: WebSocket):
    """Demo WebSocket echo endpoint (benign)."""
    await websocket.accept()
    try:
        while True:
            msg = await websocket.receive_text()
            await websocket.send_text(f"echo:{msg[:500]}")
    except Exception:
        pass
