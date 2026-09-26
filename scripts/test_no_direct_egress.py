"""Case WS-2: regression guard -- no direct-DNS / direct-socket egress.

Fails CI if a NEW direct network call appears in worker network paths.
Every worker network path must go through the central egress primitive in
common/net.py: resolve_and_authorize_target() plus one of the pinned dial
helpers (GuardedSession/urllib3, pinned_websocket_connect,
PinnedHTTPXTransport/pinned_httpx_client, pinned_tcp/tls_socket).

AST-enforced rules over worker/, browser_worker/, common/, checks/, oast/,
integrations/, reasoning/, api/:
  R1  socket.getaddrinfo / create_connection / socket() / gethostbyname[*]
      -- raw DNS/TCP dials. Only common/net.py (the primitive itself) may.
  R2  requests.get/post/... and httpx.get/post/... MODULE-level calls --
      unguarded HTTP. Method calls on session/client OBJECTS are fine.
  R3  websockets connect: websockets*.connect(...) or
      `from websockets... import connect` -- raw websocket dials. Only
      common/net.py may.
  R4  urllib.request.urlopen / `from urllib.request import urlopen`.
  R5  http.client.HTTPConnection / HTTPSConnection constructed outside
      common/net.py (callers must use the primitive's pinned subclasses).
  R6  Playwright API request contexts: p.request.new_context() and
      api_ctx.post(...) -- Playwright's own resolver; the post_setup step
      must use the primitive's httpx transport instead.

Deliberately NOT flagged (justified -- if you touch these, keep the
justification true):
  J1  requests.auth.HTTPBasicAuth / requests.Session / requests.exceptions /
      httpx.Client / httpx.Request / httpx.Response / httpx.BaseTransport --
      types and client objects, never network calls.
  J2  ssl.create_default_context() / context.wrap_socket(...) in
      checks/tls_check.py -- TLS plumbing on an already-pinned socket; the
      dial itself is pinned_tcp/tls_socket. No DNS involved.
  J3  Playwright page/browser networking (page.goto, browser.new_context,
      ctx.route(...)) in browser_worker/service.py -- Chromium is launched
      with proxy={"server": <EgressProxy.url>}, so EVERY browser TCP
      connection (page loads, subresources, CONNECT tunnels) goes through
      the loopback-only EgressProxy, which authorizes each target with the
      central primitive's resolve_and_authorize_target() and dials the
      pinned IP via pinned_tcp_socket (TLS stays end-to-end through blind
      CONNECT tunnels). --disable-quic keeps browser traffic on TCP so no
      UDP side channel bypasses the proxy. The request-time route
      interception (_install_egress_route) remains as defense in depth.
  J4  Anything under scripts/ and test_target/ -- test tooling and the scan
      target itself, not worker egress.

Documented exemptions: (relpath, rule) -> justification. Keep this list as
short as possible; each entry is a reviewed residual, not a loophole.

Also asserts the primitive's public surface still exists in common.net
(so the guard cannot be silently deleted while call sites are rewritten).

Usage: .venv/bin/python scripts/test_no_direct_egress.py
"""
from __future__ import annotations

import ast
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_DIRS = ["worker", "browser_worker", "common", "checks", "oast",
             "integrations", "reasoning", "api"]

EXEMPT = {
    # The proxy's accept-loop listen socket: bound to 127.0.0.1 (never
    # 0.0.0.0), never used for egress. The only dial in this file is
    # _dial(), which uses the primitive's pinned_tcp_socket on the pinned IP.
    (os.path.join("browser_worker", "egress_proxy.py"), "R1"):
        "loopback-bound listen socket for the proxy accept loop; the only "
        "dial is _dial() via the primitive's pinned_tcp_socket",
}

SOCKET_CALLS = {"getaddrinfo", "create_connection", "socket",
                "gethostbyname", "gethostbyname_ex", "getnameinfo"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options",
              "request"}

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))


class EgressVisitor(ast.NodeVisitor):
    def __init__(self, relpath: str):
        self.relpath = relpath
        self.violations: list[str] = []
        # local name -> dotted module for `import x[.y] [as z]`
        self.mod_alias: dict[str, str] = {}
        # local name -> (module, original) for `from m import n [as z]`
        self.from_imports: dict[str, tuple[str, str]] = {}

    def _is_primitive(self) -> bool:
        return self.relpath == os.path.join("common", "net.py")

    def _flag(self, rule: str, node: ast.AST, what: str) -> None:
        key = (self.relpath, rule)
        if key in EXEMPT:
            results.append((f"G1 EXEMPT {self.relpath} [{rule}]", True,
                            EXEMPT[key]))
            print(f"[PASS] G1 EXEMPT {self.relpath} [{rule}] -- {EXEMPT[key]}")
            return
        self.violations.append(
            f"{self.relpath}:{node.lineno} [{rule}] {what}")

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            local = a.asname or a.name.split(".")[0]
            self.mod_alias[local] = a.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for a in node.names:
            local = a.asname or a.name
            self.from_imports[local] = (mod, a.name)
        self.generic_visit(node)

    def _mod_of(self, name: str) -> str | None:
        if name in self.mod_alias:
            return self.mod_alias[name]
        imp = self.from_imports.get(name)
        return imp[0] if imp else None

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        prim = self._is_primitive()
        if isinstance(func, ast.Attribute):
            val = func.value
            attr = func.attr
            if isinstance(val, ast.Name):
                mod = self._mod_of(val.id) or ""
                base_mod = mod.split(".")[0]
                # R1: raw socket DNS/dial
                if (base_mod == "socket" or mod == "socket") \
                        and attr in SOCKET_CALLS and not prim:
                    self._flag("R1", node, f"raw socket call {mod}.{attr}()")
                # R2: module-level requests/httpx verb calls
                if base_mod in ("requests", "httpx") and attr in HTTP_VERBS:
                    self._flag("R2", node,
                               f"unguarded {base_mod}.{attr}() -- use the primitive")
                # R3: websockets connect via attribute
                if base_mod == "websockets" and attr == "connect" and not prim:
                    self._flag("R3", node, "raw websockets connect()")
                # R4: urllib.request.urlopen
                if mod == "urllib.request" and attr == "urlopen":
                    self._flag("R4", node, "raw urllib.request.urlopen()")
                # R5: http.client connection constructors
                if mod == "http.client" and attr in ("HTTPConnection",
                                                     "HTTPSConnection") \
                        and not prim:
                    self._flag("R5", node,
                               f"raw http.client.{attr}() -- use the primitive")
                # R6b: Playwright api_ctx.post(...)
                if val.id == "api_ctx" and attr == "post":
                    self._flag("R6", node,
                               "Playwright api_ctx.post() -- use the primitive's "
                               "httpx transport")
            elif isinstance(val, ast.Attribute) and val.attr == "request" \
                    and attr == "new_context":
                # R6a: p.request.new_context()
                self._flag("R6", node,
                           "Playwright request.new_context() -- Playwright's own "
                           "resolver; use the primitive's httpx transport")
        elif isinstance(func, ast.Name):
            imp = self.from_imports.get(func.id)
            if imp:
                mod, orig = imp
                base_mod = mod.split(".")[0]
                if base_mod == "socket" and orig in SOCKET_CALLS and not prim:
                    self._flag("R1", node,
                               f"raw socket call {orig}() (from-import)")
                if base_mod in ("requests", "httpx") and orig in HTTP_VERBS:
                    self._flag("R2", node,
                               f"unguarded {orig}() (from {base_mod} import)")
                if base_mod == "websockets" and orig == "connect" and not prim:
                    self._flag("R3", node,
                               "raw websockets connect() (from-import)")
                if mod == "urllib.request" and orig == "urlopen":
                    self._flag("R4", node, "raw urlopen() (from-import)")
        self.generic_visit(node)


def main() -> int:
    # ---- G0: the primitive's public surface exists ---------------------
    try:
        import common.net as net
        surface = ["resolve_and_authorize_target", "PinnedTarget", "EgressCtx",
                   "DnsPin", "EgressGuard", "EgressBlocked",
                   "pinned_tcp_socket", "pinned_tls_socket",
                   "pinned_websocket_connect", "PinnedHTTPXTransport",
                   "pinned_httpx_client", "GuardedSession"]
        missing = [n for n in surface if not hasattr(net, n)]
        check("G0 primitive surface intact in common.net", not missing,
              f"missing={missing}" if missing else f"{len(surface)} symbols")
    except Exception as exc:  # noqa: BLE001
        check("G0 primitive surface intact in common.net", False, str(exc))

    # ---- G1: AST sweep -------------------------------------------------
    files = 0
    for d in SCAN_DIRS:
        root = os.path.join(REPO, d)
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [x for x in dirnames if x != "__pycache__"]
            for fn in filenames:
                if not fn.endswith(".py"):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, REPO)
                files += 1
                try:
                    tree = ast.parse(open(full, encoding="utf-8").read(), full)
                except SyntaxError as exc:
                    check(f"G1 parse {rel}", False, str(exc))
                    continue
                v = EgressVisitor(rel)
                v.visit(tree)
                for viol in v.violations:
                    check("G1 no direct egress", False, viol)
    if not any(n == "G1 no direct egress" and not ok for n, ok, _ in results):
        check("G1 no direct egress in worker network paths", True,
              f"{files} files swept, no violations")

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} assertions passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
