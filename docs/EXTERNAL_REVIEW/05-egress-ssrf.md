# 05 — Egress / SSRF Model

## The central primitive: `resolve_and_authorize_target()`

`common/net.py:256` is the **single choke point** where a URL becomes a TCP connection. Every worker network path funnels through it: urllib3 fetch (`GuardedSession`), websocket handshake (`pinned_websocket_connect`), httpx service calls (`PinnedHTTPXTransport` / `pinned_httpx_client`), raw TLS sockets (`pinned_tls_socket`), OAST clients, and API OAST token-mint. A 69-file sweep confirmed zero violations (`scripts/test_no_direct_egress.py`, AST CI guard, last reported 3/3).

Semantics: resolve **once** per scan per hostname via the scan's `DnsPin`; authorize the pinned answer via `EgressGuard`; dial the pinned IP directly; preserve the original hostname for Host header, TLS SNI, and certificate hostname verification. There is no second resolution between the policy check and the TCP connect — hostile DNS cannot flip the destination (DNS-rebinding check-time/connect-time TOCTOU) on any path.

## `DnsPin` and `EgressGuard`

- `DnsPin` (`common/net.py:100-138`): resolve-once cache, one instance per scan, created in `_ScanCtx` (`worker/orchestrator.py`) and shared by the scan's HTTP sessions, auth engine role sessions, and the OAST provider.
- `EgressGuard.check_url(url, pin=...)` (`:70`): scheme allowlist, no URL-embedded credentials, private-IP policy (`is_private`/`is_loopback`/`is_link_local`/`is_multicast`/`is_reserved`) evaluated against the **pinned** answer. `SENTINEL_ALLOW_PRIVATE_IPS=false` by default in production.
- Every redirect hop re-enters the guard (`GuardedAdapter.send`, `:248-260`) — a redirect to `169.254.169.254` or `127.0.0.1` is blocked *before* the fetch, per hop. Redirect depth bounded (20-hop OK; A↔B loops and 50-hop chains terminate).
- Response bodies are streamed with the **decompressed** byte count capped (`SENTINEL_MAX_RESPONSE_BYTES`, default 10 MB); gzip/deflate/chunked bombs abort with `ResponseTooLarge` (proven: 100 MB bombs, ~0 MB RSS delta).
- **PinnedTLS**: `pinned_tls_socket` dials the pinned IP while SNI/cert verification use the real hostname (proven with a throwaway CA cert).

## The pre-fix hole (found and fixed live, Phase 7)

Before pinning, `EgressGuard.check_url()` resolved DNS at check time and urllib3 re-resolved at connect time. A hostile authoritative DNS flipping `rebind.test` from a public IP to `127.0.0.1` between the two calls fetched an `INTERNAL-SECRET` marker from loopback despite the private-IP policy — demonstrated live (`scripts/test_dns_pinning.py` T1). After the fix: 6/6 (last reported).

## Chromium: the pinned-egress proxy

Chromium does its own DNS, so the Python pin does not cover it. `browser_worker/egress_proxy.py` is a per-render, loopback-only forward proxy (plain HTTP relay + CONNECT tunnels, stdlib only). The browser worker launches Chromium with Playwright `proxy=` and `--disable-quic`, so **every** browser TCP connection traverses the proxy: each request/CONNECT target is vetted by the scan's `EgressGuard` against the per-instance `DnsPin` (resolve once; policy on the pinned answer) and dialed at the pinned IP — the hostname is never re-resolved. TLS is never terminated (CONNECT is a blind byte tunnel; SNI, hostname verification, cert chain stay end-to-end). The scan worker ships its pin table per render (`dns_pin` on the render request; first-answer-wins; malformed seeds fail closed with 400); browser-first-seen hosts resolve once per render. Every policy decision and dial is appended to `dial_log` for audit/testing.

Two genuine bugs were caught and fixed during testing: the proxy hanging on empty upstream responses (now 502) and an **unpinned** DNS lookup in the `on_response` capture filter. Proven: `scripts/test_browser_dns_pinning.py` (16/16 last reported) — seeded pin honored with zero browser-side DNS, seeded/unseeded rebinding never touches loopback after the flip (exactly 1 resolver call), redirect-hop and JS-discovered host rebinding pinned, flipped loopback refused 403, self-signed cert rejected through the proxy, stored-XSS plant POST uses the scan pin.

## Browser out-of-scope interception (interception-before-action)

Previously the browser worker only *hid* out-of-scope responses after Chromium had already fetched them. `_install_egress_route()` (`browser_worker/service.py`) now aborts out-of-scope navigations, redirect hops, iframes, scripts, images, and JS fetches *before* any network I/O, on every context (`/render` and `/xss-validate`). The stored-XSS plant POST uses `max_redirects=0` (fail-closed).

**Lab limitation (honest):** the sandbox's Chromium hard-blocks all loopback navigations and only loopback TCP is permitted, so full-page `/render` could not complete in the sandbox; the interception fix is proven non-vacuously at the interception point (worker aborts surface as `net::ERR_FAILED`, distinguished from Chromium's own blocks by control runs). Staging re-verification with a real flipping-DNS rig is recommended (recipe in `scripts/test_dns_pinning.py`'s docstring).

## Network-layer second opinion

`k8s/networkpolicy-worker.yaml`: worker pods allow egress only to kube-dns (:53), the Celery broker (Redis :6379), the OAST collector (:8200), and scan targets on 80/443 — with explicit `except` denials for 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and 169.254.169.254/32 (IMDS). Reviewed, not exercised (no k8s cluster in the sandbox — REQUIRES-STAGING).

## AST regression guard (with an honest caveat)

`scripts/test_no_direct_egress.py` (R1–R6) fails CI if a new direct-socket/direct-DNS call appears in worker network paths. Caveat: the guard is syntactic — it cannot catch `sock.connect((hostname, port))` implicit DNS or dynamic dispatch; it is a backstop, not a proof.

## Residuals

- Chromium background connections and any WebRTC/UDP traffic do not traverse the TCP proxy (`--disable-quic` removes the main side channel); adjacent browser egress hardening (e.g. `--disable-webrtc`) is future work.
- The `_read_snippet` gzip edge: a gzip bomb with a small declared Content-Length is still fully decoded by `resp.text()`; mitigated by fresh-browser-per-render + render timeout + the fetch-layer cap.

## Evidence

- `scripts/test_dns_pinning.py` (6/6 last reported, incl. live reproduction of the pre-fix hole)
- `scripts/test_browser_dns_pinning.py` (16/16 last reported)
- `scripts/test_egress_primitive.py` (31/31 last reported — live rebinding/SSRF attempts across every path)
- `scripts/test_no_direct_egress.py` (3/3 last reported — AST backstop)
- `scripts/test_hostile_target.py` (Cases 1–7: malicious JS, SSRF redirectors, redirect chains, decompression bombs, traversal filenames, malformed HTTP, 200k-node DOM)
