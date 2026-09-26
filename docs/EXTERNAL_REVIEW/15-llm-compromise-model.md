# 15 — LLM Key Compromise Model

Explicit blast-radius analysis for the shared `SENTINEL_LLM_API_KEY`, as
requested for reviewer attention. Nothing here is solved; everything here is
bounded and stated plainly.

## Where the key lives and what it does

- Held in the **worker tier process environment** (`SENTINEL_LLM_API_KEY`).
  The API tier does not use it.
- Used in exactly one place: the **reasoning stage**
  (`reasoning/engine.py::run_reasoning`), which runs after all
  security checks complete. It produces analyst notes on finding clusters
  and remediation enrichment. Any failure (missing key, network error,
  non-200, bad payload) falls back to the rule-based path — the LLM is
  never load-bearing for scan correctness.
- **What is sent to the provider, per cluster:** at most 8 findings ×
  `[check_id/severity/confidence] title[:80]`. No evidence bodies, no
  credentials, no request/response dumps, no customer PII beyond the
  asset hostname. This is a vulnerability *summary* of the customer's
  target — sensitive by design, and disclosed to the provider in normal
  operation.
- **What comes back:** ≤4000 chars of analyst prose, persisted as
  `findings.ai_summary` / `findings.ai_remediation` with an
  `[AI-generated]` prefix. The system prompt constrains the model
  (no invented findings, no confidence changes, plain text, no markdown).
- Transport: `Authorization: Bearer <redacted>` to `SENTINEL_LLM_BASE_URL`
  (default `https://api.openai.com/v1`; operator-configurable), dialed
  through the central egress primitive. Private-IP base URLs are
  **allowed by design** (self-hosted gateways are normal).

## Scenario A — key exfiltrated from worker env/memory

Attacker obtains a provider API key.

| Question | Answer |
|---|---|
| What can it access? | The LLM provider's API only: model inference, quota spend. |
| What can it modify? | Nothing in Sentinel. |
| Can it cross tenant boundaries? | **No.** The key grants zero Sentinel authority — no database, no API, no tenant data. |
| Impact | Financial (quota/billing abuse), reputational. Not a tenant-data breach. |

This is the primary standalone risk of the shared key, and it is a
*provider-account* compromise, not a *platform* compromise.

## Scenario B — malicious or compromised LLM provider (or MitM)

Applies if the provider turns hostile, or if an operator points
`SENTINEL_LLM_BASE_URL` at a non-TLS endpoint (operator-trust item:
the default is HTTPS; an `http://` base URL is a deployment
misconfiguration we do not prevent in code).

| Question | Answer |
|---|---|
| What can it access? | Every finding-cluster brief sent for enrichment: check IDs, severities, titles, asset hostnames — i.e. a summary of vulnerabilities on customer targets. |
| What can it modify? | The returned analyst note, which is persisted **verbatim** (column-length clamps only, no semantic sanitization) into that scan's `ai_summary`/`ai_remediation` and rendered in customer reports with the `[AI-generated]` label. |
| Can it cross tenant boundaries? | **No.** Writes land only in the current scan's finding rows; the worker's `sentinel_worker` Postgres role + scan-scoped RLS bounds all writes. |

## Scenario C — prompt injection via hostile target

Finding titles can carry attacker-controlled strings (e.g. a reflected
page title that becomes part of an XSS finding title). Those titles are
included in the cluster brief sent to the LLM. A hostile target can
therefore attempt to influence the analyst note.

Bounded impact is identical to Scenario B: poisoned prose lands in that
scan's own findings, labeled `[AI-generated]`, rule-based fallback
remains one failure away. Controls: system-prompt constraints, 4000-char
output cap, labeling, column clamps. There is **no output sanitization
beyond length clamps** — stated, not hidden.

## Scenario D — fully compromised worker

The worker already holds worse capabilities (its scan's credentials in
memory, RLS-scoped DB writes). The LLM key adds:

- quota spend on the provider account;
- exfiltration of *that scan's* finding summaries to the provider —
  which already receive them by design.

**The shared LLM key does not materially expand a compromised worker's
capability beyond what the worker already has.** The marginal risk of
the shared key is concentrated in Scenarios A and B, not D.

## What would actually fix the residual

1. **LLM proxy with per-scan credentials** — worker never holds the
   provider key; the proxy issues short-lived scoped tokens per scan
   (mirrors the credential-envelope pattern already used for target
   credentials). This kills Scenario A.
2. **Per-tenant provider keys / org-level opt-out** of AI enrichment —
   lets a tenant decline provider disclosure entirely (addresses the
   by-design disclosure in Scenario B).
3. **Output validation** on the analyst note before persistence
   (addresses Scenario C more strongly than labeling alone).

None of the above is implemented. The current posture is: fail-soft to
rules, labeled output, RLS-bounded writes, key never logged or persisted
(`reasoning/providers.py` docstring contract).
