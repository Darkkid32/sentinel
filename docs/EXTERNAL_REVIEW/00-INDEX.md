# External Security Review Package — Sentinel

**Release version:** `tree-sha256:54867ff5f3f606ca0f1bf425ae6623abcfb5ca40fa74c8c9ad45f1b463c98304` (computed 2026-09-25T18:55:00Z; see `RELEASE_VERSION.txt` for the method)
**Status label (verbatim from the product):** Release Candidate — Internally Security-Validated; External and Production-Infrastructure Certification Outstanding. NOT "production ready"; external review outstanding.
**Author:** WS-D (review package author, subagent). Tests cited are reported by repo documents/scripts; counts labeled "last reported", not "verified by me". Every reproduction command is given in `13-reproduction-commands.md`.

## Contents

| # | File | What it is |
|---|------|------------|
| — | `RELEASE_VERSION.txt` | Release version computation (tree sha256 + UTC timestamp) |
| 01 | `01-architecture.md` | Components, data flows, ports/process topology (+ `architecture.mmd`) |
| 02 | `02-threat-model.md` | Adversaries, trust boundaries, what each boundary enforces (+ `trust-boundaries.mmd`) |
| 03 | `03-authentication-session.md` | Password policy, login rate limiting, refresh-token rotation, sessions, password reset |
| 04 | `04-worker-isolation.md` | Worker isolation model + blunt residual list |
| 05 | `05-egress-ssrf.md` | Egress/SSRF model: central primitive, DNS pinning, Chromium pinned proxy |
| 06 | `06-tenant-isolation.md` | Org scoping, 57-case regression matrix, object-storage separation |
| 07 | `07-credential-flow.md` | Credential flow diagram + DB role matrix + Redis ACL matrix (+ `credential-flow.mmd`) |
| 08 | `08-audit-integrity.md` | Audit hash-chain design, append-only trigger, redaction |
| 09 | `09-backup-restore.md` | Backup/restore procedure, scheduler design, restore drill commands |
| 10 | `10-regression-suite-inventory.md` | Every security suite: path, what it proves, last reported counts, re-run command |
| 11 | `11-residual-risks.md` | Known residuals, kept intact and honest |
| 12 | `12-owasp-mapping.md` | Evidence → OWASP ASVS 4.0 sections (verified against the real document) + WSTG categories |
| 13 | `13-reproduction-commands.md` | Exact commands to reproduce every major claim |
| 14 | `14-sbom.cdx.json` | CycloneDX 1.6 SBOM (syft 1.30.0), 88 Python library components |
| 14 | `14-pip-audit.json` | Raw pip-audit 2.10.1 report (JSON; 0 findings) |
| 14 | `14-vuln-scan-summary.md` | Human-readable vulnerability-scan summary |
| 14 | `14-dependency-evidence.md` | WS-3 evidence note (scan date 2026-09-25): tools/versions, scope, triage, ASVS 14.2.1/14.2.5 mapping |
| 14 | `requirements-frozen.txt` | Frozen `pip freeze` inventory the SBOM corresponds to |
| 15 | `15-llm-compromise-model.md` | Shared-LLM-key blast-radius model: key-theft, hostile provider, prompt injection, compromised worker |

## How to use this package

1. Read `00-INDEX.md` (this file), then `01-architecture.md` and `02-threat-model.md` for orientation.
2. Read the control-area docs (03–09) for mechanism-level claims. Each claim cites a repo file and line or a test script.
3. Use `12-owasp-mapping.md` for the standards mapping; use `13-reproduction-commands.md` to re-run evidence.
4. Check `11-residual-risks.md` last — it states what is *not* claimed.

## Important caveats for the reviewer

- Sandbox evidence was produced against a controlled local topology (loopback PostgreSQL/Redis, sandbox Chromium restrictions); see each doc's "lab limitation" notes. **REQUIRES-STAGING** items in `docs/STAGING_CERTIFICATION.md` were not proven anywhere.
- `graphviz` (`dot`) is not available in this environment, so the architecture diagram is shipped as `architecture.mmd` (mermaid source). Render it with your own toolchain.
- The hostile-target pass count discrepancy (71/71 vs 72/72) is **reconciled**: the
  current suite asserts exactly 72 checks (verified by static analysis); 71 was the
  pre-closeout count. See the reconciliation note in `10-regression-suite-inventory.md`.
