# Dependency Evidence Note (WS-3) — SBOM, Vulnerability Scan, Frozen Inventory

**Scan date:** 2026-09-25 (IST)
**Author:** WS-3 (subagent), autonomous run — no questions asked per standing instruction.

## Tools used (exact)

| Tool | Version | Purpose | How run |
|---|---|---|---|
| syft (anchore) | 1.30.0 (linux/amd64, schema 16.0.36) | CycloneDX SBOM generation | binary fetched from GitHub releases via the sandbox proxy: `./syft /home/hatch/workspace/sentinel/.venv -o cyclonedx-json=...` |
| pip-audit | 2.10.1 | Known-vulnerability scan of the Python dependency inventory | `.venv/bin/pip-audit --format=json` (live PyPI vulnerability-service queries, ~27 s) |
| pip (freeze) | 24.0 / venv pip | Frozen requirements inventory | `.venv/bin/pip freeze` |
| cyclonedx-python-lib | 11.12.0 | considered; no CLI entry point shipped (library only) — not used for generation | n/a |
| safety | — | considered fallback; not needed — pip-audit reached its DB through the proxy | n/a |

No network failures occurred: the sandbox proxy env vars (`HTTP_PROXY/HTTPS_PROXY`) were honored by pip, curl, pip-audit, and syft's release download. Nothing was fabricated; all artifacts below are real tool output.

## Scope (what was scanned, honestly)

- **Covered:** the Python application dependency surface — 88 distributions in `~/workspace/sentinel/.venv`, which is the environment the security gates and regression suites execute against (api, worker, checks, oast, test_target all share the repo `requirements.txt`).
- **Verified:** the SBOM's 88 `library`-type components are exactly the 88 installed distributions (name-normalization artifact on `boolean.py`/`boolean-py` only).
- **NOT covered (residuals):**
  - OS packages inside the Docker base images (`python:3.12-slim`, `mcr.microsoft.com/playwright/python:v1.49.0-jammy`) — no container-image scan was run in this environment.
  - Chromium (browser_worker) — binary version not inventoried here.
  - No npm/JS dependency surface exists in the repo (checked: no `package.json`), so nothing was missed there.
  - The staging deployment images will differ from this venv; image-level SBOM must be regenerated at build time (see recommendation below).

## Artifacts (all in this directory)

| File | What it is | sha256 |
|---|---|---|
| `14-sbom.cdx.json` | CycloneDX 1.6 SBOM from syft: 88 `library` + 7 `application` + 234 `file` components | `c3dbcd2b9da84a542528034a4e6fb09af88a7754f63f10ccea6be89cad0896a8` |
| `14-pip-audit.json` | Raw pip-audit JSON report (every `vulns[]` empty) | `f3d40a045b2a546fc1d9149dcabd7c12d670621d82cf2219ce2d3561faf871b5` |
| `14-vuln-scan-summary.md` | Human-readable scan summary + outdated-package table | — |
| `requirements-frozen.txt` | Exact frozen inventory (`pip freeze`, 88 pins) the SBOM corresponds to | `b534b8189e868062e70be143664a9ee95cb58d38d0145d327656c87c14444c6f` |

## Triage decisions

- **HIGH/CRITICAL findings: none.** pip-audit returned 0 findings at every severity (88/88 packages, live PyPI vuln-service queries).
- **No dependency was upgraded** — there was nothing to remediate. Consequently no test suites were re-run by this task (nothing in the environment changed; the venv is byte-identical to the one the gates last ran against).
- **Informational only:** 5 packages have newer non-security releases (platformdirs, pydantic-core, pyee, SQLAlchemy 2.1.x, uvicorn) — documented in `14-vuln-scan-summary.md`. Deliberately not upgraded: SQLAlchemy 2.0→2.1 and pyee 13→14 are breaking line bumps with no security justification; upgrading without a finding would add regression risk for zero security gain. Recommended cadence: re-run this scan before each release and treat "outdated + vulnerable" as the upgrade trigger.

## Recommendation (deployment change, NOT made — parent decision)

The Dockerfiles (`api`, `worker`, `browser_worker`, `oast`, `test_target`) install from the loose `requirements.txt` (`>=` range pins), so image builds are non-reproducible and will drift from this frozen set. Recommend: build images from `docs/EXTERNAL_REVIEW/requirements-frozen.txt` (or promote it to the Docker build context) and regenerate the image SBOM + vuln scan at build time. This is a deployment/config change; left for the parent to approve, not made here.

## ASVS 4.0 mapping (fed into 12-owasp-mapping.md)

- **14.2.1** — "all components up to date, preferably checked at build time": pip-audit 2.10.1 scanned all 88 installed distributions against the live PyPI vulnerability service on 2026-09-25 → **0 known vulnerabilities**. Outdated-but-not-vulnerable packages listed informationally. → **EVIDENCED** (14-sbom.cdx.json, 14-pip-audit.json, 14-vuln-scan-summary.md). Residual: image-level scan and frozen-pin Docker builds not yet done (see recommendation above).
- **14.2.5** — "maintain dependency inventory / SBOM": CycloneDX 1.6 SBOM (`14-sbom.cdx.json`, syft 1.30.0) + frozen inventory (`requirements-frozen.txt`) now in the repo. → **EVIDENCED**.
- **14.2.4** (dependencies from trusted maintained repositories) — unchanged: covered by code review (PyPI defaults, no vendored mirrors).
