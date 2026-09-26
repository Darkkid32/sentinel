# Dependency Vulnerability Scan — Human-Readable Summary

**Scan date:** 2026-09-25 (IST, ~22:40)
**Tool:** `pip-audit` 2.10.1 (ran as `.venv/bin/pip-audit --format=json`)
**Vulnerability source:** live queries to the PyPI vulnerability service per installed distribution (took ~27 s; no local-only cache)
**Scope:** all 88 Python distributions installed in the Sentinel project venv (`~/workspace/sentinel/.venv`) — the environment that runs `scripts/security_gate.py` and the full regression suite; see `requirements-frozen.txt` for the exact pinned set.

## Result

**No known vulnerabilities found** — 0 findings across all severity levels.

| Metric | Value |
|---|---|
| Packages scanned | 88 (direct + transitive; verified == 88 installed distributions) |
| Critical findings | 0 |
| High findings | 0 |
| Medium findings | 0 |
| Low findings | 0 |
| Unscanned / skipped | 0 |

The full machine-readable report is `14-pip-audit.json` (pip-audit JSON format: `dependencies[]` with per-package `vulns[]`; every `vulns` array is empty).

## "Up to date" check (informational, no findings)

`pip list --outdated` against PyPI found 5 packages with newer non-security releases:

| Package | Installed | Latest |
|---|---|---|
| platformdirs | 4.11.12 | 4.11.13 |
| pydantic-core | 2.46.5 | 2.49.0 |
| pyee | 13.0.1 | 14.0.0 |
| SQLAlchemy | 2.0.54 | 2.1.1 |
| uvicorn | 0.53.0 | 0.54.0 |

None of these has a known vulnerability (per pip-audit above). They were deliberately **not** upgraded: SQLAlchemy 2.0→2.1 and pyee 13→14 are breaking major-line bumps that would require a full regression pass with no security justification, and pydantic-core is tightly coupled to the pinned pydantic 2.13.5. Tracked as a maintenance item in `14-dependency-evidence.md`.

## Reproduction

```bash
cd ~/workspace/sentinel
.venv/bin/pip-audit                 # human output; expect "No known vulnerabilities found"
.venv/bin/pip-audit --format=json   # machine-readable; compare against 14-pip-audit.json
```
