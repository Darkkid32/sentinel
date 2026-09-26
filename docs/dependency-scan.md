# Dependency Vulnerability Scan

- **Date:** 2026-09-25
- **Tool:** pip-audit 2.10.1 (installed into `~/workspace/sentinel/.venv`)
- **Scope:** all packages installed in the Sentinel virtualenv (`pip-audit --local`)
- **Result after remediation:** **No known vulnerabilities found**

## Initial findings (before remediation)

All 12 reported entries were in a single package — `pip 24.0` itself
(build/install tooling, **not** a runtime dependency of Sentinel). pip-audit
reports each advisory twice (per alias group); the unique advisories were:

| Package | Advisory | CVE / GHSA | Severity class | Fixed in |
|---|---|---|---|---|
| pip 24.0 | PYSEC-2026-1795 | CVE-2025-8869 / GHSA-4xh5-x5gv-qwph | tar archive symlink extraction may escape target dir (fallback path when Python lacks PEP 706) | 25.3 |
| pip 24.0 | PYSEC-2026-1796 | CVE-2026-1703 / GHSA-6vgw-5pg2-w6jp | wheel archive extraction path traversal limited to install-dir prefixes | 26.0 |
| pip 24.0 | PYSEC-2026-2875 | CVE-2026-3219 / GHSA-58qw-9mgm-455v | concatenated tar+ZIP archives misidentified as ZIP during install | 26.1 |
| pip 24.0 | PYSEC-2026-2876 | CVE-2026-6357 / GHSA-jp4c-xjxw-mgf9 | (pip archive handling — see pip changelog) | 26.1 |
| pip 24.0 | PYSEC-2026-196 | CVE-2026-8643 / GHSA-wf93-45jw-7689 | (pip — see pip changelog) | 26.1.2 |
| pip 24.0 | PYSEC-2026-3721 | CVE-2026-13346 / GHSA-qwm4-qh6w-59xr | (pip — see pip changelog) | 26.2 |

**No vulnerabilities were found in any runtime dependency** (fastapi,
cryptography, httpx, jinja2, sqlalchemy, celery, playwright, redis, etc.).

## Remediation

- Upgraded `pip` in the project virtualenv from 24.0 to **26.2.1**
  (`.venv/bin/pip install --upgrade "pip>=26.2"`).
- Re-ran `pip-audit --local`: **No known vulnerabilities found**.

## Notes

- pip CVEs are supply-chain hygiene for the build environment, not an
  exploitable runtime path in the Sentinel product (pip is not imported by the
  application), but keeping build tooling current is cheap and correct.
- The venv Python is 3.12, which implements PEP 706, so the
  CVE-2025-8869 fallback path was not reachable even before the upgrade.
- Recommend re-running `pip-audit --local` before each release and adding it
  to the pre-deployment security gate.
