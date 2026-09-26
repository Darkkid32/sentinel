"""Local rule-based reasoning: correlation heuristics, attack-path chaining,
business-impact templates and remediation enrichment.

This is the ALWAYS-ON fallback (and the only engine when no LLM key is set).
It is deterministic, explainable, and never touches finding confidence.
"""
from __future__ import annotations

from urllib.parse import urlparse


def family_of(check_id: str) -> str:
    cid = check_id or ""
    if cid.startswith("authz."):
        return "authz"
    if cid in ("inject.sqli", "ssti.template", "xxe.entity", "cmdi.time", "xss.browser"):
        return "injection"
    if cid in ("ssrf.callback",):
        return "ssrf"
    if cid in ("headers.security", "cookies.flags", "cors.misconfig",
               "tls.check", "redirect.open"):
        return "transport"
    return "info"


def _path_prefix(endpoint: str | None) -> str:
    try:
        parts = (urlparse(endpoint or "").path or "/").strip("/").split("/")
        return "/" + "/".join(parts[:2])
    except Exception:
        return "/"


def cluster_findings(findings: list) -> dict[str, list]:
    """Group findings by (asset, path-prefix, family) for correlation."""
    clusters: dict[str, list] = {}
    for f in findings:
        key = f"{f.asset}|{_path_prefix(f.endpoint)}|{family_of(f.check_id)}"
        clusters.setdefault(key, []).append(f)
    # Drop singletons: correlation is about relationships.
    return {k: v for k, v in clusters.items() if len(v) > 1}


def attack_chains(findings: list) -> list[dict]:
    """Chaining rules: plausible multi-step attack paths from finding sets.

    Each chain names the prerequisite findings and a plain-language path.
    These are hypotheses for a human tester, not proven exploit chains.
    """
    by_id = {f.check_id for f in findings}
    confirmed = {f.check_id for f in findings if f.confidence == "confirmed"}
    chains: list[dict] = []

    def _add(name: str, steps: list[str], detail: str):
        chains.append({"name": name, "steps": steps, "detail": detail})

    if "xss.browser" in confirmed and "redirect.open" in by_id:
        _add("Phishing / session-hijack chain",
             ["redirect.open", "xss.browser"],
             "An open redirect can lend credibility to a malicious link that "
             "lands on the confirmed XSS sink, enabling session theft.")
    if "inject.sqli" in confirmed and "info.disclosure" in by_id:
        _add("Data-exfiltration path",
             ["inject.sqli", "info.disclosure"],
             "Confirmed SQL injection plus verbose error/banners suggests the "
             "database is reachable and the app leaks internals — a classic "
             "exfiltration setup.")
    if "ssrf.callback" in confirmed and "xxe.entity" in by_id:
        _add("Server-side request chain",
             ["ssrf.callback", "xxe.entity"],
             "Two independent server-side fetch primitives (SSRF + XXE entity "
             "resolution) widen internal-network reach.")
    authz = {c for c in by_id if c.startswith("authz.")}
    if authz and "inject.sqli" in confirmed:
        _add("Auth-bypass via injection",
             sorted(authz)[:3] + ["inject.sqli"],
             "Authorization flaws combined with SQL injection may allow "
             "unauthenticated access to other users' data.")
    if "cmdi.time" in by_id:
        _add("Potential RCE foothold (unconfirmed — manual review required)",
             ["cmdi.time"],
             "A timing signal suggests possible OS command injection. This is "
             "NOT confirmed; a tester must verify manually before any "
             "conclusion is drawn.")
    crit = [f for f in findings
            if f.severity in ("Critical", "High") and f.confidence == "confirmed"]
    if crit and not chains:
        _add("Direct exploitation path",
             [f.check_id for f in crit[:3]],
             "One or more high-severity confirmed findings are directly "
             "exploitable on their own.")
    return chains


def impact_summary(findings: list) -> str:
    """Templated business-impact summary for the whole scan."""
    if not findings:
        return "No findings were produced by this scan."
    sev: dict[str, int] = {}
    conf: dict[str, int] = {}
    for f in findings:
        sev[f.severity] = sev.get(f.severity, 0) + 1
        conf[f.confidence] = conf.get(f.confidence, 0) + 1
    confirmed_hi = sum(1 for f in findings
                       if f.severity in ("Critical", "High")
                       and f.confidence == "confirmed")
    parts = [f"{n} {s}" for s, n in sorted(sev.items())]
    summary = (f"This scan produced {len(findings)} findings ({', '.join(parts)}). "
               f"{conf.get('confirmed', 0)} are confirmed by proof-of-impact "
               f"validation, {conf.get('detected', 0)} are detected (unconfirmed).")
    if confirmed_hi:
        summary += (f" {confirmed_hi} confirmed high-severity issues represent "
                    f"the most urgent business risk: they are demonstrably "
                    f"exploitable and should be remediated first.")
    else:
        summary += (" No high-severity issues were confirmed; detected items "
                    "should be triaged before scheduling remediation.")
    return summary


_REMEDIATION_HINTS = {
    "inject.sqli": "Parameterize every query (prepared statements); never "
                   "concatenate input into SQL. Add allowlist input validation "
                   "and least-privilege DB roles.",
    "ssrf.callback": "Allowlist outbound fetch destinations; block private, "
                     "loopback and metadata IP ranges at egress; authenticate "
                     "fetch features.",
    "ssti.template": "Never render user input as template source; use "
                     "autoescaped logic-less templates.",
    "traversal.path": "Resolve user-supplied paths against a base directory "
                      "and reject escapes; prefer opaque file IDs.",
    "xxe.entity": "Disable DTD/external-entity processing in the XML parser.",
    "cmdi.time": "Avoid shelling out; use argument vectors (shell=False) with "
                 "strict allowlist validation.",
    "xss.browser": "Context-aware output encoding everywhere; deploy a strict "
                   "Content-Security-Policy; HttpOnly + SameSite cookies.",
    "authz.bola": "Enforce per-object ownership checks on every read/write.",
    "authz.bfla": "Enforce role checks on every privileged function.",
    "authz.massassign": "Bind only an explicit allowlist of fields on update.",
    "authz.privesc": "Authorize role changes to admins only; audit them.",
}


def enrich_remediation(check_id: str, base_text: str) -> str:
    """Append a concise hardening hint to the check's remediation text."""
    hint = _REMEDIATION_HINTS.get(check_id or "")
    if hint and hint.lower() not in (base_text or "").lower():
        return (base_text or "") + "\n\nHardening hint: " + hint
    return base_text or ""
