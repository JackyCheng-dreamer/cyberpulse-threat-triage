"""Composite SOC threat triage classifier with MITRE ATT&CK mapping."""
from __future__ import annotations

from typing import Any, Dict, List

from .domain_entropy import analyze_url_or_domain
from .lockfile_auditor import audit_package_json, audit_requirements_txt


def classify_score(score: int) -> str:
    if score >= 60:
        return "CRITICAL_QUARANTINE"
    if score >= 25:
        return "SUSPICIOUS"
    return "CLEAN"


def run_triage(
    urls: List[str] | None = None,
    package_json: str | None = None,
    requirements_txt: str | None = None,
) -> Dict[str, Any]:
    url_results = [analyze_url_or_domain(u) for u in (urls or []) if u and u.strip()]
    supply_results = []
    if package_json:
        supply_results.append(audit_package_json(package_json))
    if requirements_txt:
        supply_results.append(audit_requirements_txt(requirements_txt))

    all_scores = [r["score"] for r in url_results] + [r["score"] for r in supply_results]
    peak = max(all_scores) if all_scores else 0
    mitre = sorted({m for r in (url_results + supply_results) for m in r.get("mitre_attack", [])})
    verdict = classify_score(peak)

    actions = []
    if verdict == "CRITICAL_QUARANTINE":
        actions.append("Block domain/artifact immediately at egress proxy and quarantine CI build.")
    elif verdict == "SUSPICIOUS":
        actions.append("Escalate to Tier-2 SOC analyst and require pinned dependency hash review.")
    else:
        actions.append("No high-risk heuristic indicators found; retain standard monitoring.")

    return {
        "verdict": verdict,
        "composite_score": peak,
        "mitre_attack": mitre,
        "url_findings": url_results,
        "supply_chain_findings": supply_results,
        "recommended_actions": actions,
    }
