"""Software supply-chain auditor for package.json and requirements.txt."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from .domain_entropy import damerau_levenshtein

POPULAR_PACKAGES = (
    "requests", "numpy", "pandas", "flask", "django", "cryptography", "urllib3", "pillow",
    "lodash", "express", "react", "axios", "typescript", "webpack", "eslint", "ethers",
)


def _check_pkg_name(name: str) -> str | None:
    low = name.lower().strip()
    for pop in POPULAR_PACKAGES:
        if low == pop:
            return None
        d = damerau_levenshtein(low, pop)
        if 1 <= d <= 2 and len(pop) >= 5 and abs(len(low) - len(pop)) <= 1:
            return f"Potential typosquat of popular package '{pop}' (edit distance {d})"
    return None


def audit_package_json(raw_json: str) -> Dict[str, Any]:
    data = json.loads(raw_json)
    if not isinstance(data, dict):
        raise ValueError("package.json must be a JSON object")
    issues: List[Dict[str, str]] = []
    score = 0
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            sval = str(spec).strip().lower()
            if sval.startswith(("http://", "git+http://")):
                issues.append({"pkg": pkg, "severity": "CRITICAL", "detail": f"Insecure non-TLS URL dependency: {spec}"})
                score += 45
            elif sval in {"*", "latest", ""}:
                issues.append({"pkg": pkg, "severity": "MEDIUM", "detail": f"Unpinned wildcard version '{spec}' risks dependency confusion"})
                score += 18
            elif "git+" in sval and "#" not in sval:
                issues.append({"pkg": pkg, "severity": "HIGH", "detail": f"Unpinned git branch dependency: {spec}"})
                score += 28
            typo = _check_pkg_name(pkg)
            if typo:
                issues.append({"pkg": pkg, "severity": "HIGH", "detail": typo})
                score += 38

    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for k in ("preinstall", "postinstall", "install"):
            cmd = str(scripts.get(k, "")).lower()
            if any(bad in cmd for bad in ("curl ", "wget ", "powershell", "eval(", "base64 -d")):
                issues.append({"pkg": f"scripts.{k}", "severity": "CRITICAL", "detail": f"Suspicious install lifecycle script: {cmd[:80]}"})
                score += 50

    return {
        "manifest": "package.json",
        "issue_count": len(issues),
        "issues": issues,
        "score": min(100, score),
        "mitre_attack": ["T1195.002"] if issues else [],
    }


def audit_requirements_txt(raw_text: str) -> Dict[str, Any]:
    issues: List[Dict[str, str]] = []
    score = 0
    for line in (raw_text or "").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        if "--extra-index-url" in clean or "--index-url http://" in clean:
            issues.append({"pkg": "index", "severity": "HIGH", "detail": f"Dependency confusion / insecure index risk: {clean[:80]}"})
            score += 35
            continue
        if clean.startswith(("http://", "git+http://")):
            issues.append({"pkg": clean[:40], "severity": "CRITICAL", "detail": "Insecure HTTP package source"})
            score += 45
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", clean)
        if not m:
            continue
        pkg, rest = m.group(1), m.group(2).strip()
        typo = _check_pkg_name(pkg)
        if typo:
            issues.append({"pkg": pkg, "severity": "HIGH", "detail": typo})
            score += 38
        if "==" not in rest and "@" not in rest:
            issues.append({"pkg": pkg, "severity": "LOW", "detail": "Unpinned version (recommend exact '==' pin with hash)"})
            score += 8
    return {
        "manifest": "requirements.txt",
        "issue_count": len(issues),
        "issues": issues,
        "score": min(100, score),
        "mitre_attack": ["T1195.002"] if issues else [],
    }
