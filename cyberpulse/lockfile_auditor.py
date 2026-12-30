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
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE | re.ASCII)
_SEMVER_TAG_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$", re.ASCII)


def _strip_scope(pkg: str) -> str:
    low = (pkg or "").lower().strip()
    if low.startswith("@") and "/" in low:
        return low.split("/", 1)[1]
    return low


def _check_pkg_name(name: str) -> str | None:
    low = _strip_scope(name)
    for pop in POPULAR_PACKAGES:
        if low == pop:
            return None
        if abs(len(low) - len(pop)) > 1:
            continue
        d = damerau_levenshtein(low, pop)
        if 1 <= d <= 2 and len(pop) >= 5:
            return f"Potential typosquat of popular package '{pop}' (edit distance {d})"
    return None


def _join_continuations_and_strip_comments(raw_text: str) -> List[str]:
    joined: List[str] = []
    buf = ""
    for raw_line in (raw_text or "").splitlines():
        no_comment = raw_line.split("#", 1)[0].strip()
        if not no_comment:
            if buf:
                joined.append(buf.strip())
                buf = ""
            continue
        if no_comment.endswith("\\"):
            buf += no_comment[:-1].rstrip() + " "
        else:
            joined.append((buf + no_comment).strip())
            buf = ""
    if buf.strip():
        joined.append(buf.strip())
    return joined


def audit_package_json(raw_json: str) -> Dict[str, Any]:
    data = json.loads(raw_json)
    if not isinstance(data, dict):
        raise ValueError("package.json must be a JSON object")
    issues: List[Dict[str, str]] = []
    score = 0
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if not isinstance(spec, str):
                issues.append({"pkg": pkg, "severity": "MEDIUM", "detail": f"Non-string dependency spec in {section} ({type(spec).__name__})"})
                score += 20
                if isinstance(spec, dict) and "http://" in json.dumps(spec).lower():
                    issues.append({"pkg": pkg, "severity": "CRITICAL", "detail": f"Nested insecure non-TLS URL in {section}"})
                    score += 45
                typo = _check_pkg_name(pkg)
                if typo:
                    issues.append({"pkg": pkg, "severity": "HIGH", "detail": typo})
                    score += 38
                continue
            sval = spec.strip().lower()
            if sval.startswith(("http://", "git+http://")):
                issues.append({"pkg": pkg, "severity": "CRITICAL", "detail": f"Insecure non-TLS URL dependency: {spec}"})
                score += 45
            elif sval.startswith("https://") and re.search(r"\.(?:tgz|tar\.gz)(?:[?#]|$)", sval):
                issues.append({"pkg": pkg, "severity": "HIGH", "detail": f"Direct remote HTTPS tarball bypasses registry integrity: {spec}"})
                score += 30
            elif sval in {"*", "latest", ""}:
                issues.append({"pkg": pkg, "severity": "MEDIUM", "detail": f"Unpinned wildcard version '{spec}' risks dependency confusion"})
                score += 18
            elif "git+" in sval:
                if "#" not in sval:
                    issues.append({"pkg": pkg, "severity": "HIGH", "detail": f"Unpinned git branch dependency: {spec}"})
                    score += 28
                else:
                    ref = sval.rsplit("#", 1)[1].strip()
                    if not (_SHA40_RE.fullmatch(ref) or _SEMVER_TAG_RE.fullmatch(ref)):
                        issues.append({"pkg": pkg, "severity": "MEDIUM", "detail": f"Mutable git ref '#{ref}' (pin full 40-hex SHA or semver tag)"})
                        score += 18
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
    for clean in _join_continuations_and_strip_comments(raw_text):
        low = clean.lower()
        if re.search(r"(?:--extra-index-url(?:=|\s+)|--index-url(?:=|\s+)http://|-i\s+http://|--find-links(?:=|\s+)http://)", low):
            issues.append({"pkg": "index", "severity": "HIGH", "detail": f"Dependency confusion / insecure index risk: {clean[:80]}"})
            score += 35
            continue
        if "--trusted-host" in low:
            issues.append({"pkg": "tls", "severity": "MEDIUM", "detail": f"TLS verification disabled via --trusted-host: {clean[:80]}"})
            score += 20
            continue
        if "git+http://" in low or re.search(r"(?:^|\s|@|-e\s+)http://", low):
            issues.append({"pkg": clean[:40], "severity": "CRITICAL", "detail": f"Insecure non-TLS HTTP package source: {clean[:80]}"})
            score += 45
            continue
        if clean.startswith("-"):
            # Skip benign pip flags (-r, -c, --require-hashes, --hash=..., --only-binary, --no-binary, --prefer-binary)
            continue
        # Strip inline --hash=... segments after checking flags
        req_core = re.sub(r"\s+--hash=\S+", "", clean).strip()
        if "git+https://" in req_core.lower():
            after_git = req_core.split("git+https://", 1)[1]
            if "@" not in after_git:
                issues.append({"pkg": req_core[:40], "severity": "MEDIUM", "detail": "Unpinned git+https dependency (pin commit SHA or tag)"})
                score += 18
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(.*)$", req_core)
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
