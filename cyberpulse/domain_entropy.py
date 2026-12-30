"""Shannon entropy, Punycode/IDN homograph, and Damerau-Levenshtein typosquatting detection."""
from __future__ import annotations

import math
import re
import urllib.parse
from collections import Counter
from typing import Any, Dict, List

CONFUSABLE_MAP = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ӏ": "l",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ν": "v",
}

PROTECTED_BRANDS = (
    "paypal", "google", "github", "stripe", "microsoft", "apple", "amazon",
    "cloudflare", "binance", "coinbase", "hsbc", "twilio", "jetbrains",
)

MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.jp", "ne.jp", "or.jp",
    "com.sg", "edu.sg", "com.au", "co.nz", "com.tw", "com.cn",
})


def shannon_entropy(text: str) -> float:
    s = (text or "").strip()
    if not s:
        return 0.0
    counts = Counter(s)
    n = float(len(s))
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _extract_host(raw: str) -> str:
    txt = (raw or "").strip()
    if "://" in txt:
        parsed = urllib.parse.urlparse(txt)
        return (parsed.hostname or "").lower().rstrip(".")
    # Treat bare domain or host/path
    no_path = txt.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in no_path:
        no_path = no_path.rsplit("@", 1)[1]
    return no_path.split(":", 1)[0].lower().rstrip(".")


def _normalize_confusables(s: str) -> tuple[str, bool]:
    mixed = False
    out = []
    for ch in s:
        if ch in CONFUSABLE_MAP:
            out.append(CONFUSABLE_MAP[ch])
            mixed = True
        else:
            out.append(ch)
    return "".join(out), mixed


def _split_suffix(labels: List[str]) -> tuple[str, List[str]]:
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_PUBLIC_SUFFIXES:
        return labels[-3], labels[:-2]
    if len(labels) >= 2:
        return labels[-2], labels[:-1]
    return labels[0], labels


def _decode_label(lbl: str) -> tuple[str, bool]:
    if lbl.startswith("xn--"):
        try:
            return lbl.encode("ascii").decode("idna").lower(), True
        except Exception:
            return lbl, True
    return lbl, False


def analyze_url_or_domain(raw_input: str) -> Dict[str, Any]:
    host = _extract_host(raw_input)
    if not host:
        raise ValueError("Empty URL or hostname")
    labels = [lbl for lbl in host.split(".") if lbl]
    sld_raw, inspect_labels = _split_suffix(labels)

    has_punycode = False
    has_homograph = False
    decoded_labels: List[str] = []
    for lbl in inspect_labels:
        dec, is_puny = _decode_label(lbl)
        if is_puny:
            has_punycode = True
        norm_lbl, homo_lbl = _normalize_confusables(dec)
        if homo_lbl:
            has_homograph = True
        decoded_labels.append(norm_lbl)

    sld_dec, sld_puny = _decode_label(sld_raw)
    norm_sld, sld_homo = _normalize_confusables(sld_dec)
    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))

    if "://" in raw_input:
        parsed = urllib.parse.urlparse(raw_input.strip())
        has_at_trick = bool(parsed.username is not None or "@" in (parsed.netloc or ""))
    else:
        has_at_trick = "@" in raw_input.split("/", 1)[0]

    insecure_http = raw_input.strip().lower().startswith("http://")
    ent = shannon_entropy(host.replace(".", ""))
    digits_ratio = sum(c.isdigit() for c in sld_raw) / max(1, len(sld_raw))

    typo_matches: List[Dict[str, Any]] = []
    if not is_ip:
        seen_brands = set()
        for raw_lbl, norm_lbl in zip(inspect_labels, decoded_labels):
            if raw_lbl == "www":
                continue
            dec_lbl, lbl_puny = _decode_label(raw_lbl)
            _, lbl_homo = _normalize_confusables(dec_lbl)
            deleet = norm_lbl.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"}))
            for brand in PROTECTED_BRANDS:
                if brand in seen_brands:
                    continue
                is_clean_official = (norm_lbl == brand and norm_sld == brand and not lbl_homo and not lbl_puny and not has_punycode and not has_homograph)
                if is_clean_official:
                    continue
                dist = damerau_levenshtein(deleet, brand)
                if dist == 0 and (lbl_homo or lbl_puny or deleet != raw_lbl):
                    typo_matches.append({"brand": brand, "distance": 0, "kind": "homograph_or_leetspeak"})
                    seen_brands.add(brand)
                elif 1 <= dist <= 2 and len(brand) >= 5 and norm_lbl != brand:
                    typo_matches.append({"brand": brand, "distance": dist, "kind": "typosquat"})
                    seen_brands.add(brand)
                elif brand in norm_lbl and norm_sld != brand:
                    typo_matches.append({"brand": brand, "distance": 0, "kind": "brand_in_subdomain_or_hyphen"})
                    seen_brands.add(brand)

    score = 0
    mitre: List[str] = []
    findings: List[str] = []
    if has_punycode or has_homograph:
        score += 45
        findings.append("IDN Punycode / mixed-script homograph characters detected")
        mitre.append("T1036.005")
    if has_at_trick:
        score += 40
        findings.append("URL userinfo '@' obfuscation detected")
        mitre.append("T1566.002")
    if is_ip:
        score += 30
        findings.append("Direct IPv4 host bypasses domain reputation checks")
        mitre.append("T1566.002")
    if typo_matches:
        score += 42
        top = typo_matches[0]
        findings.append(f"Brand impersonation ({top['kind']}): {top['brand']} (dist={top['distance']})")
        mitre.append("T1566.002")
    if ent >= 3.85 and len(host) >= 16:
        score += 22
        findings.append(f"High hostname Shannon entropy ({ent:.2f} bits/char — DGA-like)")
        mitre.append("T1568.002")
    if digits_ratio >= 0.45 and len(sld_raw) >= 6:
        score += 15
        findings.append("High digit ratio in second-level domain")
    if insecure_http:
        score += 8
        findings.append("Unencrypted HTTP scheme")

    final_score = min(100, score)
    return {
        "input": raw_input,
        "host": host,
        "entropy": ent,
        "has_punycode": has_punycode,
        "has_homograph": has_homograph,
        "typo_matches": typo_matches,
        "score": final_score,
        "findings": findings,
        "mitre_attack": sorted(set(mitre)),
    }
