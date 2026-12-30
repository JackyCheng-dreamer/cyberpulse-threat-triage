# CyberPulse — Autonomous Phishing, Homograph & Supply-Chain Threat Triage Engine

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Live SOC Console](https://img.shields.io/badge/Live_Console-GitHub_Pages-10b981.svg)](https://jackycheng-dreamer.github.io/cyberpulse-threat-triage/)

Built for **BeyondTomorrow Summit** (`Cybersecurity & AI` Track, due `2027-01-03`, Devpost).

**CyberPulse** performs instant, deterministic zero-trust SOC triage on suspicious URLs/domains and dependency manifests (`package.json` / `requirements.txt`), scoring:
1. **Shannon Entropy & DGA Risk** on hostnames and subdomains.
2. **Punycode / IDN Homograph & Mixed-Script Cyrillic/Latin Attacks** (`xn--` + confusable mapping).
3. **Damerau-Levenshtein Brand Typosquatting** against protected financial/cloud brands (`paypal`, `google`, `github`, `stripe`, `hsbc`, `binance`, `microsoft`, `apple`).
4. **Software Supply-Chain Risks** (`package.json` & `requirements.txt`: unpinned git/HTTP tarballs, `latest`/`*` wildcards, and typosquatted packages like `reqeusts` or `lodahs`).
5. **Composite `[0, 100]` SOC Verdict** (`CLEAN` / `SUSPICIOUS` / `CRITICAL_QUARANTINE`) mapped directly to **MITRE ATT&CK** (`T1566.002` Phishing Link, `T1568.002` DGA Entropy, `T1195.002` Supply-Chain Compromise, and `T1036.005` / `T1583.001` domain masquerading & homograph staging).

## Live Interactive SOC Console (Zero Install)
- **Live Console:** https://jackycheng-dreamer.github.io/cyberpulse-threat-triage/
- **Author:** Jacky Cheng (HKU Graduate) · [LinkedIn](https://www.linkedin.com/in/jacky-cheng-731130193/) · [GitHub](https://github.com/JackyCheng-dreamer)

## Quick Start (Zero Dependencies)
```bash
python3 -m unittest discover -s tests -v
```

## License
Apache License 2.0 — see [LICENSE](LICENSE).
