# Scam Link & Message Detector

A **dependency-free** Python tool that detects scam links and scam messages
using offline heuristics — no internet connection, no API keys, no external
packages. Give it a URL or a message and it returns a **0–100 risk score**, a
**verdict** (LOW / MEDIUM / HIGH / CRITICAL), the specific indicators found,
and actionable recommendations.

## Quick links

- [📦 Repository](https://github.com/jay200626/scam-link-message-detector)
- [🖥️ Demo file](demo.html) — self-contained, runs offline in any browser
- [🚀 Live Demo](https://jay200626.github.io/scam-link-message-detector/) — hosted on GitHub Pages

## Features

- **Link analysis** — detects:
  - Brand impersonation & typosquatting (`paypa1.com`, `arnazon…`, `pay-pal…`)
  - Blacklisted scam domains
  - Suspicious TLDs (`.tk`, `.xyz`, `.top`, …), punycode/homograph encoding
  - IP-address hosts, userinfo `@` tricks, encoded `%40`, unusual ports
  - Phishing keywords in the path (`/verify`, `/account/update`, …)
  - URL shorteners, `http://` (unencrypted) links, domain-shape red flags
- **Message analysis** — detects scam categories:
  - Phishing / account-suspension scams
  - Crypto & investment scams, lottery / advance-fee scams
  - Gift-card & payment scams, tech-support scams
  - Job / work-from-home scams, romance scams
  - Urgency/pressure tactics, requests for OTP/PIN/CVV/bank details
- **Auto-dispatch** — paste a raw URL or a message; the tool figures out
  which analyzer to use (and scans any links inside a message).
- **CLI** with text and JSON output, plus a **local web UI**.

## Requirements

- Python 3.9+ (standard library only — nothing to install)

## Quick start

```bash
cd scam-detector

# Analyze a message
python3 -m scam_detector "Your account will be suspended! Click http://paypa1.com/verify to confirm your password immediately!"

# Analyze a URL
python3 -m scam_detector --url "http://amaz0n-secure-login.top/confirm"

# Analyze text from a file
python3 -m scam_detector --file message.txt

# Machine-readable output
python3 -m scam_detector --json "Send your OTP now to unlock your account"

# Launch the web UI (http://localhost:8000)
python3 -m scam_detector --web --port 8000
```

## Scoring & verdicts

| Score        | Verdict   | Meaning                                    |
|--------------|-----------|--------------------------------------------|
| 0 – 29      | LOW       | No significant indicators                  |
| 30 – 59     | MEDIUM    | Some suspicious signals — be cautious      |
| 60 – 79     | HIGH      | Likely scam                               |
| 80 – 100    | CRITICAL  | Strong evidence of fraud                   |

Each detected indicator adds weighted points (e.g. blacklisted domain +55,
brand impersonation +35, suspicious TLD +18). A trusted official domain
(`github.com`, `google.com`, …) subtracts points.

## Project layout

```
scam-detector/
├── scam_detector/
│   ├── __init__.py          # public API
│   ├── __main__.py          # python -m scam_detector
│   ├── models.py            # Report / Finding / RiskLevel
│   ├── config.py            # word lists, brands, blacklists, rule weights
│   ├── url_analyzer.py      # URL heuristics
│   ├── message_analyzer.py  # message heuristics + link scanning
│   ├── detector.py          # auto-dispatch entry point
│   ├── cli.py               # command-line interface
│   └── web_app.py           # local web UI
└── tests/                   # 52 unit + end-to-end tests
```

## Running the tests

```bash
cd scam-detector
python3 -m unittest discover -s tests -v
```

## Using it as a library

```python
from scam_detector import detect

report = detect("Click http://paypa1.com/verify and enter your OTP!")
print(report.level)      # e.g. 'CRITICAL'
print(report.score)      # e.g. 90.0
for finding in report.findings:
    print(f"+{finding.weight:.0f}  {finding.title}")
```

## Extending the detector

- **New scam domains** → add entries to `BLACKLIST_DOMAINS` in `config.py`.
- **New scam patterns** → add `(regex, weight)` tuples under the relevant
  category in `CATEGORY_RULES`.
- **New brands** → add to `BRANDS` (auto-covers impersonation + typosquat
  detection).
- **Tuning sensitivity** → adjust rule weights; verdict thresholds live in
  `RiskLevel` (`models.py`).

## Limitations

- Heuristics only — they flag *likely* scams but cannot guarantee a verdict.
  A low score means "no known scam patterns detected", not "safe".
- The blacklist is a curated sample; keep it updated for the newest domains.
- No live domain-reputation/Whois lookups (by design, everything is offline).

## Stay safe

Never click suspicious links, never share OTP/PIN/CVV/bank details, and if
you've already interacted with a flagged message, secure your accounts and
report it to the platform and your bank.
