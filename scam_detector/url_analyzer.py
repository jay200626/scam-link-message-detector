"""Heuristic scam-link detector.

Analyzes a URL and returns a :class:`Report` with a 0-100 risk score,
matched indicators, and a verdict. All checks run offline.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional
from urllib.parse import urlsplit

from . import config
from .models import Finding, Report, RiskLevel

_PUNCTUATION_TO_STRIP = ".,;:!?)]}>'\"，。！？）」】"


def _deobfuscate(text: str) -> str:
    """Undo leetspeak / separator tricks: 'payp@l-c0m' -> 'paypalcom'."""
    out = text.lower().replace("-", "").replace("_", "").replace(".", "")
    for leet, letter in config.LEET_REVERSE.items():
        out = out.replace(leet, letter)
    out = out.replace("rn", "m")
    return out


def _registrable_domain(host: str) -> str:
    """Best-effort registrable domain, handling multi-part TLDs like co.uk."""
    labels = [l for l in host.split(".") if l]
    if len(labels) < 2:
        return host
    if len(labels) >= 3 and labels[-2] in config.MULTI_PART_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip_host(host: str) -> bool:
    candidate = host
    if candidate.startswith("[") and candidate.endswith("]"):  # IPv6 in brackets
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _analyze_host(report: Report, host: str) -> None:
    """Run all host-based checks on a cleaned host string."""
    host_l = host.lower()
    registrable = _registrable_domain(host_l)
    normalized = _deobfuscate(host_l)

    # 1. Known scam blacklist
    for bad in config.BLACKLIST_DOMAINS:
        if host_l == bad or host_l.endswith("." + bad):
            report.add_finding(Finding(
                "Listed scam domain",
                "This domain appears on a known scam / phishing domain list.",
                55.0, evidence=bad,
            ))
            break

    # 2. Trusted official domain -> strong trust signal
    is_trusted = host_l in config.TRUSTED_DOMAINS or any(
        host_l == d or host_l.endswith("." + d) for d in config.TRUSTED_DOMAINS
    )
    if is_trusted:
        report.add_finding(Finding(
            "Official company domain",
            "The domain matches a known official company domain.",
            -40.0, evidence=host_l,
        ))
        return

    # 3. Suspicious TLD
    tld = host_l.rsplit(".", 1)[-1] if "." in host_l else ""
    if tld in config.SUSPICIOUS_TLDS:
        report.add_finding(Finding(
            "Suspicious top-level domain",
            f"The '.{tld}' TLD is heavily abused by scam and phishing sites.",
            18.0, evidence=f".{tld}",
        ))
    elif tld in config.MILDLY_SUSPICIOUS_TLDS:
        report.add_finding(Finding(
            "Less-common top-level domain",
            f"The '.{tld}' TLD is commonly used by low-trust sites.",
            6.0, evidence=f".{tld}",
        ))

    # 4. Punycode / homograph encoding
    if "xn--" in host_l:
        report.add_finding(Finding(
            "Punycode (encoded) domain",
            "Punycode encoding can disguise a lookalike domain; common in homograph attacks.",
            25.0, evidence=host_l,
        ))

    # 5. Brand impersonation & typosquatting
    for brand in config.BRANDS:
        if brand in normalized:
            report.add_finding(Finding(
                "Brand impersonation",
                f"The domain impersonates the brand '{brand.title()}' (lookalike encoding).",
                35.0, evidence=host_l,
            ))
            break
    else:
        # Typosquatting: one-edit lookalike of a brand name (e.g. 'arnazon')
        for brand in config.BRANDS:
            if len(brand) < 6:
                continue
            found = False
            for size in (len(brand) - 1, len(brand), len(brand) + 1):
                if size <= 0:
                    continue
                for i in range(len(normalized) - size + 1):
                    chunk = normalized[i:i + size]
                    if chunk == brand:
                        continue
                    if _levenshtein(chunk, brand) <= 1:
                        report.add_finding(Finding(
                            "Typosquatted brand domain",
                            f"The domain is a close one-character lookalike of '{brand.title()}'.",
                            30.0, evidence=f"'{chunk}' vs '{brand}'",
                        ))
                        found = True
                        break
                if found:
                    break
            if found:
                break


def _levenshtein(a: str, b: str) -> int:
    """Standard edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

    # 6. Domain shape heuristics
    domain_part = registrable
    if len(domain_part) > 25:
        report.add_finding(Finding(
            "Very long domain name",
            "Unusually long domain names are common in disposable scam sites.",
            8.0, evidence=domain_part,
        ))
    if domain_part.count("-") >= 3:
        report.add_finding(Finding(
            "Many hyphens in domain",
            "Domains with many hyphens are frequently used for phishing.",
            8.0, evidence=domain_part,
        ))
    digits = sum(c.isdigit() for c in domain_part)
    if digits >= 3:
        report.add_finding(Finding(
            "Many digits in domain",
            "Domains with unusual amounts of digits are often disposable / scam.",
            10.0, evidence=domain_part,
        ))

    # 7. Subdomain depth
    sub_labels = host_l.split(".")
    if len(sub_labels) > 3:
        report.add_finding(Finding(
            "Deep subdomain structure",
            "Many levels of subdomains are used to hide the real destination.",
            4.0, evidence=host_l,
        ))


def _analyze_path(report: Report, path: str, query: str) -> None:
    """Flag suspicious keywords in the URL path/query."""
    haystack = f"{path} {query}".lower()
    hits = [kw for kw in config.URL_PATH_KEYWORDS if re.search(r"(^|[^a-z])" + re.escape(kw) + r"([^a-z]|$)", haystack)]
    if hits:
        report.add_finding(Finding(
            "Phishing-style keywords in URL",
            "The URL path/query contains words commonly used in phishing links.",
            10.0, evidence=", ".join(hits[:6]),
        ))


def _extract_urls(text: str) -> List[str]:
    """Extract http(s):// URLs (and bare www. links) from a text."""
    urls = re.findall(r"https?://[^\s<>\"'，。！？、；：）)】」]+|www\.[^\s<>\"'，。！？、；：）)】」]+", text)
    cleaned: List[str] = []
    for u in urls:
        u = u.rstrip(_PUNCTUATION_TO_STRIP)
        if u and u not in cleaned:
            cleaned.append(u)
    return cleaned


def analyze_url(url: str) -> Report:
    """Analyze a single URL and return a detection report."""
    raw = (url or "").strip()
    report = Report(kind="url", input=raw)
    if not raw:
        report.summary = "Empty input — nothing to analyze."
        return report.finalize()

    # Normalize: add a scheme if the user pasted a bare domain
    candidate = raw
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "http://" + candidate

    try:
        parts = urlsplit(candidate)
    except ValueError:
        report.add_finding(Finding(
            "Malformed URL", "The URL could not be parsed.", 40.0
        ))
        report.summary = "URL is malformed."
        return report.finalize()

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        report.add_finding(Finding(
            "Non-web URL scheme",
            f"The URL uses a non-standard scheme ('{scheme}://'), which can execute tricks in some apps.",
            40.0, evidence=scheme,
        ))
    elif scheme == "http":
        report.add_finding(Finding(
            "Unencrypted (http) connection",
            "This link is not served over HTTPS; credentials you enter can be intercepted.",
            15.0,
        ))

    # Userinfo trick: user@host
    if "@" in parts.netloc:
        report.add_finding(Finding(
            "Userinfo trick in URL",
            "An '@' in the address can make a malicious host look like a trusted path.",
            25.0, evidence=parts.netloc,
        ))

    netloc = parts.netloc
    if "[" in netloc:  # IPv6 literal, e.g. [2001:db8::1]
        host = netloc[netloc.index("[") + 1: netloc.rindex("]")].lower()
    else:
        host = netloc.split("@", 1)[-1].split(":", 1)[0].lower()
    if not host:
        report.add_finding(Finding("Missing host", "The URL has no domain name.", 40.0))
        report.summary = "URL has no host."
        return report.finalize()

    if _is_ip_host(host):
        report.add_finding(Finding(
            "IP address instead of domain",
            "Scam links often use raw IP addresses instead of a real domain.",
            30.0, evidence=host,
        ))
    else:
        _analyze_host(report, host)

    # Port
    if "]" not in parts.netloc and ":" in parts.netloc:
        port = parts.netloc.rsplit(":", 1)[-1]
        if port and port.isdigit() and port not in ("80", "443"):
            report.add_finding(Finding(
                "Unusual port number",
                f"The link uses a non-standard port ({port}).",
                5.0, evidence=f":{port}",
            ))

    # Shortener
    if host in config.URL_SHORTENERS or host.endswith(".ly") and host.split(".")[0] in {"bit", "t"}:
        report.add_finding(Finding(
            "URL shortener",
            "Shortened links hide the real destination until clicked.",
            8.0, evidence=host,
        ))

    _analyze_path(report, parts.path, parts.query)

    # Encoded @ obfuscation
    if "%40" in candidate:
        report.add_finding(Finding(
            "Encoded '@' in URL",
            "An encoded '@' (%40) is a common phishing obfuscation trick.",
            25.0, evidence="%40",
        ))

    report = report.finalize()
    report.summary = (
        f"Analyzed URL '{raw}'. Score {report.score:.1f}/100. "
        f"{len(report.findings)} indicator(s) found."
    )
    return report
