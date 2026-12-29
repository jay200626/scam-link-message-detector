"""Heuristic scam-message detector.

Analyzes free text (SMS, email, chat), extracts any links it contains,
runs the URL analyzer on them, and combines everything into one report.
"""

from __future__ import annotations

import re
from typing import List

from . import config
from .models import Finding, Report
from .url_analyzer import _extract_urls, analyze_url

_PUNCTUATION_TO_STRIP = ".,;:!?)]}>'\"，。！？）」】"


def _match_rules(text: str, rules) -> List[tuple]:
    """Return (regex, weight, matched_text) for every rule that matches."""
    matched = []
    for item in rules:
        regex, weight = item[0], item[1]
        m = re.search(regex, text, flags=re.IGNORECASE)
        if m:
            matched.append((regex, weight, m.group(0)))
    return matched


def analyze_message(text: str) -> Report:
    """Analyze a message and return a detection report."""
    raw = (text or "").strip()
    report = Report(kind="message", input=raw)
    if not raw:
        report.summary = "Empty input — nothing to analyze."
        return report.finalize()

    lowered = raw.lower()

    # --- Category-based keyword scoring ---
    category_hits = {}
    for category, rules in config.CATEGORY_RULES.items():
        matched = _match_rules(lowered, rules)
        if matched:
            weight_sum = sum(w for _, w, _ in matched)
            category_hits[category] = weight_sum
            report.categories.append(category)
            for _, weight, label in matched:
                report.add_finding(Finding(
                    category.title(),
                    f"Matches a common {category} scam pattern.",
                    weight, evidence=label,
                ))

    # --- Plain keyword hits ---
    for regex, weight, label in config.KEYWORD_RULES:
        if re.search(regex, lowered):
            report.add_finding(Finding(
                label.title(), label, weight
            ))

    # --- Sensitive-action sentence patterns ---
    for regex, weight in config.SENSITIVE_SENTENCE_PATTERNS:
        m = re.search(regex, lowered)
        if m:
            report.add_finding(Finding(
                "Requests sensitive actions",
                "The message pushes you to send sensitive data or click a link.",
                weight, evidence=m.group(0),
            ))

    # --- Structural heuristics ---
    letters = [c for c in lowered if c.isalpha()]
    if letters and sum(1 for c in lowered if c.isupper()) / len(letters) > 0.6 and len(raw) > 80:
        report.add_finding(Finding(
            "Excessive capitalization",
            "Aggressive capitalization is a common spam/scam style.",
            config.STRUCTURAL_RULES["all_caps_ratio"],
        ))
    if lowered.count("!") >= 5:
        report.add_finding(Finding(
            "Excessive exclamation marks",
            "Over-the-top punctuation is used to create false urgency.",
            config.STRUCTURAL_RULES["excessive_exclamation"],
        ))
    if re.search(r"\b(dear|hello|hi)\s+(dear\s+)?(customer|user|sir|madam|friend)\b", lowered):
        report.add_finding(Finding(
            "Generic greeting",
            "A generic greeting instead of your name is typical of mass scam messages.",
            config.STRUCTURAL_RULES["generic_greeting"],
        ))

    # --- Links inside the message ---
    urls = _extract_urls(raw)
    report.urls = urls
    if urls:
        url_reports = [analyze_url(u) for u in urls]
        report.url_reports = [r.to_dict() for r in url_reports]
        worst = max(url_reports, key=lambda r: r.score)
        if worst.score >= 60:
            report.add_finding(Finding(
                "High-risk link in message",
                f"The message contains a link flagged {worst.level} "
                f"(score {worst.score:.1f}/100).",
                worst.score * 0.8, evidence=worst.input,
            ))
        elif worst.score >= 30:
            report.add_finding(Finding(
                "Suspicious link in message",
                f"The message contains a link flagged {worst.level} "
                f"(score {worst.score:.1f}/100).",
                10.0, evidence=worst.input,
            ))
        else:
            report.add_finding(Finding(
                "Link present in message",
                f"The message contains a link with a low-risk score "
                f"({worst.score:.1f}/100) — judge the link by the sender.",
                6.0, evidence=worst.input,
            ))

    # --- Summary ---
    report = report.finalize()
    cats = ", ".join(report.categories) if report.categories else "no scam category matched"
    report.summary = (
        f"Analyzed message ({len(raw)} chars). Score {report.score:.1f}/100. "
        f"Categories matched: {cats}. "
        f"{len(report.findings)} indicator(s) found."
    )
    return report
