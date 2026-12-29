"""Auto-dispatch entry point: detect URLs vs. messages automatically."""

from __future__ import annotations

import re

from .message_analyzer import analyze_message
from .models import Report
from .url_analyzer import analyze_url

_URL_RE = re.compile(
    r"^(https?://)?[\w-]+(\.[\w-]+)+(:\d+)?(/[^\s]*)?$", re.IGNORECASE
)


def looks_like_url(text: str) -> bool:
    """True if the whole input is a single URL."""
    stripped = text.strip()
    if not stripped or " " in stripped:
        return False
    return bool(_URL_RE.match(stripped))


def detect(text: str) -> Report:
    """Detect a scam in free-form input.

    If the input is a single URL, the URL analyzer runs; otherwise the
    message analyzer runs (it also scans any links inside the text).
    """
    text = (text or "").strip()
    if not text:
        report = Report(kind="message", input=text)
        report.summary = "Empty input — nothing to analyze."
        return report.finalize()
    if looks_like_url(text):
        report = analyze_url(text)
        report.kind = "url"
        return report
    return analyze_message(text)
