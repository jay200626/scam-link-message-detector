"""Scam Link & Message Detector.

A dependency-free heuristic detector for scam links and scam messages.
"""

from .models import Report, Finding, RiskLevel
from .url_analyzer import analyze_url
from .message_analyzer import analyze_message
from .detector import detect

__all__ = [
    "Report",
    "Finding",
    "RiskLevel",
    "analyze_url",
    "analyze_message",
    "detect",
]

__version__ = "1.0.0"
