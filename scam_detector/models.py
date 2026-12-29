"""Shared data models for detection reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


class RiskLevel:
    """Risk severity levels with their score thresholds."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    _THRESHOLDS = ((80, CRITICAL), (60, HIGH), (30, MEDIUM), (0, LOW))

    @classmethod
    def for_score(cls, score: float) -> str:
        for threshold, level in cls._THRESHOLDS:
            if score >= threshold:
                return level
        return cls.LOW


@dataclass
class Finding:
    """A single indicator found during analysis."""

    title: str
    description: str
    weight: float
    evidence: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "description": self.description,
            "weight": self.weight,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    """The full analysis result for one input."""

    kind: str  # "url" | "message"
    input: str
    score: float = 0.0
    level: str = RiskLevel.LOW
    findings: List[Finding] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    url_reports: List[dict] = field(default_factory=list)
    summary: str = ""
    recommendations: List[str] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        self.score += finding.weight
        self.score = min(100.0, self.score)

    def finalize(self) -> "Report":
        self.score = round(min(100.0, max(0.0, self.score)), 1)
        self.level = RiskLevel.for_score(self.score)
        self.recommendations = RECOMMENDATIONS.get(self.level, RECOMMENDATIONS[RiskLevel.LOW])
        return self

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "input": self.input,
            "score": self.score,
            "level": self.level,
            "summary": self.summary,
            "categories": self.categories,
            "urls": self.urls,
            "findings": [f.to_dict() for f in self.findings],
            "url_reports": self.url_reports,
            "recommendations": self.recommendations,
        }


RECOMMENDATIONS = {
    RiskLevel.LOW: [
        "No significant scam indicators detected.",
        "Keep using normal caution with unsolicited messages.",
    ],
    RiskLevel.MEDIUM: [
        "Some indicators look suspicious — treat this with caution.",
        "Do not click links, download attachments, or share personal details.",
        "If it claims to be from a company, verify through the company's official website/app directly.",
    ],
    RiskLevel.HIGH: [
        "This looks like a scam with a high likelihood of fraud.",
        "Do NOT click any links, call any numbers, or send money or personal data.",
        "Block the sender and report the message to the relevant platform.",
        "If you already interacted, contact your bank and change any relevant passwords.",
    ],
    RiskLevel.CRITICAL: [
        "Strong evidence this is a fraudulent link/message.",
        "Do not click, do not reply, and do not share any information.",
        "Report it immediately to the platform and, if financial, to your bank.",
        "If you already entered credentials or sent money, act now: secure accounts and file a complaint with local cyber-crime authorities.",
    ],
}
