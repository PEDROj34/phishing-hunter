"""Shared data models: findings, severities and the final report."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"


@dataclass(frozen=True)
class Finding:
    """A single indicator found during analysis.

    ``score`` is the number of risk points this indicator contributes.
    """

    rule: str
    title: str
    detail: str
    severity: Severity
    score: int

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


# Score thresholds for the verdict. Total score is capped at 100.
SUSPICIOUS_THRESHOLD = 25
PHISHING_THRESHOLD = 60


@dataclass
class Report:
    target: str
    kind: str  # "url" or "email"
    findings: list[Finding] = field(default_factory=list)
    children: list[Report] =field(default_factory=list)

    def add(self, rule: str, title: str, detail: str, severity: Severity, score: int) -> None:
        self.findings.append(Finding(rule, title, detail, severity, score))

    @property
    def score(self) -> int:
        return min(100, sum(f.score for f in self.findings))

    @property
    def verdict(self) -> Verdict:
        if self.score >= PHISHING_THRESHOLD:
            return Verdict.PHISHING
        if self.score >= SUSPICIOUS_THRESHOLD:
            return Verdict.SUSPICIOUS
        return Verdict.SAFE

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "kind": self.kind,
            "score": self.score,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: -f.score)],
            "children": [c.to_dict() for c in self.children],
        }
