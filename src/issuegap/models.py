"""The small data types shared by every part of issuegap."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Finding:
    """One suspected bug that a probe managed to prove at runtime."""

    probe: str
    severity: Severity
    title: str
    file: str
    line: int | None
    evidence: str
    suggested_fix: str

    @property
    def id(self) -> str:
        """Stable identity that survives a line move in the target file."""
        raw = f"{self.probe}\0{self.file}\0{self.title}\0{self.evidence}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]

    def key(self) -> tuple[str, int, str, str]:
        return (self.file, self.line or 0, self.probe, self.title)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "probe": self.probe,
            "severity": self.severity.value,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "suggested_fix": self.suggested_fix,
        }


@dataclass(frozen=True)
class Suppressed:
    """A finding that was dropped because an issue or PR already covers it."""

    finding: Finding
    issue_number: int
    issue_title: str
    score: float
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "finding": self.finding.title,
            "issue_number": self.issue_number,
            "issue_title": self.issue_title,
            "score": round(self.score, 3),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class UncertainMatch(Suppressed):
    """A close issue match that was kept as unreported on purpose."""


@dataclass(frozen=True)
class Report:
    """Everything a scan produced, in a form that sorts and prints cleanly."""

    target: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)
    suppressed: tuple[Suppressed, ...] = field(default_factory=tuple)
    notes: tuple[str, ...] = field(default_factory=tuple)
    uncertain: tuple[UncertainMatch, ...] = field(default_factory=tuple)

    @property
    def counts(self) -> dict[str, int]:
        return {
            "findings": len(self.findings),
            "suppressed": len(self.suppressed),
            "uncertain": len(self.uncertain),
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "counts": self.counts,
            "notes": list(self.notes),
            "findings": [f.to_dict() for f in sorted(self.findings, key=Finding.key)],
            "suppressed": [s.to_dict() for s in self.suppressed],
            "uncertain": [s.to_dict() for s in self.uncertain],
        }
