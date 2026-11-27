"""Drop findings that are already covered by an issue or pull request."""

from __future__ import annotations

import re
from collections.abc import Iterable

from issuegap.models import Finding, Suppressed

STOP_WORDS = frozenset(
    """a an and are as at be been but by can could did do does for from had has have
    how i if in into is it its of on or our that the their there these this to was we
    were what when where which who why will with would you your""".split()
)
TOKEN_RE = re.compile(r"[a-z0-9_]+")
ISSUE_RE = re.compile(r"#(\d+)\b")
DEFAULT_THRESHOLD = 0.5


def tokens(text: str) -> set[str]:
    words = TOKEN_RE.findall(text.lower())
    return {word for word in words if word not in STOP_WORDS and len(word) > 2}


def overlap_score(left: str, right: str) -> float:
    a, b = tokens(left), tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _finding_text(finding: Finding) -> str:
    return f"{finding.title} {finding.evidence} {finding.suggested_fix}"


def filter_findings(
    findings: Iterable[Finding],
    issues: Iterable[dict[str, object]],
    threshold: float = DEFAULT_THRESHOLD,
) -> tuple[list[Finding], list[Suppressed]]:
    kept: list[Finding] = []
    suppressed: list[Suppressed] = []

    for finding in findings:
        text = _finding_text(finding)
        mentioned = {int(n) for n in ISSUE_RE.findall(text)}
        best: tuple[float, dict[str, object]] | None = None

        for issue in issues:
            number = issue.get("number")
            if not isinstance(number, int):
                continue
            if number in mentioned:
                score = 1.0
            else:
                score = overlap_score(text, str(issue.get("title", "")) + " " + str(issue.get("body", "") or ""))
            if score >= threshold and (best is None or score > best[0]):
                best = (score, issue)

        if best is None:
            kept.append(finding)
        else:
            score, issue = best
            suppressed.append(
                Suppressed(
                    finding=finding,
                    issue_number=int(issue.get("number", 0)),
                    issue_title=str(issue.get("title", "")),
                    score=score,
                )
            )

    return kept, suppressed
