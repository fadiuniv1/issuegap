"""Drop findings that are already covered by an issue or pull request."""

from __future__ import annotations

import re
from collections.abc import Iterable

from issuegap.models import Finding, Suppressed, UncertainMatch

STOP_WORDS = frozenset(
    """a an and are as at be been but by can could did do does for from had has have
    how i if in into is it its of on or our that the their there these this to was we
    were what when where which who why will with would you your""".split()
)
TOKEN_RE = re.compile(r"[a-z0-9_]+")
ISSUE_RE = re.compile(r"#(\d+)\b")
DEFAULT_THRESHOLD = 0.5
UNCERTAIN_MARGIN = 0.15
IRREGULAR = {
    "children": "child",
    "entries": "entry",
    "indices": "index",
    "mice": "mouse",
}


def _singular(word: str) -> str:
    """Fold simple plurals so 'errors' can match 'error'."""
    if word in IRREGULAR:
        return IRREGULAR[word]
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 4 and word.endswith(("sses", "xes", "ches", "shes", "zes")):
        return word[:-2]
    if len(word) > 4 and word.endswith("es"):
        # Words like "issues"/"causes"/"responses" only add an "s", so strip
        # one character. Only sibilant stems take the full "-es" ending.
        return word[:-1]
    if len(word) > 3 and word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


def tokens(text: str) -> set[str]:
    words = TOKEN_RE.findall(text.lower())
    return {_singular(word) for word in words if word not in STOP_WORDS and len(word) > 2}


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def overlap_score(left: str, right: str) -> float:
    """Keep the original score available for callers and older tests."""
    return _jaccard(tokens(left), tokens(right))


def _finding_text(finding: Finding) -> str:
    return f"{finding.title} {finding.evidence} {finding.suggested_fix}"


def _reason(source: str, matched: tuple[str, ...]) -> str:
    return f"{source}: {' '.join(matched)}" if matched else source


def match_score(text: str, issue: dict[str, object]) -> tuple[float, str, tuple[str, ...]]:
    """Return (score, source, matched tokens) for one finding and one issue."""
    number = issue.get("number")
    mentioned = {int(value) for value in ISSUE_RE.findall(text)}
    if isinstance(number, int) and number in mentioned:
        return 1.0, "explicit reference", ()

    finding = tokens(text)
    title = tokens(str(issue.get("title", "")))
    body = tokens(str(issue.get("body", "") or ""))
    if not finding:
        return 0.0, "no tokens", ()

    title_score = _jaccard(finding, title)
    title_coverage = len(finding & title) / len(finding)

    shared_body = finding & body
    body_coverage = len(shared_body) / len(finding)
    body_score = body_coverage if len(shared_body) >= 2 else 0.0

    score = max(title_score, title_coverage, body_score)
    if score <= 0.0:
        return 0.0, "none", ()

    if title_score >= score - 1e-9:
        return score, "title", tuple(sorted(finding & title))
    if title_coverage >= score - 1e-9:
        return score, "title", tuple(sorted(finding & title))
    return score, "body", tuple(sorted(shared_body))


def filter_findings(
    findings: Iterable[Finding],
    issues: Iterable[dict[str, object]],
    threshold: float = DEFAULT_THRESHOLD,
) -> tuple[list[Finding], list[Suppressed], list[UncertainMatch]]:
    """Split findings into reported, suppressed and possible duplicates."""
    kept: list[Finding] = []
    suppressed: list[Suppressed] = []
    uncertain: list[UncertainMatch] = []
    floor = max(0.0, threshold - UNCERTAIN_MARGIN)

    for finding in findings:
        text = _finding_text(finding)
        best: tuple[float, dict[str, object], str] | None = None

        for issue in issues:
            if not isinstance(issue.get("number"), int):
                continue
            score, source, matched = match_score(text, issue)
            if score <= 0.0:
                continue
            if best is None or score > best[0]:
                best = (score, issue, _reason(source, matched))

        if best is None:
            kept.append(finding)
            continue

        score, issue, reason = best
        number = int(issue.get("number", 0))
        title = str(issue.get("title", ""))
        if score >= threshold:
            suppressed.append(Suppressed(finding, number, title, score, reason))
        elif score >= floor:
            kept.append(finding)
            uncertain.append(UncertainMatch(finding, number, title, score, reason))
        else:
            kept.append(finding)

    return kept, suppressed, uncertain


__all__ = [
    "DEFAULT_THRESHOLD",
    "filter_findings",
    "match_score",
    "overlap_score",
    "tokens",
]
