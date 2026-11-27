"""Deterministic, plain-text reporting."""

from __future__ import annotations

import json

from issuegap.models import Report


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def to_markdown(report: Report) -> str:
    lines = ["# issuegap report", "", f"Target: `{report.target}`", ""]
    counts = report.counts
    lines.append(f"Found {counts['findings']} unreported problem(s); suppressed {counts['suppressed']}.")
    lines.append("")

    if report.notes:
        lines.append("## Notes")
        lines.extend(f"- {note}" for note in report.notes)
        lines.append("")

    lines.append("## Findings")
    if not report.findings:
        lines.append("")
        lines.append("Nothing to report.")
    for finding in sorted(report.findings, key=lambda f: f.key()):
        location = f"{finding.file}:{finding.line}" if finding.line else finding.file
        lines.extend(
            [
                "",
                f"### [{finding.severity.value.upper()}] {finding.title}",
                "",
                f"- Probe: `{finding.probe}`",
                f"- Location: `{location}`",
                f"- Evidence: {finding.evidence}",
                f"- Fix: {finding.suggested_fix}",
            ]
        )

    if report.suppressed:
        lines.extend(["", "## Already reported"])
        for item in report.suppressed:
            lines.append(
                f"- #{item.issue_number} {item.issue_title} "
                f"(match {item.score:.2f}) covered: {item.finding.title}"
            )

    return "\n".join(lines) + "\n"
