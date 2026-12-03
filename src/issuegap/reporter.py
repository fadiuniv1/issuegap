"""Deterministic, plain-text reporting."""

from __future__ import annotations

import json

from issuegap.models import Report


def _finding_lines(items) -> list[str]:
    lines = []
    for item in items:
        lines.append(
            f"- {item.get('severity', '?').upper()} {item.get('title', '?')} "
            f"({item.get('file')}:{item.get('line')}) [{item.get('probe')}]"
        )
    return lines


def diff_findings(old: dict, new: dict) -> tuple[list[dict], list[dict]]:
    """Return the findings added and removed between two reports."""
    old_findings = old.get("findings", [])
    new_findings = new.get("findings", [])
    use_ids = any(item.get("id") for item in old_findings) and any(
        item.get("id") for item in new_findings
    )

    def key(item: dict) -> tuple:
        if use_ids:
            return ("id", item.get("id") or item.get("title", ""))
        return (
            "legacy",
            item.get("file", ""),
            item.get("line"),
            item.get("probe", ""),
            item.get("title", ""),
        )

    old_items = {key(item): item for item in old_findings}
    new_items = {key(item): item for item in new_findings}
    added = [new_items[k] for k in sorted(new_items.keys() - old_items.keys(), key=str)]
    removed = [old_items[k] for k in sorted(old_items.keys() - new_items.keys(), key=str)]
    return added, removed


def diff_reports(old: dict, new: dict) -> str:
    """Compare two report dictionaries and print what changed."""

    added, removed = diff_findings(old, new)

    lines = [
        "# issuegap diff",
        "",
        f"Old: `{old.get('target', '?')}`",
        f"New: `{new.get('target', '?')}`",
        "",
        f"Added {len(added)}; removed {len(removed)}.",
        "",
        "## Added",
    ]
    lines.extend(_finding_lines(added) or ["- none"])
    lines.extend(["", "## Removed"])
    lines.extend(_finding_lines(removed) or ["- none"])
    return "\n".join(lines) + "\n"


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
            reason = f" via {item.reason}" if item.reason else ""
            lines.append(
                f"- #{item.issue_number} {item.issue_title} "
                f"(match {item.score:.2f}{reason}) covered: {item.finding.title}"
            )

    if report.uncertain:
        lines.extend(["", "## Possible duplicates"])
        for item in report.uncertain:
            reason = f" via {item.reason}" if item.reason else ""
            lines.append(
                f"- #{item.issue_number} {item.issue_title} "
                f"(match {item.score:.2f}{reason}) — kept: {item.finding.title}"
            )

    return "\n".join(lines) + "\n"
