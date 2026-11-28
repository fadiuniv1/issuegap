"""Tie sources, probes and GitHub cross-referencing together."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from issuegap import gh
from issuegap.matcher import filter_findings
from issuegap.models import Finding, Report, Severity
from issuegap.probes.base import SourceBundle
from issuegap.probes.registry import all_probes

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "build", "dist"}


def _local_sources(path: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    candidates = list(path.rglob("*.py"))
    for name in ("pyproject.toml", "README.md", "setup.cfg", "setup.py"):
        direct = path / name
        if direct.is_file():
            candidates.append(direct)
    for file in candidates:
        if any(part in SKIP_DIRS for part in file.parts):
            continue
        if file.stat().st_size > 200_000:
            continue
        files[file.relative_to(path).as_posix()] = file.read_text(encoding="utf-8", errors="replace")
    return files


def scan(
    target: str,
    *,
    use_github: bool | None = None,
    token: str | None = None,
    only: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
) -> Report:
    """Scan a local directory or an owner/repo GitHub target.

    use_github=None means "decide from the target": on for owner/repo, off for a local path.
    """
    notes: list[str] = []
    local = Path(target).expanduser()
    if local.is_dir():
        label = str(local.resolve())
        files = _local_sources(local)
        issues: list[dict[str, object]] = []
    elif target.count("/") == 1 and all(target.split("/")):
        label = target
        owner, repo = target.split("/", 1)
        try:
            _, files = gh.fetch_sources(owner, repo, token)
        except gh.GitHubError as exc:
            return Report(target=label, notes=(f"could not fetch sources: {exc}",))
        check_issues = True if use_github is None else use_github
        if check_issues:
            try:
                issues = gh.fetch_issues(owner, repo, token)
            except gh.GitHubError as exc:
                issues = []
                notes.append(f"could not fetch issues: {exc}")
        else:
            issues = []
    else:
        return Report(target=target, notes=("target must be a directory or owner/repo",))

    selected = all_probes()
    if only:
        wanted = set(only)
        selected = [probe for probe in selected if probe.name in wanted]
    if exclude:
        unwanted = set(exclude)
        selected = [probe for probe in selected if probe.name not in unwanted]
    if not selected:
        return Report(target=label, notes=("no probes selected",))

    bundle = SourceBundle(files=files)
    findings: list[Finding] = []
    for probe in selected:
        try:
            findings.extend(probe.run(bundle))
        except Exception as exc:
            notes.append(f"probe {probe.name} failed: {type(exc).__name__}: {exc}")

    kept, suppressed = filter_findings(findings, issues) if issues else (findings, [])
    return Report(
        target=label,
        findings=tuple(kept),
        suppressed=tuple(suppressed),
        notes=tuple(notes),
    )


__all__ = ["scan", "Severity"]
