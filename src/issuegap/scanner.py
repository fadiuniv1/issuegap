"""Tie sources, probes and GitHub cross-referencing together."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from issuegap import gh, gitinfo
from issuegap.matcher import DEFAULT_THRESHOLD, filter_findings
from issuegap.models import Finding, Report, Severity
from issuegap.probes.base import SourceBundle
from issuegap.probes.registry import all_probes

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "build", "dist"}
NO_AUTH_NOTE = (
    "GitHub check skipped: unauthenticated requests are rate-limited; "
    "set GITHUB_TOKEN or run gh auth login"
)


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


def _unique_issues(items: list[dict[str, object]]) -> list[dict[str, object]]:
    """GitHub issue lists overlap when we check a fork and its upstream."""
    seen: set[object] = set()
    result: list[dict[str, object]] = []
    for issue in items:
        key = issue.get("id") or (issue.get("number"), issue.get("title"))
        if key in seen:
            continue
        seen.add(key)
        result.append(issue)
    return result


def _local_github_issues(
    path: Path,
    use_github: bool | None,
    token: str | None,
    notes: list[str],
) -> list[dict[str, object]]:
    """Decide whether the local checkout is safe to match against GitHub issues."""
    state = gitinfo.read(path)
    if use_github is False:
        return []
    if not state.remotes:
        if use_github is True:
            notes.append("GitHub check skipped: no GitHub remote found")
        return []

    remotes = list(state.remotes)
    known = {(remote.owner, remote.repo) for remote in remotes}
    virtual_tips: dict[str, tuple[str | None, str | None]] = {}
    auth_limited = False
    for remote in list(remotes):
        try:
            info = gh.fetch_repo_info(remote.owner, remote.repo, token)
        except gh.GitHubError as exc:
            if gh.is_auth_error(exc):
                auth_limited = True
            else:
                notes.append(f"could not check fork parent for {remote.name}: {exc}")
            continue
        parent = info.get("parent") if isinstance(info, dict) else None
        full_name = parent.get("full_name") if isinstance(parent, dict) else None
        if not isinstance(full_name, str) or "/" not in full_name:
            continue
        parent_owner, parent_repo = full_name.split("/", 1)
        if (parent_owner, parent_repo) in known:
            continue
        known.add((parent_owner, parent_repo))
        name = f"{remote.name}:parent"
        parent_branch = parent.get("default_branch") or "main"
        virtual_tips[name] = (
            parent_branch,
            gh.fetch_branch_head(parent_owner, parent_repo, parent_branch, token),
        )
        remotes.append(gitinfo.GitRemote(name, parent_owner, parent_repo))

    def tip_for(remote: gitinfo.GitRemote) -> tuple[str | None, str | None]:
        if remote.name in virtual_tips:
            return virtual_tips[remote.name]
        return gitinfo.default_branch(path, remote.name)

    selected: list[gitinfo.GitRemote] = []
    remote_state: dict[str, tuple[str | None, str | None]] = {}
    if use_github is True:
        selected = list(remotes)
        for remote in selected:
            remote_state[remote.name] = tip_for(remote)
    else:
        if state.dirty or not state.head:
            reason = "local tree has uncommitted changes" if state.dirty else "cannot read local HEAD"
            notes.append(f"GitHub check skipped: {reason}")
            if auth_limited:
                notes.append(NO_AUTH_NOTE)
            return []
        mismatches: list[str] = []
        for remote in remotes:
            branch, tip = tip_for(remote)
            remote_state[remote.name] = (branch, tip)
            if tip == state.head:
                selected.append(remote)
            else:
                tip_text = tip[:7] if tip else "unknown"
                mismatches.append(f"{remote.name}/{branch or '?'}={tip_text}")
        if not selected:
            notes.append(
                f"GitHub check skipped: local HEAD {state.head[:7]} does not match "
                + ", ".join(mismatches)
            )
            if auth_limited:
                notes.append(NO_AUTH_NOTE)
            return []

    notes.append(
        "GitHub check: "
        + ", ".join(f"{remote.owner}/{remote.repo} ({remote.name})" for remote in selected)
    )
    issues: list[dict[str, object]] = []
    forced: list[str] = []
    for remote in selected:
        branch, tip = remote_state.get(remote.name, (None, None))
        if use_github is True and tip and state.head and tip != state.head:
            forced.append(f"{remote.name}/{branch or '?'}")
        try:
            issues.extend(gh.fetch_issues(remote.owner, remote.repo, token))
        except gh.GitHubError as exc:
            if gh.is_auth_error(exc):
                auth_limited = True
            else:
                notes.append(f"could not fetch issues from {remote.name}: {exc}")
    if forced:
        notes.append("GitHub check forced despite HEAD mismatch on " + ", ".join(forced))
    if auth_limited:
        notes.append(NO_AUTH_NOTE)
    return _unique_issues(issues)


def scan(
    target: str,
    *,
    use_github: bool | None = None,
    token: str | None = None,
    only: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
    match_threshold: float = DEFAULT_THRESHOLD,
) -> Report:
    """Scan a local directory or an owner/repo GitHub target.

    use_github=None means "decide safely": on for owner/repo, and for a local git
    checkout only when local HEAD matches a GitHub remote's default branch tip.
    """
    notes: list[str] = []
    local = Path(target).expanduser()
    github_target: tuple[str, str] | None = None
    if local.is_dir():
        label = str(local.resolve())
        files = _local_sources(local)
    elif target.count("/") == 1 and all(target.split("/")):
        label = target
        owner, repo = target.split("/", 1)
        github_target = (owner, repo)
        try:
            _, files = gh.fetch_sources(owner, repo, token)
        except gh.GitHubError as exc:
            return Report(target=label, notes=(f"could not fetch sources: {exc}",))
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

    if github_target:
        owner, repo = github_target
        check_issues = True if use_github is None else use_github
        if check_issues:
            try:
                issues = gh.fetch_issues(owner, repo, token)
            except gh.GitHubError as exc:
                issues = []
                if gh.is_auth_error(exc):
                    notes.append(NO_AUTH_NOTE)
                else:
                    notes.append(f"could not fetch issues: {exc}")
        else:
            issues = []
    else:
        issues = _local_github_issues(local, use_github, token, notes)

    bundle = SourceBundle(files=files)
    findings: list[Finding] = []
    for probe in selected:
        try:
            findings.extend(probe.run(bundle))
        except Exception as exc:
            notes.append(f"probe {probe.name} failed: {type(exc).__name__}: {exc}")

    kept, suppressed, uncertain = (
        filter_findings(findings, issues, threshold=match_threshold)
        if issues
        else (findings, [], [])
    )
    return Report(
        target=label,
        findings=tuple(kept),
        suppressed=tuple(suppressed),
        notes=tuple(notes),
        uncertain=tuple(uncertain),
    )


__all__ = ["scan", "Severity"]
