"""Tie sources, probes and GitHub cross-referencing together."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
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
        try:
            rel = file.relative_to(path)
        except ValueError:
            continue
        # Check only the path inside the target: a checkout that happens to
        # live under e.g. C:\build must not be skipped wholesale.
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            if file.stat().st_size > 200_000:
                continue
            files[rel.as_posix()] = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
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


_SECRET_ENV_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "PRIVATE_KEY")


def _run_probes_isolated(
    files: dict[str, str],
    only: Iterable[str] | None,
    exclude: Iterable[str] | None,
    timeout: float = 120,
) -> tuple[list[Finding], list[str]]:
    """Run probes in a child process with credential-shaped env vars stripped."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not any(marker in key.upper() for marker in _SECRET_ENV_MARKERS)
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env.get("PYTHONPATH"):
        env["PYTHONPATH"] = os.pathsep.join(
            entry if os.path.isabs(entry) else os.path.join(os.getcwd(), entry)
            for entry in env["PYTHONPATH"].split(os.pathsep)
            if entry
        )
    request = {
        "files": files,
        "only": list(only) if only else None,
        "exclude": list(exclude) if exclude else None,
    }
    try:
        with tempfile.TemporaryDirectory(prefix="issuegap-worker-") as workdir:
            proc = subprocess.run(
                [sys.executable, "-m", "issuegap._worker"],
                input=json.dumps(request),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=env,
                cwd=workdir,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], [f"isolated probe run failed: {type(exc).__name__}: {exc}"]
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip().splitlines()
        tail = detail[-1] if detail else f"exit {proc.returncode}"
        return [], [f"isolated probe run failed: {tail}"]
    try:
        payload = json.loads(proc.stdout or "{}")
        findings = [
            Finding(
                probe=str(item["probe"]),
                severity=Severity(str(item["severity"])),
                title=str(item["title"]),
                file=str(item["file"]),
                line=item.get("line") if isinstance(item.get("line"), int) else None,
                evidence=str(item["evidence"]),
                suggested_fix=str(item["suggested_fix"]),
            )
            for item in payload.get("findings") or []
        ]
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return [], [f"isolated probe run failed: invalid worker output: {exc}"]
    notes = [
        f"probe {item.get('probe')} failed: {item.get('error')}"
        for item in payload.get("errors") or []
        if isinstance(item, dict)
    ]
    return findings, notes


def scan(
    target: str,
    *,
    use_github: bool | None = None,
    token: str | None = None,
    only: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
    match_threshold: float = DEFAULT_THRESHOLD,
    isolated: bool = True,
    probe_timeout: float = 120,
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

    if isolated:
        findings, probe_notes = _run_probes_isolated(files, only, exclude, timeout=probe_timeout)
        notes.extend(probe_notes)
    else:
        bundle = SourceBundle(files=files)
        findings = []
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
