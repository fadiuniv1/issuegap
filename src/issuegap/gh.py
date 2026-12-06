"""Just enough GitHub API client for issuegap. Standard library only."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API_ROOT = "https://api.github.com"
RAW_ROOT = "https://raw.githubusercontent.com"
USER_AGENT = "issuegap/0.1"


class GitHubError(RuntimeError):
    """A request failed in a way the caller should tell the user about."""


def token_from_env(name: str = "GITHUB_TOKEN") -> str | None:
    return os.environ.get(name) or None


def resolve_token(name: str = "GITHUB_TOKEN") -> str | None:
    """Use the env token first, then fall back to an existing `gh auth login`."""
    token = token_from_env(name)
    if token:
        return token
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def is_auth_error(exc: GitHubError) -> bool:
    """True for 401/403 replies, which usually mean an absent or limited token."""
    message = str(exc)
    return "GitHub returned 401" in message or "GitHub returned 403" in message


def _request(path: str, token: str | None, *, raw: bool = False) -> str:
    url = path if path.startswith("https://") else f"{API_ROOT}{path}"
    headers = {
        "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise GitHubError(f"GitHub returned {exc.code} for {url}") from exc
        raise GitHubError(f"GitHub request failed ({exc.code}) for {url}") from exc
    except urllib.error.URLError as exc:
        raise GitHubError(f"cannot reach GitHub: {exc.reason}") from exc


def _json(path: str, token: str | None) -> Any:
    return json.loads(_request(path, token))


def _repo_path(owner: str, repo: str) -> str:
    return f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}"


def fetch_issues(owner: str, repo: str, token: str | None = None) -> list[dict[str, Any]]:
    """Fetch open and closed issues. GitHub includes PRs in this endpoint."""
    found: list[dict[str, Any]] = []
    last_batch_full = False
    for page in range(1, 11):
        path = (
            f"{_repo_path(owner, repo)}/issues"
            f"?state=all&per_page=100&page={page}&sort=created&direction=desc"
        )
        batch = _json(path, token)
        if not isinstance(batch, list) or not batch:
            last_batch_full = False
            break
        found.extend(batch)
        last_batch_full = len(batch) >= 100
        if len(batch) < 100:
            break
    if last_batch_full:
        print(
            "issuegap: warning: issue list hit the 1000-item cap; "
            "older issues may be missing from duplicate checks",
            file=sys.stderr,
        )
    return found


def fetch_repo_info(owner: str, repo: str, token: str | None = None) -> dict[str, Any]:
    """Return repository metadata, including the parent when it is a fork."""
    return _json(_repo_path(owner, repo), token)


def fetch_branch_head(
    owner: str, repo: str, branch: str, token: str | None = None
) -> str | None:
    """Return the sha at a branch tip, or None if GitHub will not tell us."""
    try:
        info = _json(
            f"{_repo_path(owner, repo)}/branches/{urllib.parse.quote(branch, safe='')}",
            token,
        )
    except GitHubError:
        return None
    commit = info.get("commit") if isinstance(info, dict) else None
    sha = commit.get("sha") if isinstance(commit, dict) else None
    return sha if isinstance(sha, str) else None


def fetch_sources(
    owner: str, repo: str, token: str | None = None, max_bytes: int = 200_000
) -> tuple[str, dict[str, str]]:
    """Return (default_branch, {path: text}) for Python files in the repo."""
    info = _json(_repo_path(owner, repo), token)
    branch = info.get("default_branch") or "main"
    tree = _json(
        f"{_repo_path(owner, repo)}/git/trees/{urllib.parse.quote(branch, safe='/')}?recursive=1",
        token,
    )
    if isinstance(tree, dict) and tree.get("truncated"):
        print(
            "issuegap: warning: repository tree was truncated by GitHub; "
            "some files may not have been scanned",
            file=sys.stderr,
        )
    metadata = {"pyproject.toml", "setup.cfg", "setup.py"}
    files: dict[str, str] = {}
    for entry in tree.get("tree", []):
        path = entry.get("path", "")
        is_metadata = path in metadata or (
            path.count("/") == 0 and path.lower().startswith("readme")
        )
        if entry.get("type") != "blob" or not (path.endswith(".py") or is_metadata):
            continue
        if entry.get("size", 0) > max_bytes:
            continue
        encoded = urllib.parse.quote(path)
        ref = urllib.parse.quote(branch, safe="/")
        text = _request(
            f"{RAW_ROOT}/{urllib.parse.quote(owner)}/{urllib.parse.quote(repo)}/{ref}/{encoded}",
            token,
            raw=True,
        )
        files[path] = text
    return branch, files
