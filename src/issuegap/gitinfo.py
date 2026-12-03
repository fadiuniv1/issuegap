"""Read just enough local git state to decide if a GitHub cross-check is safe."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from urllib.parse import urlparse

SHA_RE = re.compile(r"[0-9a-f]{40}", re.IGNORECASE)


@dataclass(frozen=True)
class GitRemote:
    name: str
    owner: str
    repo: str


@dataclass(frozen=True)
class GitState:
    head: str | None
    branch: str | None
    dirty: bool
    remotes: tuple[GitRemote, ...]


def parse_remote_url(url: str) -> tuple[str, str] | None:
    """Return (owner, repo) for a GitHub remote URL, or None for anything else."""
    text = url.strip()
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname
        path = parsed.path
    else:
        # scp-like syntax such as git@github.com:owner/repo.git
        match = re.match(r"^(?:[^@/]+@)?([^/:]+):(.+)$", text)
        if not match:
            return None
        host = match.group(1)
        path = match.group(2)
    if not host or host.lower() not in {"github.com", "www.github.com"}:
        return None
    parts = [part for part in path.split("/") if part]
    if len(parts) != 2:
        return None
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return None
    return owner, repo


def parse_symref(output: str) -> tuple[str | None, str | None]:
    """Pull (branch, tip sha) out of `git ls-remote --symref ... HEAD`."""
    branch = None
    tip = None
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "ref:" and len(fields) >= 2:
            branch = fields[1].removeprefix("refs/heads/") or None
        elif SHA_RE.fullmatch(fields[0]):
            tip = fields[0]
    return branch, tip


def _git(path, *args: str) -> str | None:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "-C", str(path), *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def read(path) -> GitState:
    """Collect local HEAD, cleanliness and GitHub remotes for a directory."""
    head = _git(path, "rev-parse", "HEAD")
    branch = _git(path, "rev-parse", "--abbrev-ref", "HEAD")
    status = _git(path, "status", "--porcelain")
    remotes: list[GitRemote] = []
    seen: set[str] = set()
    remote_lines = _git(path, "remote", "-v") or ""
    for line in remote_lines.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        name, url = fields[0], fields[1]
        if name in seen:
            continue
        parsed = parse_remote_url(url)
        if parsed is None:
            continue
        seen.add(name)
        owner, repo = parsed
        remotes.append(GitRemote(name, owner, repo))
    return GitState(
        head=head,
        branch=branch,
        dirty=status is None or bool(status),
        remotes=tuple(remotes),
    )


def default_branch(path, remote: str) -> tuple[str | None, str | None]:
    """Return the remote's default branch name and tip sha."""
    output = _git(path, "ls-remote", "--symref", remote, "HEAD")
    if not output:
        return None, None
    return parse_symref(output)
