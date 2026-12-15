# Changelog

## Unreleased

- Fixed local source scanning skipping every file when the checkout path
  contains a skipped directory name such as `build/`.
- Unreadable candidate files are skipped instead of crashing the scan.

## 0.9.0

- Added `duplicate-dict-key`, which proves that a repeated literal key drops an
  entry when the dict is built.
- Added `shell-command-injection`, which proves that caller data reaches a
  subprocess call with `shell=True` without executing the command.
- Eighteen probes in total now.

## 0.8.0

- Findings now have a stable ID based on probe, file, title and evidence.
  `issuegap diff` uses it when both reports have IDs, so a line move no longer
  looks like a fix followed by a new bug.
- Added `--fail-on` to set the lowest severity that makes a scan exit with a
  failure. Reports still show every finding.
- Added a GitHub Actions workflow for Python 3.11 and 3.13 on Linux and
  Windows.

## 0.7.0

- Issue matching now scores the title and body separately, folds simple
  plurals, and no longer lets a long body hide an exact title match.
- Close matches stay in the findings and appear in a new "Possible duplicates"
  section instead of being silently suppressed.
- Suppressed and possible matches now show why they matched.
- Added `--match-threshold` to tune the cutoff; the default is unchanged.

## 0.6.3

- Token lookup now falls back to `gh auth token`, so a logged-in GitHub CLI is
  enough; `GITHUB_TOKEN` still takes priority.
- A 401/403 is reported once as a short hint instead of several raw API errors.

## 0.6.2

- Forks are now detected from GitHub metadata, so a clone with only an
  `origin` remote still checks the upstream parent's issues and PRs.
- Reports now name the repositories used for the GitHub check.

## 0.6.1

- A "GitHub check skipped" note no longer makes a clean scan exit with the
  usage-error code. Only real usage problems do.

## 0.6.0

- Local scans now read git remotes before checking GitHub issues. The lookup
  only runs when the tree is clean and local HEAD matches a remote's default
  branch tip; otherwise the report explains the skip.
- Forks check both `origin` and `upstream`, with duplicate issues removed.
- `--github` forces the lookup when a checkout is behind, and `--no-github`
  turns it off completely.
- Added `gitinfo` plus tests for remote parsing, symref parsing and the new
  decision rules.

## 0.5.0

- `issuegap` with no arguments scans the current folder.
- `issuegap owner/repo` now checks issues and PRs automatically; the old
  `scan` command and `--github` flag still work.
- Added `--no-github` for when you want a repo scan without the issue lookup.
- The target argument is optional and defaults to `.`.

## 0.4.0

- Added four probes: `entry-points`, `hardcoded-secrets`, `missing-encoding`
  and `assert-statements`. Sixteen probes in total now.
- Added `--only` and `--exclude` so a scan can be limited to chosen probes.
- Added an `issuegap diff` command that compares two JSON reports and reports
  added and removed findings.
- The secrets probe skips test files, so fake tokens in fixtures are not
  reported as leaks.

## 0.3.0

- Added five probes: `version-drift`, `documented-commands`, `unclosed-files`,
  `http-timeouts` and `weak-hash`.
- Scans now read `pyproject.toml` and the README as well as Python files, so
  packaging and docs can be checked.
- Probes no longer assume the target CLI has a `verify` command. A `SystemExit`
  from argparse cannot kill a scan.
- The timeouts probe no longer mistakes `dict.get()` for an HTTP call.

## 0.2.0

- Added four probes: `pinned-head`, `unhandled-os-error`, `index-continuity`
  and `mutable-defaults`.
- Probes now understand sealed files with an anchor, so a fixed target reports
  clean instead of showing stale findings.
- Added a saved copy of the fixed ToolReplay source as a test fixture. The test
  suite checks that all probes stay quiet on it.
- Added the original scan screenshot to the README.

## 0.1.0

- First release: three probes, GitHub issue cross-referencing, Markdown and
  JSON reports, and a small standard-library CLI.
