"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from issuegap import __version__, gh
from issuegap.matcher import DEFAULT_THRESHOLD
from issuegap.probes.registry import all_probes
from issuegap.reporter import diff_findings, diff_reports, to_json, to_markdown
from issuegap.scanner import scan

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}

BUILTIN_COMMANDS = {"scan", "diff", "probes", "version"}
GLOBAL_FLAGS = {"-h", "--help", "--version"}
USAGE_NOTE_PREFIXES = (
    "target must be",
    "no probes selected",
    "could not fetch sources",
)


def _threshold(value: str) -> float:
    number = float(value)
    if not 0.0 <= number <= 1.0:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="issuegap",
        description="Find bugs in a repository that nobody reported yet.",
        epilog=(
            "Common uses:\n"
            "  issuegap                  scan this folder\n"
            "  issuegap owner/repo       scan a repo and check its issues/PRs\n"
            "  issuegap --format json  print JSON instead of markdown\n"
            "  issuegap --no-github      skip the GitHub issue lookup\n"
            "  issuegap diff a.json b.json\n\n"
            "Note: some probes execute the target package's module-level\n"
            "code (in a child process by default). Only scan repositories\n"
            "you trust to execute.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"issuegap {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a local path or an owner/repo target")
    p_scan.add_argument(
        "target",
        nargs="?",
        default=".",
        help="local directory or GitHub owner/repo (default: .)",
    )
    p_scan.add_argument(
        "--github",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="check issues/PRs; on by default for owner/repo, off for local paths",
    )
    p_scan.add_argument("--token-env", default="GITHUB_TOKEN", help="env var holding a GitHub token")
    p_scan.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_scan.add_argument("--output", help="also write the report to this file")
    p_scan.add_argument("--only", help="comma-separated probe names to run")
    p_scan.add_argument("--exclude", help="comma-separated probe names to skip")
    p_scan.add_argument(
        "--match-threshold",
        type=_threshold,
        default=DEFAULT_THRESHOLD,
        help="issue match cutoff from 0 to 1 (default: 0.5)",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=tuple(SEVERITY_ORDER),
        default="low",
        help="minimum severity that makes a scan exit 1 (default: low)",
    )
    p_scan.add_argument(
        "--isolated",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="run probes in a child process with credential env vars stripped (default: on; --no-isolated runs in-process)",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_diff = sub.add_parser("diff", help="compare two JSON reports")
    p_diff.add_argument("old", help="older JSON report")
    p_diff.add_argument("new", help="newer JSON report")
    p_diff.set_defaults(func=cmd_diff)

    p_probes = sub.add_parser("probes", help="list the installed probes")
    p_probes.set_defaults(func=cmd_probes)

    p_version = sub.add_parser("version", help="print the version")
    p_version.set_defaults(func=cmd_version)
    return parser


def cmd_version(args: argparse.Namespace) -> int:
    sys.stdout.write(f"issuegap {__version__}\n")
    return EXIT_CLEAN


def cmd_diff(args: argparse.Namespace) -> int:
    old = json.loads(Path(args.old).read_text(encoding="utf-8"))
    new = json.loads(Path(args.new).read_text(encoding="utf-8"))
    rendered = diff_reports(old, new)
    sys.stdout.write(rendered)
    added, _ = diff_findings(old, new)
    return EXIT_FINDINGS if added else EXIT_CLEAN


def cmd_probes(args: argparse.Namespace) -> int:
    for probe in all_probes():
        sys.stdout.write(f"{probe.name}: {probe.description}\n")
    return EXIT_CLEAN


def _split_names(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [name.strip() for name in value.split(",") if name.strip()]


def cmd_scan(args: argparse.Namespace) -> int:
    token = gh.resolve_token(args.token_env)
    report = scan(
        args.target,
        use_github=args.github,
        token=token,
        only=_split_names(args.only),
        exclude=_split_names(args.exclude),
        match_threshold=args.match_threshold,
        isolated=args.isolated,
    )
    rendered = to_json(report) if args.format == "json" else to_markdown(report)
    sys.stdout.write(rendered)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    if not report.findings and any(
        note.startswith(prefix)
        for note in report.notes
        for prefix in USAGE_NOTE_PREFIXES
    ):
        return EXIT_USAGE
    cutoff = SEVERITY_ORDER[args.fail_on]
    blocking = [
        item
        for item in report.findings
        if SEVERITY_ORDER.get(item.severity.value, 0) >= cutoff
    ]
    return EXIT_FINDINGS if blocking else EXIT_CLEAN


def _normalize(argv: list[str] | None) -> list[str]:
    """Make the common case a bare command: issuegap [target] [options]."""
    words = list(sys.argv[1:] if argv is None else argv)
    if not words:
        return ["scan", "."]
    if words[0] in GLOBAL_FLAGS or words[0] in BUILTIN_COMMANDS:
        return words
    return ["scan", *words]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_normalize(argv))
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
