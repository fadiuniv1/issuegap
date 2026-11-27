"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from issuegap import __version__
from issuegap.probes.registry import all_probes
from issuegap.reporter import to_json, to_markdown
from issuegap.scanner import scan

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="issuegap",
        description="Find bugs in a repository that nobody reported yet.",
    )
    parser.add_argument("--version", action="version", version=f"issuegap {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a local path or an owner/repo target")
    p_scan.add_argument("target", help="local directory or GitHub owner/repo")
    p_scan.add_argument("--github", action="store_true", help="fetch issues/PRs and hide known bugs")
    p_scan.add_argument("--token-env", default="GITHUB_TOKEN", help="env var holding a GitHub token")
    p_scan.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_scan.add_argument("--output", help="also write the report to this file")
    p_scan.set_defaults(func=cmd_scan)

    p_probes = sub.add_parser("probes", help="list the installed probes")
    p_probes.set_defaults(func=cmd_probes)

    p_version = sub.add_parser("version", help="print the version")
    p_version.set_defaults(func=cmd_version)
    return parser


def cmd_version(args: argparse.Namespace) -> int:
    sys.stdout.write(f"issuegap {__version__}\n")
    return EXIT_CLEAN


def cmd_probes(args: argparse.Namespace) -> int:
    for probe in all_probes():
        sys.stdout.write(f"{probe.name}: {probe.description}\n")
    return EXIT_CLEAN


def cmd_scan(args: argparse.Namespace) -> int:
    token = os.environ.get(args.token_env)
    report = scan(args.target, use_github=args.github, token=token)
    rendered = to_json(report) if args.format == "json" else to_markdown(report)
    sys.stdout.write(rendered)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    if report.notes and not report.findings:
        return EXIT_USAGE
    return EXIT_FINDINGS if report.findings else EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
