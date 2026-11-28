"""Probe: commands written in the README must exist in the CLI."""

from __future__ import annotations

import re
import tomllib

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle
from issuegap.probes.cli_contract import find_package


class DocumentedCommandsProbe(Probe):
    name = "documented-commands"
    description = "A README should not advertise a subcommand the CLI does not have."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []
        cli_source = bundle.get(f"src/{package}/cli.py") or ""
        actual = set(re.findall(r"add_parser\(\s*['\"]([^'\"]+)", cli_source))
        if not actual:
            return []

        program = package
        pyproject = bundle.get("pyproject.toml")
        if pyproject:
            try:
                scripts = tomllib.loads(pyproject).get("project", {}).get("scripts", {})
                if scripts:
                    program = next(iter(scripts))
            except tomllib.TOMLDecodeError:
                pass

        readme = bundle.get("README.md") or bundle.get("readme.md") or ""
        # A first word followed by '/' is a target (owner/repo), not a subcommand.
        pattern = re.compile(
            rf"^\s*(?:\$\s*)?(?:python\s+-m\s+{re.escape(package)}|{re.escape(program)})"
            rf"\s+([A-Za-z][\w-]*)(?!\S*/)"
        )
        documented: set[str] = set()
        first_lines: dict[str, int] = {}
        in_fence = False
        for number, text in enumerate(readme.splitlines(), start=1):
            if text.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if not in_fence:
                continue
            match = pattern.match(text)
            if match:
                documented.add(match.group(1))
                first_lines.setdefault(match.group(1), number)
        missing = sorted(documented - actual)
        if not missing:
            return []

        line = first_lines.get(missing[0])
        return [
            Finding(
                probe=self.name,
                severity=Severity.LOW,
                title="README documents commands the CLI does not provide",
                file="README.md",
                line=line,
                evidence=f"documented but missing: {', '.join(missing)}",
                suggested_fix=(
                    "Either add the subcommand to the parser or correct the README example."
                ),
            )
        ]
