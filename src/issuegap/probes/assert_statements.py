"""Probe: assert statements disappear under python -O."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, node_snippet


class AssertStatementsProbe(Probe):
    name = "assert-statements"
    description = "Runtime checks written as assert vanish when optimisation is on."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        findings = []
        for path, source in bundle.files.items():
            if not path.endswith(".py"):
                continue
            if "/tests/" in path or path.startswith("test_") or "/test_" in path:
                continue
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Assert):
                    continue
                snippet = node_snippet(source, node)
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.LOW,
                        title="assert used for a runtime check",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=f"{snippet or 'assert'} is skipped under -O",
                        suggested_fix="Raise ValueError or a project-specific error instead.",
                    )
                )
        return findings[:20]
