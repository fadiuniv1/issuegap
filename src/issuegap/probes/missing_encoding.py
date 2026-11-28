"""Probe: text files should be opened with an explicit encoding."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle


class MissingEncodingProbe(Probe):
    name = "missing-encoding"
    description = "open() without encoding depends on the machine locale."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        findings = []
        for path, source in bundle.files.items():
            if not path.endswith(".py"):
                continue
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                    continue
                if node.func.id != "open":
                    continue
                if any(keyword.arg == "encoding" for keyword in node.keywords):
                    continue
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.LOW,
                        title="open() called without an explicit encoding",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=f"open(...) at line {getattr(node, 'lineno', 0)} uses the locale default",
                        suggested_fix="Pass encoding='utf-8' for text files.",
                    )
                )
        return findings[:20]
