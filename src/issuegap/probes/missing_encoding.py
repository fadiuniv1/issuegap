"""Probe: text files should be opened with an explicit encoding."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, node_snippet


def _mode_is_binary(node: ast.Call) -> bool:
    candidates = []
    if len(node.args) >= 2:
        candidates.append(node.args[1])
    for keyword in node.keywords:
        if keyword.arg == "mode":
            candidates.append(keyword.value)
    for value in candidates:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return "b" in value.value
    return False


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
                if _mode_is_binary(node):
                    continue
                snippet = node_snippet(source, node)
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.LOW,
                        title="open() called without an explicit encoding",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=f"{snippet or 'open(...)'} uses the locale default",
                        suggested_fix="Pass encoding='utf-8' for text files.",
                    )
                )
        return findings[:20]
