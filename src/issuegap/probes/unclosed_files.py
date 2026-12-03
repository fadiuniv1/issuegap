"""Probe: file handles opened with open() should be closed by a with block."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, node_snippet


def _is_open_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "open"
    )


class UnclosedFilesProbe(Probe):
    name = "unclosed-files"
    description = "open() outside a with block can leak a file handle on error."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        findings = []
        for path, source in bundle.files.items():
            if not path.endswith(".py"):
                continue
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            parents: dict[ast.AST, ast.AST] = {}
            for parent in ast.walk(tree):
                for child in ast.iter_child_nodes(parent):
                    parents[child] = parent
            for node in ast.walk(tree):
                if not _is_open_call(node):
                    continue
                cursor = node
                guarded = False
                while cursor in parents:
                    cursor = parents[cursor]
                    if isinstance(cursor, (ast.With, ast.AsyncWith)):
                        guarded = True
                        break
                if guarded:
                    continue
                snippet = node_snippet(source, node)
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.LOW,
                        title="open() is not inside a with block",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=f"{snippet or 'open(...)'} has no context manager",
                        suggested_fix="Use `with open(...) as handle:` so the handle closes on every path.",
                    )
                )
        return findings[:20]
