"""Probe: a dict literal with a repeated key silently loses the first value."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle


def _suspects(source: str) -> list[tuple[ast.Dict, list[object]]]:
    tree = ast.parse(source)
    found: list[tuple[ast.Dict, list[object]]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict) or any(key is None for key in node.keys):
            continue
        seen: list[object] = []
        repeated: list[object] = []
        for key_node in node.keys:
            try:
                key = ast.literal_eval(key_node)
                hash(key)
            except (ValueError, TypeError, SyntaxError):
                break
            if key in seen:
                if key not in repeated:
                    repeated.append(key)
            else:
                seen.append(key)
        if repeated:
            found.append((node, repeated))
    return found


class DuplicateDictKeyProbe(Probe):
    name = "duplicate-dict-key"
    description = "A repeated literal dict key collapses entries without warning."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        findings: list[Finding] = []
        for path, source in bundle.files.items():
            if not path.endswith(".py"):
                continue
            try:
                suspects = _suspects(source)
            except SyntaxError:
                continue
            for node, repeated in suspects[:10]:
                try:
                    runtime = ast.literal_eval(node)
                except (ValueError, TypeError, SyntaxError):
                    continue
                literal_keys = len(node.keys)
                if len(runtime) >= literal_keys:
                    continue
                names = ", ".join(repr(key) for key in repeated)
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.LOW,
                        title="dict literal repeats a key and drops an entry",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=(
                            f"literal key(s) {names} appear {literal_keys} times but "
                            f"the dict has {len(runtime)} entry/entries at runtime"
                        ),
                        suggested_fix="Remove the repeated key, or build the dict in a way that merges values deliberately.",
                    )
                )
        return findings
