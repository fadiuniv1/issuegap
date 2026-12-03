"""Probe: MD5 and SHA-1 should not be used for integrity checks."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, node_snippet

WEAK = {"md5", "sha1"}


class WeakHashProbe(Probe):
    name = "weak-hash"
    description = "MD5 and SHA-1 are broken for tamper detection."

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
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if not isinstance(node.func.value, ast.Name) or node.func.value.id != "hashlib":
                    continue
                name = node.func.attr
                if name in WEAK:
                    algorithm = name
                elif name == "new" and node.args and isinstance(node.args[0], ast.Constant):
                    algorithm = str(node.args[0].value).lower()
                else:
                    continue
                if algorithm not in WEAK:
                    continue
                snippet = node_snippet(source, node)
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.MEDIUM,
                        title=f"{algorithm} used for hashing",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=snippet or f"hashlib.{name}",
                        suggested_fix="Use hashlib.sha256 or a newer digest for integrity checks.",
                    )
                )
        return findings[:20]
