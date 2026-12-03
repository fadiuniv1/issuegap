"""Probe: declared console scripts must resolve to a real object."""

from __future__ import annotations

import ast
import tomllib

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle


def _module_level_names(tree: ast.Module) -> set[str]:
    """Names a console script can resolve to, including re-exports."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    names.add(alias.asname or alias.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
    return names


class EntryPointProbe(Probe):
    name = "entry-points"
    description = "A [project.scripts] target that does not exist fails at install time."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        pyproject = bundle.get("pyproject.toml")
        if not pyproject:
            return []
        try:
            scripts = tomllib.loads(pyproject).get("project", {}).get("scripts", {})
        except tomllib.TOMLDecodeError:
            return []

        findings = []
        for command, target in scripts.items():
            if not isinstance(target, str) or ":" not in target:
                continue
            module, _, object_name = target.partition(":")
            relative = module.replace(".", "/") + ".py"
            source = None
            for prefix in ("src/", ""):
                candidate = prefix + relative
                if candidate in bundle.files:
                    source = bundle.files[candidate]
                    break
            if source is None:
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.HIGH,
                        title=f"entry point {command!r} points to a missing module",
                        file="pyproject.toml",
                        line=None,
                        evidence=f"{target} has no matching source file in the repository",
                        suggested_fix="Correct the module path or add the missing file.",
                    )
                )
                continue
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            names = _module_level_names(tree)
            if object_name.split(".")[0] not in names:
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.HIGH,
                        title=f"entry point {command!r} points to a missing object",
                        file=relative,
                        line=None,
                        evidence=f"{target} was declared but {object_name!r} is not defined at module level",
                        suggested_fix="Define the callable or fix the entry point target.",
                    )
                )
        return findings
