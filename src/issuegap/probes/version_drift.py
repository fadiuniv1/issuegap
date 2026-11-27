"""Probe: packaging version and module version must agree."""

from __future__ import annotations

import ast
import re
import tomllib

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle


VERSION_LINE = re.compile(r'^\s*version\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)


class VersionDriftProbe(Probe):
    name = "version-drift"
    description = "pyproject.toml and __version__ should not disagree."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        pyproject = bundle.get("pyproject.toml")
        if not pyproject:
            return []
        try:
            declared = str(tomllib.loads(pyproject).get("project", {}).get("version", ""))
        except tomllib.TOMLDecodeError:
            return []
        if not declared:
            return []

        for path, source in bundle.files.items():
            if not path.endswith("__init__.py") or "__version__" not in source:
                continue
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Assign):
                    continue
                targets = [t for t in node.targets if isinstance(t, ast.Name) and t.id == "__version__"]
                if not targets or not isinstance(node.value, ast.Constant):
                    continue
                module_version = str(node.value.value)
                if module_version == declared:
                    return []
                match = VERSION_LINE.search(pyproject)
                line = pyproject[: match.start()].count("\n") + 1 if match else None
                return [
                    Finding(
                        probe=self.name,
                        severity=Severity.MEDIUM,
                        title="packaging version and module version do not match",
                        file="pyproject.toml",
                        line=line,
                        evidence=f"pyproject.toml says {declared}, {path} says {module_version}",
                        suggested_fix=(
                            "Bump both files together, or make the package read its version "
                            "from a single source such as importlib.metadata."
                        ),
                    )
                ]
        return []
