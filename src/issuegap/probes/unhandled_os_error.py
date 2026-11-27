"""Probe E: file errors other than 'not found' must still be usage errors."""

from __future__ import annotations

import ast
import contextlib
import io
from unittest.mock import patch

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package
from issuegap.probes.cli_contract import find_package


def _main_exceptions(source: str) -> set[str]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            names: set[str] = set()
            for child in ast.walk(node):
                if isinstance(child, ast.ExceptHandler) and child.type is not None:
                    if isinstance(child.type, ast.Name):
                        names.add(child.type.id)
                    elif isinstance(child.type, ast.Tuple):
                        for element in child.type.elts:
                            if isinstance(element, ast.Name):
                                names.add(element.id)
            return names
    return set()


def _raise_is_a_directory(*args, **kwargs):
    raise IsADirectoryError("is a directory")


class UnhandledOsErrorProbe(Probe):
    name = "unhandled-os-error"
    description = "A directory or permission error should not escape as a traceback."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []
        source = bundle.get(f"src/{package}/cli.py") or ""
        caught = _main_exceptions(source)
        if "OSError" in caught or "Exception" in caught:
            return []

        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []
        cli = getattr(pkg, "cli", None)
        if cli is None:
            return []

        for command in ("verify", "check", "scan", "lint", "replay"):
            with patch("builtins.open", _raise_is_a_directory):
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                        io.StringIO()
                    ):
                        code = cli.main([command, "dummy"])
                except SystemExit:
                    continue
                except Exception as exc:
                    return [
                        Finding(
                            probe=self.name,
                            severity=Severity.MEDIUM,
                            title="CLI crashes when the input path is not a readable file",
                            file=f"src/{package}/cli.py",
                            line=None,
                            evidence=(
                                f"open() raising IsADirectoryError escaped cli.main() as "
                                f"{type(exc).__name__}; only FileNotFoundError is handled"
                            ),
                            suggested_fix=(
                                "Catch OSError after FileNotFoundError and return the usage "
                                "exit code with a short message."
                            ),
                        )
                    ]
                if code == 2:
                    return []
        return []
