"""Probe G: mutable default arguments are shared between calls."""

from __future__ import annotations

import ast
import inspect
import sys

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package
from issuegap.probes.cli_contract import find_package

MUTABLE = (list, dict, set)


def _suspects(bundle: SourceBundle) -> list[tuple[str, int, str]]:
    found = []
    for path, source in bundle.files.items():
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d]
            if any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults):
                found.append((path, getattr(node, "lineno", 0), node.name))
    return found


class MutableDefaultsProbe(Probe):
    name = "mutable-defaults"
    description = "A list or dict default is one shared object, not a fresh one per call."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []
        suspects = _suspects(bundle)
        if not suspects:
            return []
        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []

        findings = []
        for path, line, name in suspects[:10]:
            fn = getattr(pkg, name, None)
            if fn is None:
                for module_name, module in list(sys.modules.items()):
                    if module_name.startswith(package + "."):
                        candidate = getattr(module, name, None)
                        if callable(candidate):
                            fn = candidate
                            break
            if not callable(fn):
                continue
            try:
                signature = inspect.signature(fn)
            except (TypeError, ValueError):
                continue
            mutable = [
                value
                for value in signature.parameters.values()
                if isinstance(value.default, MUTABLE)
            ]
            if not mutable:
                continue
            names = ", ".join(p.name for p in mutable)
            findings.append(
                Finding(
                    probe=self.name,
                    severity=Severity.LOW,
                    title=f"{name}() reuses a mutable default",
                    file=path,
                    line=line,
                    evidence=(
                        f"parameter(s) {names} default to a shared "
                        f"{type(mutable[0].default).__name__} object (id={id(mutable[0].default)})"
                    ),
                    suggested_fix="Use None as the default and create the object inside the function.",
                )
            )
        return findings
