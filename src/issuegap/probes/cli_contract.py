"""Probe A: a bad input file must produce a clean usage error, not a traceback."""

from __future__ import annotations

import ast
import contextlib
import io
from unittest.mock import patch

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package

TRY_TYPES = tuple(
    node for node in (getattr(ast, "Try", None), getattr(ast, "TryStar", None)) if node is not None
)


def _is_json_loads(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return isinstance(func, ast.Attribute) and func.attr == "loads" and isinstance(func.value, ast.Name) and func.value.id == "json"


def _unguarded_json_loads(source: str) -> list[int]:
    tree = ast.parse(source)
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    lines: list[int] = []
    for node in ast.walk(tree):
        if not _is_json_loads(node):
            continue
        cursor = node
        guarded = False
        while cursor in parents:
            cursor = parents[cursor]
            if isinstance(cursor, TRY_TYPES):
                guarded = True
                break
        if not guarded:
            lines.append(getattr(node, "lineno", 0))
    return lines


def find_package(bundle: SourceBundle) -> str | None:
    normalized = {
        path.replace("\\", "/").removeprefix("./").lstrip("/") for path in bundle.files
    }
    direct: list[str] = []
    nested: list[str] = []
    flat: list[str] = []
    for path in sorted(normalized):
        parts = [part for part in path.split("/") if part]
        if len(parts) < 2 or parts[-1] != "cli.py":
            continue
        if any(part in {"tests", "test", "__pycache__"} for part in parts[:-1]):
            continue
        if len(parts) >= 3 and parts[0] == "src":
            package = parts[1]
            if len(parts) == 3:
                direct.append(package)
            elif f"src/{package}/__init__.py" in normalized:
                nested.append(package)
        elif parts[-2] not in {"src", "scripts", "bin"}:
            flat.append(parts[-2])

    for group in (direct, nested, flat):
        if group:
            return group[0]
    return None


class CliContractProbe(Probe):
    name = "cli-error-contract"
    description = "Malformed input should give exit code 2, not an uncaught exception."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []

        locations: list[tuple[str, int]] = []
        for path, source in bundle.files.items():
            try:
                lines = _unguarded_json_loads(source)
            except SyntaxError:
                continue
            for line in lines:
                locations.append((path, line))
        if not locations:
            return []

        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []
        cli = getattr(pkg, "cli", None)
        if cli is None:
            return []

        for command in ("verify", "check", "scan", "lint", "replay", "seal"):
            with patch("builtins.open", lambda *a, **k: io.StringIO("not json\n")):
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                        io.StringIO()
                    ):
                        code = cli.main([command, "dummy"])
                except SystemExit:
                    continue
                except Exception as exc:
                    path, line = locations[0]
                    return [
                        Finding(
                            probe=self.name,
                            severity=Severity.MEDIUM,
                            title="malformed input crashes the CLI instead of returning a usage error",
                            file=path,
                            line=line,
                            evidence=(
                                f"cli.main(['{command}', ...]) raised uncaught "
                                f"{type(exc).__name__}: {exc} for input 'not json\\n'; "
                                "the documented contract is exit code 2"
                            ),
                            suggested_fix=(
                                "Wrap json.loads() in the file loader and convert the error to "
                                "the project's input error type, then catch OSError and "
                                "UnicodeDecodeError in cli.main()."
                            ),
                        )
                    ]
                if code == 2:
                    return []
        return []

        path, line = locations[0]
        return [
            Finding(
                probe=self.name,
                severity=Severity.LOW,
                title="unguarded json.loads in file loader",
                file=path,
                line=line,
                evidence="json.loads() is called without a surrounding try block.",
                suggested_fix="Catch json.JSONDecodeError and convert it to the project's input error type.",
            )
        ]
