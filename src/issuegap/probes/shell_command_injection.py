"""Probe: shell=True with a command built from caller-controlled data."""

from __future__ import annotations

import ast
import copy
import shlex
import types

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle

SHELL_CALLS = frozenset(
    {"run", "Popen", "call", "check_output", "check_call", "getoutput", "getstatusoutput"}
)
MARKER = "issuegap_probe; echo injected"


def _is_shell_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute):
        name = func.attr
    elif isinstance(func, ast.Name):
        name = func.id
    else:
        return False
    if name not in SHELL_CALLS:
        return False
    return any(
        keyword.arg == "shell"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in node.keywords
    )


def _dynamic_command(node: ast.Call) -> bool:
    if not node.args:
        return False
    first = node.args[0]
    return not (isinstance(first, ast.Constant) and isinstance(first.value, str))


def _suspects(source: str) -> list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.Call]]:
    tree = ast.parse(source)
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    found: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.Call]] = []
    for node in ast.walk(tree):
        if not _is_shell_call(node) or not _dynamic_command(node):
            continue
        cursor: ast.AST | None = node
        while cursor in parents:
            cursor = parents[cursor]
            if isinstance(cursor, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((cursor, node))
                break
    return found


def _synthetic_function(
    func: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call
) -> tuple[ast.Module, list[str]]:
    names = [arg.arg for arg in func.args.posonlyargs] + [arg.arg for arg in func.args.args]
    arguments = ast.arguments(
        posonlyargs=[],
        args=[ast.arg(arg=name) for name in names],
        vararg=None,
        kwonlyargs=[],
        kw_defaults=[],
        kwarg=None,
        defaults=[],
    )
    definition = ast.FunctionDef(
        name="_probe_shell",
        args=arguments,
        body=[ast.Expr(value=copy.deepcopy(call))],
        decorator_list=[],
        returns=None,
        type_comment=None,
    )
    module = ast.Module(body=[definition], type_ignores=[])
    ast.fix_missing_locations(module)
    return module, names


def _command_text(args: tuple[object, ...]) -> str:
    if not args:
        return ""
    first = args[0]
    if isinstance(first, (list, tuple)):
        return " ".join(str(part) for part in first)
    return str(first)


def _marker_reaches_shell(
    func: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call
) -> bool:
    module, names = _synthetic_function(func, call)
    captured: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def fake(*args: object, **kwargs: object) -> types.SimpleNamespace:
        captured.append((args, kwargs))
        return types.SimpleNamespace(returncode=0)

    namespace: dict[str, object] = {
        "__builtins__": {
            "str": str,
            "repr": repr,
            "list": list,
            "tuple": tuple,
            "len": len,
        },
        "subprocess": types.SimpleNamespace(**{name: fake for name in SHELL_CALLS}),
        "shlex": shlex,
    }
    for name in SHELL_CALLS:
        namespace[name] = fake

    try:
        exec(compile(module, "<issuegap-probe>", "exec"), namespace)
        namespace["_probe_shell"](*([MARKER] * len(names)))
    except Exception:
        return False

    for args, kwargs in captured:
        if kwargs.get("shell") is not True:
            continue
        if MARKER in _command_text(args):
            return True
    return False


class ShellCommandInjectionProbe(Probe):
    name = "shell-command-injection"
    description = "shell=True lets caller data become part of the command string."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        findings: list[Finding] = []
        for path, source in bundle.files.items():
            if not path.endswith(".py"):
                continue
            try:
                suspects = _suspects(source)
            except SyntaxError:
                continue
            for func, call in suspects[:10]:
                if not _marker_reaches_shell(func, call):
                    continue
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.HIGH,
                        title="shell command includes caller-controlled data",
                        file=path,
                        line=getattr(call, "lineno", None),
                        evidence=(
                            f"passing {MARKER!r} to {func.name}() put the marker "
                            "into a subprocess call with shell=True; no command was executed"
                        ),
                        suggested_fix=(
                            "Pass an argument list with shell=False, or validate the value "
                            "against a strict allowlist before building the command."
                        ),
                    )
                )
        return findings
