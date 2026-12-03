"""Probe: network calls should have a timeout."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, node_snippet

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "request"}
HTTP_OWNERS = {"requests", "httpx", "session", "client", "http", "api"}


def _is_http_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "urlopen"
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr == "urlopen":
        return True
    if func.attr not in HTTP_VERBS:
        return False
    owner = func.value
    if isinstance(owner, ast.Name):
        return owner.id in HTTP_OWNERS
    if isinstance(owner, ast.Attribute):
        return owner.attr in {"request", "session", "client"}
    return False


class HttpTimeoutsProbe(Probe):
    name = "http-timeouts"
    description = "A network call without a timeout can hang forever."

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
                if not _is_http_call(node):
                    continue
                if any(keyword.arg == "timeout" for keyword in node.keywords):
                    continue
                snippet = node_snippet(source, node)
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.MEDIUM,
                        title="network call has no timeout",
                        file=path,
                        line=getattr(node, "lineno", None),
                        evidence=f"{snippet or 'HTTP call'} omits timeout=",
                        suggested_fix="Pass an explicit timeout, for example timeout=20.",
                    )
                )
        return findings[:20]
