"""Probe B: every field in a sealed record should be covered by its digest."""

from __future__ import annotations

import ast
import io
import json
from unittest.mock import patch

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package
from issuegap.probes.cli_contract import find_package


def _digest_keys(source: str) -> set[str]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if "digest" not in node.name.lower():
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.Dict):
                return {
                    key.value
                    for key in child.keys
                    if isinstance(key, ast.Constant) and isinstance(key.value, str)
                }
    return set()


class AuthFieldsProbe(Probe):
    name = "unauthenticated-fields"
    description = "Extra fields in a sealed record must be rejected or hashed."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []

        digest_keys = set()
        digest_file = ""
        for path, source in bundle.files.items():
            keys = _digest_keys(source)
            if keys:
                digest_keys = keys
                digest_file = path
                break

        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []
        transcript = getattr(pkg, "transcript", None)
        chain = getattr(pkg, "chain", None)
        if transcript is None or chain is None:
            return []

        sample = (
            '{"index":0,"tool":"read_file","args":{"p":"a"},"response":{"n":1}}\n'
            '{"index":1,"tool":"read_file","args":{"p":"a"},"response":{"n":1}}\n'
        )
        records = transcript.parse_text(sample)
        text = chain.links_to_jsonl(chain.seal(records))
        injected_lines = []
        for line in text.splitlines():
            obj = json.loads(line)
            obj["_issuegap_probe"] = "not covered by the digest"
            injected_lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
        injected = "\n".join(injected_lines) + "\n"

        try:
            with patch("builtins.open", lambda *a, **k: io.StringIO(injected)):
                result = chain.verify(chain.load_sealed("dummy"))
        except Exception:
            return []
        if not getattr(result, "ok", False):
            return []

        keys = ", ".join(sorted(digest_keys)) or "the fixed field list"
        return [
            Finding(
                probe=self.name,
                severity=Severity.MEDIUM,
                title="sealed records accept fields the digest does not cover",
                file=digest_file or f"src/{package}/chain.py",
                line=None,
                evidence=(
                    f"adding '_issuegap_probe' to every sealed line still verifies as intact; "
                    f"the digest covers only {keys}"
                ),
                suggested_fix=(
                    "Reject any field outside the allowed set in the sealed loader, or move "
                    "to a versioned digest that hashes the whole canonical record minus "
                    "the digest itself."
                ),
            )
        ]
