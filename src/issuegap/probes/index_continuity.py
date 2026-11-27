"""Probe F: sealed records should keep the same strict index rules as transcripts."""

from __future__ import annotations

import ast

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package, verify_sealed_text
from issuegap.probes.cli_contract import find_package


def _verify_checks_index(source: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "verify":
            segment = ast.get_source_segment(source, node) or ""
            return "link.index !=" in segment or "!= link.index" in segment
    return False


class IndexContinuityProbe(Probe):
    name = "index-continuity"
    description = "A sealed file with gaps or duplicate indices must fail verification."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []
        source = bundle.get(f"src/{package}/chain.py") or ""
        if _verify_checks_index(source):
            return []

        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []
        transcript = getattr(pkg, "transcript", None)
        chain = getattr(pkg, "chain", None)
        if transcript is None or chain is None:
            return []

        records = [
            transcript.Record(index=0, tool="read_file", args={}, response={}),
            transcript.Record(index=2, tool="read_file", args={}, response={}),
        ]
        text = chain.links_to_jsonl(chain.seal(records))
        if not verify_sealed_text(chain, text):
            return []

        return [
            Finding(
                probe=self.name,
                severity=Severity.MEDIUM,
                title="sealed loader accepts an index gap that transcript parsing rejects",
                file=f"src/{package}/chain.py",
                line=None,
                evidence="records with indices 0 and 2 seal and verify without complaint",
                suggested_fix=(
                    "Check that link i has index i while recomputing the chain, so sealed "
                    "files follow the same 0..n-1 rule as transcripts."
                ),
            )
        ]
