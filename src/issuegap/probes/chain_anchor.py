"""Probe C: a hash chain needs an anchor, or a deleted record looks legitimate."""

from __future__ import annotations

import io
from unittest.mock import patch

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package
from issuegap.probes.cli_contract import find_package


class ChainAnchorProbe(Probe):
    name = "missing-chain-anchor"
    description = "Deleting or truncating records must not leave a chain that verifies."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []
        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []
        transcript = getattr(pkg, "transcript", None)
        chain = getattr(pkg, "chain", None)
        if transcript is None or chain is None:
            return []

        sample = "".join(
            '{"index":%d,"tool":"read_file","args":{"p":"a"},"response":{"n":%d}}\n' % (i, i)
            for i in range(4)
        )
        links = chain.seal(transcript.parse_text(sample))
        full = chain.links_to_jsonl(links)

        def verifies(text: str) -> bool:
            with patch("builtins.open", lambda *a, **k: io.StringIO(text)):
                return bool(chain.verify(chain.load_sealed("dummy")).ok)

        kept = [links[0].record, links[2].record, links[3].record]
        deleted = chain.links_to_jsonl(chain.seal(kept))
        deleted_ok = verifies(deleted)
        truncated_ok = verifies("\n".join(full.splitlines()[:-1]) + "\n")

        if not deleted_ok and not truncated_ok:
            return []

        parts = []
        if deleted_ok:
            parts.append("removing the middle record and re-sealing still verifies")
        if truncated_ok:
            parts.append("dropping the last line still verifies")
        return [
            Finding(
                probe=self.name,
                severity=Severity.HIGH,
                title="hash chain has no anchor, so removed records are undetectable",
                file=f"src/{package}/chain.py",
                line=None,
                evidence="; ".join(parts) + " (both should be reported as broken)",
                suggested_fix=(
                    "Emit an optional trailer with the record count and final head digest, "
                    "check it in verify(), and enforce contiguous 0..n-1 indices. For files "
                    "without a trailer, print 'chain: intact (unanchored)' instead of a "
                    "plain intact result."
                ),
            )
        ]
