"""Probe C: a hash chain needs an anchor, or a deleted record looks legitimate."""

from __future__ import annotations

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package, verify_sealed_text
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
        lines = full.splitlines()
        link_lines = [line for line in lines if '"anchor"' not in line]
        anchor_lines = [line for line in lines if '"anchor"' in line]

        # Remove a middle record and re-seal what is left, but keep whatever
        # anchor the original file had. A good verifier must notice the stale
        # count even though the hashes themselves were recomputed.
        kept = [links[0].record, links[2].record, links[3].record]
        recreated = chain.links_to_jsonl(chain.seal(kept)).splitlines()
        recreated_link_lines = [line for line in recreated if '"anchor"' not in line]
        deleted = recreated_link_lines + anchor_lines
        truncated = link_lines[:-1] + anchor_lines

        deleted_ok = verify_sealed_text(chain, "\n".join(deleted) + "\n")
        truncated_ok = verify_sealed_text(chain, "\n".join(truncated) + "\n")

        if not deleted_ok and not truncated_ok:
            return []

        parts = []
        if deleted_ok:
            parts.append("removing the middle record still verifies")
        if truncated_ok:
            parts.append("dropping the last record still verifies")
        return [
            Finding(
                probe=self.name,
                severity=Severity.HIGH,
                title="hash chain has no working anchor, so removed records are undetectable",
                file=f"src/{package}/chain.py",
                line=None,
                evidence="; ".join(parts) + " (both should be reported as broken)",
                suggested_fix=(
                    "Write a trailer with the record count and final head digest, check it "
                    "in verify(), and enforce contiguous 0..n-1 indices."
                ),
            )
        ]
