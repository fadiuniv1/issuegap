"""Probe D: verification should expose a head digest that callers can pin."""

from __future__ import annotations

import inspect

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle, load_package
from issuegap.probes.cli_contract import find_package


class PinnedHeadProbe(Probe):
    name = "pinned-head"
    description = "A re-sealed transcript can only be caught with a head stored outside the file."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        package = find_package(bundle)
        if package is None:
            return []
        try:
            pkg = load_package(bundle, package)
        except Exception:
            return []
        chain = getattr(pkg, "chain", None)
        verify = getattr(chain, "verify", None)
        if verify is None:
            return []

        params = inspect.signature(verify).parameters
        if "anchor" in params:
            return []

        return [
            Finding(
                probe=self.name,
                severity=Severity.MEDIUM,
                title="verify() has no way to check a head pinned outside the file",
                file=f"src/{package}/chain.py",
                line=None,
                evidence="verify() accepts only links; an attacker who rewrites every record can recompute the whole chain",
                suggested_fix=(
                    "Add an Anchor type with count and head, let verify(links, anchor) compare "
                    "them, and return the computed head in VerifyResult so a caller can store "
                    "it somewhere trusted."
                ),
            )
        ]
