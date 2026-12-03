"""Probe: credentials should not be written into source files."""

from __future__ import annotations

import hashlib
import re

from issuegap.models import Finding, Severity
from issuegap.probes.base import Probe, SourceBundle

PATTERNS = (
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("OpenAI-style key", re.compile(r"sk-[A-Za-z0-9]{16,}")),
    (
        "hardcoded credential",
        re.compile(
            r"\b(?:api[_-]?key|password|secret|access[_-]?token)\s*=\s*[\"'][^\"']{8,}[\"']",
            re.IGNORECASE,
        ),
    ),
)


class HardcodedSecretsProbe(Probe):
    name = "hardcoded-secrets"
    description = "A committed credential is already a leaked credential."

    def run(self, bundle: SourceBundle) -> list[Finding]:
        findings = []
        for path, source in bundle.files.items():
            if not path.endswith(".py"):
                continue
            if "/tests/" in path or path.startswith("test_") or "/test_" in path:
                continue
            for label, pattern in PATTERNS:
                match = pattern.search(source)
                if not match:
                    continue
                line = source[: match.start()].count("\n") + 1
                digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:8]
                findings.append(
                    Finding(
                        probe=self.name,
                        severity=Severity.HIGH,
                        title=f"possible {label} in source",
                        file=path,
                        line=line,
                        evidence=(
                            f"{label} pattern matched (redacted, digest {digest}); the "
                            "value was removed from this report"
                        ),
                        suggested_fix=(
                            "Remove the value, rotate it, and read it from an environment "
                            "variable or secret store instead."
                        ),
                    )
                )
        return findings[:20]
