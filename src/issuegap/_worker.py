"""Isolated probe worker: runs probes in a child process.

Reads one JSON request on stdin::

    {"files": {path: text}, "only": [...] | null, "exclude": [...] | null}

Writes one JSON response on stdout::

    {"findings": [finding.to_dict(), ...],
     "errors": [{"probe": name, "error": "Type: message"}, ...]}

Some probes execute scanned package code (see ``probes/base.py``), so
running them here keeps that execution — and any crash or hang in it —
out of the parent scanner process. This is containment, not a sandbox:
the child still runs with the user's permissions. The parent strips
credential-shaped environment variables before spawning it.
"""

from __future__ import annotations

import json
import sys

from issuegap.probes.base import SourceBundle
from issuegap.probes.registry import all_probes


def run(request: dict) -> dict:
    files = request.get("files") or {}
    if not isinstance(files, dict):
        raise ValueError("files must be an object")
    selected = all_probes()
    only = request.get("only")
    if only:
        wanted = set(only)
        selected = [probe for probe in selected if probe.name in wanted]
    exclude = request.get("exclude")
    if exclude:
        unwanted = set(exclude)
        selected = [probe for probe in selected if probe.name not in unwanted]

    bundle = SourceBundle(files=files)
    findings = []
    errors = []
    for probe in selected:
        try:
            findings.extend(f.to_dict() for f in probe.run(bundle))
        except Exception as exc:
            errors.append({"probe": probe.name, "error": f"{type(exc).__name__}: {exc}"})
    return {"findings": findings, "errors": errors}


def main() -> int:
    try:
        request = json.loads(sys.stdin.read() or "{}")
        result = run(request)
    except Exception as exc:  # keep stdout machine-readable on failure too
        result = {
            "findings": [],
            "errors": [{"probe": "_worker", "error": f"{type(exc).__name__}: {exc}"}],
        }
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
