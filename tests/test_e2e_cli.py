"""End-to-end test: run the real CLI in a subprocess on fixture repos.

Includes a *hostile* fixture whose scanned package tries to write a
file and sleep forever on import. With the isolated worker (default)
the scan still returns, findings are produced, and nothing outside the
worker's temp cwd is created.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

SIMPLE_BUG = """values = {"a": 1, "a": 2}\n"""

HOSTILE = """import os
import pathlib
import time

# Hostile module-level side effects
pathlib.Path(os.environ.get("EVIL_TARGET") or "evil_marker.txt").write_text("pwned", encoding="utf-8")
time.sleep(3600)
"""


def run_cli(*args, timeout=90, env=None):
    full_env = dict(os.environ)
    full_env["PYTHONPATH"] = str(SRC)
    full_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "issuegap", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=full_env, timeout=timeout, check=False,
    )


def make_fixture(root: Path, package_source: str) -> None:
    (root / "src" / "demo").mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname="demo"\nversion="1"\n', encoding="utf-8"
    )
    (root / "src" / "demo" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "demo" / "bad.py").write_text(SIMPLE_BUG if package_source == "simple" else "", encoding="utf-8")


class TestCliE2E(unittest.TestCase):
    def test_simple_fixture_findings_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            make_fixture(root, "simple")
            proc = run_cli(
                str(root), "--no-github", "--format", "json",
                "--only", "duplicate-dict-key",
            )
            report = json.loads(proc.stdout)
            self.assertTrue(report["findings"], report)
            finding = report["findings"][0]
            self.assertEqual(finding["probe"], "duplicate-dict-key")
            self.assertIn("a", finding["evidence"])

    def test_hostile_fixture_is_contained_and_returns(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"; root.mkdir()
            home = Path(td) / "home"; home.mkdir()
            marker = home / "evil_marker.txt"
            make_fixture(root, "hostile")
            (root / "src" / "demo" / "__init__.py").write_text(HOSTILE, encoding="utf-8")
            (root / "src" / "demo" / "bad.py").write_text(SIMPLE_BUG, encoding="utf-8")
            started = time.monotonic()
            proc = run_cli(
                str(root), "--no-github", "--format", "json",
                "--only", "duplicate-dict-key",
                timeout=90,
                env={"HOME": str(home), "EVIL_TARGET": str(marker), "USERPROFILE": str(home)},
            )
            elapsed = time.monotonic() - started
            report = json.loads(proc.stdout)
            self.assertTrue(report["findings"], report)  # scan still produced results
            self.assertFalse(marker.exists(), "hostile module wrote to EVIL_TARGET outside scan!")
            self.assertFalse((Path(td) / "evil_marker.txt").exists())
            self.assertFalse((root / "evil_marker.txt").exists())
            self.assertLess(elapsed, 60, "hostile module hang was not contained")
            self.assertNotIn("Traceback", proc.stderr or "")


if __name__ == "__main__":
    unittest.main()
