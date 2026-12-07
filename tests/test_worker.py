import json
import os
import tempfile
import unittest
from pathlib import Path

from issuegap._worker import run as worker_run
from issuegap.scanner import scan


class TestWorker(unittest.TestCase):
    def test_run_returns_serializable_findings(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1"\n[project.scripts]\ndemo="demo.cli:missing"\n',
            "src/demo/cli.py": "def main():\n    pass\n",
        }
        result = worker_run({"files": files, "only": ["entry-points"]})
        json.dumps(result)  # must be JSON-serializable for the parent
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["probe"], "entry-points")
        self.assertEqual(result["errors"], [])

    def test_scan_isolated_finds_issue_in_child(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "demo").mkdir(parents=True)
            (root / "pyproject.toml").write_text(
                '[project]\nname="demo"\nversion="1"\n[project.scripts]\ndemo="demo.cli:missing"\n',
                encoding="utf-8",
            )
            (root / "src" / "demo" / "cli.py").write_text(
                "def main():\n    pass\n", encoding="utf-8"
            )
            report = scan(str(root), use_github=False, only=["entry-points"])
            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].probe, "entry-points")

    def test_scan_no_isolated_still_works(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "demo").mkdir(parents=True)
            (root / "pyproject.toml").write_text(
                '[project]\nname="demo"\nversion="1"\n[project.scripts]\ndemo="demo.cli:missing"\n',
                encoding="utf-8",
            )
            (root / "src" / "demo" / "cli.py").write_text(
                "def main():\n    pass\n", encoding="utf-8"
            )
            report = scan(str(root), use_github=False, only=["entry-points"], isolated=False)
            self.assertEqual(len(report.findings), 1)


if __name__ == "__main__":
    unittest.main()
