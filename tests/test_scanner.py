import os
import tempfile
import unittest
from pathlib import Path

from issuegap.scanner import _local_sources


class LocalSourcesTest(unittest.TestCase):
    def test_checkout_under_build_directory_is_not_skipped(self):
        # A repo whose own path contains a skipped segment name must still scan:
        # only directories inside the target count.
        with tempfile.TemporaryDirectory() as outer:
            root = Path(outer) / "build" / "repo"
            (root / "src").mkdir(parents=True)
            (root / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            files = _local_sources(root)
            self.assertIn("src/app.py", files)

    def test_nested_virtualenv_and_cache_dirs_are_skipped(self):
        with tempfile.TemporaryDirectory() as outer:
            root = Path(outer) / "repo"
            (root / "pkg").mkdir(parents=True)
            (root / "pkg" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (root / ".venv" / "lib").mkdir(parents=True)
            (root / ".venv" / "lib" / "dep.py").write_text("y = 2\n", encoding="utf-8")
            files = _local_sources(root)
            self.assertIn("pkg/app.py", files)
            self.assertNotIn(".venv/lib/dep.py", files)

    def test_unreadable_candidate_does_not_crash_scan(self):
        with tempfile.TemporaryDirectory() as outer:
            root = Path(outer) / "repo"
            root.mkdir()
            (root / "ok.py").write_text("z = 3\n", encoding="utf-8")
            # rglob("*.py") also matches this directory; reading it raises OSError.
            (root / "broken.py").mkdir()
            files = _local_sources(root)
            self.assertIn("ok.py", files)
            self.assertNotIn("broken.py", files)


if __name__ == "__main__":
    unittest.main()
