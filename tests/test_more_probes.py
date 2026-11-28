import unittest

from issuegap.probes.base import SourceBundle
from issuegap.probes.version_drift import VersionDriftProbe
from issuegap.probes.documented_commands import DocumentedCommandsProbe
from issuegap.probes.unclosed_files import UnclosedFilesProbe
from issuegap.probes.http_timeouts import HttpTimeoutsProbe
from issuegap.probes.weak_hash import WeakHashProbe


def bundle(files):
    return SourceBundle(files)


class TestMoreProbes(unittest.TestCase):
    def test_version_drift(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1.0.0"\n',
            "src/demo/__init__.py": '__version__ = "1.0.1"\n',
        }
        findings = VersionDriftProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("1.0.0", findings[0].evidence)

    def test_version_match_is_quiet(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1.0.0"\n',
            "src/demo/__init__.py": '__version__ = "1.0.0"\n',
        }
        self.assertEqual(VersionDriftProbe().run(bundle(files)), [])

    def test_documented_command_missing(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1.0.0"\n[project.scripts]\ndemo="demo.cli:main"\n',
            "src/demo/cli.py": 'sub.add_parser("scan")\n',
            "README.md": "```sh\n$ demo scan .\n$ demo frobnicate\n```\n",
        }
        findings = DocumentedCommandsProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("frobnicate", findings[0].evidence)

    def test_repo_target_is_not_a_command(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1.0.0"\n[project.scripts]\ndemo="demo.cli:main"\n',
            "src/demo/cli.py": 'sub.add_parser("scan")\n',
            "README.md": "```sh\n$ demo owner/repo\n$ demo ../local\n```\n",
        }
        self.assertEqual(DocumentedCommandsProbe().run(bundle(files)), [])

    def test_unclosed_file(self):
        files = {"src/demo/mod.py": 'def f():\n    handle = open("x")\n'}
        findings = UnclosedFilesProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("open()", findings[0].title)

    def test_with_open_is_quiet(self):
        files = {"src/demo/mod.py": 'def f():\n    with open("x") as h:\n        h.read()\n'}
        self.assertEqual(UnclosedFilesProbe().run(bundle(files)), [])

    def test_http_without_timeout(self):
        files = {"src/demo/net.py": 'import urllib.request\ndef f():\n    urllib.request.urlopen("http://x")\n'}
        findings = HttpTimeoutsProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)

    def test_http_with_timeout_is_quiet(self):
        files = {
            "src/demo/net.py": 'import urllib.request\ndef f():\n    urllib.request.urlopen("http://x", timeout=5)\n'
        }
        self.assertEqual(HttpTimeoutsProbe().run(bundle(files)), [])

    def test_weak_hash(self):
        files = {"src/demo/h.py": 'import hashlib\ndef f():\n    return hashlib.md5(b"x")\n'}
        findings = WeakHashProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("md5", findings[0].title)

    def test_sha256_is_quiet(self):
        files = {"src/demo/h.py": 'import hashlib\ndef f():\n    return hashlib.sha256(b"x")\n'}
        self.assertEqual(WeakHashProbe().run(bundle(files)), [])


if __name__ == "__main__":
    unittest.main()
