import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from issuegap import cli, gh
from issuegap.gitinfo import GitRemote, GitState, parse_remote_url
from issuegap.probes.base import SourceBundle, load_package
from issuegap.probes.assert_statements import AssertStatementsProbe
from issuegap.probes.cli_contract import find_package
from issuegap.probes.duplicate_dict_key import DuplicateDictKeyProbe
from issuegap.probes.entry_points import EntryPointProbe
from issuegap.probes.hardcoded_secrets import HardcodedSecretsProbe
from issuegap.probes.missing_encoding import MissingEncodingProbe
from issuegap.probes.shell_command_injection import ShellCommandInjectionProbe
from issuegap.probes.unclosed_files import UnclosedFilesProbe
from issuegap.scanner import _unique_issues, scan


def bundle(files):
    return SourceBundle(files)


class TestNewProbes(unittest.TestCase):
    def test_entry_point_missing_object(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1"\n[project.scripts]\ndemo="demo.cli:missing"\n',
            "src/demo/cli.py": "def main():\n    pass\n",
        }
        findings = EntryPointProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("missing", findings[0].evidence)

    def test_entry_point_present_is_quiet(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1"\n[project.scripts]\ndemo="demo.cli:main"\n',
            "src/demo/cli.py": "def main():\n    pass\n",
        }
        self.assertEqual(EntryPointProbe().run(bundle(files)), [])

    def test_hardcoded_secret(self):
        files = {"src/demo/config.py": 'token = "ghp_' + 'abcdefghijklmnopqrstuvwxyz012345"\n'}
        findings = HardcodedSecretsProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("GitHub", findings[0].title)

    def test_missing_encoding(self):
        files = {"src/demo/io.py": 'def f():\n    return open("x").read()\n'}
        findings = MissingEncodingProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)

    def test_explicit_encoding_is_quiet(self):
        files = {"src/demo/io.py": 'def f():\n    return open("x", encoding="utf-8").read()\n'}
        self.assertEqual(MissingEncodingProbe().run(bundle(files)), [])

    def test_assert_in_source(self):
        files = {"src/demo/check.py": "def f(x):\n    assert x > 0\n"}
        findings = AssertStatementsProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)

    def test_assert_in_tests_is_ignored(self):
        files = {"tests/test_demo.py": "def test_x():\n    assert True\n"}
        self.assertEqual(AssertStatementsProbe().run(bundle(files)), [])

    def test_duplicate_dict_key(self):
        files = {"src/demo/config.py": 'values = {"a": 1, "a": 2}\n'}
        findings = DuplicateDictKeyProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("drops an entry", findings[0].title)

    def test_unique_dict_keys_are_quiet(self):
        files = {"src/demo/config.py": 'values = {"a": 1, "b": 2}\n'}
        self.assertEqual(DuplicateDictKeyProbe().run(bundle(files)), [])

    def test_shell_command_injection(self):
        files = {
            "src/demo/cli.py": (
                "import subprocess\n"
                "def run(cmd):\n"
                "    return subprocess.run(f'echo {cmd}', shell=True)\n"
            )
        }
        findings = ShellCommandInjectionProbe().run(bundle(files))
        self.assertEqual(len(findings), 1)
        self.assertIn("caller-controlled", findings[0].title)

    def test_constant_shell_command_is_quiet(self):
        files = {
            "src/demo/cli.py": (
                "import subprocess\n"
                "def run():\n"
                "    return subprocess.run('echo hi', shell=True)\n"
            )
        }
        self.assertEqual(ShellCommandInjectionProbe().run(bundle(files)), [])

    def test_shell_false_is_quiet(self):
        files = {
            "src/demo/cli.py": (
                "import subprocess\n"
                "def run(cmd):\n"
                "    return subprocess.run(['echo', cmd], shell=False)\n"
            )
        }
        self.assertEqual(ShellCommandInjectionProbe().run(bundle(files)), [])

    def test_load_package_runs_init_exports_and_constants(self):
        files = {
            "src/demo/__init__.py": "from .cli import main\n__version__ = '1.0'\n",
            "src/demo/cli.py": "def main():\n    return __import__('demo').__version__\n",
        }
        pkg = load_package(bundle(files), "demo")
        self.assertTrue(callable(pkg.main))
        self.assertEqual(pkg.__version__, "1.0")

    def test_entry_point_reexport_is_quiet(self):
        files = {
            "pyproject.toml": '[project]\nname="demo"\nversion="1"\n[project.scripts]\ndemo="demo.cli:main"\n',
            "src/demo/cli.py": "from demo.app import main\n",
            "src/demo/app.py": "def main():\n    pass\n",
        }
        self.assertEqual(EntryPointProbe().run(bundle(files)), [])

    def test_find_package_prefers_top_level_package(self):
        files = {
            "src/demo/sub/cli.py": "",
            "src/demo/__init__.py": "",
            "tests/cli.py": "",
        }
        self.assertEqual(find_package(bundle(files)), "demo")

    def test_binary_open_does_not_need_encoding(self):
        files = {"src/demo/io.py": 'def f():\n    return open("x", "rb").read()\n'}
        self.assertEqual(MissingEncodingProbe().run(bundle(files)), [])

    def test_async_with_closes_open(self):
        files = {
            "src/demo/io.py": (
                "async def f():\n"
                "    async with open('x') as handle:\n"
                "        return handle.read()\n"
            )
        }
        self.assertEqual(UnclosedFilesProbe().run(bundle(files)), [])

    def test_remote_url_requires_github_host(self):
        self.assertIsNone(parse_remote_url("https://mygithub.com/o/r.git"))
        self.assertIsNone(parse_remote_url("https://example.com/github.com/o/r.git"))
        self.assertEqual(parse_remote_url("git@github.com:o/r.git"), ("o", "r"))


class TestAutoGithub(unittest.TestCase):
    HEAD = "a" * 40
    OTHER = "b" * 40

    def setUp(self):
        info = patch("issuegap.scanner.gh.fetch_repo_info", return_value={})
        info.start()
        self.addCleanup(info.stop)
        head = patch("issuegap.scanner.gh.fetch_branch_head", return_value=self.HEAD)
        head.start()
        self.addCleanup(head.stop)

    def state(self, *, head=None, dirty=False, remotes=()):
        return GitState(
            head=head or self.HEAD,
            branch="main",
            dirty=dirty,
            remotes=tuple(remotes),
        )

    def test_owner_repo_checks_issues_by_default(self):
        with (
            patch("issuegap.scanner.gh.fetch_sources", return_value=("main", {})),
            patch("issuegap.scanner.gh.fetch_issues", return_value=[]) as issues,
        ):
            report = scan("owner/repo", only=["version-drift"])
        self.assertEqual(report.target, "owner/repo")
        issues.assert_called_once()

    def test_explicit_false_skips_issues(self):
        with (
            patch("issuegap.scanner.gh.fetch_sources", return_value=("main", {})),
            patch("issuegap.scanner.gh.fetch_issues", return_value=[]) as issues,
        ):
            scan("owner/repo", use_github=False, only=["version-drift"])
        issues.assert_not_called()

    def test_match_threshold_is_forwarded(self):
        issues_data = [{"number": 1, "title": "something", "body": ""}]
        with (
            patch("issuegap.scanner.gh.fetch_sources", return_value=("main", {})),
            patch("issuegap.scanner.gh.fetch_issues", return_value=issues_data),
            patch("issuegap.scanner.filter_findings", return_value=([], [], [])) as matcher,
        ):
            scan("owner/repo", match_threshold=0.7, only=["version-drift"])
        self.assertEqual(matcher.call_args.kwargs["threshold"], 0.7)

    def test_local_matching_remote_checks_issues(self):
        remote = GitRemote("origin", "someone", "repo")
        with (
            patch("issuegap.scanner.gitinfo.read", return_value=self.state(remotes=(remote,))),
            patch("issuegap.scanner.gitinfo.default_branch", return_value=("main", self.HEAD)),
            patch("issuegap.scanner.gh.fetch_issues", return_value=[]) as issues,
        ):
            report = scan(".", only=["version-drift"])
        issues.assert_called_once_with("someone", "repo", None)
        self.assertTrue(any("GitHub check: someone/repo" in note for note in report.notes))

    def test_fork_checks_origin_and_upstream(self):
        origin = GitRemote("origin", "me", "fork")
        upstream = GitRemote("upstream", "them", "upstream")
        with (
            patch(
                "issuegap.scanner.gitinfo.read",
                return_value=self.state(remotes=(origin, upstream)),
            ),
            patch("issuegap.scanner.gitinfo.default_branch", return_value=("main", self.HEAD)),
            patch("issuegap.scanner.gh.fetch_issues", return_value=[]) as issues,
        ):
            scan(".", only=["version-drift"])
        self.assertEqual(issues.call_count, 2)

    def test_fork_parent_is_found_from_github_metadata(self):
        origin = GitRemote("origin", "me", "fork")
        fork_info = {
            "fork": True,
            "parent": {"full_name": "them/upstream", "default_branch": "main"},
        }
        with (
            patch("issuegap.scanner.gitinfo.read", return_value=self.state(remotes=(origin,))),
            patch(
                "issuegap.scanner.gh.fetch_repo_info",
                side_effect=lambda owner, repo, token: fork_info if repo == "fork" else {},
            ),
            patch("issuegap.scanner.gitinfo.default_branch", return_value=("main", self.HEAD)),
            patch("issuegap.scanner.gh.fetch_issues", return_value=[]) as issues,
        ):
            report = scan(".", only=["version-drift"])
        self.assertEqual(issues.call_count, 2)
        self.assertEqual(issues.call_args_list[1].args[:2], ("them", "upstream"))
        self.assertTrue(any("them/upstream" in note for note in report.notes))

    def test_duplicate_issues_are_removed(self):
        items = [
            {"id": 1, "number": 1},
            {"id": 1, "number": 2},
            {"id": 2, "number": 3},
        ]
        self.assertEqual(len(_unique_issues(items)), 2)

    def test_mismatched_head_skips_github_with_note(self):
        remote = GitRemote("origin", "someone", "repo")
        with (
            patch("issuegap.scanner.gitinfo.read", return_value=self.state(remotes=(remote,))),
            patch("issuegap.scanner.gitinfo.default_branch", return_value=("main", self.OTHER)),
            patch("issuegap.scanner.gh.fetch_issues") as issues,
        ):
            report = scan(".", only=["version-drift"])
        issues.assert_not_called()
        self.assertTrue(any("does not match" in note for note in report.notes))

    def test_dirty_tree_skips_github(self):
        remote = GitRemote("origin", "someone", "repo")
        with (
            patch(
                "issuegap.scanner.gitinfo.read",
                return_value=self.state(dirty=True, remotes=(remote,)),
            ),
            patch("issuegap.scanner.gh.fetch_issues") as issues,
        ):
            report = scan(".", only=["version-drift"])
        issues.assert_not_called()
        self.assertTrue(any("uncommitted changes" in note for note in report.notes))

    def test_explicit_github_forces_mismatch(self):
        remote = GitRemote("origin", "someone", "repo")
        with (
            patch("issuegap.scanner.gitinfo.read", return_value=self.state(remotes=(remote,))),
            patch("issuegap.scanner.gitinfo.default_branch", return_value=("main", self.OTHER)),
            patch("issuegap.scanner.gh.fetch_issues", return_value=[]) as issues,
        ):
            report = scan(".", use_github=True, only=["version-drift"])
        issues.assert_called_once()
        self.assertTrue(any("forced despite HEAD mismatch" in note for note in report.notes))

    def test_auth_failure_gives_one_hint(self):
        remote = GitRemote("origin", "someone", "repo")
        error = gh.GitHubError("GitHub returned 403 for https://api.github.com/x")
        with (
            patch("issuegap.scanner.gitinfo.read", return_value=self.state(remotes=(remote,))),
            patch("issuegap.scanner.gh.fetch_repo_info", side_effect=error),
            patch("issuegap.scanner.gitinfo.default_branch", return_value=("main", self.HEAD)),
            patch("issuegap.scanner.gh.fetch_issues", side_effect=error),
        ):
            report = scan(".", only=["version-drift"])
        hints = [note for note in report.notes if "rate-limited" in note]
        self.assertEqual(len(hints), 1)
        self.assertFalse(any("could not fetch issues" in note for note in report.notes))

    def test_no_github_flag_skips_local_scan(self):
        with patch("issuegap.scanner.gh.fetch_issues") as issues:
            scan(".", use_github=False, only=["version-drift"])
        issues.assert_not_called()


class TestCliFeatures(unittest.TestCase):
    def test_no_probes_selected(self):
        report = scan(".", only=["does-not-exist"])
        self.assertEqual(report.counts["findings"], 0)
        self.assertIn("no probes selected", report.notes)

    def test_diff_reports_show_added_and_removed(self):
        old = {
            "target": "old",
            "findings": [
                {
                    "probe": "p",
                    "severity": "low",
                    "title": "fixed bug",
                    "file": "a.py",
                    "line": 1,
                }
            ],
        }
        new = {
            "target": "new",
            "findings": [
                {
                    "probe": "p",
                    "severity": "high",
                    "title": "new bug",
                    "file": "b.py",
                    "line": 2,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            old_path.write_text(json.dumps(old), encoding="utf-8")
            new_path.write_text(json.dumps(new), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["diff", str(old_path), str(new_path)])
        self.assertEqual(code, 1)
        self.assertIn("Added 1; removed 1", out.getvalue())
        self.assertIn("new bug", out.getvalue())
        self.assertIn("fixed bug", out.getvalue())

    def test_diff_exit_code_ignores_line_moves(self):
        old = {
            "target": "old",
            "findings": [
                {"id": "abc123", "probe": "p", "severity": "low", "title": "same", "file": "a.py", "line": 1}
            ],
        }
        new = {
            "target": "new",
            "findings": [
                {"id": "abc123", "probe": "p", "severity": "low", "title": "same", "file": "a.py", "line": 99}
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "old.json"
            new_path = Path(tmp) / "new.json"
            old_path.write_text(json.dumps(old), encoding="utf-8")
            new_path.write_text(json.dumps(new), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["diff", str(old_path), str(new_path)])
        self.assertEqual(code, 0)
        self.assertIn("Added 0; removed 0", out.getvalue())


if __name__ == "__main__":
    unittest.main()
