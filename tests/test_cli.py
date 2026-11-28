import contextlib
import io
import unittest
from unittest.mock import patch

from issuegap import cli
from issuegap.models import Report


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_version(self):
        code, out, _ = run(["version"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("issuegap "))

    def test_probes_lists_all(self):
        code, out, _ = run(["probes"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 16)

    def test_bad_target_is_usage_error(self):
        code, out, _ = run(["scan", "not-a-target"])
        self.assertEqual(code, 2)
        self.assertIn("target must be", out)

    def test_json_output_for_bad_target(self):
        code, out, _ = run(["scan", "not-a-target", "--format", "json"])
        self.assertEqual(code, 2)
        self.assertIn('"target"', out)

    def test_bare_command_scans_current_folder(self):
        with patch("issuegap.cli.scan", return_value=Report(target=".")) as mocked:
            code, out, _ = run([])
        self.assertEqual(code, 0)
        self.assertIn("issuegap report", out)
        self.assertEqual(mocked.call_args.args, (".",))
        self.assertIsNone(mocked.call_args.kwargs["use_github"])

    def test_uses_resolved_github_token(self):
        with (
            patch("issuegap.cli.gh.resolve_token", return_value="secret") as resolver,
            patch("issuegap.cli.scan", return_value=Report(target=".")) as mocked,
        ):
            run([])
        resolver.assert_called_once_with("GITHUB_TOKEN")
        self.assertEqual(mocked.call_args.kwargs["token"], "secret")

    def test_note_only_report_is_clean(self):
        report = Report(target=".", notes=("GitHub check skipped: local HEAD is old",))
        with patch("issuegap.cli.scan", return_value=report):
            code, out, _ = run([])
        self.assertEqual(code, 0)
        self.assertIn("GitHub check skipped", out)

    def test_target_without_scan_subcommand(self):
        code, out, _ = run(["not-a-target"])
        self.assertEqual(code, 2)
        self.assertIn("target must be", out)

    def test_owner_repo_uses_auto_github(self):
        with patch("issuegap.cli.scan", return_value=Report(target="owner/repo")) as mocked:
            code, _, _ = run(["owner/repo"])
        self.assertEqual(code, 0)
        self.assertIsNone(mocked.call_args.kwargs["use_github"])

    def test_no_github_flag_opt_out(self):
        with patch("issuegap.cli.scan", return_value=Report(target="owner/repo")) as mocked:
            run(["owner/repo", "--no-github"])
        self.assertIs(mocked.call_args.kwargs["use_github"], False)

    def test_explicit_scan_command_still_works(self):
        with patch("issuegap.cli.scan", return_value=Report(target="owner/repo")) as mocked:
            run(["scan", "owner/repo", "--github"])
        self.assertIs(mocked.call_args.kwargs["use_github"], True)


if __name__ == "__main__":
    unittest.main()
