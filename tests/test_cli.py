import contextlib
import io
import unittest
from unittest.mock import patch

from issuegap import cli
from issuegap.models import Finding, Report, Severity, Suppressed, UncertainMatch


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
        self.assertEqual(len(out.strip().splitlines()), 18)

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

    def test_match_threshold_reaches_scan(self):
        with patch("issuegap.cli.scan", return_value=Report(target="owner/repo")) as mocked:
            run(["owner/repo", "--match-threshold", "0.7"])
        self.assertEqual(mocked.call_args.kwargs["match_threshold"], 0.7)

    def test_isolated_flag_reaches_scan(self):
        with patch("issuegap.cli.scan", return_value=Report(target="owner/repo")) as mocked:
            run(["owner/repo"])
        self.assertIs(mocked.call_args.kwargs["isolated"], True)
        with patch("issuegap.cli.scan", return_value=Report(target="owner/repo")) as mocked:
            run(["owner/repo", "--no-isolated"])
        self.assertIs(mocked.call_args.kwargs["isolated"], False)

    def test_bad_match_threshold_is_rejected(self):
        with self.assertRaises(SystemExit):
            run(["owner/repo", "--match-threshold", "2"])

    def test_fail_on_high_ignores_lower_severities(self):
        finding = Finding("probe", Severity.LOW, "low bug", "f.py", 1, "e", "f")
        report = Report(target=".", findings=(finding,))
        with patch("issuegap.cli.scan", return_value=report):
            strict, _, _ = run(["--fail-on", "high"])
            loose, _, _ = run(["--fail-on", "low"])
        self.assertEqual(strict, 0)
        self.assertEqual(loose, 1)

    def test_fail_on_medium_blocks_high(self):
        finding = Finding("probe", Severity.HIGH, "high bug", "f.py", 1, "e", "f")
        report = Report(target=".", findings=(finding,))
        with patch("issuegap.cli.scan", return_value=report):
            code, _, _ = run(["--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_report_shows_match_reason_and_possible_duplicates(self):
        finding = Finding("probe", Severity.MEDIUM, "t", "f.py", 1, "e", "f")
        report = Report(
            target=".",
            findings=(finding,),
            suppressed=(Suppressed(finding, 12, "already reported", 0.8, "title: reported"),),
            uncertain=(
                UncertainMatch(finding, 31, "maybe reported", 0.42, "title: maybe"),
            ),
        )
        with patch("issuegap.cli.scan", return_value=report):
            code, out, _ = run([])
        self.assertEqual(code, 1)
        self.assertIn("via title: reported", out)
        self.assertIn("## Possible duplicates", out)
        self.assertIn("via title: maybe", out)


if __name__ == "__main__":
    unittest.main()
