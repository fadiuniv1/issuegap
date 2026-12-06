import os
import subprocess
import unittest
from unittest.mock import patch

from issuegap import gh


class TestTokens(unittest.TestCase):
    def test_env_token_wins(self):
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "from-env"}),
            patch("issuegap.gh.subprocess.run") as run,
        ):
            self.assertEqual(gh.resolve_token(), "from-env")
        run.assert_not_called()

    def test_gh_cli_fallback(self):
        result = subprocess.CompletedProcess(["gh"], 0, "from-gh\n", "")
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("issuegap.gh.subprocess.run", return_value=result),
        ):
            self.assertEqual(gh.resolve_token(), "from-gh")

    def test_no_token_available(self):
        result = subprocess.CompletedProcess(["gh"], 1, "", "not logged in")
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("issuegap.gh.subprocess.run", return_value=result),
        ):
            self.assertIsNone(gh.resolve_token())

    def test_auth_error_detection(self):
        self.assertTrue(gh.is_auth_error(gh.GitHubError("GitHub returned 403 for x")))
        self.assertTrue(gh.is_auth_error(gh.GitHubError("GitHub returned 401 for x")))
        self.assertFalse(gh.is_auth_error(gh.GitHubError("GitHub returned 404 for x")))


    def test_repo_path_quotes_owner_repo(self):
        with patch("issuegap.gh._json", return_value=[]) as j:
            gh.fetch_issues("o/w n", "r/p", token=None)
        self.assertIn("/repos/o%2Fw%20n/r%2Fp/issues?", j.call_args.args[0])


class TestTruncationWarnings(unittest.TestCase):
    def test_fetch_issues_warns_at_cap(self):
        import contextlib
        import io

        err = io.StringIO()
        with (
            patch("issuegap.gh._json", return_value=[{"number": 1}] * 100),
            contextlib.redirect_stderr(err),
        ):
            issues = gh.fetch_issues("o", "r")
        self.assertEqual(len(issues), 1000)
        self.assertIn("1000-item cap", err.getvalue())

    def test_fetch_sources_warns_on_truncated_tree(self):
        import contextlib
        import io

        responses = {
            "/repos/o/r": {"default_branch": "main"},
            "/repos/o/r/git/trees/main?recursive=1": {
                "truncated": True,
                "tree": [{"type": "blob", "path": "a.py", "size": 3}],
            },
        }
        err = io.StringIO()
        with (
            patch("issuegap.gh._json", side_effect=lambda path, token: responses[path]),
            patch("issuegap.gh._request", return_value="x = 1\n"),
            contextlib.redirect_stderr(err),
        ):
            _branch, files = gh.fetch_sources("o", "r")
        self.assertEqual(files, {"a.py": "x = 1\n"})
        self.assertIn("tree was truncated", err.getvalue())


if __name__ == "__main__":
    unittest.main()

class TestFetchSources(unittest.TestCase):
    def test_raw_url_quotes_branch_and_path(self):
        responses = {
            "/repos/o/r": {"default_branch": "feature/my branch"},
            "/repos/o/r/git/trees/feature/my%20branch?recursive=1": {
                "tree": [{"type": "blob", "path": "src/hello world.py", "size": 10}]
            },
        }

        def fake_json(path, token):
            return responses[path]

        with (
            patch("issuegap.gh._json", side_effect=fake_json),
            patch("issuegap.gh._request", return_value="print('hi')\n") as req,
        ):
            branch, files = gh.fetch_sources("o", "r")

        self.assertEqual(branch, "feature/my branch")
        self.assertEqual(files["src/hello world.py"], "print('hi')\n")
        self.assertEqual(
            req.call_args.args[0],
            "https://raw.githubusercontent.com/o/r/feature/my%20branch/src/hello%20world.py",
        )
