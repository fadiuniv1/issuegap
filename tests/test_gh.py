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


if __name__ == "__main__":
    unittest.main()
