import unittest

from issuegap.gitinfo import parse_remote_url, parse_symref


class TestGitInfo(unittest.TestCase):
    def test_https_remote_with_dot_git(self):
        self.assertEqual(
            parse_remote_url("https://github.com/brandynfisher/ToolReplay.git"),
            ("brandynfisher", "ToolReplay"),
        )

    def test_ssh_remote(self):
        self.assertEqual(
            parse_remote_url("git@github.com:fadiuniv1/issuegap.git"),
            ("fadiuniv1", "issuegap"),
        )

    def test_ssh_scheme_remote(self):
        self.assertEqual(
            parse_remote_url("ssh://git@github.com/fadiuniv1/issuegap"),
            ("fadiuniv1", "issuegap"),
        )

    def test_non_github_remote_is_ignored(self):
        self.assertIsNone(parse_remote_url("https://gitlab.com/someone/project.git"))

    def test_parse_symref(self):
        output = (
            "ref: refs/heads/main\tHEAD\n"
            "0123456789abcdef0123456789abcdef01234567\tHEAD\n"
        )
        self.assertEqual(
            parse_symref(output),
            ("main", "0123456789abcdef0123456789abcdef01234567"),
        )

    def test_parse_symref_without_branch(self):
        output = "0123456789abcdef0123456789abcdef01234567\tHEAD\n"
        self.assertEqual(
            parse_symref(output),
            (None, "0123456789abcdef0123456789abcdef01234567"),
        )


if __name__ == "__main__":
    unittest.main()
