import contextlib
import io
import unittest

from issuegap import cli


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

    def test_probes_lists_three(self):
        code, out, _ = run(["probes"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 3)

    def test_bad_target_is_usage_error(self):
        code, out, _ = run(["scan", "not-a-target"])
        self.assertEqual(code, 2)
        self.assertIn("target must be", out)

    def test_json_output_for_bad_target(self):
        code, out, _ = run(["scan", "not-a-target", "--format", "json"])
        self.assertEqual(code, 2)
        self.assertIn('"target"', out)


if __name__ == "__main__":
    unittest.main()
