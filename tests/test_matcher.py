import unittest

from issuegap.matcher import filter_findings, overlap_score, tokens
from issuegap.models import Finding, Severity


def finding(title, evidence="", fix=""):
    return Finding("probe", Severity.MEDIUM, title, "f.py", 1, evidence, fix)


class TestMatcher(unittest.TestCase):
    def test_tokens_drop_stop_words(self):
        self.assertEqual(tokens("The quick brown fox"), {"quick", "brown", "fox"})

    def test_overlap_score(self):
        self.assertEqual(overlap_score("alpha beta", "alpha beta"), 1.0)
        self.assertEqual(overlap_score("alpha beta", "gamma delta"), 0.0)

    def test_known_issue_is_suppressed(self):
        f = finding("hash chain has no anchor so removed records are undetectable")
        issues = [{"number": 12, "title": "hash chain anchor missing", "body": "removed records undetectable"}]
        kept, suppressed = filter_findings([f], issues)
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0].issue_number, 12)

    def test_unrelated_issue_keeps_finding(self):
        f = finding("malformed sealed JSONL crashes the CLI")
        issues = [{"number": 1, "title": "stdin aware replay world change", "body": ""}]
        kept, suppressed = filter_findings([f], issues)
        self.assertEqual(len(kept), 1)
        self.assertEqual(suppressed, [])


if __name__ == "__main__":
    unittest.main()
