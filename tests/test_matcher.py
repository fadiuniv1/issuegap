import unittest

from issuegap.matcher import filter_findings, match_score, overlap_score, tokens
from issuegap.models import Finding, Severity


def finding(title, evidence="", fix=""):
    return Finding("probe", Severity.MEDIUM, title, "f.py", 1, evidence, fix)


class TestMatcher(unittest.TestCase):
    def test_tokens_drop_stop_words(self):
        self.assertEqual(tokens("The quick brown fox"), {"quick", "brown", "fox"})

    def test_tokens_fold_plurals(self):
        self.assertEqual(tokens("errors and timeouts"), {"error", "timeout"})

    def test_tokens_fold_es_plurals(self):
        self.assertEqual(
            tokens("issues causes responses"), {"issue", "cause", "response"}
        )

    def test_overlap_score(self):
        self.assertEqual(overlap_score("alpha beta", "alpha beta"), 1.0)
        self.assertEqual(overlap_score("alpha beta", "gamma delta"), 0.0)

    def test_known_issue_is_suppressed(self):
        f = finding("hash chain has no anchor so removed records are undetectable")
        issues = [{"number": 12, "title": "hash chain anchor missing", "body": "removed records undetectable"}]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0].issue_number, 12)
        self.assertEqual(uncertain, [])
        self.assertIn("title:", suppressed[0].reason)

    def test_unrelated_issue_keeps_finding(self):
        f = finding("malformed sealed JSONL crashes the CLI")
        issues = [{"number": 1, "title": "stdin aware replay world change", "body": ""}]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [f])
        self.assertEqual(suppressed, [])
        self.assertEqual(uncertain, [])

    def test_long_body_does_not_hide_title_match(self):
        f = finding("hash chain has no anchor so removed records are undetectable")
        issues = [{"number": 12, "title": "hash chain anchor missing", "body": "unrelated " * 500}]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(uncertain, [])

    def test_long_generic_body_does_not_suppress(self):
        f = finding("malformed sealed JSONL crashes the CLI")
        issues = [
            {
                "number": 3,
                "title": "slow startup on linux",
                "body": "error record chain " * 100,
            }
        ]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [f])
        self.assertEqual(suppressed, [])
        self.assertEqual(uncertain, [])

    def test_body_coverage_suppresses_detailed_report(self):
        f = finding("hash chain anchor missing")
        issues = [
            {
                "number": 5,
                "title": "replay bug",
                "body": "hash chain anchor missing records",
            }
        ]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)
        self.assertIn("body:", suppressed[0].reason)

    def test_plural_forms_match(self):
        f = finding("malformed sealed JSONL crashes the CLI")
        issues = [{"number": 8, "title": "malformed sealed JSONL crash", "body": ""}]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(uncertain, [])

    def test_near_miss_is_kept_as_possible_duplicate(self):
        f = finding("malformed sealed JSONL crashes CLI")
        issues = [{"number": 31, "title": "malformed sealed file", "body": ""}]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [f])
        self.assertEqual(suppressed, [])
        self.assertEqual(len(uncertain), 1)
        self.assertEqual(uncertain[0].issue_number, 31)
        self.assertTrue(0.35 <= uncertain[0].score < 0.5)

    def test_explicit_reference_forces_match(self):
        f = finding("unrelated thing", "see #7 for details", "")
        issues = [{"number": 7, "title": "different wording", "body": ""}]
        kept, suppressed, uncertain = filter_findings([f], issues)
        self.assertEqual(kept, [])
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0].reason, "explicit reference")
        self.assertEqual(uncertain, [])

    def test_match_score_exposes_reason(self):
        score, source, matched = match_score(
            "chain anchor missing", {"number": 1, "title": "chain anchor missing", "body": ""}
        )
        self.assertEqual(score, 1.0)
        self.assertEqual(source, "title")
        self.assertEqual(matched, ("anchor", "chain", "missing"))


if __name__ == "__main__":
    unittest.main()
