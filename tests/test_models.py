import unittest

from issuegap.models import Finding, Report, Severity, Suppressed, UncertainMatch


class TestModels(unittest.TestCase):
    def test_report_to_dict_is_sorted_and_serialisable(self):
        a = Finding("probe-b", Severity.LOW, "b", "z.py", 2, "e", "f")
        b = Finding("probe-a", Severity.HIGH, "a", "a.py", 1, "e", "f")
        report = Report("demo", findings=(a, b))
        data = report.to_dict()
        self.assertEqual(data["findings"][0]["title"], "a")
        self.assertEqual(data["counts"]["findings"], 2)

    def test_finding_id_ignores_line_numbers(self):
        first = Finding("p", Severity.HIGH, "bug", "f.py", 1, "e", "f")
        moved = Finding("p", Severity.HIGH, "bug", "f.py", 99, "e", "f")
        changed = Finding("p", Severity.HIGH, "bug", "f.py", 1, "other", "f")
        self.assertEqual(first.id, moved.id)
        self.assertNotEqual(first.id, changed.id)
        self.assertEqual(first.to_dict()["id"], first.id)

    def test_suppressed_keeps_issue_reference(self):
        finding = Finding("p", Severity.MEDIUM, "t", "f.py", 1, "e", "f")
        item = Suppressed(finding, 7, "already reported", 0.8)
        self.assertEqual(item.to_dict()["issue_number"], 7)
        self.assertEqual(item.to_dict()["reason"], "")

    def test_report_serialises_uncertain_matches(self):
        finding = Finding("p", Severity.MEDIUM, "t", "f.py", 1, "e", "f")
        item = UncertainMatch(finding, 9, "maybe reported", 0.42, "title: maybe")
        report = Report("demo", findings=(finding,), uncertain=(item,))
        data = report.to_dict()
        self.assertEqual(data["counts"]["uncertain"], 1)
        self.assertEqual(data["uncertain"][0]["reason"], "title: maybe")


if __name__ == "__main__":
    unittest.main()
