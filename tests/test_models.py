import unittest

from issuegap.models import Finding, Report, Severity, Suppressed


class TestModels(unittest.TestCase):
    def test_report_to_dict_is_sorted_and_serialisable(self):
        a = Finding("probe-b", Severity.LOW, "b", "z.py", 2, "e", "f")
        b = Finding("probe-a", Severity.HIGH, "a", "a.py", 1, "e", "f")
        report = Report("demo", findings=(a, b))
        data = report.to_dict()
        self.assertEqual(data["findings"][0]["title"], "a")
        self.assertEqual(data["counts"]["findings"], 2)

    def test_suppressed_keeps_issue_reference(self):
        finding = Finding("p", Severity.MEDIUM, "t", "f.py", 1, "e", "f")
        item = Suppressed(finding, 7, "already reported", 0.8)
        self.assertEqual(item.to_dict()["issue_number"], 7)


if __name__ == "__main__":
    unittest.main()
