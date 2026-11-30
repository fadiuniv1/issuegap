import unittest

from issuegap.reporter import diff_reports


def item(identifier, line):
    return {
        "id": identifier,
        "probe": "probe",
        "severity": "medium",
        "title": "same bug",
        "file": "f.py",
        "line": line,
    }


class TestDiff(unittest.TestCase):
    def test_ids_survive_line_moves(self):
        old = {"target": "old", "findings": [item("abc123", 10)]}
        new = {"target": "new", "findings": [item("abc123", 99)]}
        text = diff_reports(old, new)
        self.assertIn("Added 0; removed 0.", text)

    def test_different_ids_are_reported(self):
        old = {"target": "old", "findings": [item("abc123", 10)]}
        new = {"target": "new", "findings": [item("def456", 10)]}
        text = diff_reports(old, new)
        self.assertIn("Added 1; removed 1.", text)

    def test_legacy_reports_still_compare(self):
        old_item = {k: v for k, v in item("abc123", 10).items() if k != "id"}
        new_item = {k: v for k, v in item("def456", 10).items() if k != "id"}
        text = diff_reports({"target": "old", "findings": [old_item]}, {"target": "new", "findings": [new_item]})
        self.assertIn("Added 0; removed 0.", text)


if __name__ == "__main__":
    unittest.main()
