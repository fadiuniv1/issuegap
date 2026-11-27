import json
import unittest
from pathlib import Path

from issuegap.probes.base import SourceBundle
from issuegap.probes.cli_contract import CliContractProbe
from issuegap.probes.auth_fields import AuthFieldsProbe
from issuegap.probes.chain_anchor import ChainAnchorProbe
from issuegap.probes.pinned_head import PinnedHeadProbe
from issuegap.probes.unhandled_os_error import UnhandledOsErrorProbe
from issuegap.probes.index_continuity import IndexContinuityProbe
from issuegap.probes.mutable_defaults import MutableDefaultsProbe
from issuegap.probes.registry import all_probes

FIXTURES = Path(__file__).parent / "fixtures"


def bundle(name="toolreplay.json"):
    return SourceBundle(json.loads((FIXTURES / name).read_text(encoding="utf-8")))


class TestProbes(unittest.TestCase):
    def test_cli_contract_probe_finds_crash(self):
        findings = CliContractProbe().run(bundle())
        self.assertEqual(len(findings), 1)
        self.assertIn("JSONDecodeError", findings[0].evidence)

    def test_auth_fields_probe_finds_extra_field(self):
        findings = AuthFieldsProbe().run(bundle())
        self.assertEqual(len(findings), 1)
        self.assertIn("_issuegap_probe", findings[0].evidence)

    def test_chain_anchor_probe_finds_deletion(self):
        findings = ChainAnchorProbe().run(bundle())
        self.assertEqual(len(findings), 1)
        self.assertIn("middle record", findings[0].evidence)

    def test_pinned_head_probe_finds_missing_anchor_type(self):
        findings = PinnedHeadProbe().run(bundle())
        self.assertEqual(len(findings), 1)
        self.assertIn("recompute", findings[0].evidence)

    def test_unhandled_os_error_probe_finds_directory_crash(self):
        findings = UnhandledOsErrorProbe().run(bundle())
        self.assertEqual(len(findings), 1)
        self.assertIn("IsADirectoryError", findings[0].evidence)

    def test_index_continuity_probe_finds_gap(self):
        findings = IndexContinuityProbe().run(bundle())
        self.assertEqual(len(findings), 1)
        self.assertIn("indices 0 and 2", findings[0].evidence)

    def test_mutable_defaults_probe_is_quiet_on_this_target(self):
        self.assertEqual(MutableDefaultsProbe().run(bundle()), [])

    def test_all_findings_have_a_fix(self):
        for probe in all_probes():
            for finding in probe.run(bundle()):
                self.assertTrue(finding.suggested_fix)
                self.assertTrue(finding.evidence)

    def test_fixed_source_is_clean(self):
        remaining = []
        for probe in all_probes():
            for finding in probe.run(bundle("toolreplay-fixed.json")):
                remaining.append(f"{probe.name}: {finding.title}")
        self.assertEqual(remaining, [])


if __name__ == "__main__":
    unittest.main()
