import json
import unittest
from pathlib import Path

from issuegap.probes.base import SourceBundle
from issuegap.probes.cli_contract import CliContractProbe
from issuegap.probes.auth_fields import AuthFieldsProbe
from issuegap.probes.chain_anchor import ChainAnchorProbe

FIXTURE = Path(__file__).parent / "fixtures" / "toolreplay.json"


def bundle():
    return SourceBundle(json.loads(FIXTURE.read_text(encoding="utf-8")))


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

    def test_all_three_findings_have_a_fix(self):
        for probe in (CliContractProbe(), AuthFieldsProbe(), ChainAnchorProbe()):
            for finding in probe.run(bundle()):
                self.assertTrue(finding.suggested_fix)
                self.assertTrue(finding.evidence)


if __name__ == "__main__":
    unittest.main()
