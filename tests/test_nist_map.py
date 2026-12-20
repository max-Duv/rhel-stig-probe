"""Tests for NIST 800-53 Rev 5 control family mapping."""
from __future__ import annotations

import unittest

from rhel_stig_probe.nist_map import (
    CCI_TO_CONTROL,
    get_control_family,
    get_nist_controls,
    nist_summary,
)


class TestGetNistControls(unittest.TestCase):

    def test_known_ccis(self):
        result = get_nist_controls(["CCI-000044", "CCI-000366"])
        self.assertEqual(result, ["AC-7", "CM-6"])

    def test_unknown_cci_ignored(self):
        result = get_nist_controls(["CCI-999999"])
        self.assertEqual(result, [])

    def test_mixed_known_unknown(self):
        result = get_nist_controls(["CCI-000044", "CCI-999999", "CCI-001133"])
        self.assertEqual(result, ["AC-7", "SC-10"])

    def test_deduplication(self):
        result = get_nist_controls(["CCI-000196", "CCI-000205"])
        self.assertEqual(result, ["IA-5(1)"])

    def test_empty_input(self):
        self.assertEqual(get_nist_controls([]), [])

    def test_sorted_output(self):
        result = get_nist_controls(["CCI-001133", "CCI-000044", "CCI-000366"])
        self.assertEqual(result, sorted(result))


class TestGetControlFamily(unittest.TestCase):

    def test_access_control(self):
        self.assertEqual(get_control_family("AC-7"), "Access Control")

    def test_audit(self):
        self.assertEqual(get_control_family("AU-3(1)"), "Audit and Accountability")

    def test_config_management(self):
        self.assertEqual(get_control_family("CM-6"), "Configuration Management")

    def test_identification(self):
        self.assertEqual(get_control_family("IA-5(1)"), "Identification and Authentication")

    def test_system_comms(self):
        self.assertEqual(get_control_family("SC-10"), "System and Communications Protection")

    def test_unknown_prefix(self):
        result = get_control_family("ZZ-99")
        self.assertIn("Unknown", result)


class TestNistSummary(unittest.TestCase):

    def _finding(self, classification, cci_ids):
        return {"classification": classification, "cci_ids": cci_ids}

    def test_open_findings_counted(self):
        findings = [
            self._finding("CONFIRMED_FAIL", ["CCI-000044"]),
            self._finding("CONFIRMED_FAIL", ["CCI-000048"]),
        ]
        result = nist_summary(findings)
        self.assertEqual(result["AC"]["open"], 2)
        self.assertEqual(result["AC"]["total"], 2)

    def test_pass_findings_counted(self):
        findings = [self._finding("VERIFIED_PASS", ["CCI-000366"])]
        result = nist_summary(findings)
        self.assertEqual(result["CM"]["pass"], 1)

    def test_waived_findings_counted(self):
        findings = [self._finding("WAIVED", ["CCI-001133"])]
        result = nist_summary(findings)
        self.assertEqual(result["SC"]["waived"], 1)

    def test_unmapped_cci(self):
        findings = [self._finding("CONFIRMED_FAIL", ["CCI-999999"])]
        result = nist_summary(findings)
        self.assertIn("UNMAPPED", result)
        self.assertEqual(result["UNMAPPED"]["open"], 1)

    def test_mixed_findings(self):
        findings = [
            self._finding("CONFIRMED_FAIL", ["CCI-000044"]),
            self._finding("VERIFIED_PASS", ["CCI-000048"]),
            self._finding("WAIVED", ["CCI-000130"]),
            self._finding("CONFIG_PASS_RUNTIME_FAIL", ["CCI-000366"]),
            self._finding("MANUAL_REVIEW", ["CCI-001133"]),
        ]
        result = nist_summary(findings)
        self.assertEqual(result["AC"]["open"], 1)
        self.assertEqual(result["AC"]["pass"], 1)
        self.assertEqual(result["AU"]["waived"], 1)
        self.assertEqual(result["CM"]["open"], 1)
        self.assertEqual(result["SC"]["open"], 1)

    def test_controls_list_populated(self):
        findings = [
            self._finding("CONFIRMED_FAIL", ["CCI-000044"]),
            self._finding("CONFIRMED_FAIL", ["CCI-000048"]),
        ]
        result = nist_summary(findings)
        self.assertIn("AC-7", result["AC"]["controls"])
        self.assertIn("AC-8", result["AC"]["controls"])

    def test_empty_findings(self):
        result = nist_summary([])
        self.assertEqual(result, {})


class TestCCIMapping(unittest.TestCase):

    def test_mapping_has_minimum_entries(self):
        self.assertGreaterEqual(len(CCI_TO_CONTROL), 40)

    def test_all_values_are_valid_controls(self):
        import re
        pattern = re.compile(r"^[A-Z]{2}-\d+(\(\d+\))?$")
        for cci, ctrl in CCI_TO_CONTROL.items():
            with self.subTest(cci=cci):
                self.assertTrue(pattern.match(ctrl), f"{cci} → {ctrl!r} is not a valid control ID")


if __name__ == "__main__":
    unittest.main()
