"""Tests for expanded NIST 800-series mapping."""
from __future__ import annotations

import unittest

from rhel_stig_probe.nist_map import (
    CCI_TO_CONTROL, CONTROL_FAMILIES, CONTROL_BASELINES,
    SP800_171_MAP, NIST_800_SERIES_XREFS,
    get_nist_controls, get_control_family, get_baseline,
    get_171_requirements, get_xrefs, nist_summary,
)


class TestCciMapping(unittest.TestCase):
    def test_all_probe_ccis_mapped(self):
        probe_ccis = [
            "CCI-000044", "CCI-000048", "CCI-000056", "CCI-000057",
            "CCI-000169", "CCI-000171", "CCI-000185", "CCI-000199",
            "CCI-000205", "CCI-000213", "CCI-000366", "CCI-000381",
            "CCI-000766", "CCI-000770", "CCI-000803", "CCI-001082",
            "CCI-001133", "CCI-001199", "CCI-001314", "CCI-001453",
            "CCI-001744", "CCI-001749", "CCI-001764", "CCI-001891",
            "CCI-001958", "CCI-002038", "CCI-002165",
        ]
        for cci in probe_ccis:
            self.assertIn(cci, CCI_TO_CONTROL, f"{cci} missing from CCI_TO_CONTROL")

    def test_cci_count_exceeds_100(self):
        self.assertGreater(len(CCI_TO_CONTROL), 100)

    def test_control_format(self):
        for cci, ctrl in CCI_TO_CONTROL.items():
            self.assertRegex(cci, r"^CCI-\d{6}$", f"bad CCI format: {cci}")
            self.assertRegex(ctrl, r"^[A-Z]{2}-\d+", f"bad control format: {ctrl}")


class TestControlFamilies(unittest.TestCase):
    def test_all_20_families(self):
        self.assertEqual(len(CONTROL_FAMILIES), 20)
        for code in ("AC", "AU", "CM", "IA", "SC", "SI", "MA", "MP"):
            self.assertIn(code, CONTROL_FAMILIES)

    def test_get_control_family(self):
        self.assertEqual(get_control_family("AC-7"), "Access Control")
        self.assertEqual(get_control_family("AU-12"), "Audit and Accountability")
        self.assertEqual(get_control_family("SC-28(1)"), "System and Communications Protection")
        self.assertIn("Unknown", get_control_family("ZZ-99"))


class TestBaselines(unittest.TestCase):
    def test_baseline_values(self):
        valid = {"LOW", "MODERATE", "HIGH"}
        for ctrl, level in CONTROL_BASELINES.items():
            self.assertIn(level, valid, f"{ctrl} has invalid baseline {level}")

    def test_get_baseline(self):
        self.assertEqual(get_baseline("AC-7"), "LOW")
        self.assertEqual(get_baseline("SC-8"), "MODERATE")
        self.assertEqual(get_baseline("MA-4(6)"), "HIGH")
        self.assertEqual(get_baseline("NONEXISTENT-99"), "NONE")

    def test_key_controls_have_baselines(self):
        for ctrl in ("AC-3", "AC-7", "AU-12", "CM-6", "IA-2", "SC-13"):
            self.assertIn(ctrl, CONTROL_BASELINES, f"{ctrl} missing from baselines")


class TestSP800171(unittest.TestCase):
    def test_requirement_count(self):
        self.assertGreater(len(SP800_171_MAP), 70)

    def test_requirement_format(self):
        for req_id, (title, controls) in SP800_171_MAP.items():
            self.assertRegex(req_id, r"^3\.\d+\.\d+$", f"bad 171 req: {req_id}")
            self.assertIsInstance(title, str)
            self.assertTrue(len(title) > 0)
            self.assertIsInstance(controls, list)
            self.assertTrue(len(controls) > 0)

    def test_get_171_requirements(self):
        reqs = get_171_requirements(["AC-7", "AC-11"])
        self.assertTrue(any(r["requirement"] == "3.1.8" for r in reqs))
        self.assertTrue(any(r["requirement"] == "3.1.10" for r in reqs))

    def test_get_171_no_match(self):
        reqs = get_171_requirements(["NONEXISTENT-99"])
        self.assertEqual(reqs, [])

    def test_171_access_control_coverage(self):
        ac_reqs = [k for k in SP800_171_MAP if k.startswith("3.1.")]
        self.assertGreaterEqual(len(ac_reqs), 20)

    def test_171_audit_coverage(self):
        au_reqs = [k for k in SP800_171_MAP if k.startswith("3.3.")]
        self.assertGreaterEqual(len(au_reqs), 8)

    def test_171_scap_coverage(self):
        sc_reqs = [k for k in SP800_171_MAP if k.startswith("3.13.")]
        self.assertGreaterEqual(len(sc_reqs), 14)


class TestXrefs(unittest.TestCase):
    def test_xrefs_structure(self):
        for fam, refs in NIST_800_SERIES_XREFS.items():
            self.assertIn(fam, CONTROL_FAMILIES, f"xref family {fam} not in CONTROL_FAMILIES")
            for ref in refs:
                self.assertIn("pub", ref)
                self.assertIn("title", ref)
                self.assertIn("relevance", ref)

    def test_get_xrefs(self):
        au_refs = get_xrefs("AU")
        self.assertTrue(any("800-92" in r["pub"] for r in au_refs))

    def test_get_xrefs_missing(self):
        self.assertEqual(get_xrefs("ZZ"), [])

    def test_key_pubs_present(self):
        all_pubs = set()
        for refs in NIST_800_SERIES_XREFS.values():
            for r in refs:
                all_pubs.add(r["pub"])
        for pub in ("800-92", "800-123", "800-128", "800-137", "800-70",
                     "800-53A", "800-30", "800-37", "800-52", "800-63B"):
            self.assertIn(pub, all_pubs, f"SP {pub} missing from xrefs")


class TestNistSummary(unittest.TestCase):
    def _findings(self):
        return [
            {"cci_ids": ["CCI-000044"], "classification": "CONFIRMED_FAIL"},
            {"cci_ids": ["CCI-000169"], "classification": "VERIFIED_PASS"},
            {"cci_ids": ["CCI-002450"], "classification": "WAIVED"},
            {"cci_ids": [], "classification": "VERIFIED_PASS"},
        ]

    def test_summary_includes_baselines(self):
        result = nist_summary(self._findings())
        for fam_code, data in result.items():
            if fam_code != "UNMAPPED":
                self.assertIn("baselines", data)

    def test_summary_includes_171_reqs(self):
        result = nist_summary(self._findings())
        ac = result.get("AC")
        if ac:
            self.assertIn("sp800_171_reqs", ac)
            self.assertIsInstance(ac["sp800_171_reqs"], list)

    def test_summary_includes_xrefs(self):
        result = nist_summary(self._findings())
        au = result.get("AU")
        if au:
            self.assertIn("xrefs", au)
            self.assertIsInstance(au["xrefs"], list)

    def test_summary_pass_open_counts(self):
        result = nist_summary(self._findings())
        ac = result.get("AC")
        self.assertIsNotNone(ac)
        self.assertEqual(ac["open"], 1)
        au = result.get("AU")
        self.assertIsNotNone(au)
        self.assertEqual(au["pass"], 1)


if __name__ == "__main__":
    unittest.main()
