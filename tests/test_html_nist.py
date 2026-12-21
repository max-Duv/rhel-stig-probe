"""Tests for NIST 800-53 tab in HTML report."""
from __future__ import annotations

import os
import tempfile
import unittest

from rhel_stig_probe.reporters.html_report import write_html_report


def _make_doc(**overrides):
    doc = {
        "tool": "rhel-stig-probe",
        "version": "1.1.0",
        "timestamp_utc": "2026-12-21T01:00:00+00:00",
        "allow_intrusive": False,
        "boot_id": "test-boot",
        "host": {
            "hostname": "testhost",
            "pretty_name": "RHEL 9.3",
            "is_root": True,
            "major_version": 9,
        },
        "summary": {
            "total": 4,
            "scored": 4,
            "compliance_pct": 75,
            "hardening_index": 70,
            "risk_score": 30,
            "by_cat": {
                "CAT I": {"total": 2, "pass": 1, "open": 1, "drift": 0},
                "CAT II": {"total": 2, "pass": 2, "open": 0, "drift": 0},
            },
            "by_status": {"VERIFIED_PASS": 3, "CONFIRMED_FAIL": 1},
            "by_domain": {
                "SSH": {"total": 2, "pass": 1, "open": 1, "drift": 0, "waived": 0},
                "CRYPTO_FIPS": {"total": 2, "pass": 2, "open": 0, "drift": 0, "waived": 0},
            },
        },
        "findings": [
            {
                "id": "PRB-SSH-001", "stig_id": "RHEL-09-255040",
                "vuln_id": "V-258088", "title": "SSH PermitRootLogin",
                "domain": "SSH", "cat": "CAT I",
                "status": "CONFIRMED_FAIL",
                "config_state": "FAIL", "runtime_state": "FAIL",
                "evidence": "PermitRootLogin yes",
                "remediation": "Set PermitRootLogin no",
                "cci_ids": ["CCI-000770"],
            },
            {
                "id": "PRB-SSH-002", "stig_id": "RHEL-09-255050",
                "vuln_id": "V-258089", "title": "SSH Protocol Ciphers",
                "domain": "SSH", "cat": "CAT II",
                "status": "VERIFIED_PASS",
                "config_state": "PASS", "runtime_state": "PASS",
                "evidence": "aes256-ctr,aes128-ctr",
                "cci_ids": ["CCI-002421"],
            },
            {
                "id": "PRB-CRP-001", "stig_id": "RHEL-09-672035",
                "vuln_id": "V-258236", "title": "FIPS Mode",
                "domain": "CRYPTO_FIPS", "cat": "CAT I",
                "status": "VERIFIED_PASS",
                "config_state": "PASS", "runtime_state": "PASS",
                "evidence": "fips_enabled=1",
                "cci_ids": ["CCI-002450"],
            },
            {
                "id": "PRB-CRP-002", "stig_id": "RHEL-09-672040",
                "vuln_id": "V-258237", "title": "Crypto Policy",
                "domain": "CRYPTO_FIPS", "cat": "CAT II",
                "status": "VERIFIED_PASS",
                "config_state": "PASS", "runtime_state": "PASS",
                "evidence": "FIPS",
                "cci_ids": [],
            },
        ],
    }
    doc.update(overrides)
    return doc


class TestHtmlNistTab(unittest.TestCase):
    def _gen(self, doc=None):
        doc = doc or _make_doc()
        fd, path = tempfile.mkstemp(suffix=".html")
        os.close(fd)
        try:
            write_html_report(doc, path)
            with open(path, encoding="utf-8") as f:
                return f.read()
        finally:
            os.unlink(path)

    def test_nist_tab_present(self):
        html = self._gen()
        self.assertIn('data-v="nist"', html)
        self.assertIn('id="v-nist"', html)
        self.assertIn("NIST 800", html)

    def test_nist_data_embedded(self):
        html = self._gen()
        self.assertIn("cci_map", html)
        self.assertIn("CCI-000770", html)
        self.assertIn("families", html)
        self.assertIn("baselines", html)
        self.assertIn("sp800_171", html)
        self.assertIn("xrefs", html)

    def test_nist_tab_shows_family_names(self):
        html = self._gen()
        self.assertIn("Identification and Authentication", html)
        self.assertIn("System and Communications Protection", html)

    def test_nist_tab_with_empty_findings(self):
        doc = _make_doc(findings=[])
        html = self._gen(doc)
        self.assertIn('id="v-nist"', html)

    def test_nist_tab_with_no_cci_ids(self):
        doc = _make_doc(findings=[{
            "id": "PRB-X-001", "stig_id": "RHEL-09-999",
            "vuln_id": "V-999", "title": "No CCI",
            "domain": "TEST", "cat": "CAT III",
            "status": "VERIFIED_PASS",
            "config_state": "PASS", "runtime_state": "PASS",
            "evidence": "ok", "cci_ids": [],
        }])
        html = self._gen(doc)
        self.assertIn('id="v-nist"', html)

    def test_domain_bar_chart_present(self):
        html = self._gen()
        self.assertIn("Domain Coverage Bars", html)

    def test_keyboard_shortcut_6(self):
        html = self._gen()
        self.assertIn('"6":"nist"', html)

    def test_heatmap_grid(self):
        html = self._gen()
        self.assertIn("Compliance Heatmap", html)
        self.assertIn("hm-cell", html)

    def test_800_171_section(self):
        html = self._gen()
        self.assertIn("800-171", html)
        self.assertIn("CUI Protection", html)

    def test_800_series_xref_section(self):
        html = self._gen()
        self.assertIn("Cross-Reference", html)

    def test_baselines_section(self):
        html = self._gen()
        self.assertIn("Baseline", html)

    def test_overview_kpis(self):
        html = self._gen()
        self.assertIn("800-53 Rev 5 Controls", html)
        self.assertIn("800-171 Rev 2 Requirements", html)


class TestHtmlReportStillWorks(unittest.TestCase):
    def test_all_tabs_present(self):
        doc = _make_doc()
        fd, path = tempfile.mkstemp(suffix=".html")
        os.close(fd)
        try:
            write_html_report(doc, path)
            with open(path, encoding="utf-8") as f:
                html = f.read()
        finally:
            os.unlink(path)
        for tab in ("sponsor", "issm", "isso", "architect", "sysadmin", "nist"):
            self.assertIn(f'data-v="{tab}"', html)
            self.assertIn(f'id="v-{tab}"', html)


if __name__ == "__main__":
    unittest.main()
