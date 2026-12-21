"""Tests for show/summary modules and CLI wiring."""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest

from rhel_stig_probe.show import (
    format_show,
    format_summary_json,
    format_summary_line,
    load_scan,
    _filter_findings,
    _make_table,
)


def _make_doc(**overrides):
    doc = {
        "tool": "rhel-stig-probe",
        "version": "1.0.0",
        "timestamp_utc": "2026-12-20T01:00:00+00:00",
        "host": {
            "hostname": "testhost",
            "pretty_name": "RHEL 9.3",
            "is_root": True,
        },
        "summary": {
            "total": 10,
            "compliance_pct": 80,
            "hardening_index": 72,
            "risk_score": 28,
            "by_cat": {
                "CAT I": {"total": 3, "pass": 2, "open": 1},
                "CAT II": {"total": 5, "pass": 4, "open": 1},
                "CAT III": {"total": 2, "pass": 2, "open": 0},
            },
            "by_status": {},
        },
        "findings": [
            {"stig_id": "RHEL-09-100", "title": "SSH root", "domain": "SSH", "cat": "CAT I", "status": "CONFIRMED_FAIL"},
            {"stig_id": "RHEL-09-200", "title": "Audit immutable", "domain": "AUDIT", "cat": "CAT II", "status": "VERIFIED_PASS"},
            {"stig_id": "RHEL-09-300", "title": "FIPS mode", "domain": "CRYPTO_FIPS", "cat": "CAT I", "status": "VERIFIED_PASS"},
            {"stig_id": "RHEL-09-400", "title": "Sysctl net", "domain": "KERNEL_SYSCTL", "cat": "CAT II", "status": "CONFIG_PASS_RUNTIME_FAIL"},
            {"stig_id": "RHEL-09-500", "title": "SELinux", "domain": "SELINUX_FW", "cat": "CAT II", "status": "WAIVED"},
            {"stig_id": "RHEL-09-600", "title": "Chrony NTP", "domain": "TIME_SYNC", "cat": "CAT III", "status": "NOT_APPLICABLE"},
        ],
    }
    doc.update(overrides)
    return doc


class TestFormatShow(unittest.TestCase):
    def test_basic_output(self):
        doc = _make_doc()
        out = format_show(doc, no_color=True)
        self.assertIn("testhost", out)
        self.assertIn("RHEL 9.3", out)
        self.assertIn("80%", out)
        self.assertIn("72/100", out)
        self.assertIn("RHEL-09-100", out)

    def test_no_color_no_escape_codes(self):
        doc = _make_doc()
        out = format_show(doc, no_color=True)
        self.assertNotIn("\033[", out)

    def test_cat_filter(self):
        doc = _make_doc()
        out = format_show(doc, cat_filter="I", no_color=True)
        self.assertIn("RHEL-09-100", out)
        self.assertNotIn("RHEL-09-400", out)

    def test_status_filter(self):
        doc = _make_doc()
        out = format_show(doc, status_filter="drift", no_color=True)
        self.assertIn("RHEL-09-400", out)

    def test_table_generation(self):
        by_cat = {
            "CAT I": {"total": 5, "pass": 3, "open": 2},
            "CAT II": {"total": 10, "pass": 8, "open": 2},
            "CAT III": {"total": 3, "pass": 3, "open": 0},
        }
        table = _make_table(by_cat)
        self.assertIn("CAT I", table)
        self.assertIn("CAT II", table)
        self.assertIn("CAT III", table)
        self.assertIn("┌", table)
        self.assertIn("┘", table)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        out = format_show(doc, no_color=True)
        self.assertIn("No open findings", out)


class TestFilterFindings(unittest.TestCase):
    def setUp(self):
        self.findings = _make_doc()["findings"]

    def test_no_filter(self):
        result = _filter_findings(self.findings, None, None)
        self.assertEqual(len(result), 6)

    def test_cat_I(self):
        result = _filter_findings(self.findings, "I", None)
        self.assertTrue(all(f["cat"] == "CAT I" for f in result))

    def test_cat_II_III(self):
        result = _filter_findings(self.findings, "II,III", None)
        self.assertTrue(all(f["cat"] in ("CAT II", "CAT III") for f in result))

    def test_status_open(self):
        result = _filter_findings(self.findings, None, "open")
        for f in result:
            self.assertIn(f["status"], {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW"})

    def test_status_pass(self):
        result = _filter_findings(self.findings, None, "pass")
        self.assertTrue(all(f["status"] == "VERIFIED_PASS" for f in result))

    def test_status_waived(self):
        result = _filter_findings(self.findings, None, "waived")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["stig_id"], "RHEL-09-500")


class TestSummaryLine(unittest.TestCase):
    def test_basic(self):
        doc = _make_doc()
        line = format_summary_line(doc)
        self.assertIn("testhost", line)
        self.assertIn("80% compliant", line)
        self.assertIn("72/100 hardening", line)
        self.assertIn("1 CAT-I open", line)

    def test_no_open(self):
        doc = _make_doc()
        doc["summary"]["by_cat"] = {
            "CAT I": {"total": 3, "pass": 3, "open": 0},
            "CAT II": {"total": 5, "pass": 5, "open": 0},
        }
        line = format_summary_line(doc)
        self.assertIn("0 open", line)


class TestSummaryJson(unittest.TestCase):
    def test_single(self):
        doc = _make_doc()
        result = json.loads(format_summary_json([doc]))
        self.assertEqual(result["hostname"], "testhost")
        self.assertEqual(result["compliance_pct"], 80)
        self.assertEqual(result["cat_i_open"], 1)

    def test_multiple(self):
        doc1 = _make_doc()
        doc2 = _make_doc()
        doc2["host"]["hostname"] = "host2"
        result = json.loads(format_summary_json([doc1, doc2]))
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 2)


class TestLoadScan(unittest.TestCase):
    def test_valid_file(self):
        doc = _make_doc()
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(doc, f)
            f.flush()
            path = f.name
        try:
            loaded = load_scan(path)
            self.assertEqual(loaded["host"]["hostname"], "testhost")
        finally:
            os.unlink(path)

    def test_invalid_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write('{"not_a_scan": true}')
            f.flush()
            path = f.name
        try:
            with self.assertRaises(ValueError):
                load_scan(path)
        finally:
            os.unlink(path)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            load_scan("/nonexistent/scan.json")


if __name__ == "__main__":
    unittest.main()
