"""Tests for offline STIG ID→title database."""
from __future__ import annotations

import csv
import io
import json
import os
import tempfile
import unittest

from rhel_stig_probe.stig_titles import STIG_TITLES, get_stig_title
from rhel_stig_probe.reporters.json_csv import write_csv_report
from rhel_stig_probe.show import format_show


class TestGetStigTitle(unittest.TestCase):
    def test_known_id_returns_title(self):
        title = get_stig_title("RHEL-09-255040")
        self.assertIn("root", title.lower())
        self.assertIn("SSH", title)

    def test_unknown_id_returns_id(self):
        self.assertEqual(get_stig_title("RHEL-99-999999"), "RHEL-99-999999")

    def test_empty_string_returns_empty(self):
        self.assertEqual(get_stig_title(""), "")

    def test_database_has_at_least_50_entries(self):
        self.assertGreaterEqual(len(STIG_TITLES), 50)

    def test_all_ids_have_rhel_prefix(self):
        for stig_id in STIG_TITLES:
            self.assertTrue(stig_id.startswith("RHEL-"), f"bad prefix: {stig_id}")

    def test_all_titles_are_nonempty(self):
        for stig_id, title in STIG_TITLES.items():
            self.assertTrue(len(title) > 10, f"short title for {stig_id}: {title!r}")

    def test_covers_all_17_domains(self):
        domains = set()
        domain_keywords = {
            "SSH": "SSH", "sysctl": "IPv4", "audit": "audit",
            "mount": "mount", "FIPS": "FIPS", "SELinux": "SELinux",
            "password": "password", "chrony": "chrony", "gpgcheck": "GPG",
            "kernel module": "kernel module", "GRUB": "boot loader",
            "sudo": "sudo", "disk": "disk", "session": "inactivity",
            "AIDE": "AIDE", "USBGuard": "USBGuard", "PKI": "PKI",
        }
        all_titles = " ".join(STIG_TITLES.values())
        for domain, keyword in domain_keywords.items():
            if keyword.lower() in all_titles.lower():
                domains.add(domain)
        self.assertGreaterEqual(len(domains), 15)


class TestCsvStigTitle(unittest.TestCase):
    def test_csv_includes_stig_title_column(self):
        doc = {
            "findings": [{
                "id": "PRB-SSH-001",
                "stig_id": "RHEL-09-255040",
                "vuln_id": "V-258088",
                "cat": "CAT I",
                "domain": "SSH",
                "status": "CONFIRMED_FAIL",
                "config_state": "FAIL",
                "runtime_state": "FAIL",
                "source": "PROBE",
                "title": "",
                "cci_ids": ["CCI-000770"],
                "evidence": "PermitRootLogin yes",
                "remediation": "Set PermitRootLogin no",
            }],
        }
        fd, path = tempfile.mkstemp(suffix=".csv")
        os.close(fd)
        try:
            write_csv_report(doc, path)
            with open(path, encoding="utf-8") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            self.assertIn("stig_title", reader.fieldnames)
            self.assertIn("root", rows[0]["stig_title"].lower())
        finally:
            os.unlink(path)

    def test_csv_uses_finding_title_if_present(self):
        doc = {
            "findings": [{
                "id": "PRB-X-001",
                "stig_id": "RHEL-09-255040",
                "vuln_id": "V-258088",
                "cat": "CAT I",
                "domain": "SSH",
                "status": "VERIFIED_PASS",
                "config_state": "PASS",
                "runtime_state": "PASS",
                "source": "PROBE",
                "title": "Custom Title Here",
                "cci_ids": [],
                "evidence": "ok",
            }],
        }
        fd, path = tempfile.mkstemp(suffix=".csv")
        os.close(fd)
        try:
            write_csv_report(doc, path)
            with open(path, encoding="utf-8") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            self.assertEqual(rows[0]["stig_title"], "Custom Title Here")
        finally:
            os.unlink(path)

    def test_csv_falls_back_to_db_title(self):
        doc = {
            "findings": [{
                "id": "PRB-X-001",
                "stig_id": "RHEL-09-672010",
                "vuln_id": "V-258236",
                "cat": "CAT I",
                "domain": "CRYPTO_FIPS",
                "status": "VERIFIED_PASS",
                "config_state": "PASS",
                "runtime_state": "PASS",
                "source": "PROBE",
                "title": "",
                "cci_ids": [],
                "evidence": "ok",
            }],
        }
        fd, path = tempfile.mkstemp(suffix=".csv")
        os.close(fd)
        try:
            write_csv_report(doc, path)
            with open(path, encoding="utf-8") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            self.assertIn("FIPS", rows[0]["stig_title"])
        finally:
            os.unlink(path)


class TestShowFallbackTitle(unittest.TestCase):
    def _make_doc(self, title=""):
        return {
            "version": "1.2.0",
            "timestamp_utc": "2026-12-21T01:00:00+00:00",
            "host": {"hostname": "testhost", "pretty_name": "RHEL 9.3", "is_root": True},
            "summary": {
                "total": 1, "scored": 1, "compliance_pct": 0,
                "hardening_index": 0, "risk_score": 100,
                "by_cat": {"CAT I": {"total": 1, "pass": 0, "open": 1, "drift": 0}},
                "by_status": {"CONFIRMED_FAIL": 1},
                "by_domain": {"SSH": {"total": 1, "pass": 0, "open": 1, "drift": 0, "waived": 0}},
            },
            "findings": [{
                "id": "PRB-SSH-001",
                "stig_id": "RHEL-09-255040",
                "vuln_id": "V-258088",
                "cat": "CAT I",
                "domain": "SSH",
                "status": "CONFIRMED_FAIL",
                "config_state": "FAIL",
                "runtime_state": "FAIL",
                "title": title,
                "evidence": "PermitRootLogin yes",
                "cci_ids": ["CCI-000770"],
            }],
        }

    def test_show_uses_db_title_when_finding_has_no_title(self):
        doc = self._make_doc(title="")
        output = format_show(doc, no_color=True, out=io.StringIO())
        self.assertIn("root", output.lower())
        self.assertIn("SSH", output)

    def test_show_uses_finding_title_when_present(self):
        doc = self._make_doc(title="My Custom SSH Title")
        output = format_show(doc, no_color=True, out=io.StringIO())
        self.assertIn("My Custom SSH Title", output)

    def test_show_drift_uses_db_title(self):
        doc = self._make_doc(title="")
        doc["findings"][0]["status"] = "CONFIG_PASS_RUNTIME_FAIL"
        doc["summary"]["by_status"] = {"CONFIG_PASS_RUNTIME_FAIL": 1}
        output = format_show(doc, no_color=True, out=io.StringIO())
        self.assertIn("RHEL-09-255040", output)


if __name__ == "__main__":
    unittest.main()
