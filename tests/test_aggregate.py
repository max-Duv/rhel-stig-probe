"""Tests for fleet aggregation."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from rhel_stig_probe.aggregate import aggregate_scans, write_fleet_csv, write_fleet_json


def _make_scan(hostname, findings, compliance_pct=80.0, hardening_index=75.0):
    return {
        "host": {"hostname": hostname},
        "summary": {
            "total": len(findings),
            "compliance_pct": compliance_pct,
            "hardening_index": hardening_index,
        },
        "findings": findings,
    }


def _finding(stig_id, status, severity="medium", cat="CAT II", title=""):
    return {
        "id": stig_id,
        "stig_id": stig_id,
        "vuln_id": f"V-{stig_id[-5:]}",
        "title": title or f"Check {stig_id}",
        "severity": severity,
        "cat": cat,
        "status": status,
    }


class TestAggregateScans(unittest.TestCase):

    def _write_scans(self, tmpdir, *scans):
        paths = []
        for i, doc in enumerate(scans):
            p = os.path.join(tmpdir, f"scan_{i}.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(doc, f)
            paths.append(p)
        return paths

    def test_empty_input(self):
        result = aggregate_scans([])
        self.assertEqual(result["total_hosts"], 0)
        self.assertEqual(result["fleet_compliance_pct"], 0.0)
        self.assertEqual(result["systemic"], [])
        self.assertEqual(result["outliers"], [])

    def test_single_host(self):
        with tempfile.TemporaryDirectory() as td:
            scan = _make_scan("host-a", [
                _finding("RHEL-09-100001", "VERIFIED_PASS"),
                _finding("RHEL-09-100002", "CONFIRMED_FAIL"),
            ], compliance_pct=50.0, hardening_index=50.0)
            paths = self._write_scans(td, scan)
            result = aggregate_scans(paths)
            self.assertEqual(result["total_hosts"], 1)
            self.assertEqual(result["fleet_compliance_pct"], 50.0)
            bd = result["stig_breakdown"]
            self.assertIn("RHEL-09-100001", bd)
            self.assertEqual(bd["RHEL-09-100001"]["pass_hosts"], ["host-a"])
            self.assertEqual(bd["RHEL-09-100002"]["fail_hosts"], ["host-a"])

    def test_two_hosts_overlapping_findings(self):
        with tempfile.TemporaryDirectory() as td:
            scan_a = _make_scan("host-a", [
                _finding("RHEL-09-100001", "VERIFIED_PASS"),
                _finding("RHEL-09-100002", "CONFIRMED_FAIL"),
                _finding("RHEL-09-100003", "CONFIRMED_FAIL"),
            ], compliance_pct=33.3, hardening_index=40.0)
            scan_b = _make_scan("host-b", [
                _finding("RHEL-09-100001", "VERIFIED_PASS"),
                _finding("RHEL-09-100002", "CONFIRMED_FAIL"),
                _finding("RHEL-09-100004", "VERIFIED_PASS"),
            ], compliance_pct=66.7, hardening_index=70.0)
            paths = self._write_scans(td, scan_a, scan_b)
            result = aggregate_scans(paths)

            self.assertEqual(result["total_hosts"], 2)
            self.assertAlmostEqual(result["fleet_compliance_pct"], 50.0, places=1)
            self.assertAlmostEqual(result["fleet_hardening_index"], 55.0, places=1)

            bd = result["stig_breakdown"]
            self.assertEqual(len(bd["RHEL-09-100001"]["pass_hosts"]), 2)
            self.assertEqual(len(bd["RHEL-09-100002"]["fail_hosts"]), 2)
            self.assertEqual(len(bd["RHEL-09-100003"]["fail_hosts"]), 1)

    def test_systemic_classification(self):
        with tempfile.TemporaryDirectory() as td:
            # 3 hosts; RHEL-09-100002 fails on all 3 -> systemic (>1.5)
            scans = []
            for h in ("host-a", "host-b", "host-c"):
                scans.append(_make_scan(h, [
                    _finding("RHEL-09-100001", "VERIFIED_PASS"),
                    _finding("RHEL-09-100002", "CONFIRMED_FAIL"),
                ]))
            paths = self._write_scans(td, *scans)
            result = aggregate_scans(paths)
            self.assertIn("RHEL-09-100002", result["systemic"])
            self.assertNotIn("RHEL-09-100001", result["systemic"])

    def test_outlier_classification(self):
        with tempfile.TemporaryDirectory() as td:
            scan_a = _make_scan("host-a", [
                _finding("RHEL-09-100001", "VERIFIED_PASS"),
                _finding("RHEL-09-100099", "CONFIRMED_FAIL"),
            ])
            scan_b = _make_scan("host-b", [
                _finding("RHEL-09-100001", "VERIFIED_PASS"),
            ])
            scan_c = _make_scan("host-c", [
                _finding("RHEL-09-100001", "VERIFIED_PASS"),
            ])
            paths = self._write_scans(td, scan_a, scan_b, scan_c)
            result = aggregate_scans(paths)
            self.assertIn("RHEL-09-100099", result["outliers"])

    def test_not_applicable_tracked(self):
        with tempfile.TemporaryDirectory() as td:
            scan = _make_scan("host-a", [
                _finding("RHEL-09-100001", "NOT_APPLICABLE"),
            ])
            paths = self._write_scans(td, scan)
            result = aggregate_scans(paths)
            bd = result["stig_breakdown"]["RHEL-09-100001"]
            self.assertEqual(bd["na_hosts"], ["host-a"])
            self.assertEqual(bd["pass_hosts"], [])
            self.assertEqual(bd["fail_hosts"], [])

    def test_invalid_json_raises(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad.json")
            with open(p, "w") as f:
                f.write('{"not_findings": true}')
            with self.assertRaises(ValueError):
                aggregate_scans([p])


class TestFleetOutputs(unittest.TestCase):

    def test_write_json_roundtrip(self):
        result = {
            "total_hosts": 1,
            "fleet_compliance_pct": 90.0,
            "fleet_hardening_index": 85.0,
            "hosts": [{"hostname": "h1"}],
            "stig_breakdown": {
                "RHEL-09-100001": {
                    "title": "Test", "severity": "medium", "cat": "CAT II",
                    "pass_hosts": ["h1"], "fail_hosts": [], "na_hosts": [],
                },
            },
            "systemic": [],
            "outliers": [],
        }
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "fleet.json")
            write_fleet_json(result, p)
            with open(p, encoding="utf-8") as fh:
                loaded = json.loads(fh.read())
            self.assertEqual(loaded["total_hosts"], 1)
            self.assertIn("RHEL-09-100001", loaded["stig_breakdown"])

    def test_write_csv_structure(self):
        result = {
            "total_hosts": 2,
            "stig_breakdown": {
                "RHEL-09-100001": {
                    "title": "SSH check", "severity": "high", "cat": "CAT I",
                    "pass_hosts": ["h1", "h2"], "fail_hosts": [], "na_hosts": [],
                },
                "RHEL-09-100002": {
                    "title": "Audit check", "severity": "medium", "cat": "CAT II",
                    "pass_hosts": ["h1"], "fail_hosts": ["h2"], "na_hosts": [],
                },
            },
        }
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "fleet.csv")
            write_fleet_csv(result, p)
            with open(p, encoding="utf-8") as fh:
                lines = [l for l in fh.read().strip().splitlines() if l.strip()]
            self.assertEqual(len(lines), 3)  # header + 2 data rows
            self.assertIn("stig_id", lines[0])
            self.assertIn("RHEL-09-100001", lines[1])


if __name__ == "__main__":
    unittest.main()
