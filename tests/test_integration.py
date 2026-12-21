"""End-to-end integration tests for the rhel-stig-probe scan pipeline.

These tests exercise the full flow: XCCDF parse → classify → write all outputs,
using mock XCCDF XML and mock scan JSONs. They run on any platform (including
Windows) since they use --xccdf-results and --skip-probes to bypass host probing.
"""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from rhel_stig_probe.cli import build_parser, cmd_scan, cmd_compare, cmd_aggregate, cmd_show, cmd_summary

# ---------------------------------------------------------------------------
# XCCDF mock: minimal valid XCCDF 1.2 Results XML with 3 rule-results
# ---------------------------------------------------------------------------
MOCK_XCCDF_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"
           id="xccdf_stig_benchmark_RHEL_9"
           xml:lang="en">
  <title>Mock RHEL 9 STIG Benchmark</title>

  <Rule id="xccdf_mil.disa.stig_rule_SV-258088_rule" severity="high">
    <title>RHEL 9 must not permit direct logons to the root account using remote access via SSH</title>
    <ident system="http://iase.disa.mil/cci">CCI-000770</ident>
    <ident system="http://iase.disa.mil/stigs">RHEL-09-255040</ident>
    <ident system="http://iase.disa.mil/stigs">V-258088</ident>
    <fixtext>Set PermitRootLogin to no in /etc/ssh/sshd_config</fixtext>
  </Rule>

  <Rule id="xccdf_mil.disa.stig_rule_SV-258089_rule" severity="medium">
    <title>RHEL 9 SSH daemon must be configured to use only ciphers employing FIPS 140-3 validated cryptographic algorithms</title>
    <ident system="http://iase.disa.mil/cci">CCI-002421</ident>
    <ident system="http://iase.disa.mil/stigs">RHEL-09-255050</ident>
    <ident system="http://iase.disa.mil/stigs">V-258089</ident>
  </Rule>

  <Rule id="xccdf_mil.disa.stig_rule_SV-258236_rule" severity="high">
    <title>RHEL 9 must implement NIST FIPS-validated cryptography</title>
    <ident system="http://iase.disa.mil/cci">CCI-002450</ident>
    <ident system="http://iase.disa.mil/stigs">RHEL-09-672035</ident>
    <ident system="http://iase.disa.mil/stigs">V-258236</ident>
  </Rule>

  <TestResult id="test-result-1" start-time="2026-12-21T00:00:00" end-time="2026-12-21T00:01:00">
    <rule-result idref="xccdf_mil.disa.stig_rule_SV-258088_rule">
      <result>fail</result>
      <ident system="http://iase.disa.mil/stigs">RHEL-09-255040</ident>
      <ident system="http://iase.disa.mil/stigs">V-258088</ident>
    </rule-result>
    <rule-result idref="xccdf_mil.disa.stig_rule_SV-258089_rule">
      <result>pass</result>
      <ident system="http://iase.disa.mil/stigs">RHEL-09-255050</ident>
      <ident system="http://iase.disa.mil/stigs">V-258089</ident>
    </rule-result>
    <rule-result idref="xccdf_mil.disa.stig_rule_SV-258236_rule">
      <result>pass</result>
      <ident system="http://iase.disa.mil/stigs">RHEL-09-672035</ident>
      <ident system="http://iase.disa.mil/stigs">V-258236</ident>
    </rule-result>
  </TestResult>
</Benchmark>
"""


def _make_mock_scan_json(hostname="testhost", findings=None):
    """Build a minimal scan JSON doc that the tool's subcommands accept."""
    if findings is None:
        findings = [
            {
                "id": "SCAP-RHEL-09-255040",
                "stig_id": "RHEL-09-255040",
                "vuln_id": "V-258088",
                "domain": "SSH",
                "title": "SSH PermitRootLogin",
                "severity": "high",
                "cat": "CAT I",
                "status": "CONFIRMED_FAIL",
                "config_state": "FAIL",
                "runtime_state": "NOT_CHECKED",
                "source": "SCAP",
                "evidence": "PermitRootLogin yes",
                "remediation": "Set PermitRootLogin no",
                "cci_ids": ["CCI-000770"],
                "waiver": None,
                "intrusive_probe": False,
            },
            {
                "id": "SCAP-RHEL-09-255050",
                "stig_id": "RHEL-09-255050",
                "vuln_id": "V-258089",
                "domain": "SSH",
                "title": "SSH Ciphers",
                "severity": "medium",
                "cat": "CAT II",
                "status": "VERIFIED_PASS",
                "config_state": "PASS",
                "runtime_state": "NOT_CHECKED",
                "source": "SCAP",
                "evidence": "compliant ciphers",
                "remediation": "",
                "cci_ids": ["CCI-002421"],
                "waiver": None,
                "intrusive_probe": False,
            },
            {
                "id": "SCAP-RHEL-09-672035",
                "stig_id": "RHEL-09-672035",
                "vuln_id": "V-258236",
                "domain": "CRYPTO_FIPS",
                "title": "FIPS Mode",
                "severity": "high",
                "cat": "CAT I",
                "status": "VERIFIED_PASS",
                "config_state": "PASS",
                "runtime_state": "NOT_CHECKED",
                "source": "SCAP",
                "evidence": "fips_enabled=1",
                "remediation": "",
                "cci_ids": ["CCI-002450"],
                "waiver": None,
                "intrusive_probe": False,
            },
        ]
    return {
        "tool": "rhel-stig-probe",
        "version": "1.2.0",
        "timestamp_utc": "2026-12-21T01:00:00+00:00",
        "allow_intrusive": False,
        "boot_id": "test-boot",
        "host": {
            "hostname": hostname,
            "os_id": "rhel",
            "os_version": "9.3",
            "major_version": 9,
            "pretty_name": "Red Hat Enterprise Linux 9.3",
            "is_root": True,
            "platform": "linux",
        },
        "summary": {
            "total": len(findings),
            "scored": len(findings),
            "compliance_pct": 67,
            "hardening_index": 60,
            "risk_score": 40,
            "by_cat": {
                "CAT I": {"total": 2, "pass": 1, "open": 1, "drift": 0},
                "CAT II": {"total": 1, "pass": 1, "open": 0, "drift": 0},
            },
            "by_status": {"VERIFIED_PASS": 2, "CONFIRMED_FAIL": 1},
            "by_domain": {
                "SSH": {"total": 2, "pass": 1, "open": 1, "drift": 0, "waived": 0},
                "CRYPTO_FIPS": {"total": 1, "pass": 1, "open": 0, "drift": 0, "waived": 0},
            },
        },
        "findings": findings,
    }


class _TempDir:
    """Context manager for a temporary directory that cleans up on exit."""
    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix="stig_integ_")
        return self.path

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)


class TestFullScanPipeline(unittest.TestCase):
    """Test the full scan pipeline with a mock XCCDF XML file."""

    def _write_mock_xccdf(self, tmpdir):
        xccdf_path = os.path.join(tmpdir, "mock_xccdf.xml")
        with open(xccdf_path, "w", encoding="utf-8") as f:
            f.write(MOCK_XCCDF_XML)
        return xccdf_path

    def _run_scan(self, tmpdir, xccdf_path, extra_args=None):
        out_dir = os.path.join(tmpdir, "output")
        argv = [
            "scan",
            "--xccdf-results", xccdf_path,
            "--skip-probes",
            "--out-dir", out_dir,
            "--stem", "test_report",
        ]
        if extra_args:
            argv.extend(extra_args)
        parser = build_parser()
        args = parser.parse_args(argv)
        old_stdout, old_stderr = sys.stdout, sys.stderr
        sys.stdout = io.StringIO()
        sys.stderr = io.StringIO()
        try:
            rc = cmd_scan(args)
        finally:
            sys.stdout, sys.stderr = old_stdout, old_stderr
        return rc, out_dir

    def test_all_15_outputs_created(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            expected_files = {
                "test_report.json",
                "test_report.csv",
                "test_report.ckl",
                "test_report.cklb",
                "test_report.ohdf.json",
                "test_report.oscal.json",
                "test_report_poam.oscal.json",
                "test_report.sarif.json",
                "test_report_xccdf_results.xml",
                "remediate_test_report.sh",
                "remediate_test_report.yml",
                "test_report.html",
                "test_report.jsonl",
                "test_report.cef",
                "test_report.syslog",
            }
            created = set(os.listdir(out_dir))
            for expected in expected_files:
                self.assertIn(expected, created, f"Missing output: {expected}")

    def test_json_output_structure(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            json_path = os.path.join(out_dir, "test_report.json")
            with open(json_path, encoding="utf-8") as f:
                doc = json.load(f)
            self.assertEqual(doc["tool"], "rhel-stig-probe")
            self.assertIn("host", doc)
            self.assertIn("summary", doc)
            self.assertIn("findings", doc)
            self.assertIsInstance(doc["findings"], list)
            self.assertGreater(len(doc["findings"]), 0)
            f0 = doc["findings"][0]
            for key in ("id", "stig_id", "vuln_id", "cat", "domain", "status",
                        "config_state", "runtime_state", "source", "evidence"):
                self.assertIn(key, f0, f"Finding missing key: {key}")

    def test_csv_has_nist_columns(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            csv_path = os.path.join(out_dir, "test_report.csv")
            with open(csv_path, encoding="utf-8") as f:
                reader = csv.DictReader(f)
                headers = reader.fieldnames or []
                rows = list(reader)
            self.assertIn("nist_controls", headers)
            self.assertIn("nist_baselines", headers)
            self.assertIn("cci_ids", headers)
            self.assertGreater(len(rows), 0)

    def test_html_has_all_6_tabs(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            html_path = os.path.join(out_dir, "test_report.html")
            with open(html_path, encoding="utf-8") as f:
                html = f.read()
            for tab_id in ("sponsor", "issm", "isso", "architect", "sysadmin", "nist"):
                self.assertIn(f'data-v="{tab_id}"', html, f"Tab missing: {tab_id}")
                self.assertIn(f'id="v-{tab_id}"', html, f"Section missing: v-{tab_id}")

    def test_oscal_poam_valid_json(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            poam_path = os.path.join(out_dir, "test_report_poam.oscal.json")
            with open(poam_path, encoding="utf-8") as f:
                poam = json.load(f)
            self.assertIn("plan-of-action-and-milestones", poam)
            p = poam["plan-of-action-and-milestones"]
            self.assertIn("metadata", p)
            self.assertIn("poam-items", p)

    def test_sarif_valid_json(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            sarif_path = os.path.join(out_dir, "test_report.sarif.json")
            with open(sarif_path, encoding="utf-8") as f:
                sarif = json.load(f)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("runs", sarif)
            self.assertGreater(len(sarif["runs"]), 0)
            run = sarif["runs"][0]
            self.assertIn("tool", run)
            self.assertIn("results", run)

    def test_exit_code_cat1_open(self):
        """With a CAT I fail finding, exit code should be 1."""
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            self.assertEqual(rc, 1)

    def test_xccdf_results_roundtrip(self):
        with _TempDir() as tmpdir:
            xccdf = self._write_mock_xccdf(tmpdir)
            rc, out_dir = self._run_scan(tmpdir, xccdf)
            xccdf_out = os.path.join(out_dir, "test_report_xccdf_results.xml")
            self.assertTrue(os.path.isfile(xccdf_out))
            with open(xccdf_out, encoding="utf-8") as f:
                content = f.read()
            self.assertIn("TestResult", content)
            self.assertIn("rule-result", content)


class TestFormatsFlag(unittest.TestCase):
    """Test that --formats limits which outputs are created."""

    def test_formats_json_only(self):
        with _TempDir() as tmpdir:
            xccdf_path = os.path.join(tmpdir, "mock.xml")
            with open(xccdf_path, "w", encoding="utf-8") as f:
                f.write(MOCK_XCCDF_XML)
            out_dir = os.path.join(tmpdir, "output")
            parser = build_parser()
            args = parser.parse_args([
                "scan", "--xccdf-results", xccdf_path, "--skip-probes",
                "--out-dir", out_dir, "--stem", "test", "--formats", "json",
            ])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                cmd_scan(args)
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
            created = set(os.listdir(out_dir))
            self.assertIn("test.json", created)
            self.assertNotIn("test.csv", created)
            self.assertNotIn("test.html", created)
            self.assertNotIn("test.ckl", created)

    def test_formats_json_sarif(self):
        with _TempDir() as tmpdir:
            xccdf_path = os.path.join(tmpdir, "mock.xml")
            with open(xccdf_path, "w", encoding="utf-8") as f:
                f.write(MOCK_XCCDF_XML)
            out_dir = os.path.join(tmpdir, "output")
            parser = build_parser()
            args = parser.parse_args([
                "scan", "--xccdf-results", xccdf_path, "--skip-probes",
                "--out-dir", out_dir, "--stem", "test", "--formats", "json,sarif",
            ])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                cmd_scan(args)
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
            created = set(os.listdir(out_dir))
            self.assertIn("test.json", created)
            self.assertIn("test.sarif.json", created)
            self.assertNotIn("test.csv", created)
            self.assertNotIn("test.html", created)


class TestCompareSubcommand(unittest.TestCase):
    """Test the compare subcommand with two mock scan JSONs."""

    def test_compare_detects_regression(self):
        with _TempDir() as tmpdir:
            prior_findings = [
                {
                    "id": "SCAP-RHEL-09-255040", "stig_id": "RHEL-09-255040",
                    "vuln_id": "V-258088", "domain": "SSH", "title": "SSH PermitRootLogin",
                    "severity": "high", "cat": "CAT I", "status": "VERIFIED_PASS",
                    "config_state": "PASS", "runtime_state": "NOT_CHECKED",
                    "source": "SCAP", "evidence": "ok", "remediation": "",
                    "cci_ids": ["CCI-000770"], "waiver": None, "intrusive_probe": False,
                },
            ]
            current_findings = [
                {
                    "id": "SCAP-RHEL-09-255040", "stig_id": "RHEL-09-255040",
                    "vuln_id": "V-258088", "domain": "SSH", "title": "SSH PermitRootLogin",
                    "severity": "high", "cat": "CAT I", "status": "CONFIRMED_FAIL",
                    "config_state": "FAIL", "runtime_state": "NOT_CHECKED",
                    "source": "SCAP", "evidence": "PermitRootLogin yes", "remediation": "fix it",
                    "cci_ids": ["CCI-000770"], "waiver": None, "intrusive_probe": False,
                },
            ]
            prior_doc = _make_mock_scan_json("host1", prior_findings)
            current_doc = _make_mock_scan_json("host1", current_findings)
            prior_path = os.path.join(tmpdir, "prior.json")
            current_path = os.path.join(tmpdir, "current.json")
            Path(prior_path).write_text(json.dumps(prior_doc), encoding="utf-8")
            Path(current_path).write_text(json.dumps(current_doc), encoding="utf-8")

            parser = build_parser()
            args = parser.parse_args(["compare", prior_path, current_path])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_compare(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            diff = json.loads(output)
            self.assertIn("regressions", diff)
            self.assertGreater(len(diff["regressions"]), 0)

    def test_compare_no_changes(self):
        with _TempDir() as tmpdir:
            doc = _make_mock_scan_json("host1")
            p1 = os.path.join(tmpdir, "scan1.json")
            p2 = os.path.join(tmpdir, "scan2.json")
            Path(p1).write_text(json.dumps(doc), encoding="utf-8")
            Path(p2).write_text(json.dumps(doc), encoding="utf-8")
            parser = build_parser()
            args = parser.parse_args(["compare", p1, p2])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_compare(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            diff = json.loads(output)
            self.assertEqual(len(diff.get("regressions", [])), 0)
            self.assertEqual(len(diff.get("remediated", [])), 0)


class TestAggregateSubcommand(unittest.TestCase):
    """Test fleet aggregation with multiple mock scan JSONs."""

    def test_aggregate_two_hosts(self):
        with _TempDir() as tmpdir:
            doc1 = _make_mock_scan_json("host1")
            doc2 = _make_mock_scan_json("host2")
            p1 = os.path.join(tmpdir, "host1.json")
            p2 = os.path.join(tmpdir, "host2.json")
            Path(p1).write_text(json.dumps(doc1), encoding="utf-8")
            Path(p2).write_text(json.dumps(doc2), encoding="utf-8")

            out_dir = os.path.join(tmpdir, "fleet")
            parser = build_parser()
            args = parser.parse_args(["aggregate", p1, p2, "--out-dir", out_dir])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                rc = cmd_aggregate(args)
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
            self.assertEqual(rc, 0)

            json_path = os.path.join(out_dir, "fleet_summary.json")
            csv_path = os.path.join(out_dir, "fleet_summary.csv")
            self.assertTrue(os.path.isfile(json_path))
            self.assertTrue(os.path.isfile(csv_path))

            with open(json_path, encoding="utf-8") as f:
                fleet = json.load(f)
            self.assertEqual(fleet["total_hosts"], 2)
            self.assertIn("systemic", fleet)
            self.assertIn("outliers", fleet)

    def test_aggregate_single_host(self):
        with _TempDir() as tmpdir:
            doc = _make_mock_scan_json("solo-host")
            p = os.path.join(tmpdir, "solo.json")
            Path(p).write_text(json.dumps(doc), encoding="utf-8")

            out_dir = os.path.join(tmpdir, "fleet")
            parser = build_parser()
            args = parser.parse_args(["aggregate", p, "--out-dir", out_dir])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                rc = cmd_aggregate(args)
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
            self.assertEqual(rc, 0)


class TestShowSubcommand(unittest.TestCase):
    """Test the show subcommand with a mock scan JSON."""

    def test_show_renders_output(self):
        with _TempDir() as tmpdir:
            doc = _make_mock_scan_json("show-host")
            p = os.path.join(tmpdir, "scan.json")
            Path(p).write_text(json.dumps(doc), encoding="utf-8")

            parser = build_parser()
            args = parser.parse_args(["show", p, "--no-color"])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_show(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            self.assertIn("show-host", output)
            self.assertIn("RHEL-09-255040", output)

    def test_show_with_cat_filter(self):
        with _TempDir() as tmpdir:
            doc = _make_mock_scan_json("filter-host")
            p = os.path.join(tmpdir, "scan.json")
            Path(p).write_text(json.dumps(doc), encoding="utf-8")

            parser = build_parser()
            args = parser.parse_args(["show", p, "--no-color", "--cat", "I"])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_show(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            self.assertIn("RHEL-09-255040", output)


class TestSummarySubcommand(unittest.TestCase):
    """Test the summary subcommand with mock scan JSONs."""

    def test_summary_text_output(self):
        with _TempDir() as tmpdir:
            doc = _make_mock_scan_json("summary-host")
            p = os.path.join(tmpdir, "scan.json")
            Path(p).write_text(json.dumps(doc), encoding="utf-8")

            parser = build_parser()
            args = parser.parse_args(["summary", p])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_summary(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            self.assertIn("summary-host", output)

    def test_summary_json_output(self):
        with _TempDir() as tmpdir:
            doc = _make_mock_scan_json("json-host")
            p = os.path.join(tmpdir, "scan.json")
            Path(p).write_text(json.dumps(doc), encoding="utf-8")

            parser = build_parser()
            args = parser.parse_args(["summary", p, "--json"])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_summary(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            data = json.loads(output)
            if isinstance(data, list):
                self.assertEqual(len(data), 1)
                self.assertIn("hostname", data[0])
            else:
                self.assertIsInstance(data, dict)
                self.assertIn("hostname", data)

    def test_summary_multiple_scans(self):
        with _TempDir() as tmpdir:
            doc1 = _make_mock_scan_json("host-a")
            doc2 = _make_mock_scan_json("host-b")
            p1 = os.path.join(tmpdir, "a.json")
            p2 = os.path.join(tmpdir, "b.json")
            Path(p1).write_text(json.dumps(doc1), encoding="utf-8")
            Path(p2).write_text(json.dumps(doc2), encoding="utf-8")

            parser = build_parser()
            args = parser.parse_args(["summary", p1, p2])
            old_stdout = sys.stdout
            sys.stdout = io.StringIO()
            try:
                rc = cmd_summary(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            self.assertIn("host-a", output)
            self.assertIn("host-b", output)


class TestNistMapFlag(unittest.TestCase):
    """Test the --nist-map flag creates a NIST mapping JSON."""

    def test_nist_map_created(self):
        with _TempDir() as tmpdir:
            xccdf_path = os.path.join(tmpdir, "mock.xml")
            with open(xccdf_path, "w", encoding="utf-8") as f:
                f.write(MOCK_XCCDF_XML)
            out_dir = os.path.join(tmpdir, "output")
            parser = build_parser()
            args = parser.parse_args([
                "scan", "--xccdf-results", xccdf_path, "--skip-probes",
                "--out-dir", out_dir, "--stem", "test", "--nist-map",
            ])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                cmd_scan(args)
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
            nist_path = os.path.join(out_dir, "test_nist_map.json")
            self.assertTrue(os.path.isfile(nist_path))
            with open(nist_path, encoding="utf-8") as f:
                nist = json.load(f)
            self.assertIn("nist_800_53_rev5", nist)
            self.assertIn("nist_800_series_xrefs", nist)


class TestDryRunIntegration(unittest.TestCase):
    """Test --dry-run doesn't create any files."""

    def test_dry_run_no_outputs(self):
        with _TempDir() as tmpdir:
            xccdf_path = os.path.join(tmpdir, "mock.xml")
            with open(xccdf_path, "w", encoding="utf-8") as f:
                f.write(MOCK_XCCDF_XML)
            out_dir = os.path.join(tmpdir, "output")
            parser = build_parser()
            args = parser.parse_args([
                "scan", "--xccdf-results", xccdf_path, "--skip-probes",
                "--out-dir", out_dir, "--stem", "test", "--dry-run",
            ])
            old_stdout, old_stderr = sys.stdout, sys.stderr
            sys.stdout = io.StringIO()
            sys.stderr = io.StringIO()
            try:
                rc = cmd_scan(args)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout, sys.stderr = old_stdout, old_stderr
            self.assertEqual(rc, 0)
            self.assertIn("DRY RUN", output)
            self.assertFalse(os.path.isdir(out_dir))


if __name__ == "__main__":
    unittest.main()
