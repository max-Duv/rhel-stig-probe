"""Tests for SIEM output formats: JSON Lines, CEF, Syslog."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rhel_stig_probe.reporters.siem import write_cef, write_jsonlines, write_syslog


def _make_doc(findings=None):
    if findings is None:
        findings = [
            {
                "id": "rule_ssh_001",
                "stig_id": "RHEL-09-255040",
                "vuln_id": "V-257980",
                "domain": "SSH",
                "title": "SSH PermitRootLogin disabled",
                "severity": "high",
                "cat": "CAT I",
                "status": "CONFIRMED_FAIL",
                "config_state": "FAIL",
                "runtime_state": "FAIL",
                "source": "SCAP+PROBE",
                "evidence": "config(permitrootlogin)=yes | live(sshd -T)=yes",
                "remediation": "Set PermitRootLogin no in /etc/ssh/sshd_config",
                "cci_ids": ["CCI-000770"],
                "waiver": None,
            },
            {
                "id": "rule_audit_002",
                "stig_id": "RHEL-09-653010",
                "vuln_id": "V-258063",
                "domain": "AUDITD",
                "title": "Auditd service enabled",
                "severity": "medium",
                "cat": "CAT II",
                "status": "VERIFIED_PASS",
                "config_state": "PASS",
                "runtime_state": "PASS",
                "source": "PROBE",
                "evidence": "systemctl is-active auditd = active",
                "remediation": "",
                "cci_ids": ["CCI-000169"],
                "waiver": None,
            },
            {
                "id": "rule_time_003",
                "stig_id": "RHEL-09-252010",
                "vuln_id": "V-257950",
                "domain": "TIME_SYNC",
                "title": "Chrony configured",
                "severity": "low",
                "cat": "CAT III",
                "status": "CONFIG_PASS_RUNTIME_FAIL",
                "config_state": "PASS",
                "runtime_state": "FAIL",
                "source": "PROBE",
                "evidence": "chronyc tracking shows unsynchronized",
                "remediation": "systemctl restart chronyd",
                "cci_ids": ["CCI-001891"],
                "waiver": None,
            },
        ]
    return {
        "tool": "rhel-stig-probe",
        "version": "0.2.0",
        "timestamp_utc": "2026-12-20T12:00:00+00:00",
        "host": {
            "hostname": "rhel9-test",
            "os_id": "rhel",
            "os_version": "9.4",
            "major_version": 9,
            "pretty_name": "Red Hat Enterprise Linux 9.4",
            "is_root": True,
            "platform": "linux",
        },
        "findings": findings,
    }


class TestJSONLines(unittest.TestCase):

    def test_valid_json_per_line(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.jsonl")
            write_jsonlines(_make_doc(), p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 3)
            for line in lines:
                obj = json.loads(line)
                self.assertIn("stig_id", obj)
                self.assertIn("hostname", obj)
                self.assertIn("status", obj)

    def test_correct_field_set(self):
        expected_fields = {
            "timestamp", "hostname", "os_id", "os_version",
            "stig_id", "vuln_id", "probe_id", "title",
            "severity", "cat", "status", "config_state",
            "runtime_state", "evidence", "domain",
        }
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.jsonl")
            write_jsonlines(_make_doc(), p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            obj = json.loads(lines[0])
            self.assertEqual(set(obj.keys()), expected_fields)

    def test_host_info_flattened(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.jsonl")
            write_jsonlines(_make_doc(), p)
            obj = json.loads(Path(p).read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(obj["hostname"], "rhel9-test")
            self.assertEqual(obj["os_id"], "rhel")
            self.assertEqual(obj["os_version"], "9.4")

    def test_empty_findings(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.jsonl")
            write_jsonlines(_make_doc(findings=[]), p)
            content = Path(p).read_text(encoding="utf-8")
            self.assertEqual(content.strip(), "")

    def test_special_chars_in_evidence(self):
        doc = _make_doc(findings=[{
            "id": "test", "stig_id": "TEST-001", "vuln_id": "V-000001",
            "domain": "TEST", "title": "Test with \"quotes\" and \\backslash",
            "severity": "high", "cat": "CAT I", "status": "CONFIRMED_FAIL",
            "config_state": "FAIL", "runtime_state": "FAIL",
            "evidence": "line1\nline2\ttab", "remediation": "",
            "cci_ids": [], "waiver": None,
        }])
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.jsonl")
            write_jsonlines(doc, p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            obj = json.loads(lines[0])
            self.assertIn("\n", obj["evidence"])


class TestCEF(unittest.TestCase):

    def test_valid_cef_header(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.cef")
            write_cef(_make_doc(), p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 3)
            for line in lines:
                self.assertTrue(line.startswith("CEF:0|rhel-stig-probe|STIG Validator|"))

    def test_severity_mapping(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.cef")
            write_cef(_make_doc(), p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            parts_0 = lines[0].split("|")
            self.assertEqual(parts_0[6], "10")  # CAT I FAIL → 10
            parts_1 = lines[1].split("|")
            self.assertEqual(parts_1[6], "0")   # VERIFIED_PASS → 0
            parts_2 = lines[2].split("|")
            self.assertEqual(parts_2[6], "3")   # CAT III open → 3

    def test_pipe_escaping(self):
        doc = _make_doc(findings=[{
            "id": "test", "stig_id": "TEST|001", "vuln_id": "V-000001",
            "domain": "TEST|DOMAIN", "title": "Title with | pipe",
            "severity": "high", "cat": "CAT I", "status": "CONFIRMED_FAIL",
            "config_state": "FAIL", "runtime_state": "FAIL",
            "evidence": "has | pipe", "remediation": "",
            "cci_ids": [], "waiver": None,
        }])
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.cef")
            write_cef(doc, p)
            line = Path(p).read_text(encoding="utf-8").strip()
            self.assertIn("TEST\\|001", line)
            self.assertIn("Title with \\| pipe", line)

    def test_empty_findings(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.cef")
            write_cef(_make_doc(findings=[]), p)
            content = Path(p).read_text(encoding="utf-8")
            self.assertEqual(content.strip(), "")

    def test_newlines_stripped_from_evidence(self):
        doc = _make_doc(findings=[{
            "id": "test", "stig_id": "TEST-001", "vuln_id": "V-000001",
            "domain": "TEST", "title": "Multi\nline\ntitle",
            "severity": "medium", "cat": "CAT II", "status": "CONFIRMED_FAIL",
            "config_state": "FAIL", "runtime_state": "FAIL",
            "evidence": "line1\nline2", "remediation": "",
            "cci_ids": [], "waiver": None,
        }])
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.cef")
            write_cef(doc, p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)

    def test_extension_fields_present(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.cef")
            write_cef(_make_doc(), p)
            line = Path(p).read_text(encoding="utf-8").splitlines()[0]
            self.assertIn("cs1Label=ComplianceStatus", line)
            self.assertIn("cs2Label=ConfigState", line)
            self.assertIn("cs3Label=RuntimeState", line)
            self.assertIn("src=rhel9-test", line)


class TestSyslog(unittest.TestCase):

    def test_rfc5424_format(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.syslog")
            write_syslog(_make_doc(), p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 3)
            for line in lines:
                self.assertRegex(line, r"^<\d+>1 ")
                self.assertIn("rhel-stig-probe", line)

    def test_priority_mapping(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.syslog")
            write_syslog(_make_doc(), p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            # CAT I FAIL: facility=4(auth), severity=2(crit) → (4<<3)|2 = 34
            self.assertTrue(lines[0].startswith("<34>1 "))
            # VERIFIED_PASS: severity=6(info) → (4<<3)|6 = 38
            self.assertTrue(lines[1].startswith("<38>1 "))
            # CAT III open: severity=6(info) → (4<<3)|6 = 38
            self.assertTrue(lines[2].startswith("<38>1 "))

    def test_structured_data(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.syslog")
            write_syslog(_make_doc(), p)
            line = Path(p).read_text(encoding="utf-8").splitlines()[0]
            self.assertIn('[stig-probe@49152', line)
            self.assertIn('status="CONFIRMED_FAIL"', line)
            self.assertIn('cat="CAT I"', line)
            self.assertIn('domain="SSH"', line)

    def test_hostname_in_header(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.syslog")
            write_syslog(_make_doc(), p)
            line = Path(p).read_text(encoding="utf-8").splitlines()[0]
            self.assertIn("rhel9-test", line)

    def test_empty_findings(self):
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.syslog")
            write_syslog(_make_doc(findings=[]), p)
            content = Path(p).read_text(encoding="utf-8")
            self.assertEqual(content.strip(), "")

    def test_newlines_stripped(self):
        doc = _make_doc(findings=[{
            "id": "test", "stig_id": "TEST-001", "vuln_id": "V-000001",
            "domain": "TEST", "title": "Multi\nline",
            "severity": "high", "cat": "CAT I", "status": "CONFIRMED_FAIL",
            "config_state": "FAIL", "runtime_state": "FAIL",
            "evidence": "has\nnewline", "remediation": "",
            "cci_ids": [], "waiver": None,
        }])
        with tempfile.TemporaryDirectory() as td:
            p = str(Path(td) / "out.syslog")
            write_syslog(doc, p)
            lines = Path(p).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)


if __name__ == "__main__":
    unittest.main()
