"""Reporter output validation tests — validates structure, schema, and edge cases."""
from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from rhel_stig_probe.reporters.ckl import write_ckl, write_cklb
from rhel_stig_probe.reporters.html_report import write_html_report
from rhel_stig_probe.reporters.json_csv import write_csv_report, write_json_report
from rhel_stig_probe.reporters.ohdf import write_ohdf
from rhel_stig_probe.reporters.oscal import write_oscal_ar
from rhel_stig_probe.reporters.oscal_poam import write_oscal_poam
from rhel_stig_probe.reporters.remediate import write_remediation_ansible, write_remediation_sh
from rhel_stig_probe.reporters.sarif import write_sarif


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
                "title": "Auditd service enabled and running",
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
                "id": "rule_sysctl_003",
                "stig_id": "RHEL-09-253010",
                "vuln_id": "V-257960",
                "domain": "SYSCTL",
                "title": "IP forwarding disabled",
                "severity": "medium",
                "cat": "CAT II",
                "status": "CONFIG_PASS_RUNTIME_FAIL",
                "config_state": "PASS",
                "runtime_state": "FAIL",
                "source": "PROBE",
                "evidence": "sysctl net.ipv4.ip_forward = 1 (expected 0)",
                "remediation": "sysctl -w net.ipv4.ip_forward=0",
                "cci_ids": ["CCI-000366"],
                "waiver": None,
            },
            {
                "id": "rule_time_004",
                "stig_id": "RHEL-09-252010",
                "vuln_id": "V-257950",
                "domain": "TIME_SYNC",
                "title": "Chrony NTP time source configured",
                "severity": "low",
                "cat": "CAT III",
                "status": "NOT_APPLICABLE",
                "config_state": "NOT_APPLICABLE",
                "runtime_state": "NOT_APPLICABLE",
                "source": "PROBE",
                "evidence": "Skipped on non-Linux host",
                "remediation": "",
                "cci_ids": ["CCI-001891"],
                "waiver": None,
            },
        ]
    return {
        "tool": "rhel-stig-probe",
        "version": "0.2.0",
        "timestamp_utc": "2026-12-20T12:00:00+00:00",
        "allow_intrusive": False,
        "host": {
            "hostname": "rhel9-test",
            "os_id": "rhel",
            "os_version": "9.4",
            "major_version": 9,
            "pretty_name": "Red Hat Enterprise Linux 9.4",
            "is_root": True,
            "platform": "linux",
        },
        "summary": {
            "total": len(findings),
            "scored": len(findings),
            "compliance_pct": 25.0,
            "hardening_index": 30.0,
            "risk_score": 70.0,
            "by_status": {"CONFIRMED_FAIL": 1, "VERIFIED_PASS": 1, "CONFIG_PASS_RUNTIME_FAIL": 1, "NOT_APPLICABLE": 1},
            "by_cat": {
                "CAT I": {"total": 1, "open": 1, "pass": 0, "drift": 0},
                "CAT II": {"total": 2, "open": 1, "pass": 1, "drift": 1},
                "CAT III": {"total": 1, "open": 0, "pass": 0, "drift": 0},
            },
            "by_domain": {
                "SSH": {"total": 1, "pass": 0, "open": 1, "drift": 0, "waived": 0},
                "AUDITD": {"total": 1, "pass": 1, "open": 0, "drift": 0, "waived": 0},
                "SYSCTL": {"total": 1, "pass": 0, "open": 0, "drift": 1, "waived": 0},
                "TIME_SYNC": {"total": 1, "pass": 0, "open": 0, "drift": 0, "waived": 0},
            },
        },
        "findings": findings,
    }


class TestJSONReporter(unittest.TestCase):

    def test_valid_json_with_findings(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.json"
            write_json_report(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("findings", data)
            self.assertEqual(len(data["findings"]), 4)
            self.assertEqual(data["tool"], "rhel-stig-probe")

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.json"
            write_json_report(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(len(data["findings"]), 0)


class TestCSVReporter(unittest.TestCase):

    def test_valid_csv_structure(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.csv"
            write_csv_report(doc, str(p))
            text = p.read_text(encoding="utf-8")
            reader = csv.reader(io.StringIO(text))
            rows = list(reader)
            self.assertGreater(len(rows), 1)
            header = rows[0]
            self.assertIn("stig_id", header)
            self.assertEqual(len(rows) - 1, 4)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.csv"
            write_csv_report(doc, str(p))
            text = p.read_text(encoding="utf-8")
            reader = csv.reader(io.StringIO(text))
            rows = list(reader)
            self.assertEqual(len(rows), 1)


class TestCKLReporter(unittest.TestCase):

    def test_valid_xml_structure(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.ckl"
            write_ckl(doc, str(p))
            tree = ET.parse(str(p))
            root = tree.getroot()
            self.assertEqual(root.tag, "CHECKLIST")
            vulns = root.findall(".//VULN")
            self.assertEqual(len(vulns), 4)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.ckl"
            write_ckl(doc, str(p))
            tree = ET.parse(str(p))
            root = tree.getroot()
            self.assertEqual(root.tag, "CHECKLIST")
            vulns = root.findall(".//VULN")
            self.assertEqual(len(vulns), 0)


class TestCKLBReporter(unittest.TestCase):

    def test_valid_json_structure(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.cklb"
            write_cklb(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("stigs", data)
            self.assertIsInstance(data["stigs"], list)
            self.assertGreater(len(data["stigs"]), 0)
            rules = data["stigs"][0].get("rules", [])
            self.assertEqual(len(rules), 4)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.cklb"
            write_cklb(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("stigs", data)


class TestOHDFReporter(unittest.TestCase):

    def test_valid_structure(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.ohdf.json"
            write_ohdf(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("profiles", data)
            self.assertIsInstance(data["profiles"], list)
            self.assertGreater(len(data["profiles"]), 0)
            controls = data["profiles"][0].get("controls", [])
            self.assertEqual(len(controls), 4)
            self.assertIn("platform", data)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.ohdf.json"
            write_ohdf(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(len(data["profiles"][0]["controls"]), 0)


class TestOSCALReporter(unittest.TestCase):

    def test_valid_structure(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.oscal.json"
            write_oscal_ar(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("assessment-results", data)
            ar = data["assessment-results"]
            self.assertIn("metadata", ar)
            self.assertIn("results", ar)
            self.assertEqual(len(ar["results"]), 1)
            findings = ar["results"][0]["findings"]
            # OSCAL AR only includes open-state findings (CONFIRMED_FAIL + CONFIG_PASS_RUNTIME_FAIL = 2)
            self.assertEqual(len(findings), 2)
            observations = ar["results"][0]["observations"]
            self.assertEqual(len(observations), 4)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.oscal.json"
            write_oscal_ar(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("assessment-results", data)


class TestOSCALPoamReporter(unittest.TestCase):

    def test_valid_structure_with_open_findings(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report_poam.oscal.json"
            write_oscal_poam(doc.get("findings", []), doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("plan-of-action-and-milestones", data)
            poam = data["plan-of-action-and-milestones"]
            self.assertIn("metadata", poam)
            self.assertEqual(poam["metadata"]["oscal-version"], "1.1.2")
            self.assertGreater(len(poam.get("poam-items", [])), 0)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report_poam.oscal.json"
            write_oscal_poam([], doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("plan-of-action-and-milestones", data)


class TestSARIFReporter(unittest.TestCase):

    def test_valid_structure(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.sarif.json"
            write_sarif(doc.get("findings", []), doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("$schema", data)
            self.assertEqual(data["version"], "2.1.0")
            self.assertIn("runs", data)
            self.assertEqual(len(data["runs"]), 1)
            run = data["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "rhel-stig-probe")
            rules = run["tool"]["driver"]["rules"]
            results = run["results"]
            self.assertGreater(len(rules), 0)
            self.assertGreater(len(results), 0)
            rule_ids = {r["id"] for r in rules}
            for result in results:
                self.assertIn(result["ruleId"], rule_ids)

    def test_severity_mapping(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.sarif.json"
            write_sarif(doc.get("findings", []), doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            results = data["runs"][0]["results"]
            levels = {r["ruleId"]: r["level"] for r in results}
            self.assertEqual(levels.get("RHEL-09-255040"), "error")

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.sarif.json"
            write_sarif([], doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")


class TestShellRemediationReporter(unittest.TestCase):

    def test_valid_script(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "remediate.sh"
            write_remediation_sh(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("#!/usr/bin/env bash"))
            self.assertIn("run_note", text)
            self.assertIn("RHEL-09-255040", text)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "remediate.sh"
            write_remediation_sh(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("#!/usr/bin/env bash"))
            self.assertIn("No open", text)


class TestAnsibleRemediationReporter(unittest.TestCase):

    def test_valid_playbook(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "remediate.yml"
            write_remediation_ansible(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---"))
            self.assertIn("tasks:", text)
            self.assertIn("RHEL-09-255040", text)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "remediate.yml"
            write_remediation_ansible(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---"))
            self.assertIn("tasks:", text)


class TestHTMLReporter(unittest.TestCase):

    def test_valid_html(self):
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.html"
            write_html_report(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertIn("<!doctype html>", text.lower())
            self.assertIn("RHEL-09-255040", text)

    def test_empty_findings(self):
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "report.html"
            write_html_report(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertTrue(len(text) > 100)


class TestSpecialCharacters(unittest.TestCase):

    def _make_hostile_findings(self):
        return [{
            "id": "rule_hostile",
            "stig_id": "RHEL-09-999001",
            "vuln_id": "V-999001",
            "domain": "TEST",
            "title": 'Title with <script>alert("xss")</script> & "quotes" & commas,here',
            "severity": "high",
            "cat": "CAT I",
            "status": "CONFIRMED_FAIL",
            "config_state": "FAIL",
            "runtime_state": "FAIL",
            "source": "PROBE",
            "evidence": "Evidence with <xml>&entities; and 'single' \"double\" quotes",
            "remediation": "Run {{ jinja_expr }} && $(shell_cmd) `backticks`",
            "cci_ids": ["CCI-000366"],
            "waiver": None,
        }]

    def test_xml_entities_in_ckl(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.ckl"
            write_ckl(doc, str(p))
            tree = ET.parse(str(p))
            self.assertIsNotNone(tree.getroot())

    def test_csv_commas_and_quotes(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.csv"
            write_csv_report(doc, str(p))
            text = p.read_text(encoding="utf-8")
            reader = csv.reader(io.StringIO(text))
            rows = list(reader)
            self.assertEqual(len(rows), 2)

    def test_html_entities_escaped(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.html"
            write_html_report(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertNotIn('<script>alert("xss")</script>', text)

    def test_shell_injection_neutralized(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.sh"
            write_remediation_sh(doc, str(p))
            text = p.read_text(encoding="utf-8")
            # shlex.quote wraps in single quotes, neutralizing $(cmd) and `backtick`
            # Verify the dangerous strings only appear inside single-quoted arguments
            for line in text.splitlines():
                if "$(shell_cmd)" in line:
                    self.assertIn("'", line, "$(shell_cmd) must be inside single quotes")

    def test_ansible_jinja_neutralized(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.yml"
            write_remediation_ansible(doc, str(p))
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("{{ jinja_expr }}", text)

    def test_json_handles_special_chars(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.json"
            write_json_report(doc, str(p))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(len(data["findings"]), 1)

    def test_sarif_handles_special_chars(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile.sarif.json"
            write_sarif(doc["findings"], doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")

    def test_oscal_poam_handles_special_chars(self):
        doc = _make_doc(findings=self._make_hostile_findings())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "hostile_poam.oscal.json"
            write_oscal_poam(doc["findings"], doc, p)
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("plan-of-action-and-milestones", data)


class TestXCCDFResultsReporter(unittest.TestCase):

    def test_valid_xml_structure(self):
        from rhel_stig_probe.reporters.xccdf_results import write_xccdf_results
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "results.xml"
            write_xccdf_results(doc, str(p))
            tree = ET.parse(str(p))
            root = tree.getroot()
            ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
            self.assertIn("TestResult", root.tag)
            rules = root.findall("x:rule-result", ns)
            self.assertEqual(len(rules), 4)
            results = [r.find("x:result", ns).text for r in rules]
            self.assertIn("fail", results)
            self.assertIn("pass", results)
            self.assertIn("notapplicable", results)

    def test_empty_findings(self):
        from rhel_stig_probe.reporters.xccdf_results import write_xccdf_results
        doc = _make_doc(findings=[])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "empty.xml"
            write_xccdf_results(doc, str(p))
            tree = ET.parse(str(p))
            root = tree.getroot()
            ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
            rules = root.findall("x:rule-result", ns)
            self.assertEqual(len(rules), 0)

    def test_target_facts(self):
        from rhel_stig_probe.reporters.xccdf_results import write_xccdf_results
        doc = _make_doc()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "facts.xml"
            write_xccdf_results(doc, str(p))
            tree = ET.parse(str(p))
            root = tree.getroot()
            ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
            target = root.find("x:target", ns)
            self.assertEqual(target.text, "rhel9-test")
            facts = root.find("x:target-facts", ns)
            self.assertIsNotNone(facts)
            fact_texts = [f.text for f in facts.findall("x:fact", ns)]
            self.assertIn("rhel9-test", fact_texts)
            self.assertIn("rhel", fact_texts)


if __name__ == "__main__":
    unittest.main()
