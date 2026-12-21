"""Interoperability validation tests — DISA STIG Viewer, STIG Manager, Heimdall, OSCAL, SARIF."""
from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from rhel_stig_probe.reporters.ckl import write_ckl, write_cklb
from rhel_stig_probe.reporters.ohdf import write_ohdf
from rhel_stig_probe.reporters.oscal import write_oscal_ar
from rhel_stig_probe.reporters.sarif import write_sarif


def _interop_doc():
    """Realistic 5-finding doc with mixed severities/states for interop testing."""
    return {
        "tool": "rhel-stig-probe",
        "version": "0.3.0",
        "timestamp_utc": "2026-12-20T12:00:00+00:00",
        "allow_intrusive": False,
        "boot_id": "abc123",
        "host": {
            "hostname": "rhel9-prod-01",
            "os_id": "rhel",
            "os_version": "9.4",
            "major_version": 9,
            "pretty_name": "Red Hat Enterprise Linux 9.4",
            "is_root": True,
            "platform": "linux",
        },
        "summary": {
            "total": 5,
            "compliance_pct": 40.0,
            "hardening_index": 55,
            "risk_score": 45,
            "by_status": {"VERIFIED_PASS": 2, "CONFIRMED_FAIL": 1,
                          "CONFIG_PASS_RUNTIME_FAIL": 1, "NOT_APPLICABLE": 1},
            "by_cat": {
                "CAT I": {"total": 2, "open": 1, "pass": 1},
                "CAT II": {"total": 2, "open": 1, "pass": 1},
                "CAT III": {"total": 1, "open": 0, "pass": 0},
            },
        },
        "findings": [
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
                "id": "rule_fips_002",
                "stig_id": "RHEL-09-672010",
                "vuln_id": "V-258100",
                "domain": "CRYPTO_FIPS",
                "title": "FIPS mode enabled",
                "severity": "high",
                "cat": "CAT I",
                "status": "VERIFIED_PASS",
                "config_state": "PASS",
                "runtime_state": "PASS",
                "source": "PROBE",
                "evidence": "/proc/sys/crypto/fips_enabled=1",
                "remediation": "",
                "cci_ids": ["CCI-002418"],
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
                "id": "rule_audit_004",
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
                "cci_ids": ["CCI-000169", "CCI-000172"],
                "waiver": None,
            },
            {
                "id": "rule_usb_005",
                "stig_id": "RHEL-09-291010",
                "vuln_id": "V-257990",
                "domain": "USB_GUARD",
                "title": "USBGuard service active",
                "severity": "low",
                "cat": "CAT III",
                "status": "NOT_APPLICABLE",
                "config_state": "NOT_APPLICABLE",
                "runtime_state": "NOT_APPLICABLE",
                "source": "PROBE",
                "evidence": "Virtual host — no USB bus",
                "remediation": "",
                "cci_ids": ["CCI-001958"],
                "waiver": None,
            },
        ],
    }


CKL_STATUS_ALLOWED = {"NotAFinding", "Open", "Not_Applicable", "Not_Reviewed"}
CKL_REQUIRED_VULN_ATTRS = {
    "Vuln_Num", "Severity", "Group_Title", "Rule_ID", "Rule_Ver",
    "Rule_Title", "Vuln_Discuss", "Check_Content", "Fix_Text",
}
CKLB_STATUS_ALLOWED = {"not_a_finding", "open", "not_applicable", "not_reviewed"}
OHDF_STATUS_ALLOWED = {"passed", "failed", "skipped", "not applicable", "error"}
SARIF_LEVEL_ALLOWED = {"error", "warning", "note", "none"}


class TestCKLv2Interop(unittest.TestCase):
    """Validate CKL XML against DISA STIG Viewer v2 expectations."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.path = str(Path(cls.td.name) / "test.ckl")
        write_ckl(_interop_doc(), cls.path)
        cls.tree = ET.parse(cls.path)
        cls.root = cls.tree.getroot()

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_root_element_is_checklist(self):
        self.assertEqual(self.root.tag, "CHECKLIST")

    def test_asset_element_present(self):
        asset = self.root.find("ASSET")
        self.assertIsNotNone(asset)

    def test_asset_has_required_children(self):
        asset = self.root.find("ASSET")
        for tag in ("HOST_NAME", "HOST_FQDN", "ASSET_TYPE", "ROLE"):
            el = asset.find(tag)
            self.assertIsNotNone(el, f"ASSET missing child <{tag}>")

    def test_asset_type_is_computing(self):
        self.assertEqual(self.root.find("ASSET/ASSET_TYPE").text, "Computing")

    def test_asset_role_is_none(self):
        self.assertEqual(self.root.find("ASSET/ROLE").text, "None")

    def test_asset_hostname_populated(self):
        self.assertEqual(self.root.find("ASSET/HOST_NAME").text, "rhel9-prod-01")

    def test_stigs_structure(self):
        stigs = self.root.find("STIGS")
        self.assertIsNotNone(stigs)
        istig = stigs.find("iSTIG")
        self.assertIsNotNone(istig)
        stig_info = istig.find("STIG_INFO")
        self.assertIsNotNone(stig_info)

    def test_stig_info_has_si_data(self):
        si_data_elements = self.root.findall(".//STIG_INFO/SI_DATA")
        self.assertGreater(len(si_data_elements), 0)
        names = {si.find("SID_NAME").text for si in si_data_elements}
        for required in ("title", "version", "releaseinfo", "stigid"):
            self.assertIn(required, names, f"STIG_INFO missing SI_DATA with SID_NAME={required}")

    def test_vuln_count_matches_findings(self):
        vulns = self.root.findall(".//VULN")
        self.assertEqual(len(vulns), 5)

    def test_vuln_has_required_attributes(self):
        for vuln in self.root.findall(".//VULN"):
            attrs = set()
            for sd in vuln.findall("STIG_DATA"):
                va = sd.find("VULN_ATTRIBUTE")
                if va is not None and va.text:
                    attrs.add(va.text)
            for req in CKL_REQUIRED_VULN_ATTRS:
                self.assertIn(req, attrs, f"VULN missing VULN_ATTRIBUTE={req}")

    def test_cci_ref_present_for_findings_with_ccis(self):
        vulns = self.root.findall(".//VULN")
        cci_found = False
        for vuln in vulns:
            for sd in vuln.findall("STIG_DATA"):
                va = sd.find("VULN_ATTRIBUTE")
                if va is not None and va.text == "CCI_REF":
                    cci_found = True
                    ad = sd.find("ATTRIBUTE_DATA")
                    self.assertTrue(ad.text.startswith("CCI-"), f"CCI_REF value should start with CCI-: {ad.text}")
        self.assertTrue(cci_found, "No CCI_REF STIG_DATA found")

    def test_status_values_valid(self):
        for vuln in self.root.findall(".//VULN"):
            status = vuln.find("STATUS")
            self.assertIsNotNone(status, "VULN missing STATUS element")
            self.assertIn(status.text, CKL_STATUS_ALLOWED,
                          f"Invalid CKL status: {status.text}")

    def test_status_mapping_correctness(self):
        vulns = self.root.findall(".//VULN")
        statuses = [v.find("STATUS").text for v in vulns]
        self.assertIn("Open", statuses)
        self.assertIn("NotAFinding", statuses)
        self.assertIn("Not_Applicable", statuses)

    def test_finding_details_and_comments_present(self):
        for vuln in self.root.findall(".//VULN"):
            fd = vuln.find("FINDING_DETAILS")
            cm = vuln.find("COMMENTS")
            self.assertIsNotNone(fd, "VULN missing FINDING_DETAILS")
            self.assertIsNotNone(cm, "VULN missing COMMENTS")

    def test_severity_override_elements_present(self):
        for vuln in self.root.findall(".//VULN"):
            so = vuln.find("SEVERITY_OVERRIDE")
            sj = vuln.find("SEVERITY_JUSTIFICATION")
            self.assertIsNotNone(so, "VULN missing SEVERITY_OVERRIDE")
            self.assertIsNotNone(sj, "VULN missing SEVERITY_JUSTIFICATION")


class TestCKLBv3Interop(unittest.TestCase):
    """Validate CKLB JSON against STIG Manager v3 expectations."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.path = str(Path(cls.td.name) / "test.cklb")
        write_cklb(_interop_doc(), cls.path)
        cls.data = json.loads(Path(cls.path).read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_top_level_keys(self):
        for key in ("title", "id", "stigs"):
            self.assertIn(key, self.data, f"CKLB missing top-level key: {key}")

    def test_stigs_is_nonempty_list(self):
        self.assertIsInstance(self.data["stigs"], list)
        self.assertGreater(len(self.data["stigs"]), 0)

    def test_stig_has_rules(self):
        stig = self.data["stigs"][0]
        self.assertIn("rules", stig)
        self.assertIsInstance(stig["rules"], list)

    def test_rule_count_matches_findings(self):
        rules = self.data["stigs"][0]["rules"]
        self.assertEqual(len(rules), 5)

    def test_rule_has_required_fields(self):
        required = {"group_id", "severity", "rule_id", "rule_version", "rule_title", "status"}
        for rule in self.data["stigs"][0]["rules"]:
            for field in required:
                self.assertIn(field, rule, f"CKLB rule missing field: {field}")

    def test_rule_status_values_valid(self):
        for rule in self.data["stigs"][0]["rules"]:
            self.assertIn(rule["status"], CKLB_STATUS_ALLOWED,
                          f"Invalid CKLB status: {rule['status']}")

    def test_status_mapping_correctness(self):
        statuses = {r["status"] for r in self.data["stigs"][0]["rules"]}
        self.assertIn("open", statuses)
        self.assertIn("not_a_finding", statuses)
        self.assertIn("not_applicable", statuses)

    def test_rule_has_ccis_list(self):
        for rule in self.data["stigs"][0]["rules"]:
            self.assertIn("ccis", rule)
            self.assertIsInstance(rule["ccis"], list)

    def test_target_data_present(self):
        self.assertIn("target_data", self.data)
        td = self.data["target_data"]
        self.assertEqual(td["host_name"], "rhel9-prod-01")
        self.assertEqual(td["target_type"], "Computing")

    def test_stig_metadata(self):
        stig = self.data["stigs"][0]
        for key in ("stig_name", "stig_id", "version", "release_info"):
            self.assertIn(key, stig, f"CKLB stig missing metadata: {key}")

    def test_rule_id_src_present(self):
        for rule in self.data["stigs"][0]["rules"]:
            self.assertIn("rule_id_src", rule, "CKLB rule missing rule_id_src (STIG Manager compat)")


class TestOHDFHeimdallInterop(unittest.TestCase):
    """Validate OHDF JSON against MITRE SAF / Heimdall expectations."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.path = str(Path(cls.td.name) / "test.ohdf.json")
        write_ohdf(_interop_doc(), cls.path)
        cls.data = json.loads(Path(cls.path).read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_top_level_keys(self):
        for key in ("platform", "version", "profiles", "statistics"):
            self.assertIn(key, self.data, f"OHDF missing top-level key: {key}")

    def test_platform_structure(self):
        p = self.data["platform"]
        self.assertIn("name", p)
        self.assertIn("target_id", p)
        self.assertEqual(p["target_id"], "rhel9-prod-01")

    def test_profiles_nonempty(self):
        self.assertIsInstance(self.data["profiles"], list)
        self.assertGreater(len(self.data["profiles"]), 0)

    def test_profile_has_controls(self):
        profile = self.data["profiles"][0]
        self.assertIn("controls", profile)
        self.assertIsInstance(profile["controls"], list)

    def test_control_count_matches_findings(self):
        controls = self.data["profiles"][0]["controls"]
        self.assertEqual(len(controls), 5)

    def test_control_has_required_fields(self):
        for ctrl in self.data["profiles"][0]["controls"]:
            for field in ("id", "title", "desc", "impact", "results"):
                self.assertIn(field, ctrl, f"OHDF control missing field: {field}")

    def test_impact_range(self):
        for ctrl in self.data["profiles"][0]["controls"]:
            self.assertIsInstance(ctrl["impact"], float)
            self.assertGreaterEqual(ctrl["impact"], 0.0)
            self.assertLessEqual(ctrl["impact"], 1.0)

    def test_impact_mapping(self):
        controls = self.data["profiles"][0]["controls"]
        impacts_by_id = {c["id"]: c["impact"] for c in controls}
        self.assertEqual(impacts_by_id["RHEL-09-255040"], 0.7)
        self.assertEqual(impacts_by_id["RHEL-09-253010"], 0.5)
        self.assertEqual(impacts_by_id["RHEL-09-291010"], 0.3)

    def test_results_structure(self):
        for ctrl in self.data["profiles"][0]["controls"]:
            self.assertIsInstance(ctrl["results"], list)
            self.assertGreater(len(ctrl["results"]), 0)
            for result in ctrl["results"]:
                self.assertIn("status", result)
                self.assertIn(result["status"], OHDF_STATUS_ALLOWED,
                              f"Invalid OHDF result status: {result['status']}")

    def test_result_status_mapping(self):
        controls = self.data["profiles"][0]["controls"]
        statuses = {c["id"]: c["results"][0]["status"] for c in controls}
        self.assertEqual(statuses["RHEL-09-255040"], "failed")
        self.assertEqual(statuses["RHEL-09-672010"], "passed")
        self.assertEqual(statuses["RHEL-09-253010"], "failed")
        self.assertEqual(statuses["RHEL-09-291010"], "not applicable")

    def test_result_has_code_desc_and_start_time(self):
        for ctrl in self.data["profiles"][0]["controls"]:
            for result in ctrl["results"]:
                self.assertIn("code_desc", result)
                self.assertIn("start_time", result)


class TestOSCALARInterop(unittest.TestCase):
    """Validate OSCAL Assessment Results against NIST OSCAL 1.1.2."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.path = str(Path(cls.td.name) / "test.oscal.json")
        write_oscal_ar(_interop_doc(), cls.path)
        cls.data = json.loads(Path(cls.path).read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_root_key(self):
        self.assertIn("assessment-results", self.data)

    def test_ar_has_uuid(self):
        ar = self.data["assessment-results"]
        self.assertIn("uuid", ar)
        self.assertTrue(len(ar["uuid"]) >= 32)

    def test_metadata_present(self):
        md = self.data["assessment-results"]["metadata"]
        for key in ("title", "last-modified", "version", "oscal-version"):
            self.assertIn(key, md, f"OSCAL metadata missing: {key}")
        self.assertEqual(md["oscal-version"], "1.1.2")

    def test_metadata_has_published(self):
        md = self.data["assessment-results"]["metadata"]
        self.assertIn("published", md)

    def test_import_ap_present(self):
        ar = self.data["assessment-results"]
        self.assertIn("import-ap", ar)
        self.assertIn("href", ar["import-ap"])

    def test_results_array(self):
        results = self.data["assessment-results"]["results"]
        self.assertIsInstance(results, list)
        self.assertGreater(len(results), 0)

    def test_result_has_required_fields(self):
        result = self.data["assessment-results"]["results"][0]
        for key in ("uuid", "title", "start", "observations"):
            self.assertIn(key, result, f"OSCAL result missing: {key}")

    def test_result_has_findings_for_open_items(self):
        result = self.data["assessment-results"]["results"][0]
        self.assertIn("findings", result)
        self.assertGreater(len(result["findings"]), 0)

    def test_observations_count(self):
        obs = self.data["assessment-results"]["results"][0]["observations"]
        self.assertEqual(len(obs), 5)

    def test_observation_structure(self):
        for obs in self.data["assessment-results"]["results"][0]["observations"]:
            self.assertIn("uuid", obs)
            self.assertIn("title", obs)
            self.assertIn("description", obs)
            self.assertIn("methods", obs)
            self.assertIsInstance(obs["methods"], list)
            self.assertIn("collected", obs)

    def test_finding_has_target_with_status(self):
        for finding in self.data["assessment-results"]["results"][0]["findings"]:
            self.assertIn("target", finding)
            target = finding["target"]
            self.assertIn("type", target)
            self.assertIn("target-id", target)
            self.assertIn("status", target)
            self.assertIn("state", target["status"])

    def test_finding_links_to_observation(self):
        for finding in self.data["assessment-results"]["results"][0]["findings"]:
            self.assertIn("related-observations", finding)
            self.assertGreater(len(finding["related-observations"]), 0)
            for ro in finding["related-observations"]:
                self.assertIn("observation-uuid", ro)

    def test_only_open_findings_in_findings_array(self):
        findings = self.data["assessment-results"]["results"][0]["findings"]
        for f in findings:
            state = f["target"]["status"]["state"]
            self.assertEqual(state, "not-satisfied",
                             "Only open findings should appear in OSCAL findings array")

    def test_reviewed_controls_present(self):
        result = self.data["assessment-results"]["results"][0]
        self.assertIn("reviewed-controls", result)


class TestSARIFInterop(unittest.TestCase):
    """Validate SARIF 2.1.0 against GitHub Code Scanning / Azure DevOps expectations."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.path = Path(cls.td.name) / "test.sarif.json"
        doc = _interop_doc()
        write_sarif(doc["findings"], doc, cls.path)
        cls.data = json.loads(cls.path.read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_schema_reference(self):
        self.assertIn("$schema", self.data)
        self.assertIn("sarif-schema-2.1.0", self.data["$schema"])

    def test_version(self):
        self.assertEqual(self.data["version"], "2.1.0")

    def test_runs_array(self):
        self.assertIn("runs", self.data)
        self.assertIsInstance(self.data["runs"], list)
        self.assertEqual(len(self.data["runs"]), 1)

    def test_tool_driver(self):
        driver = self.data["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "rhel-stig-probe")
        self.assertIn("version", driver)
        self.assertIn("rules", driver)
        self.assertIsInstance(driver["rules"], list)

    def test_rules_count(self):
        rules = self.data["runs"][0]["tool"]["driver"]["rules"]
        rule_ids = {r["id"] for r in rules}
        self.assertEqual(len(rule_ids), 5)

    def test_rule_structure(self):
        for rule in self.data["runs"][0]["tool"]["driver"]["rules"]:
            self.assertIn("id", rule)
            self.assertIn("shortDescription", rule)
            self.assertIn("text", rule["shortDescription"])
            self.assertIn("defaultConfiguration", rule)
            self.assertIn("level", rule["defaultConfiguration"])

    def test_results_count(self):
        results = self.data["runs"][0]["results"]
        self.assertEqual(len(results), 5)

    def test_result_structure(self):
        for result in self.data["runs"][0]["results"]:
            self.assertIn("ruleId", result)
            self.assertIn("level", result)
            self.assertIn("message", result)
            self.assertIn("text", result["message"])

    def test_level_values_valid(self):
        for result in self.data["runs"][0]["results"]:
            self.assertIn(result["level"], SARIF_LEVEL_ALLOWED,
                          f"Invalid SARIF level: {result['level']}")

    def test_level_mapping(self):
        results = self.data["runs"][0]["results"]
        levels_by_id = {r["ruleId"]: r["level"] for r in results}
        self.assertEqual(levels_by_id["RHEL-09-255040"], "error")
        self.assertEqual(levels_by_id["RHEL-09-672010"], "error")
        self.assertEqual(levels_by_id["RHEL-09-253010"], "warning")
        self.assertEqual(levels_by_id["RHEL-09-291010"], "note")

    def test_rule_index_valid(self):
        rules = self.data["runs"][0]["tool"]["driver"]["rules"]
        for result in self.data["runs"][0]["results"]:
            if "ruleIndex" in result:
                self.assertGreaterEqual(result["ruleIndex"], 0)
                self.assertLess(result["ruleIndex"], len(rules))

    def test_information_uri_present(self):
        driver = self.data["runs"][0]["tool"]["driver"]
        self.assertIn("informationUri", driver)


if __name__ == "__main__":
    unittest.main()
