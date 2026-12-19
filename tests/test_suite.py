from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from rhel_stig_probe.classify import _classify_states, _find_matching_probe, classify_all, summarize_findings
from rhel_stig_probe.compare import compare_scans
from rhel_stig_probe.exceptions import load_exceptions
from rhel_stig_probe.models import ProbeResult, ScapRuleResult
from rhel_stig_probe.os_detect import parse_os_release
from rhel_stig_probe.reporters.ckl import write_ckl, write_cklb
from rhel_stig_probe.reporters.html_report import write_html_report
from rhel_stig_probe.reporters.json_csv import write_csv_report, write_json_report
from rhel_stig_probe.reporters.ohdf import write_ohdf
from rhel_stig_probe.reporters.oscal import write_oscal_ar
from rhel_stig_probe.reporters.oscal_poam import write_oscal_poam
from rhel_stig_probe.reporters.remediate import write_remediation_ansible, write_remediation_sh
from rhel_stig_probe.reporters.sarif import write_sarif
from rhel_stig_probe.scap_parser import infer_domain, parse_xccdf_results

REPO = Path(__file__).resolve().parents[1]
SAMPLE_XML = REPO / "examples" / "sample_oscap_results.xml"
SAMPLE_EXC = REPO / "examples" / "exceptions.example.json"


class TestRhelStigProbe(unittest.TestCase):
    def test_os_release_parser_edge_cases(self) -> None:
        d = parse_os_release('ID="rhel"\nVERSION_ID="9.10"\nPRETTY_NAME="RHEL 9.10"\n')
        self.assertEqual(d["ID"], "rhel")
        self.assertEqual(d["VERSION_ID"], "9.10")
        d2 = parse_os_release('ID=rhel # enterprise\nVERSION_ID=\'8\'\n')
        self.assertEqual(d2["ID"], "rhel")
        self.assertEqual(d2["VERSION_ID"], "8")

    def test_domain_word_boundaries(self) -> None:
        self.assertNotEqual(infer_domain("Session timeout check"), "TIME_SYNC")
        self.assertEqual(infer_domain("chronyd NTP synchronization"), "TIME_SYNC")

    def test_waiver_fails_closed_on_malformed_dates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "exc.json"
            p.write_text(json.dumps({"exceptions": [
                {"rule_id": "R1", "expires": "not-a-date"},
                {"rule_id": "R2", "expires": None},
                {"rule_id": "R3", "expires": "2020-01-01T00:00:00"},
                {"rule_id": "R4", "expires": "2030-01-01"},
            ]}), encoding="utf-8")
            ex = load_exceptions(str(p), today=dt.date(2026, 12, 19))
            self.assertTrue(ex["R1"].expired)
            self.assertTrue(ex["R2"].expired)
            self.assertTrue(ex["R3"].expired)
            self.assertFalse(ex["R4"].expired)

    def test_exact_probe_matching_no_substring_leak(self) -> None:
        scap = ScapRuleResult("xccdf_rule_RHEL-09-255010", "RHEL-09-255010", "V-000000", "SSH Banner", "medium", "fail", "SSH")
        bad_probes = [
            ProbeResult("P1", "SSH", "empty ref", "medium", [""], "PASS", "PASS", "ev"),
            ProbeResult("P2", "SSH", "prefix ref", "medium", ["RHEL-09-25501"], "PASS", "PASS", "ev"),
            ProbeResult("P3", "SSH", "substr ref", "medium", ["ssh"], "PASS", "PASS", "ev"),
            ProbeResult("P4", "SSH", "sentinel", "medium", ["V-000000"], "PASS", "PASS", "ev"),
        ]
        self.assertIsNone(_find_matching_probe(scap, bad_probes))

    def test_not_applicable_classification(self) -> None:
        self.assertEqual(_classify_states("NOT_APPLICABLE", "NOT_CHECKED"), "NOT_APPLICABLE")
        self.assertEqual(_classify_states("NOT_APPLICABLE", "NEEDS_PRIVILEGE"), "NOT_APPLICABLE")

    def test_zip_ingestion_direct(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "disa_rhel.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.write(SAMPLE_XML, arcname="U_RHEL_8_STIG/xccdf/sample-xccdf.xml")
            parsed = parse_xccdf_results(str(zp))
            self.assertEqual(len(parsed), 5)

    def test_compare_catches_waived_regression_and_removed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prior = Path(td) / "prior.json"
            prior.write_text(json.dumps({
                "timestamp_utc": "2026-12-01T00:00:00+00:00",
                "findings": [
                    {"id": "R1", "stig_id": "RHEL-08-000001", "status": "VERIFIED_PASS", "cat": "CAT I"},
                    {"id": "R2", "stig_id": "RHEL-08-000002", "status": "WAIVED", "cat": "CAT II"},
                    {"id": "R3", "stig_id": "RHEL-08-000003", "status": "CONFIRMED_FAIL", "cat": "CAT II"},
                ],
            }), encoding="utf-8")
            curr = [
                {"id": "R1", "stig_id": "RHEL-08-000001", "status": "CONFIG_PASS_RUNTIME_FAIL", "cat": "CAT I"},
                {"id": "R2", "stig_id": "RHEL-08-000002", "status": "CONFIRMED_FAIL", "cat": "CAT II"},
            ]
            diff = compare_scans(curr, str(prior))
            self.assertEqual(len(diff["regressions"]), 2)
            self.assertEqual(len(diff["new_drift"]), 1)
            self.assertEqual(len(diff["removed"]), 1)

    def test_reporter_injection_neutralization_and_schemas(self) -> None:
        hostile = {
            "tool": "rhel-stig-probe",
            "version": "0.1.0",
            "timestamp_utc": "2026-12-19T17:00:00+00:00",
            "allow_intrusive": False,
            "host": {"hostname": "bad$(id)\n# injected", "pretty_name": "RHEL 9", "major_version": 9, "is_root": True},
            "summary": {"total": 1, "scored": 1, "compliance_pct": 0.0, "hardening_index": 0.0, "risk_score": 100.0, "by_status": {"CONFIRMED_FAIL": 1}, "by_cat": {"CAT I": {"total": 1, "open": 1, "pass": 0, "drift": 0}}, "by_domain": {"SSH": {"total": 1, "pass": 0, "open": 1, "drift": 0, "waived": 0}}},
            "findings": [{
                "id": "rule_1",
                "stig_id": "RHEL-09-255010",
                "vuln_id": "V-257980",
                "domain": "ssh\n    - name: injected",
                "title": "Bad $(uname) `id` </script><script>alert(1)</script>",
                "severity": "high",
                "cat": "CAT I",
                "status": "CONFIRMED_FAIL",
                "config_state": "FAIL",
                "runtime_state": "FAIL",
                "source": "SCAP+PROBE",
                "evidence": "=cmd|' /C calc'!A0\x00\x07",
                "remediation": "Run {{ 1+1 }} && $(touch /tmp/x)",
                "cci_ids": ["CCI-000366"],
                "waiver": None,
            }],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            write_csv_report(hostile, str(p / "r.csv"))
            write_remediation_sh(hostile, str(p / "r.sh"))
            write_remediation_ansible(hostile, str(p / "r.yml"))
            write_ckl(hostile, str(p / "r.ckl"))
            write_cklb(hostile, str(p / "r.cklb"))
            write_ohdf(hostile, str(p / "r.ohdf.json"))
            write_oscal_ar(hostile, str(p / "r.oscal.json"))
            write_oscal_poam(hostile.get("findings", []), hostile, p / "r_poam.oscal.json")
            write_sarif(hostile.get("findings", []), hostile, p / "r.sarif.json")
            write_html_report(hostile, str(p / "r.html"))

            # CSV formula neutralized
            self.assertIn("'=cmd|", (p / "r.csv").read_text(encoding="utf-8"))
            # Shell script single-quoted & newline stripped
            sh_txt = (p / "r.sh").read_text(encoding="utf-8")
            self.assertNotIn("\n# injected |", sh_txt)
            self.assertIn("'Bad $(uname)", sh_txt)
            # Ansible YAML has neutralized Jinja2 & sanitized tag
            yml_txt = (p / "r.yml").read_text(encoding="utf-8")
            self.assertNotIn("{{ 1+1 }}", yml_txt)
            self.assertNotIn("\n    - name: injected", yml_txt)
            # XML stripped illegal control chars and parses cleanly
            ET.parse(str(p / "r.ckl"))
            # CKLB includes rule_id_src
            cklb = json.loads((p / "r.cklb").read_text(encoding="utf-8"))
            self.assertEqual(cklb["stigs"][0]["rules"][0]["rule_id_src"], "rule_1")
            # OSCAL 1.1.2 reason enum is valid 'fail'
            oscal = json.loads((p / "r.oscal.json").read_text(encoding="utf-8"))
            self.assertEqual(oscal["assessment-results"]["results"][0]["findings"][0]["target"]["status"]["reason"], "fail")
            # OSCAL POA&M includes open findings only, has required metadata fields
            poam = json.loads((p / "r_poam.oscal.json").read_text(encoding="utf-8"))
            poam_root = poam["plan-of-action-and-milestones"]
            self.assertIn("published", poam_root["metadata"])
            self.assertIn("last-modified", poam_root["metadata"])
            self.assertEqual(poam_root["metadata"]["oscal-version"], "1.1.2")
            self.assertGreater(len(poam_root["poam-items"]), 0)
            self.assertEqual(len(poam_root["poam-items"]), len(poam_root["risks"]))
            self.assertEqual(len(poam_root["poam-items"]), len(poam_root["observations"]))
            # SARIF 2.1.0 has required structure
            sarif = json.loads((p / "r.sarif.json").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "rhel-stig-probe")
            self.assertGreater(len(run["tool"]["driver"]["rules"]), 0)
            self.assertGreater(len(run["results"]), 0)
            self.assertEqual(run["results"][0]["level"], "error")  # CAT I -> error
            # HTML has no raw </script> breakout and no https:// CDN refs
            html_txt = (p / "r.html").read_text(encoding="utf-8")
            self.assertNotIn("</script><script>alert(1)", html_txt)
            self.assertNotIn("https://", html_txt)

    def test_evidence_bundle_roundtrip(self) -> None:
        from rhel_stig_probe.bundle import create_evidence_bundle, verify_evidence_bundle
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            f1 = p / "a.txt"
            f2 = p / "b.json"
            f1.write_text("hello", encoding="utf-8")
            f2.write_text("{}", encoding="utf-8")
            bp = str(p / "ev.tar.gz")
            out, _ = create_evidence_bundle([f1, f2], bp, metadata={"host": "rhel9"})
            ok, errs = verify_evidence_bundle(out)
            self.assertTrue(ok)
            self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
