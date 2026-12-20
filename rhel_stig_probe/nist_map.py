"""NIST 800-53 Rev 5 control family mapping via CCI IDs."""
from __future__ import annotations

from typing import Dict, List, Set

OPEN_STATES = {
    "CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL",
    "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW",
}
PASS_STATES = {"VERIFIED_PASS"}
WAIVED_STATES = {"WAIVED"}

CCI_TO_CONTROL: Dict[str, str] = {
    # AC — Access Control
    "CCI-000044": "AC-7",
    "CCI-000048": "AC-8",
    "CCI-000050": "AC-8",
    "CCI-000054": "AC-8",
    "CCI-000056": "AC-17(1)",
    "CCI-000057": "AC-11",
    "CCI-000058": "AC-11(1)",
    "CCI-000068": "AC-17(2)",
    "CCI-000213": "AC-3",
    "CCI-000764": "IA-2",
    "CCI-000765": "IA-2(1)",
    "CCI-000766": "IA-2(2)",
    "CCI-000767": "IA-2(3)",
    "CCI-000768": "IA-2(4)",
    "CCI-000770": "IA-2",
    "CCI-000778": "IA-3",
    "CCI-001682": "AC-2(2)",
    "CCI-001941": "IA-2(8)",
    "CCI-001942": "IA-2(9)",
    "CCI-002038": "IA-11",
    "CCI-002235": "AC-6(10)",
    "CCI-002361": "AC-12",
    "CCI-002038": "IA-11",
    # AU — Audit and Accountability
    "CCI-000130": "AU-3",
    "CCI-000131": "AU-3",
    "CCI-000132": "AU-3",
    "CCI-000133": "AU-3",
    "CCI-000134": "AU-3",
    "CCI-000135": "AU-3(1)",
    "CCI-000136": "AU-3(1)",
    "CCI-000154": "AU-6",
    "CCI-000158": "AU-7",
    "CCI-000162": "AU-9",
    "CCI-000163": "AU-9",
    "CCI-000164": "AU-9",
    "CCI-000169": "AU-12",
    "CCI-000171": "AU-12",
    "CCI-000172": "AU-12",
    "CCI-001403": "AC-2(4)",
    "CCI-001404": "AC-2(4)",
    "CCI-001405": "AC-2(4)",
    "CCI-001464": "AU-4(1)",
    "CCI-001487": "AU-3",
    "CCI-001493": "AU-9",
    "CCI-001494": "AU-9",
    "CCI-001495": "AU-9",
    "CCI-001496": "AU-9(3)",
    "CCI-001814": "CM-5(1)",
    "CCI-001844": "AU-3(1)",
    "CCI-001855": "AU-5(1)",
    "CCI-001858": "AU-5(2)",
    # CM — Configuration Management
    "CCI-000336": "CM-3",
    "CCI-000366": "CM-6",
    "CCI-001764": "CM-7(2)",
    "CCI-001774": "CM-7(5)",
    "CCI-001812": "CM-11",
    "CCI-001813": "CM-5(1)",
    # IA — Identification and Authentication
    "CCI-000192": "IA-5(1)",
    "CCI-000193": "IA-5(1)",
    "CCI-000194": "IA-5(1)",
    "CCI-000195": "IA-5(1)",
    "CCI-000196": "IA-5(1)",
    "CCI-000197": "IA-5(1)",
    "CCI-000198": "IA-5(1)",
    "CCI-000199": "IA-5(1)",
    "CCI-000200": "IA-5(1)",
    "CCI-000205": "IA-5(1)",
    "CCI-000803": "IA-7",
    "CCI-004066": "IA-5(1)",
    # MA — Maintenance
    "CCI-002890": "MA-4(6)",
    "CCI-003123": "MA-4(6)",
    # MP — Media Protection
    "CCI-001199": "SC-28",
    # SC — System and Communications Protection
    "CCI-001133": "SC-10",
    "CCI-001453": "AC-17(2)",
    "CCI-002385": "SC-5",
    "CCI-002418": "SC-8",
    "CCI-002420": "SC-8(1)",
    "CCI-002421": "SC-8(1)",
    "CCI-002422": "SC-8(2)",
    "CCI-002450": "SC-13",
    "CCI-002476": "SC-28(1)",
    # SI — System and Information Integrity
    "CCI-001314": "SI-11",
    "CCI-001297": "SI-6",
    "CCI-002605": "SI-2(5)",
    "CCI-002617": "SI-2(6)",
    "CCI-002696": "SI-6",
    "CCI-002699": "SI-6",
    "CCI-002702": "SI-7(1)",
}

CONTROL_FAMILIES: Dict[str, str] = {
    "AC": "Access Control",
    "AT": "Awareness and Training",
    "AU": "Audit and Accountability",
    "CA": "Assessment, Authorization, and Monitoring",
    "CM": "Configuration Management",
    "CP": "Contingency Planning",
    "IA": "Identification and Authentication",
    "IR": "Incident Response",
    "MA": "Maintenance",
    "MP": "Media Protection",
    "PE": "Physical and Environmental Protection",
    "PL": "Planning",
    "PM": "Program Management",
    "PS": "Personnel Security",
    "PT": "PII Processing and Transparency",
    "RA": "Risk Assessment",
    "SA": "System and Services Acquisition",
    "SC": "System and Communications Protection",
    "SI": "System and Information Integrity",
    "SR": "Supply Chain Risk Management",
}


def get_nist_controls(cci_ids: List[str]) -> List[str]:
    controls: Set[str] = set()
    for cci in cci_ids:
        ctrl = CCI_TO_CONTROL.get(cci)
        if ctrl:
            controls.add(ctrl)
    return sorted(controls)


def get_control_family(control: str) -> str:
    prefix = control.split("-")[0] if "-" in control else control
    return CONTROL_FAMILIES.get(prefix, f"Unknown ({prefix})")


def nist_summary(findings: List[dict]) -> Dict[str, dict]:
    families: Dict[str, dict] = {}
    for f in findings:
        cci_ids = f.get("cci_ids", [])
        status = f.get("classification", "")
        controls = get_nist_controls(cci_ids)
        if not controls:
            controls = ["UNMAPPED"]
        seen_families: Set[str] = set()
        for ctrl in controls:
            fam_code = ctrl.split("-")[0] if ctrl != "UNMAPPED" else "UNMAPPED"
            if fam_code in seen_families:
                continue
            seen_families.add(fam_code)
            fam_name = get_control_family(ctrl) if ctrl != "UNMAPPED" else "Unmapped Controls"
            if fam_code not in families:
                families[fam_code] = {
                    "family": fam_name,
                    "controls": set(),
                    "open": 0,
                    "pass": 0,
                    "waived": 0,
                    "other": 0,
                    "total": 0,
                }
            families[fam_code]["total"] += 1
            if ctrl != "UNMAPPED":
                families[fam_code]["controls"].add(ctrl)
            if status in OPEN_STATES:
                families[fam_code]["open"] += 1
            elif status in PASS_STATES:
                families[fam_code]["pass"] += 1
            elif status in WAIVED_STATES:
                families[fam_code]["waived"] += 1
            else:
                families[fam_code]["other"] += 1

    for v in families.values():
        v["controls"] = sorted(v["controls"])
    return dict(sorted(families.items()))
