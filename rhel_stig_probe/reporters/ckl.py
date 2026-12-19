from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict

_ILLEGAL_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean_xml(val: Any) -> str:
    return _ILLEGAL_XML_CHARS.sub("", "" if val is None else str(val))


def _indent_xml(elem: ET.Element, level: int = 0) -> None:
    """Python 3.8+ compatible XML pretty-printer."""
    i = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "  "
        for child in elem:
            _indent_xml(child, level + 1)
        if not child.tail or not child.tail.strip():
            child.tail = i
    if level and (not elem.tail or not elem.tail.strip()):
        elem.tail = i


def _to_ckl_status(status: str) -> str:
    s = (status or "").upper()
    if s in ("VERIFIED_PASS", "WAIVED"):
        return "NotAFinding"
    if s == "NOT_APPLICABLE":
        return "Not_Applicable"
    if s in ("CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"):
        return "Open"
    return "Not_Reviewed"


def _to_cklb_status(status: str) -> str:
    s = (status or "").upper()
    if s in ("VERIFIED_PASS", "WAIVED"):
        return "not_a_finding"
    if s == "NOT_APPLICABLE":
        return "not_applicable"
    if s in ("CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"):
        return "open"
    return "not_reviewed"


def _add_stig_data(vuln: ET.Element, attr: str, value: str) -> None:
    sd = ET.SubElement(vuln, "STIG_DATA")
    va = ET.SubElement(sd, "VULN_ATTRIBUTE")
    va.text = attr
    ad = ET.SubElement(sd, "ATTRIBUTE_DATA")
    ad.text = _clean_xml(value)


def write_ckl(doc: Dict[str, Any], path: str) -> None:
    """Exports DISA STIG Viewer 2.x .ckl XML checklist (Python 3.8+ compatible)."""
    host = doc.get("host", {})
    root = ET.Element("CHECKLIST")
    asset = ET.SubElement(root, "ASSET")
    for tag, val in (
        ("ROLE", "None"),
        ("ASSET_TYPE", "Computing"),
        ("HOST_NAME", _clean_xml(host.get("hostname", "unknown"))),
        ("HOST_IP", ""),
        ("HOST_MAC", ""),
        ("HOST_FQDN", _clean_xml(host.get("hostname", "unknown"))),
        ("TARGET_COMMENT", _clean_xml(host.get("pretty_name", "RHEL"))),
        ("TECH_AREA", ""),
        ("TARGET_KEY", "0"),
        ("WEB_OR_DATABASE", "false"),
        ("WEB_DB_SITE", ""),
        ("WEB_DB_INSTANCE", ""),
    ):
        el = ET.SubElement(asset, tag)
        el.text = val

    stigs = ET.SubElement(root, "STIGS")
    istig = ET.SubElement(stigs, "iSTIG")
    stig_info = ET.SubElement(istig, "STIG_INFO")
    major = host.get("major_version") or 8
    for name, val in (
        ("version", "1"),
        ("classification", "UNCLASSIFIED"),
        ("releaseinfo", "Active Runtime Probe"),
        ("title", f"Red Hat Enterprise Linux {major} STIG (Active Probe)"),
        ("stigid", f"RHEL_{major}_STIG"),
        ("uuid", str(uuid.uuid4())),
    ):
        si = ET.SubElement(stig_info, "SI_DATA")
        sn = ET.SubElement(si, "SID_NAME")
        sn.text = name
        sd = ET.SubElement(si, "SID_DATA")
        sd.text = val

    for f in doc.get("findings", []):
        vuln = ET.SubElement(istig, "VULN")
        _add_stig_data(vuln, "Vuln_Num", f.get("vuln_id", "V-000000"))
        _add_stig_data(vuln, "Severity", f.get("severity", "medium"))
        _add_stig_data(vuln, "Group_Title", f.get("domain", "SYSTEM"))
        _add_stig_data(vuln, "Rule_ID", f.get("id", ""))
        _add_stig_data(vuln, "Rule_Ver", f.get("stig_id", ""))
        _add_stig_data(vuln, "Rule_Title", f.get("title", ""))
        _add_stig_data(vuln, "Vuln_Discuss", "")
        _add_stig_data(vuln, "Check_Content", "")
        _add_stig_data(vuln, "Fix_Text", f.get("remediation", ""))
        _add_stig_data(vuln, "Weight", "10.0")
        _add_stig_data(vuln, "Class", "Unclass")
        for cci in f.get("cci_ids") or []:
            _add_stig_data(vuln, "CCI_REF", cci)

        st_el = ET.SubElement(vuln, "STATUS")
        st_el.text = _to_ckl_status(str(f.get("status", "")))

        waiver = f.get("waiver")
        comment = f"Status={f.get('status')} (config={f.get('config_state')}, runtime={f.get('runtime_state')})"
        if waiver:
            comment += f" | WAIVER: {waiver.get('reason')} (approver={waiver.get('approver')}, exp={waiver.get('expires')})"
        fd = ET.SubElement(vuln, "FINDING_DETAILS")
        fd.text = _clean_xml(f.get("evidence", ""))
        cm = ET.SubElement(vuln, "COMMENTS")
        cm.text = _clean_xml(comment)
        ET.SubElement(vuln, "SEVERITY_OVERRIDE").text = ""
        ET.SubElement(vuln, "SEVERITY_JUSTIFICATION").text = ""

    if hasattr(ET, "indent"):
        ET.indent(root, space="  ")
    else:
        _indent_xml(root)
    Path(path).write_text('<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode"), encoding="utf-8")


def write_cklb(doc: Dict[str, Any], path: str) -> None:
    """Exports DISA STIG Viewer 3.x .cklb JSON checklist (with rule_id_src for STIG Manager)."""
    host = doc.get("host", {})
    major = host.get("major_version") or 8
    ts_date = str(doc.get("timestamp_utc", ""))[:10]
    rules = []
    for f in doc.get("findings", []):
        raw_rid = str(f.get("id") or "")
        waiver = f.get("waiver")
        comments = f"Status={f.get('status')} | config={f.get('config_state')} | runtime={f.get('runtime_state')}"
        if waiver:
            comments += f" | WAIVER: {waiver.get('reason')} (expires {waiver.get('expires')})"
        rules.append({
            "uuid": str(uuid.uuid4()),
            "group_id": str(f.get("vuln_id") or "V-000000"),
            "group_title": str(f.get("domain") or "SYSTEM"),
            "rule_id": raw_rid,
            "rule_id_src": raw_rid,
            "rule_version": str(f.get("stig_id") or ""),
            "rule_title": str(f.get("title") or ""),
            "severity": str(f.get("severity") or "medium"),
            "weight": "10.0",
            "classification": "Unclass",
            "status": _to_cklb_status(str(f.get("status") or "")),
            "finding_details": str(f.get("evidence") or ""),
            "comments": comments,
            "discussion": "",
            "check_content": "",
            "fix_text": str(f.get("remediation") or ""),
            "ccis": list(f.get("cci_ids") or []),
            "overrides": {},
            "severity_override": "",
            "severity_override_justification": "",
        })

    cklb = {
        "title": f"RHEL {major} STIG Active Probe Checklist",
        "id": str(uuid.uuid4()),
        "cklb_version": "1.0",
        "target_data": {
            "target_type": "Computing",
            "host_name": str(host.get("hostname", "unknown")),
            "ip_address": "",
            "mac_address": "",
            "fqdn": str(host.get("hostname", "unknown")),
            "comments": str(host.get("pretty_name", "")),
            "role": "None",
            "technology_area": "",
            "target_key": "0",
            "web_or_database": False,
        },
        "stigs": [
            {
                "stig_name": f"Red Hat Enterprise Linux {major} STIG",
                "display_name": f"RHEL {major} STIG",
                "stig_id": f"RHEL_{major}_STIG",
                "version": "1",
                "release_info": "Active Runtime Probe",
                "releaseDate": ts_date,
                "uuid": str(uuid.uuid4()),
                "rules": rules,
            }
        ],
    }
    Path(path).write_text(json.dumps(cklb, indent=2), encoding="utf-8")
