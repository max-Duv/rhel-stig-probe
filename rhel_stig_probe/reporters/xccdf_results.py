"""XCCDF Results XML writer — round-trip capability for STIG toolchain import."""
from __future__ import annotations

import datetime as dt
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List

XCCDF_NS = "http://checklists.nist.gov/xccdf/1.2"

_ILLEGAL_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean(val: Any) -> str:
    return _ILLEGAL_XML_CHARS.sub("", "" if val is None else str(val))


def _indent_xml(elem: ET.Element, level: int = 0) -> None:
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


def _to_xccdf_result(status: str) -> str:
    s = (status or "").upper()
    if s in ("VERIFIED_PASS", "WAIVED"):
        return "pass"
    if s in ("CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"):
        return "fail"
    if s == "NOT_APPLICABLE":
        return "notapplicable"
    if s == "NEEDS_PRIVILEGE":
        return "error"
    return "notchecked"


def write_xccdf_results(doc: Dict[str, Any], path: str) -> None:
    host = doc.get("host", {})
    major = host.get("major_version") or 8
    ts = doc.get("timestamp_utc", dt.datetime.now(dt.timezone.utc).isoformat())

    ET.register_namespace("", XCCDF_NS)
    root = ET.Element(f"{{{XCCDF_NS}}}TestResult")
    root.set("id", f"xccdf_rhel-stig-probe_testresult_{uuid.uuid4()}")
    root.set("version", doc.get("version", "0.3.0"))
    root.set("test-system", "rhel-stig-probe")
    root.set("start-time", ts)
    root.set("end-time", ts)

    bench = ET.SubElement(root, f"{{{XCCDF_NS}}}benchmark")
    bench.set("id", f"xccdf_stig_benchmark_RHEL_{major}")
    bench.set("href", "")

    title = ET.SubElement(root, f"{{{XCCDF_NS}}}title")
    title.text = f"RHEL {major} STIG Active Probe Results"

    target = ET.SubElement(root, f"{{{XCCDF_NS}}}target")
    target.text = _clean(host.get("hostname", "unknown"))

    target_addr = ET.SubElement(root, f"{{{XCCDF_NS}}}target-address")
    target_addr.text = ""

    facts = ET.SubElement(root, f"{{{XCCDF_NS}}}target-facts")
    for name, val in [
        ("urn:xccdf:fact:asset:identifier:host_name", host.get("hostname", "")),
        ("urn:xccdf:fact:asset:identifier:os_name", host.get("os_id", "")),
        ("urn:xccdf:fact:asset:identifier:os_version", host.get("os_version", "")),
    ]:
        fact = ET.SubElement(facts, f"{{{XCCDF_NS}}}fact")
        fact.set("name", name)
        fact.set("type", "string")
        fact.text = _clean(val)

    identity = ET.SubElement(root, f"{{{XCCDF_NS}}}identity")
    identity.set("authenticated", "true" if host.get("is_root") else "false")
    identity.set("privileged", "true" if host.get("is_root") else "false")
    identity.text = "root" if host.get("is_root") else "user"

    for f in doc.get("findings", []):
        rule_result = ET.SubElement(root, f"{{{XCCDF_NS}}}rule-result")
        rule_id = f.get("stig_id") or f.get("id") or "unknown"
        rule_result.set("idref", f"xccdf_stig_rule_{rule_id}")
        rule_result.set("severity", f.get("severity", "medium"))
        rule_result.set("time", ts)
        rule_result.set("weight", "10.0")

        result_el = ET.SubElement(rule_result, f"{{{XCCDF_NS}}}result")
        result_el.text = _to_xccdf_result(f.get("status", ""))

        for cci in f.get("cci_ids") or []:
            ident = ET.SubElement(rule_result, f"{{{XCCDF_NS}}}ident")
            ident.set("system", "http://cyber.mil/cci")
            ident.text = cci

        if f.get("evidence"):
            msg = ET.SubElement(rule_result, f"{{{XCCDF_NS}}}message")
            msg.set("severity", "info")
            msg.text = _clean(f["evidence"])

        check = ET.SubElement(rule_result, f"{{{XCCDF_NS}}}check")
        check.set("system", "http://rhel-stig-probe")
        check_content = ET.SubElement(check, f"{{{XCCDF_NS}}}check-content")
        parts = [
            f"config_state={f.get('config_state', 'NOT_CHECKED')}",
            f"runtime_state={f.get('runtime_state', 'NOT_CHECKED')}",
        ]
        if f.get("remediation"):
            parts.append(f"fix={f['remediation']}")
        check_content.text = _clean(" | ".join(parts))

    score = ET.SubElement(root, f"{{{XCCDF_NS}}}score")
    score.set("system", "urn:xccdf:scoring:default")
    summary = doc.get("summary", {})
    score.text = str(summary.get("compliance_pct", 0))

    if hasattr(ET, "indent"):
        ET.indent(root, space="  ")
    else:
        _indent_xml(root)
    xml_str = '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")
    Path(path).write_text(xml_str, encoding="utf-8")
