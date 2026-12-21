"""SIEM-friendly output formats: JSON Lines, CEF, and RFC 5424 Syslog."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

_OPEN_STATES = {
    "CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL",
    "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW",
}

_CEF_SEV = {"CAT I": 10, "CAT II": 7, "CAT III": 3}
_SYSLOG_PRI = {"CAT I": 2, "CAT II": 4, "CAT III": 6}


def _cef_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", "")


def _syslog_clean(val: str) -> str:
    return val.replace("\n", " ").replace("\r", "").replace("\x00", "")


def write_jsonlines(doc: Dict[str, Any], path: str) -> None:
    findings = doc.get("findings", [])
    host = doc.get("host", {})
    ts = doc.get("timestamp_utc", "")
    with Path(path).open("w", encoding="utf-8") as fh:
        for f in findings:
            record = {
                "timestamp": ts,
                "hostname": host.get("hostname", ""),
                "os_id": host.get("os_id", ""),
                "os_version": host.get("os_version", ""),
                "stig_id": f.get("stig_id", ""),
                "vuln_id": f.get("vuln_id", ""),
                "probe_id": f.get("id", ""),
                "title": f.get("title", ""),
                "severity": f.get("severity", ""),
                "cat": f.get("cat", ""),
                "status": f.get("status", ""),
                "config_state": f.get("config_state", ""),
                "runtime_state": f.get("runtime_state", ""),
                "evidence": f.get("evidence", ""),
                "domain": f.get("domain", ""),
            }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def write_cef(doc: Dict[str, Any], path: str) -> None:
    findings = doc.get("findings", [])
    host = doc.get("host", {})
    version = doc.get("version", "0.0.0")
    hostname = host.get("hostname", "unknown")
    with Path(path).open("w", encoding="utf-8") as fh:
        for f in findings:
            cat = f.get("cat", "CAT II")
            status = f.get("status", "")
            sev = 0 if status == "VERIFIED_PASS" else _CEF_SEV.get(cat, 5)
            sid = _cef_escape(f.get("stig_id", ""))
            title = _cef_escape(f.get("title", ""))
            domain = _cef_escape(f.get("domain", ""))
            cfg = _cef_escape(f.get("config_state", ""))
            rt = _cef_escape(f.get("runtime_state", ""))
            ext = (
                f"src={hostname} cat={domain} "
                f"cs1={_cef_escape(status)} cs1Label=ComplianceStatus "
                f"cs2={cfg} cs2Label=ConfigState "
                f"cs3={rt} cs3Label=RuntimeState"
            )
            line = f"CEF:0|rhel-stig-probe|STIG Validator|{version}|{sid}|{title}|{sev}|{ext}"
            fh.write(line + "\n")


def write_syslog(doc: Dict[str, Any], path: str) -> None:
    findings = doc.get("findings", [])
    host = doc.get("host", {})
    ts = doc.get("timestamp_utc", "-")
    hostname = _syslog_clean(host.get("hostname", "-"))
    with Path(path).open("w", encoding="utf-8") as fh:
        for f in findings:
            cat = f.get("cat", "CAT II")
            status = f.get("status", "")
            pri = 6 if status == "VERIFIED_PASS" else _SYSLOG_PRI.get(cat, 6)
            # facility=4 (security/auth) << 3 | severity
            pri_val = (4 << 3) | pri
            sid = _syslog_clean(f.get("stig_id", "-"))
            domain = _syslog_clean(f.get("domain", ""))
            cfg = _syslog_clean(f.get("config_state", ""))
            rt = _syslog_clean(f.get("runtime_state", ""))
            sd = (
                f'[stig-probe@49152 status="{_syslog_clean(status)}" '
                f'cat="{cat}" domain="{domain}" '
                f'configState="{cfg}" runtimeState="{rt}"]'
            )
            msg = _syslog_clean(f.get("title", ""))
            line = f"<{pri_val}>1 {ts} {hostname} rhel-stig-probe - {sid} {sd} {msg}"
            fh.write(line + "\n")
