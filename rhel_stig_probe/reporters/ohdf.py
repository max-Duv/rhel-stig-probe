from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List


def _ohdf_status(status: str) -> str:
    s = (status or "").upper()
    if s == "VERIFIED_PASS":
        return "passed"
    if s == "WAIVED":
        return "passed"
    if s == "NOT_APPLICABLE":
        return "not applicable"
    if s in ("CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"):
        return "failed"
    return "skipped"


def _impact_float(cat: str) -> float:
    c = (cat or "").upper()
    if c == "CAT I":
        return 0.7
    if c == "CAT III":
        return 0.3
    return 0.5


def write_ohdf(doc: Dict[str, Any], path: str) -> None:
    """Exports MITRE SAF / Heimdall-compatible OHDF (Open Heimdall Data Format) JSON."""
    host = doc.get("host", {})
    controls: List[Dict[str, Any]] = []
    for f in doc.get("findings", []):
        finding_status = str(f.get("status", ""))
        res_status = _ohdf_status(finding_status)
        control: Dict[str, Any] = {
            "id": str(f.get("stig_id") or f.get("id")),
            "title": str(f.get("title", "")),
            "desc": str(f.get("evidence", "")),
            "impact": _impact_float(str(f.get("cat", "CAT II"))),
            "refs": [{"ref": str(f.get("vuln_id", ""))}],
            "tags": {
                "severity": str(f.get("severity", "medium")),
                "cci": list(f.get("cci_ids") or []),
                "domain": str(f.get("domain", "SYSTEM")),
                "config_state": str(f.get("config_state", "")),
                "runtime_state": str(f.get("runtime_state", "")),
                "stig_probe_status": finding_status,
                "fix": str(f.get("remediation", "")),
            },
            "code": "",
            "source_location": {},
            "results": [
                {
                    "status": res_status,
                    "code_desc": f"{f.get('title', '')} [{finding_status}]",
                    "message": str(f.get("evidence", "")),
                    "run_time": 0.01,
                    "start_time": str(doc.get("timestamp_utc", "")),
                }
            ],
        }
        waiver = f.get("waiver")
        if finding_status.upper() == "WAIVED" and isinstance(waiver, dict):
            control["waiver_data"] = {
                "expiration_date": str(waiver.get("expires", "")),
                "justification": str(waiver.get("reason", "Approved exception")),
                "run": {
                    "summary": f"Waived by {waiver.get('approver', 'ISSM')} (expires {waiver.get('expires', 'N/A')})",
                },
            }
        controls.append(control)

    ohdf = {
        "platform": {
            "name": str(host.get("pretty_name", "RHEL")),
            "release": str(host.get("os_version", "")),
            "target_id": str(host.get("hostname", "unknown")),
        },
        "profiles": [
            {
                "name": "rhel-stig-probe",
                "version": str(doc.get("version", "0.1.0")),
                "title": f"RHEL {host.get('major_version') or 8} STIG Active Probe Profile",
                "summary": "Combined OpenSCAP/XCCDF + active runtime drift validation",
                "supports": [{"os-family": "redhat"}],
                "attributes": [],
                "groups": [],
                "controls": controls,
                "sha256": "",
            }
        ],
        "statistics": {
            "duration": 0.1,
        },
        "version": "1.0.0",
    }
    Path(path).write_text(json.dumps(ohdf, indent=2), encoding="utf-8")
