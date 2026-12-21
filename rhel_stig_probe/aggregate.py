"""Fleet aggregation: merge multiple scan JSON files into a cross-host summary."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

OPEN_STATES = {
    "CONFIRMED_FAIL",
    "CONFIG_PASS_RUNTIME_FAIL",
    "RUNTIME_PASS_CONFIG_FAIL",
    "MANUAL_REVIEW",
}
PASS_STATES = {"VERIFIED_PASS"}
NA_STATES = {"NOT_APPLICABLE"}


def _load_scan(path: str) -> Dict[str, Any]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise ValueError(f"Invalid scan JSON (missing 'findings' list): {path}")
    return doc


def aggregate_scans(scan_paths: List[str]) -> Dict[str, Any]:
    if not scan_paths:
        return {
            "hosts": [],
            "fleet_compliance_pct": 0.0,
            "fleet_hardening_index": 0.0,
            "total_hosts": 0,
            "stig_breakdown": {},
            "systemic": [],
            "outliers": [],
        }

    hosts: List[Dict[str, Any]] = []
    # stig_id -> {title, severity, cat, pass_hosts[], fail_hosts[], na_hosts[]}
    breakdown: Dict[str, Dict[str, Any]] = {}

    for path in scan_paths:
        doc = _load_scan(path)
        hostname = doc.get("host", {}).get("hostname", Path(path).stem)
        summary = doc.get("summary", {})
        hosts.append({
            "hostname": hostname,
            "scan_file": str(path),
            "compliance_pct": summary.get("compliance_pct", 0.0),
            "hardening_index": summary.get("hardening_index", 0.0),
            "total_findings": summary.get("total", 0),
        })

        for f in doc["findings"]:
            stig_id = f.get("stig_id") or f.get("id", "UNKNOWN")
            status = f.get("status", "")

            if stig_id not in breakdown:
                breakdown[stig_id] = {
                    "title": f.get("title", ""),
                    "severity": f.get("severity", ""),
                    "cat": f.get("cat", ""),
                    "pass_hosts": [],
                    "fail_hosts": [],
                    "na_hosts": [],
                }

            entry = breakdown[stig_id]
            if status in PASS_STATES:
                entry["pass_hosts"].append(hostname)
            elif status in OPEN_STATES:
                entry["fail_hosts"].append(hostname)
            elif status in NA_STATES:
                entry["na_hosts"].append(hostname)

    total_hosts = len(hosts)
    comp_values = [h["compliance_pct"] for h in hosts]
    hi_values = [h["hardening_index"] for h in hosts]
    fleet_compliance = round(sum(comp_values) / len(comp_values), 1) if comp_values else 0.0
    fleet_hardening = round(sum(hi_values) / len(hi_values), 1) if hi_values else 0.0

    systemic = []
    outliers = []
    threshold = total_hosts / 2.0

    for stig_id, info in sorted(breakdown.items()):
        fail_count = len(info["fail_hosts"])
        if fail_count > threshold:
            systemic.append(stig_id)
        elif fail_count == 1:
            outliers.append(stig_id)

    return {
        "total_hosts": total_hosts,
        "fleet_compliance_pct": fleet_compliance,
        "fleet_hardening_index": fleet_hardening,
        "hosts": hosts,
        "stig_breakdown": breakdown,
        "systemic": systemic,
        "outliers": outliers,
    }


def write_fleet_json(result: Dict[str, Any], path: str) -> None:
    Path(path).write_text(json.dumps(result, indent=2), encoding="utf-8")


def write_fleet_csv(result: Dict[str, Any], path: str) -> None:
    breakdown = result.get("stig_breakdown", {})
    total_hosts = result.get("total_hosts", 1) or 1

    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow([
        "stig_id", "title", "severity", "cat",
        "hosts_pass", "hosts_fail", "hosts_na", "pct_compliant",
    ])

    for stig_id in sorted(breakdown.keys()):
        info = breakdown[stig_id]
        n_pass = len(info["pass_hosts"])
        n_fail = len(info["fail_hosts"])
        n_na = len(info["na_hosts"])
        scored = n_pass + n_fail
        pct = round((n_pass / scored) * 100.0, 1) if scored else 0.0
        writer.writerow([
            stig_id,
            info["title"],
            info["severity"],
            info["cat"],
            n_pass,
            n_fail,
            n_na,
            pct,
        ])

    Path(path).write_text(buf.getvalue(), encoding="utf-8")
