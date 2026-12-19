from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List


OPEN_STATES = {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}
DRIFT_STATES = {"CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}


def _host_summary(doc: Dict[str, Any]) -> Dict[str, Any]:
    host = doc.get("host", {})
    summary = doc.get("summary", {})
    return {
        "hostname": host.get("hostname", "unknown"),
        "pretty_name": host.get("pretty_name", ""),
        "major_version": host.get("major_version"),
        "is_root": host.get("is_root", False),
        "timestamp_utc": doc.get("timestamp_utc", ""),
        "total": summary.get("total", 0),
        "compliance_pct": summary.get("compliance_pct", 0.0),
        "hardening_index": summary.get("hardening_index", 0.0),
        "risk_score": summary.get("risk_score", 0.0),
        "by_status": summary.get("by_status", {}),
        "by_cat": summary.get("by_cat", {}),
    }


def _count_open(summary: Dict[str, Any]) -> int:
    by_cat = summary.get("by_cat", {})
    return sum(c.get("open", 0) for c in by_cat.values())


def aggregate_reports(json_paths: List[str]) -> Dict[str, Any]:
    hosts: List[Dict[str, Any]] = []
    all_findings_by_stig: Dict[str, Dict[str, Any]] = {}

    for path in json_paths:
        raw = Path(path).read_text(encoding="utf-8")
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            raise ValueError(f"Not a valid scan JSON: {path}")
        hs = _host_summary(doc)
        hs["source_file"] = str(path)
        hosts.append(hs)

        hostname = hs["hostname"]
        for f in doc.get("findings", []):
            stig_id = str(f.get("stig_id") or f.get("id", ""))
            if stig_id not in all_findings_by_stig:
                all_findings_by_stig[stig_id] = {
                    "stig_id": stig_id,
                    "title": f.get("title", ""),
                    "cat": f.get("cat", ""),
                    "severity": f.get("severity", ""),
                    "domain": f.get("domain", ""),
                    "hosts_pass": [],
                    "hosts_fail": [],
                    "hosts_other": [],
                }
            entry = all_findings_by_stig[stig_id]
            status = str(f.get("status", "")).upper()
            if status == "VERIFIED_PASS":
                entry["hosts_pass"].append(hostname)
            elif status in OPEN_STATES:
                entry["hosts_fail"].append(hostname)
            else:
                entry["hosts_other"].append(hostname)

    total_hosts = len(hosts)
    if total_hosts == 0:
        return {"hosts": [], "fleet_summary": {}, "findings_across_hosts": []}

    avg_compliance = round(sum(h["compliance_pct"] for h in hosts) / total_hosts, 1)
    avg_hardening = round(sum(h["hardening_index"] for h in hosts) / total_hosts, 1)
    avg_risk = round(sum(h["risk_score"] for h in hosts) / total_hosts, 1)
    total_open = sum(_count_open(h) for h in hosts)
    worst_host = max(hosts, key=lambda h: h["risk_score"])
    best_host = min(hosts, key=lambda h: h["risk_score"])

    fleet_findings = []
    for entry in sorted(all_findings_by_stig.values(),
                        key=lambda e: (-len(e["hosts_fail"]), e["stig_id"])):
        fleet_findings.append({
            "stig_id": entry["stig_id"],
            "title": entry["title"],
            "cat": entry["cat"],
            "domain": entry["domain"],
            "fail_count": len(entry["hosts_fail"]),
            "pass_count": len(entry["hosts_pass"]),
            "total_hosts": total_hosts,
            "failing_hosts": entry["hosts_fail"],
        })

    return {
        "fleet_summary": {
            "total_hosts": total_hosts,
            "avg_compliance_pct": avg_compliance,
            "avg_hardening_index": avg_hardening,
            "avg_risk_score": avg_risk,
            "total_open_findings": total_open,
            "worst_host": worst_host["hostname"],
            "best_host": best_host["hostname"],
        },
        "hosts": hosts,
        "findings_across_hosts": fleet_findings,
    }
