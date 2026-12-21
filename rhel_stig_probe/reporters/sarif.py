from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from ..nist_map import get_nist_controls, get_baseline


def _sarif_level(cat: str) -> str:
    c = (cat or "").upper()
    if c == "CAT I":
        return "error"
    if c == "CAT III":
        return "note"
    return "warning"


def write_sarif(findings: list, doc: Dict[str, Any], path: Path) -> None:
    """Exports SARIF 2.1.0 JSON for GitHub Code Scanning / DevSecOps integration."""
    version = str(doc.get("version", "0.1.0"))

    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = str(f.get("stig_id") or f.get("id") or "UNKNOWN")
        title = str(f.get("title") or rule_id)
        cat = str(f.get("cat") or "CAT II")
        status = str(f.get("status") or "")
        evidence = str(f.get("evidence") or "")

        cci_ids = f.get("cci_ids") or []
        nist_ctrls = get_nist_controls(cci_ids)
        nist_baselines = [get_baseline(c) for c in nist_ctrls if get_baseline(c) != "NONE"]

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": title},
                "fullDescription": {"text": title},
                "defaultConfiguration": {"level": _sarif_level(cat)},
                "properties": {
                    "severity": cat,
                    "stig-id": str(f.get("stig_id") or ""),
                    "vuln-id": str(f.get("vuln_id") or ""),
                    "nist-controls": nist_ctrls,
                    "nist-baselines": sorted(set(nist_baselines)),
                },
            }

        msg_parts = [f"[{status}]"]
        if evidence:
            msg_parts.append(evidence[:500])
        remediation = str(f.get("remediation") or "")
        if remediation:
            msg_parts.append(f"Remediation: {remediation[:300]}")

        results.append({
            "ruleId": rule_id,
            "ruleIndex": list(rules_map.keys()).index(rule_id),
            "level": _sarif_level(cat),
            "message": {"text": " — ".join(msg_parts)},
            "properties": {
                "status": status,
                "domain": str(f.get("domain") or ""),
                "config_state": str(f.get("config_state") or ""),
                "runtime_state": str(f.get("runtime_state") or ""),
                "source": str(f.get("source") or ""),
            },
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rhel-stig-probe",
                    "version": version,
                    "semanticVersion": version,
                    "informationUri": "https://github.com/max-Duv/rhel-stig-probe",
                    "rules": list(rules_map.values()),
                },
            },
            "results": results,
        }],
    }
    path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
