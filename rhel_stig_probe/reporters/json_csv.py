from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict

from ..nist_map import get_nist_controls, get_baseline
from ..stig_titles import get_stig_title


def _csv_safe(val: Any) -> str:
    """Neutralizes spreadsheet formula injection (Excel/LibreOffice Calc)."""
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def write_json_report(doc: Dict[str, Any], path: str) -> None:
    Path(path).write_text(json.dumps(doc, indent=2), encoding="utf-8")


def write_csv_report(doc: Dict[str, Any], path: str) -> None:
    findings = doc.get("findings", [])
    cols = [
        "id", "stig_id", "stig_title", "vuln_id", "cat", "domain", "status",
        "config_state", "runtime_state", "source", "title",
        "cci_ids", "nist_controls", "nist_baselines",
        "evidence", "remediation", "waiver_reason",
    ]
    with Path(path).open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for f in findings:
            waiver = f.get("waiver") or {}
            cci_ids = f.get("cci_ids") or []
            ctrls = get_nist_controls(cci_ids)
            baselines = [f"{c}:{get_baseline(c)}" for c in ctrls if get_baseline(c) != "NONE"]
            stig_id = f.get("stig_id", "")
            w.writerow({
                "id": _csv_safe(f.get("id", "")),
                "stig_id": _csv_safe(stig_id),
                "stig_title": _csv_safe(f.get("title") or get_stig_title(stig_id)),
                "vuln_id": _csv_safe(f.get("vuln_id", "")),
                "cat": _csv_safe(f.get("cat", "")),
                "domain": _csv_safe(f.get("domain", "")),
                "status": _csv_safe(f.get("status", "")),
                "config_state": _csv_safe(f.get("config_state", "")),
                "runtime_state": _csv_safe(f.get("runtime_state", "")),
                "source": _csv_safe(f.get("source", "")),
                "title": _csv_safe(f.get("title", "")),
                "cci_ids": _csv_safe(";".join(cci_ids)),
                "nist_controls": _csv_safe(";".join(ctrls)),
                "nist_baselines": _csv_safe(";".join(baselines)),
                "evidence": _csv_safe(f.get("evidence", "")),
                "remediation": _csv_safe(f.get("remediation", "")),
                "waiver_reason": _csv_safe(waiver.get("reason", "")),
            })
