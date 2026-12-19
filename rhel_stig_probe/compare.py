from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

OPEN_STATES = {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}
DRIFT_STATES = {"CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}


def _finding_key(item: Dict[str, Any]) -> str:
    """Key by stig_id for stable cross-version comparison, falling back to raw id."""
    stig_id = str(item.get("stig_id") or "").strip()
    return stig_id if stig_id else str(item["id"])


def compare_scans(current_findings: List[Dict[str, Any]], prior_json_path: str) -> Dict[str, Any]:
    prior_doc = json.loads(Path(prior_json_path).read_text(encoding="utf-8"))
    if not isinstance(prior_doc, dict):
        raise ValueError(f"Prior scan JSON must be an object: {prior_json_path}")
    prior_list = prior_doc.get("findings")
    if not isinstance(prior_list, list):
        raise ValueError(f"Prior scan JSON missing valid 'findings' list: {prior_json_path}")

    prior_map: Dict[str, Dict[str, Any]] = {}
    for item in prior_list:
        if not isinstance(item, dict) or "id" not in item or "status" not in item:
            raise ValueError(f"Prior finding entry missing required 'id'/'status' keys: {prior_json_path}")
        prior_map[_finding_key(item)] = item

    curr_map: Dict[str, Dict[str, Any]] = {}
    for item in current_findings:
        if not isinstance(item, dict) or "id" not in item or "status" not in item:
            raise ValueError("Current finding entry missing required 'id'/'status' keys")
        curr_map[_finding_key(item)] = item

    regressions: List[Dict[str, Any]] = []
    remediated: List[Dict[str, Any]] = []
    new_drift: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    unchanged_open = 0

    for fid, curr in curr_map.items():
        cs = str(curr["status"])
        prev = prior_map.get(fid)
        if not prev:
            if cs in OPEN_STATES:
                regressions.append({"id": fid, "stig_id": curr.get("stig_id", fid), "from": "NEW", "to": cs, "cat": curr.get("cat", "")})
            if cs in DRIFT_STATES:
                new_drift.append({"id": fid, "stig_id": curr.get("stig_id", fid), "from": "NEW", "to": cs, "cat": curr.get("cat", "")})
            continue

        ps = str(prev["status"])
        if ps != cs and cs in DRIFT_STATES:
            new_drift.append({"id": fid, "stig_id": curr.get("stig_id", fid), "from": ps, "to": cs, "cat": curr.get("cat", "")})

        if ps in {"VERIFIED_PASS", "WAIVED", "MANUAL_REVIEW", "NEEDS_PRIVILEGE"} and cs in OPEN_STATES:
            regressions.append({"id": fid, "stig_id": curr.get("stig_id", fid), "from": ps, "to": cs, "cat": curr.get("cat", "")})
        elif ps in OPEN_STATES and cs == "VERIFIED_PASS":
            remediated.append({"id": fid, "stig_id": curr.get("stig_id", fid), "from": ps, "to": cs, "cat": curr.get("cat", "")})
        elif ps in OPEN_STATES and cs in OPEN_STATES:
            unchanged_open += 1

    for fid, prev in prior_map.items():
        if fid not in curr_map:
            removed.append({"id": fid, "stig_id": prev.get("stig_id", fid), "from": str(prev["status"]), "to": "REMOVED", "cat": prev.get("cat", "")})

    return {
        "prior_file": str(prior_json_path),
        "prior_timestamp": prior_doc.get("timestamp_utc", ""),
        "regressions": regressions,
        "remediated": remediated,
        "new_drift": new_drift,
        "removed": removed,
        "unchanged_open": unchanged_open,
    }
