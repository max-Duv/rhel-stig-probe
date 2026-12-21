from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List

from ..nist_map import get_nist_controls, get_baseline


def write_oscal_ar(doc: Dict[str, Any], path: str) -> None:
    """Exports NIST OSCAL 1.1.2 Assessment Results JSON for cATO / RMF pipelines."""
    host = doc.get("host", {})
    ts = str(doc.get("timestamp_utc") or dt.datetime.now(dt.timezone.utc).isoformat())
    open_states = {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}

    observations: List[Dict[str, Any]] = []
    oscal_findings: List[Dict[str, Any]] = []

    for f in doc.get("findings", []):
        obs_uuid = str(uuid.uuid4())
        st = str(f.get("status", ""))
        observations.append({
            "uuid": obs_uuid,
            "title": f"{f.get('stig_id') or f.get('id') or 'UNKNOWN'}: {f.get('title') or ''}",
            "description": str(f.get("evidence") or ""),
            "methods": ["EXAMINE", "TEST"] if f.get("source") in ("SCAP+PROBE", "PROBE") else ["EXAMINE"],
            "types": ["finding" if st in open_states else "control-objective"],
            "collected": ts,
            "props": [
                {"name": "status", "value": st},
                {"name": "cat", "value": str(f.get("cat") or "")},
                {"name": "domain", "value": str(f.get("domain") or "")},
                {"name": "config_state", "value": str(f.get("config_state") or "")},
                {"name": "runtime_state", "value": str(f.get("runtime_state") or "")},
            ] + [
                {"name": "control-id", "ns": "https://csrc.nist.gov/ns/sp800-53", "value": ctrl}
                for ctrl in get_nist_controls(f.get("cci_ids") or [])
            ] + [
                {"name": "baseline", "ns": "https://csrc.nist.gov/ns/sp800-53B", "value": f"{ctrl}:{get_baseline(ctrl)}"}
                for ctrl in get_nist_controls(f.get("cci_ids") or [])
                if get_baseline(ctrl) != "NONE"
            ],
        })
        if st in open_states:
            oscal_findings.append({
                "uuid": str(uuid.uuid4()),
                "title": str(f.get("title") or ""),
                "description": f"[{f.get('cat')}] {f.get('stig_id')} ({st}): {f.get('evidence') or ''}",
                "target": {
                    "type": "objective-id",
                    "target-id": str(f.get("stig_id") or f.get("id") or "UNKNOWN"),
                    "status": {"state": "not-satisfied", "reason": "fail"},
                    "props": [{"name": "probe_status", "value": st}],
                },
                "related-observations": [{"observation-uuid": obs_uuid}],
            })

    ar = {
        "assessment-results": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": f"RHEL STIG Probe Assessment Results — {host.get('hostname', 'host')}",
                "last-modified": ts,
                "published": ts,
                "version": str(doc.get("version", "0.1.0")),
                "oscal-version": "1.1.2",
            },
            "import-ap": {"href": "#local-rhel-stig-probe"},
            "results": [
                {
                    "uuid": str(uuid.uuid4()),
                    "title": f"Active Runtime Probe Result ({host.get('hostname', 'host')})",
                    "description": f"Host: {host.get('pretty_name', 'RHEL')}; score={doc.get('summary', {}).get('compliance_pct', 0)}%",
                    "start": ts,
                    "reviewed-controls": {
                        "control-selections": [
                            {
                                "description": "RHEL 8/9+ DISA STIG CAT I-III + active runtime probes",
                                "include-all": {},
                            }
                        ]
                    },
                    "observations": observations,
                    "findings": oscal_findings,
                }
            ],
        }
    }
    Path(path).write_text(json.dumps(ar, indent=2), encoding="utf-8")
