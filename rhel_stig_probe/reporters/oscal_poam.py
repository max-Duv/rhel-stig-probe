from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List

from ..nist_map import get_nist_controls, get_baseline, get_171_requirements


_OPEN_STATES = frozenset({
    "CONFIRMED_FAIL",
    "CONFIG_PASS_RUNTIME_FAIL",
    "RUNTIME_PASS_CONFIG_FAIL",
    "MANUAL_REVIEW",
    "NEEDS_PRIVILEGE",
})


def _risk_level(cat: str) -> str:
    c = (cat or "").upper()
    if c == "CAT I":
        return "high"
    if c == "CAT III":
        return "low"
    return "moderate"


def write_oscal_poam(findings: list, doc: Dict[str, Any], path: Path) -> None:
    """Exports NIST OSCAL 1.1.2 Plan of Action & Milestones JSON from open findings."""
    host = doc.get("host", {})
    ts = str(doc.get("timestamp_utc") or dt.datetime.now(dt.timezone.utc).isoformat())
    party_uuid = str(uuid.uuid4())

    observations: List[Dict[str, Any]] = []
    risks: List[Dict[str, Any]] = []
    poam_items: List[Dict[str, Any]] = []

    for f in findings:
        status = str(f.get("status", ""))
        if status not in _OPEN_STATES:
            continue

        obs_uuid = str(uuid.uuid4())
        risk_uuid = str(uuid.uuid4())
        stig_id = str(f.get("stig_id") or f.get("id") or "UNKNOWN")
        title = str(f.get("title") or "")
        cat = str(f.get("cat") or "CAT II")
        evidence = str(f.get("evidence") or "")

        observations.append({
            "uuid": obs_uuid,
            "title": f"{stig_id}: {title}",
            "description": evidence or f"Finding {stig_id} in state {status}",
            "methods": ["EXAMINE", "TEST"],
            "collected": ts,
            "props": [
                {"name": "status", "value": status},
                {"name": "domain", "value": str(f.get("domain") or "")},
                {"name": "config_state", "value": str(f.get("config_state") or "")},
                {"name": "runtime_state", "value": str(f.get("runtime_state") or "")},
            ],
        })

        risks.append({
            "uuid": risk_uuid,
            "title": f"Risk: {stig_id} — {title}",
            "description": f"[{cat}] {stig_id} is in state {status}.",
            "statement": evidence,
            "status": "open",
            "characterizations": [{
                "origin": {
                    "actors": [{"actor-uuid": party_uuid, "type": "tool"}],
                },
                "facets": [{
                    "name": "risk-level",
                    "system": "https://fedramp.gov",
                    "value": _risk_level(cat),
                }],
            }],
        })

        cci_ids = f.get("cci_ids") or []
        nist_ctrls = get_nist_controls(cci_ids)
        item_props = [
            {"name": "POAM-ID", "value": stig_id},
        ]
        for ctrl in nist_ctrls:
            item_props.append({"name": "control-id", "ns": "https://csrc.nist.gov/ns/sp800-53", "value": ctrl})
            bl = get_baseline(ctrl)
            if bl != "NONE":
                item_props.append({"name": "baseline", "ns": "https://csrc.nist.gov/ns/sp800-53B", "value": f"{ctrl}:{bl}"})
        reqs_171 = get_171_requirements(nist_ctrls)
        for r in reqs_171:
            item_props.append({"name": "requirement", "ns": "https://csrc.nist.gov/ns/sp800-171", "value": f"{r['requirement']}: {r['title']}"})

        poam_items.append({
            "uuid": str(uuid.uuid4()),
            "title": f"{stig_id}: {title}",
            "description": f"[{cat}] {status} — {evidence}" if evidence else f"[{cat}] {status}",
            "props": item_props,
            "related-observations": [{"observation-uuid": obs_uuid}],
            "associated-risks": [{"risk-uuid": risk_uuid}],
        })

    poam = {
        "plan-of-action-and-milestones": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": f"RHEL STIG POA&M — {host.get('hostname', 'host')}",
                "last-modified": ts,
                "published": ts,
                "version": "1.0",
                "oscal-version": "1.1.2",
                "roles": [{"id": "prepared-by", "title": "Prepared By"}],
                "parties": [{
                    "uuid": party_uuid,
                    "type": "tool",
                    "name": "rhel-stig-probe",
                    "props": [{"name": "version", "value": str(doc.get("version", "0.1.0"))}],
                }],
            },
            "import-ssp": {"href": "#local-ssp-ref"},
            "system-id": {
                "identifier-type": "https://ietf.org/rfc/rfc4122",
                "id": str(uuid.uuid4()),
            },
            "observations": observations,
            "risks": risks,
            "poam-items": poam_items,
        }
    }
    path.write_text(json.dumps(poam, indent=2), encoding="utf-8")
