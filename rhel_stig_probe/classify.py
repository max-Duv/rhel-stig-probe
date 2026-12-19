from __future__ import annotations

from typing import Dict, List, Optional

from .models import ExceptionEntry, Finding, ProbeResult, ScapRuleResult, severity_to_cat

IGNORED_MATCH_KEYS = {"", "v-000000", "v-probe"}


def _classify_states(cfg: str, rt: str) -> str:
    c = (cfg or "NOT_CHECKED").upper()
    r = (rt or "NOT_CHECKED").upper()

    if c == "NOT_APPLICABLE" and r in ("NOT_APPLICABLE", "NOT_CHECKED", "NEEDS_PRIVILEGE"):
        return "NOT_APPLICABLE"
    if c == "NEEDS_PRIVILEGE" or r == "NEEDS_PRIVILEGE":
        if c == "FAIL" or r == "FAIL":
            return "CONFIRMED_FAIL"
        return "NEEDS_PRIVILEGE"
    if c == "PASS" and r == "PASS":
        return "VERIFIED_PASS"
    if c == "PASS" and r == "FAIL":
        return "CONFIG_PASS_RUNTIME_FAIL"
    if c == "FAIL" and r == "PASS":
        return "RUNTIME_PASS_CONFIG_FAIL"
    if c == "FAIL" or r == "FAIL":
        return "CONFIRMED_FAIL"
    if c == "PASS" and r == "NOT_CHECKED":
        return "VERIFIED_PASS"
    if r == "PASS" and c == "NOT_CHECKED":
        return "VERIFIED_PASS"
    return "MANUAL_REVIEW"


def _apply_waiver(finding: Finding, exceptions: Dict[str, ExceptionEntry]) -> Finding:
    for key in (finding.id, finding.stig_id, finding.vuln_id):
        if not key or key not in exceptions:
            continue
        ex = exceptions[key]
        # If the waiver was written for a specific RHEL version (rule_id starts
        # with "RHEL-XX-"), only apply it when the finding's stig_id is for
        # the same version.  Waivers keyed by V-ID or non-versioned keys apply
        # unconditionally for backwards compatibility.
        if ex.rule_id.upper().startswith("RHEL-") and finding.stig_id.upper().startswith("RHEL-"):
            waiver_ver = ex.rule_id.split("-")[1][:2]
            finding_ver = finding.stig_id.split("-")[1][:2]
            if waiver_ver != finding_ver:
                continue
        finding.waiver = {
            "rule_id": ex.rule_id,
            "reason": ex.reason,
            "approver": ex.approver,
            "expires": ex.expires,
            "expired": ex.expired,
        }
        if not ex.expired and finding.status in (
            "CONFIRMED_FAIL",
            "CONFIG_PASS_RUNTIME_FAIL",
            "RUNTIME_PASS_CONFIG_FAIL",
            "MANUAL_REVIEW",
        ):
            finding.status = "WAIVED"
        break
    return finding


def _find_matching_probe(scap: ScapRuleResult, probes: List[ProbeResult]) -> Optional[ProbeResult]:
    # Exact normalized identifier matching only — prevents empty/prefix/substring cross-contamination.
    keys = {
        k for k in (scap.rule_id.strip().lower(), scap.stig_id.strip().lower(), scap.vuln_id.strip().lower())
        if k not in IGNORED_MATCH_KEYS
    }
    if not keys:
        return None
    for p in probes:
        for ref in p.rule_refs:
            rl = ref.strip().lower()
            if rl in IGNORED_MATCH_KEYS:
                continue
            if rl in keys:
                return p
    return None


def classify_all(
    scap_results: List[ScapRuleResult],
    probe_results: List[ProbeResult],
    exceptions: Dict[str, ExceptionEntry],
) -> List[Finding]:
    findings: List[Finding] = []
    matched_probe_ids = set()

    for sr in scap_results:
        cfg_state = {
            "pass": "PASS",
            "fail": "FAIL",
            "notapplicable": "NOT_APPLICABLE",
            "notchecked": "NOT_CHECKED",
            "error": "NOT_CHECKED",
            "unknown": "NOT_CHECKED",
        }.get(sr.result, "NOT_CHECKED")

        probe = _find_matching_probe(sr, probe_results)
        if probe:
            matched_probe_ids.add(probe.probe_id)
            rt_state = probe.runtime_state
            if cfg_state == "NOT_CHECKED" and probe.config_state != "NOT_CHECKED":
                cfg_state = probe.config_state
            source = "SCAP+PROBE"
            evidence = f"SCAP={sr.result} | PROBE[{probe.probe_id}]: {probe.evidence}"
            remediation = probe.remediation or sr.fix_text
            ccis = sorted(set(sr.cci_ids + probe.cci_ids))
            intrusive = probe.intrusive
        else:
            rt_state = "NOT_CHECKED"
            source = "SCAP"
            evidence = f"SCAP={sr.result}"
            remediation = sr.fix_text
            ccis = sr.cci_ids
            intrusive = False

        status = _classify_states(cfg_state, rt_state)
        f = Finding(
            id=sr.rule_id,
            stig_id=sr.stig_id,
            vuln_id=sr.vuln_id,
            domain=sr.domain,
            title=sr.title,
            severity=sr.severity,
            cat=severity_to_cat(sr.severity),
            status=status,
            config_state=cfg_state,
            runtime_state=rt_state,
            source=source,
            evidence=evidence,
            remediation=remediation,
            cci_ids=ccis,
            intrusive_probe=intrusive,
        )
        findings.append(_apply_waiver(f, exceptions))

    for p in probe_results:
        if p.probe_id in matched_probe_ids:
            continue
        status = _classify_states(p.config_state, p.runtime_state)
        stig_ref = p.rule_refs[0] if p.rule_refs else p.probe_id
        f = Finding(
            id=p.probe_id,
            stig_id=stig_ref,
            vuln_id="V-PROBE",
            domain=p.domain,
            title=p.title,
            severity=p.severity,
            cat=severity_to_cat(p.severity),
            status=status,
            config_state=p.config_state,
            runtime_state=p.runtime_state,
            source="PROBE",
            evidence=p.evidence,
            remediation=p.remediation,
            cci_ids=p.cci_ids,
            intrusive_probe=p.intrusive,
        )
        findings.append(_apply_waiver(f, exceptions))

    return findings


def summarize_findings(findings: List[Finding]) -> Dict[str, object]:
    by_status: Dict[str, int] = {}
    by_cat: Dict[str, Dict[str, int]] = {
        "CAT I": {"total": 0, "open": 0, "pass": 0, "drift": 0},
        "CAT II": {"total": 0, "open": 0, "pass": 0, "drift": 0},
        "CAT III": {"total": 0, "open": 0, "pass": 0, "drift": 0},
    }
    by_domain: Dict[str, Dict[str, int]] = {}
    open_states = {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW"}
    drift_states = {"CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}

    for f in findings:
        by_status[f.status] = by_status.get(f.status, 0) + 1
        cat_bucket = by_cat.setdefault(f.cat, {"total": 0, "open": 0, "pass": 0, "drift": 0})
        cat_bucket["total"] += 1
        dom_bucket = by_domain.setdefault(f.domain, {"total": 0, "pass": 0, "open": 0, "drift": 0, "waived": 0})
        dom_bucket["total"] += 1

        if f.status == "VERIFIED_PASS":
            cat_bucket["pass"] += 1
            dom_bucket["pass"] += 1
        elif f.status in open_states:
            cat_bucket["open"] += 1
            dom_bucket["open"] += 1
            if f.status in drift_states:
                cat_bucket["drift"] += 1
                dom_bucket["drift"] += 1
        elif f.status == "WAIVED":
            dom_bucket["waived"] += 1

    scored = by_status.get("VERIFIED_PASS", 0) + sum(by_status.get(s, 0) for s in open_states)
    compliance_pct = round((by_status.get("VERIFIED_PASS", 0) / scored) * 100.0, 1) if scored else 0.0

    # Weighted Hardening Index (CAT I=10, CAT II=5, CAT III=1; silent drift weighted at 1.5x max weight)
    weights = {"CAT I": 10.0, "CAT II": 5.0, "CAT III": 1.0}
    max_weight = 0.0
    penalty = 0.0
    for f in findings:
        if f.status not in ({"VERIFIED_PASS"} | open_states):
            continue
        w = weights.get(f.cat, 5.0)
        if f.status in drift_states:
            max_weight += w * 1.5
            penalty += w * 1.5
        elif f.status in open_states:
            max_weight += w
            penalty += w
        else:
            max_weight += w
    risk_score = round((penalty / max_weight) * 100.0, 1) if max_weight else 0.0
    hardening_index = round(max(0.0, 100.0 - risk_score), 1) if max_weight else 100.0

    return {
        "total": len(findings),
        "scored": scored,
        "compliance_pct": compliance_pct,
        "hardening_index": hardening_index,
        "risk_score": risk_score,
        "by_status": by_status,
        "by_cat": by_cat,
        "by_domain": by_domain,
    }
