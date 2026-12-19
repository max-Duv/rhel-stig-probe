from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class HostInfo:
    hostname: str
    os_id: str
    os_version: str
    major_version: Optional[int]
    pretty_name: str
    is_root: bool
    platform: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScapRuleResult:
    rule_id: str
    stig_id: str
    vuln_id: str
    title: str
    severity: str  # high (CAT I), medium (CAT II), low (CAT III)
    result: str    # pass, fail, notchecked, notapplicable, error, unknown
    domain: str
    cci_ids: List[str] = field(default_factory=list)
    description: str = ""
    check_text: str = ""
    fix_text: str = ""


@dataclass
class ProbeResult:
    probe_id: str
    domain: str
    title: str
    severity: str  # high, medium, low
    rule_refs: List[str]
    config_state: str   # PASS, FAIL, NOT_CHECKED, NEEDS_PRIVILEGE, NOT_APPLICABLE
    runtime_state: str  # PASS, FAIL, NOT_CHECKED, NEEDS_PRIVILEGE, NOT_APPLICABLE
    evidence: str
    remediation: str = ""
    intrusive: bool = False
    cci_ids: List[str] = field(default_factory=list)


@dataclass
class ExceptionEntry:
    rule_id: str
    reason: str
    approver: str
    expires: str  # YYYY-MM-DD
    expired: bool = False


@dataclass
class Finding:
    id: str
    stig_id: str
    vuln_id: str
    domain: str
    title: str
    severity: str  # high (CAT I), medium (CAT II), low (CAT III)
    cat: str       # CAT I, CAT II, CAT III
    status: str    # VERIFIED_PASS, CONFIG_PASS_RUNTIME_FAIL, RUNTIME_PASS_CONFIG_FAIL, CONFIRMED_FAIL, MANUAL_REVIEW, NEEDS_PRIVILEGE, NOT_APPLICABLE, WAIVED
    config_state: str
    runtime_state: str
    source: str    # SCAP+PROBE, PROBE, SCAP
    evidence: str
    remediation: str = ""
    cci_ids: List[str] = field(default_factory=list)
    waiver: Optional[Dict[str, Any]] = None
    intrusive_probe: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def severity_to_cat(severity: str) -> str:
    s = (severity or "").strip().lower()
    if s in ("high", "cat i", "cat1", "critical"):
        return "CAT I"
    if s in ("low", "cat iii", "cat3", "info"):
        return "CAT III"
    return "CAT II"


def cat_to_scap_severity(cat: str) -> str:
    c = (cat or "").strip().upper()
    if c == "CAT I":
        return "high"
    if c == "CAT III":
        return "low"
    return "medium"
