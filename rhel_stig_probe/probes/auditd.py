from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd


def run_auditd_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-AUD-001", "AUDIT", "auditd service active and enabled", "high",
                        ["RHEL-08-030180", "RHEL-09-653010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "systemctl enable --now auditd", False, ["CCI-000169"]),
            ProbeResult("PRB-AUD-002", "AUDIT", "audit rules loaded and immutable (-e 2)", "medium",
                        ["RHEL-08-030122", "RHEL-09-653060"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set '-e 2' last in /etc/audit/rules.d/99-finalize.rules and run augenrules --load", False, ["CCI-000171"]),
        ]

    out: List[ProbeResult] = []
    # 1. auditd active & enabled
    rc_en, out_en, _ = run_cmd(["systemctl", "is-enabled", "auditd"])
    rc_act, out_act, _ = run_cmd(["systemctl", "is-active", "auditd"])
    c_state = "PASS" if rc_en == 0 and "enabled" in out_en else "FAIL"
    r_state = "PASS" if rc_act == 0 and out_act == "active" else "FAIL"
    out.append(ProbeResult(
        "PRB-AUD-001", "AUDIT", "auditd service active and enabled", "high",
        ["RHEL-08-030180", "RHEL-09-653010"], c_state, r_state,
        f"is-enabled={out_en or rc_en} | is-active={out_act or rc_act}",
        "systemctl enable --now auditd", False, ["CCI-000169"],
    ))

    # 2. Verify non-empty rules & final directive '-e 2' on disk, plus live `auditctl -l` and `auditctl -s`.
    effective_lines: List[str] = []
    perm_denied = False
    rules_dir = Path("/etc/audit/rules.d")
    if rules_dir.is_dir():
        for rf in sorted(rules_dir.glob("*.rules")):
            txt = read_text(str(rf))
            if txt == "__PERMISSION_DENIED__":
                perm_denied = True
                continue
            if not txt:
                continue
            for ln in txt.splitlines():
                s = ln.split("#", 1)[0].strip()
                if s:
                    effective_lines.append(s)

    cfg_imm_final = bool(effective_lines) and bool(re.match(r"^-e\s+2$", effective_lines[-1]))
    cfg_rule_count = sum(1 for ln in effective_lines if not re.match(r"^-[ebfrD]\b", ln))
    c_imm = "NEEDS_PRIVILEGE" if (perm_denied and not effective_lines) else ("PASS" if (cfg_imm_final and cfg_rule_count > 0) else "FAIL")

    rc_s, out_s, err_s = run_cmd(["auditctl", "-s"])
    rc_l, out_l, err_l = run_cmd(["auditctl", "-l"])
    if not ctx.host.is_root and (rc_s != 0 or rc_l != 0):
        r_imm = "NEEDS_PRIVILEGE"
        ev = f"rules.d(count={cfg_rule_count}, final_e2={cfg_imm_final}) | auditctl requires root"
    elif rc_s != 0 or rc_l != 0:
        r_imm = "NOT_CHECKED"
        ev = f"rules.d(count={cfg_rule_count}, final_e2={cfg_imm_final}) | auditctl error: {err_s or err_l or rc_s}"
    else:
        enabled_val = ""
        for ln in out_s.splitlines():
            if ln.strip().startswith("enabled"):
                enabled_val = ln.strip().split()[-1]
                break
        loaded_lines = [ln.strip() for ln in out_l.splitlines() if ln.strip() and "no rules" not in ln.lower()]
        live_count = len(loaded_lines)
        r_imm = "PASS" if (enabled_val == "2" and live_count > 0) else "FAIL"
        ev = f"rules.d(count={cfg_rule_count}, final_e2={cfg_imm_final}) | live(enabled={enabled_val or '?'}, loaded_rules={live_count})"

    out.append(ProbeResult(
        "PRB-AUD-002", "AUDIT", "audit rules loaded and immutable (-e 2)", "medium",
        ["RHEL-08-030122", "RHEL-09-653060"], c_imm, r_imm, ev,
        "Ensure audit rules exist, place '-e 2' last in /etc/audit/rules.d/99-finalize.rules, and run: augenrules --load",
        False, ["CCI-000171"],
    ))
    return out
