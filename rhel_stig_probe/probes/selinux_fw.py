from __future__ import annotations

import re
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd


def run_selinux_fw_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-MAC-001", "SELINUX_FW", "SELinux enforcing (config & runtime)", "high",
                        ["RHEL-08-010170", "RHEL-09-431010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set SELINUX=enforcing in /etc/selinux/config and run setenforce 1", False, ["CCI-002165"]),
            ProbeResult("PRB-FW-001", "SELINUX_FW", "Host firewall active and enabled (firewalld/nftables)", "medium",
                        ["RHEL-08-040090", "RHEL-09-251010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "systemctl enable --now firewalld", False, ["CCI-000366"]),
            ProbeResult("PRB-FAP-001", "SELINUX_FW", "fapolicyd active, enabled, and enforcing (permissive=0)", "medium",
                        ["RHEL-08-040135", "RHEL-09-432010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set permissive = 0 in /etc/fapolicyd/fapolicyd.conf and systemctl enable --now fapolicyd", False, ["CCI-001764"]),
        ]

    out: List[ProbeResult] = []
    txt = read_text("/etc/selinux/config")
    cfg_val = ""
    if txt and txt != "__PERMISSION_DENIED__":
        for line in txt.splitlines():
            m = re.match(r"^\s*SELINUX\s*=\s*([^\s#]+)", line, re.IGNORECASE)
            if m:
                cfg_val = m.group(1).strip().lower()
    rc, live_sel, err = run_cmd(["getenforce"])
    c_sel = "NEEDS_PRIVILEGE" if txt == "__PERMISSION_DENIED__" else ("PASS" if cfg_val == "enforcing" else "FAIL")
    r_sel = "PASS" if (rc == 0 and live_sel.strip().lower() == "enforcing") else "FAIL"
    out.append(ProbeResult(
        "PRB-MAC-001", "SELINUX_FW", "SELinux enforcing (config & runtime)", "high",
        ["RHEL-08-010170", "RHEL-09-431010"], c_sel, r_sel,
        f"config(SELINUX)={cfg_val or '<unset>'} | getenforce={live_sel or err}",
        "Set SELINUX=enforcing in /etc/selinux/config and run: setenforce 1", False, ["CCI-002165"],
    ))

    # Accept either firewalld OR nftables as valid host firewall.
    rc_en, out_en, _ = run_cmd(["systemctl", "is-enabled", "firewalld"])
    rc_fw, out_fw, err_fw = run_cmd(["firewall-cmd", "--state"])
    rc_nf_en, out_nf_en, _ = run_cmd(["systemctl", "is-enabled", "nftables"])
    rc_nf_act, out_nf_act, _ = run_cmd(["systemctl", "is-active", "nftables"])

    fw_enabled = rc_en == 0 and "enabled" in out_en
    fw_running = rc_fw == 0 and out_fw.strip().lower() == "running"
    nf_enabled = rc_nf_en == 0 and "enabled" in out_nf_en
    nf_running = rc_nf_act == 0 and out_nf_act.strip().lower() == "active"

    if not fw_running and not nf_running and any(k in err_fw.lower() for k in ("authorization", "polkit", "denied", "not authorized")):
        r_fw = "NEEDS_PRIVILEGE"
    else:
        r_fw = "PASS" if (fw_running or nf_running) else "FAIL"
    c_fw = "PASS" if (fw_enabled or nf_enabled) else "FAIL"

    out.append(ProbeResult(
        "PRB-FW-001", "SELINUX_FW", "Host firewall active and enabled (firewalld/nftables)", "medium",
        ["RHEL-08-040090", "RHEL-09-251010"], c_fw, r_fw,
        f"firewalld(enabled={fw_enabled}, running={fw_running}) | nftables(enabled={nf_enabled}, active={nf_running})",
        "systemctl enable --now firewalld (or nftables)", False, ["CCI-000366"],
    ))

    # fapolicyd application allowlisting
    rc_fap_en, fap_en, _ = run_cmd(["systemctl", "is-enabled", "fapolicyd"])
    rc_fap_act, fap_act, _ = run_cmd(["systemctl", "is-active", "fapolicyd"])
    fap_cfg = read_text("/etc/fapolicyd/fapolicyd.conf")
    perm_val = ""
    if fap_cfg and fap_cfg != "__PERMISSION_DENIED__":
        for ln in fap_cfg.splitlines():
            m = re.match(r"^\s*permissive\s*=\s*([^\s#]+)", ln, re.IGNORECASE)
            if m:
                perm_val = m.group(1)
    fap_cfg_ok = (rc_fap_en == 0 and "enabled" in fap_en) and perm_val == "0"
    fap_rt_ok = (rc_fap_act == 0 and fap_act.strip().lower() == "active") and perm_val == "0"
    out.append(ProbeResult(
        "PRB-FAP-001", "SELINUX_FW", "fapolicyd active, enabled, and enforcing (permissive=0)", "medium",
        ["RHEL-08-040135", "RHEL-09-432010"],
        "NEEDS_PRIVILEGE" if fap_cfg == "__PERMISSION_DENIED__" else ("PASS" if fap_cfg_ok else "FAIL"),
        "PASS" if fap_rt_ok else "FAIL",
        f"is-enabled={fap_en or rc_fap_en} | is-active={fap_act or rc_fap_act} | permissive={perm_val or '<unset>'}",
        "Set 'permissive = 0' in /etc/fapolicyd/fapolicyd.conf and run: systemctl enable --now fapolicyd",
        False, ["CCI-001764"],
    ))
    return out
