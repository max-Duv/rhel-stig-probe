from __future__ import annotations

import re
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd


def run_usb_guard_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        for pid, title, refs, ccis in [
            ("PRB-USB-001", "USBGuard service active", ["RHEL-09-291020"], ["CCI-001958"]),
            ("PRB-USB-002", "USBGuard default deny policy", ["RHEL-09-291025"], ["CCI-001958"]),
        ]:
            out.append(ProbeResult(pid, "USB_GUARD", title, "medium", refs,
                                   "NOT_APPLICABLE", "NOT_APPLICABLE",
                                   "Skipped on non-Linux host", "", False, ccis))
        return out

    # PRB-USB-001: usbguard enabled and active
    rc_en, en_out, _ = run_cmd(["systemctl", "is-enabled", "usbguard"])
    rc_act, act_out, _ = run_cmd(["systemctl", "is-active", "usbguard"])

    if rc_en == 127:
        c_state = "NOT_CHECKED"
        r_state = "NOT_CHECKED"
        ev = "systemctl not available"
    else:
        c_state = "PASS" if "enabled" in en_out.lower() else "FAIL"
        r_state = "PASS" if "active" in act_out.lower() and "inactive" not in act_out.lower() else "FAIL"
        ev = f"is-enabled: {en_out} | is-active: {act_out}"

    out.append(ProbeResult(
        "PRB-USB-001", "USB_GUARD", "USBGuard service active",
        "medium", ["RHEL-09-291020"], c_state, r_state, ev,
        "Enable USBGuard: dnf install -y usbguard && systemctl enable --now usbguard",
        False, ["CCI-001958"],
    ))

    # PRB-USB-002: rules file with default deny
    rules_txt = read_text("/etc/usbguard/rules.conf")
    if rules_txt == "__PERMISSION_DENIED__":
        c_state = "NEEDS_PRIVILEGE"
        c_ev = "rules.conf: permission denied"
    elif not rules_txt:
        c_state = "FAIL"
        c_ev = "/etc/usbguard/rules.conf not found"
    else:
        lines = [l.strip() for l in rules_txt.splitlines()
                 if l.strip() and not l.strip().startswith("#")]
        if lines:
            c_state = "PASS"
            c_ev = f"rules.conf has {len(lines)} rule(s)"
        else:
            c_state = "FAIL"
            c_ev = "rules.conf exists but contains no active rules"

    conf_txt = read_text("/etc/usbguard/usbguard-daemon.conf")
    implicit_policy = ""
    if conf_txt and conf_txt != "__PERMISSION_DENIED__":
        m = re.search(r"^\s*ImplicitPolicyTarget\s*=\s*(\w+)", conf_txt, re.M)
        if m:
            implicit_policy = m.group(1).lower()
    if implicit_policy == "block" or implicit_policy == "reject":
        c_ev += f" | ImplicitPolicyTarget={implicit_policy} (deny)"
    elif implicit_policy:
        c_ev += f" | ImplicitPolicyTarget={implicit_policy} (WARNING: not deny)"
        if c_state == "PASS":
            c_state = "FAIL"

    out.append(ProbeResult(
        "PRB-USB-002", "USB_GUARD", "USBGuard default deny policy",
        "medium", ["RHEL-09-291025"], c_state, "NOT_CHECKED", c_ev,
        "Generate USBGuard rules: usbguard generate-policy > /etc/usbguard/rules.conf && "
        "ensure ImplicitPolicyTarget=block in /etc/usbguard/usbguard-daemon.conf",
        False, ["CCI-001958"],
    ))

    return out
