from __future__ import annotations

import glob
import re
from typing import Dict, List, Optional

from ..models import ProbeResult
from .common import ProbeContext, read_text

SUDOERS_MAIN = "/etc/sudoers"
SUDOERS_D = "/etc/sudoers.d"


def _load_sudoers_defaults() -> tuple[Dict[str, str], bool, str]:
    defaults: Dict[str, str] = {}
    perm_denied = False
    files_read: list[str] = []

    main = read_text(SUDOERS_MAIN)
    if main == "__PERMISSION_DENIED__":
        perm_denied = True
    elif main:
        files_read.append(SUDOERS_MAIN)
        for line in main.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^Defaults\s+(.+)", s, re.IGNORECASE)
            if m:
                for token in re.split(r",\s*", m.group(1)):
                    token = token.strip()
                    if "=" in token:
                        k, v = token.split("=", 1)
                        defaults[k.strip().lower()] = v.strip().strip('"')
                    else:
                        defaults[token.lower()] = "__SET__"

    for path in sorted(glob.glob(f"{SUDOERS_D}/*")):
        if path.endswith("~") or path.endswith(".bak"):
            continue
        txt = read_text(path)
        if txt == "__PERMISSION_DENIED__":
            perm_denied = True
            continue
        if not txt:
            continue
        files_read.append(path)
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^Defaults\s+(.+)", s, re.IGNORECASE)
            if m:
                for token in re.split(r",\s*", m.group(1)):
                    token = token.strip()
                    if "=" in token:
                        k, v = token.split("=", 1)
                        defaults[k.strip().lower()] = v.strip().strip('"')
                    else:
                        defaults[token.lower()] = "__SET__"

    return defaults, perm_denied, ", ".join(files_read) if files_read else "(none readable)"


def run_sudo_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        for pid, title, refs, ccis in [
            ("PRB-SUDO-001", "Sudo timestamp_timeout configured", ["RHEL-09-432025"], ["CCI-002038"]),
            ("PRB-SUDO-002", "Sudo use_pty enabled", ["RHEL-09-432030"], ["CCI-000366"]),
            ("PRB-SUDO-003", "Sudo uses invoking user password", ["RHEL-09-432035"], ["CCI-002038"]),
        ]:
            out.append(ProbeResult(pid, "SUDO", title, "high", refs,
                                   "NOT_APPLICABLE", "NOT_APPLICABLE",
                                   "Skipped on non-Linux host", "", False, ccis))
        return out

    defaults, perm_denied, files_note = _load_sudoers_defaults()
    base_state = "NEEDS_PRIVILEGE" if (perm_denied and not defaults) else None

    # PRB-SUDO-001: timestamp_timeout
    ts_val = defaults.get("timestamp_timeout")
    if base_state:
        c_state = base_state
        ev = f"sudoers: permission denied; files read: {files_note}"
    elif ts_val is None:
        c_state = "FAIL"
        ev = f"timestamp_timeout not set in sudoers (default 15 may exceed policy); files: {files_note}"
    else:
        try:
            tv = int(ts_val)
            if tv == 0:
                c_state = "PASS"
                ev = f"timestamp_timeout=0 (always prompt); files: {files_note}"
            elif tv < 0:
                c_state = "FAIL"
                ev = f"timestamp_timeout={tv} (never expires, non-compliant); files: {files_note}"
            elif tv <= 15:
                c_state = "PASS"
                ev = f"timestamp_timeout={tv} (within limit); files: {files_note}"
            else:
                c_state = "FAIL"
                ev = f"timestamp_timeout={tv} (exceeds recommended limit); files: {files_note}"
        except ValueError:
            c_state = "FAIL"
            ev = f"timestamp_timeout={ts_val} (non-numeric); files: {files_note}"
    out.append(ProbeResult(
        "PRB-SUDO-001", "SUDO", "Sudo timestamp_timeout configured",
        "high", ["RHEL-09-432025"], c_state, "NOT_CHECKED",
        ev, "Add 'Defaults timestamp_timeout=0' to /etc/sudoers.d/99-stig",
        False, ["CCI-002038"],
    ))

    # PRB-SUDO-002: use_pty
    if base_state:
        c_state = base_state
        ev = f"sudoers: permission denied; files read: {files_note}"
    elif "use_pty" in defaults:
        c_state = "PASS"
        ev = f"Defaults use_pty is set; files: {files_note}"
    elif "!use_pty" in defaults:
        c_state = "FAIL"
        ev = f"Defaults !use_pty explicitly disables pty; files: {files_note}"
    else:
        c_state = "FAIL"
        ev = f"use_pty not set in sudoers; files: {files_note}"
    out.append(ProbeResult(
        "PRB-SUDO-002", "SUDO", "Sudo use_pty enabled",
        "high", ["RHEL-09-432030"], c_state, "NOT_CHECKED",
        ev, "Add 'Defaults use_pty' to /etc/sudoers.d/99-stig",
        False, ["CCI-000366"],
    ))

    # PRB-SUDO-003: not using targetpw/rootpw/runaspw
    bad_pw = []
    for flag in ("targetpw", "rootpw", "runaspw"):
        if flag in defaults and defaults[flag] == "__SET__":
            bad_pw.append(flag)
    negate_ok = all(f"!{f}" in defaults for f in ("targetpw", "rootpw", "runaspw"))
    if base_state:
        c_state = base_state
        ev = f"sudoers: permission denied; files read: {files_note}"
    elif bad_pw:
        c_state = "FAIL"
        ev = f"Non-compliant Defaults found: {', '.join(bad_pw)}; files: {files_note}"
    else:
        c_state = "PASS"
        ev = f"No targetpw/rootpw/runaspw enabled; files: {files_note}"
    out.append(ProbeResult(
        "PRB-SUDO-003", "SUDO", "Sudo uses invoking user password",
        "high", ["RHEL-09-432035"], c_state, "NOT_CHECKED",
        ev, "Ensure sudoers does not contain 'Defaults targetpw', 'Defaults rootpw', or 'Defaults runaspw'",
        False, ["CCI-002038"],
    ))

    return out
