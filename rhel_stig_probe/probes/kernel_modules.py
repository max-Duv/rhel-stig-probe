from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Set

from ..models import ProbeResult
from .common import ProbeContext, read_text

RESTRICTED_MODULES = [
    ("PRB-MOD-001", "usb-storage", "medium", ["RHEL-08-040080", "RHEL-09-291010"], ["CCI-001958"]),
    ("PRB-MOD-002", "dccp", "medium", ["RHEL-08-040020", "RHEL-09-213085"], ["CCI-000381"]),
    ("PRB-MOD-003", "sctp", "medium", ["RHEL-08-040021", "RHEL-09-213090"], ["CCI-000381"]),
    ("PRB-MOD-004", "tipc", "medium", ["RHEL-08-040022", "RHEL-09-213095"], ["CCI-000381"]),
    ("PRB-MOD-005", "cramfs", "low", ["RHEL-08-040026", "RHEL-09-213080"], ["CCI-000381"]),
    ("PRB-MOD-006", "bluetooth", "medium", ["RHEL-08-040024", "RHEL-09-291030"], ["CCI-000381"]),
]


_MODPROBE_DIRS = (
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/lib/modprobe.d",
)


def _load_modprobe_rules() -> tuple[Set[str], Set[str]]:
    install_disabled: Set[str] = set()
    blacklisted: Set[str] = set()
    for dir_path in _MODPROBE_DIRS:
        d = Path(dir_path)
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.conf")):
            txt = read_text(str(f))
            if not txt or txt == "__PERMISSION_DENIED__":
                continue
            for ln in txt.splitlines():
                s = ln.split("#", 1)[0].strip()
                if not s:
                    continue
                m_inst = re.match(r"^install\s+(\S+)\s+/bin/(true|false)\s*$", s)
                if m_inst:
                    install_disabled.add(m_inst.group(1).replace("-", "_"))
                m_bl = re.match(r"^blacklist\s+(\S+)\s*$", s)
                if m_bl:
                    blacklisted.add(m_bl.group(1).replace("-", "_"))
    return install_disabled, blacklisted


def _load_live_modules() -> tuple[Set[str], bool]:
    """Returns (loaded modules, needs_privilege)."""
    txt = read_text("/proc/modules") or ""
    if txt == "__PERMISSION_DENIED__":
        return set(), True
    return {ln.split()[0].replace("-", "_") for ln in txt.splitlines() if ln.strip()}, False


def run_kernel_module_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult(pid, "KERNEL_MODULES", f"Kernel module '{mod}' disabled and unloaded", sev, refs,
                        "NOT_APPLICABLE", "NOT_APPLICABLE", "Skipped on non-Linux host",
                        f"Add 'install {mod} /bin/false' and 'blacklist {mod}' in /etc/modprobe.d/stig.conf", False, ccis)
            for pid, mod, sev, refs, ccis in RESTRICTED_MODULES
        ]

    disabled, blacklisted = _load_modprobe_rules()
    live, live_needs_priv = _load_live_modules()
    out: List[ProbeResult] = []
    for pid, mod, sev, refs, ccis in RESTRICTED_MODULES:
        key = mod.replace("-", "_")
        c_ok = key in disabled and key in blacklisted
        if live_needs_priv:
            r_state = "NEEDS_PRIVILEGE"
            ev = f"install_disabled={key in disabled} | blacklist={key in blacklisted} | /proc/modules unreadable"
        else:
            r_ok = key not in live
            r_state = "PASS" if r_ok else "FAIL"
            ev = f"install_disabled={key in disabled} | blacklist={key in blacklisted} | loaded={key in live}"
        rem = f"Add 'install {mod} /bin/false' and 'blacklist {mod}' to /etc/modprobe.d/99-stig.conf; unload with rmmod {mod}"
        out.append(ProbeResult(pid, "KERNEL_MODULES", f"Kernel module '{mod}' disabled and unloaded", sev, refs,
                               "PASS" if c_ok else "FAIL", r_state, ev, rem, False, ccis))
    return out
