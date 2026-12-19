from __future__ import annotations

import glob
import re
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

PROFILE_PATHS = [
    "/etc/profile",
    "/etc/bashrc",
]
PROFILE_D_GLOB = "/etc/profile.d/*.sh"
MAX_TMOUT = 900


def _find_tmout() -> tuple[str, int | None, str]:
    found_in = ""
    tmout_val = None

    all_paths = list(PROFILE_PATHS) + sorted(glob.glob(PROFILE_D_GLOB))
    for path in all_paths:
        txt = read_text(path)
        if not txt or txt == "__PERMISSION_DENIED__":
            continue
        for line in txt.splitlines():
            s = line.strip()
            if s.startswith("#"):
                continue
            m = re.match(r"(?:declare\s+-[a-z]*r[a-z]*\s+|readonly\s+|export\s+)?TMOUT\s*=\s*(\d+)", s)
            if m:
                try:
                    tmout_val = int(m.group(1))
                    found_in = path
                except ValueError:
                    pass

    if tmout_val is not None:
        return found_in, tmout_val, f"TMOUT={tmout_val} in {found_in}"
    return "", None, "TMOUT not set in /etc/profile, /etc/bashrc, or /etc/profile.d/*.sh"


def run_session_lock_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        for pid, title, refs, ccis in [
            ("PRB-SESS-001", "Shell TMOUT configured", ["RHEL-09-412025"], ["CCI-000057"]),
            ("PRB-SESS-002", "tmux configured for session locking", ["RHEL-09-412030"], ["CCI-000056"]),
        ]:
            out.append(ProbeResult(pid, "SESSION_LOCK", title, "medium", refs,
                                   "NOT_APPLICABLE", "NOT_APPLICABLE",
                                   "Skipped on non-Linux host", "", False, ccis))
        return out

    # PRB-SESS-001: TMOUT
    found_in, tmout_val, evidence = _find_tmout()
    if tmout_val is None:
        c_state = "FAIL"
    elif tmout_val <= 0:
        c_state = "FAIL"
        evidence = f"TMOUT={tmout_val} in {found_in} (disabled or zero)"
    elif tmout_val <= MAX_TMOUT:
        c_state = "PASS"
    else:
        c_state = "FAIL"
        evidence = f"TMOUT={tmout_val} in {found_in} (exceeds {MAX_TMOUT}s limit)"

    rc, env_val, _ = run_cmd(["bash", "-lc", "echo $TMOUT"])
    if rc == 0 and env_val.strip().isdigit():
        rt_val = int(env_val.strip())
        r_state = "PASS" if 0 < rt_val <= MAX_TMOUT else "FAIL"
        evidence += f" | runtime TMOUT={rt_val}"
    else:
        r_state = "NOT_CHECKED"
        evidence += " | runtime TMOUT could not be determined"

    out.append(ProbeResult(
        "PRB-SESS-001", "SESSION_LOCK", "Shell TMOUT configured",
        "medium", ["RHEL-09-412025"], c_state, r_state, evidence,
        f"Add 'declare -rx TMOUT={MAX_TMOUT}' to /etc/profile.d/99-stig-tmout.sh",
        False, ["CCI-000057"],
    ))

    # PRB-SESS-002: tmux configured
    tmux_conf = read_text("/etc/tmux.conf")
    has_lock = False
    if tmux_conf and tmux_conf != "__PERMISSION_DENIED__":
        has_lock = bool(re.search(r"lock-after-time\s+\d+", tmux_conf)) or \
                   bool(re.search(r"lock-command", tmux_conf))
    c_state = "PASS" if has_lock else "FAIL"
    c_ev = "/etc/tmux.conf has lock configuration" if has_lock else "/etc/tmux.conf missing or no lock-after-time set"

    rc, _, _ = run_cmd(["tmux", "-V"])
    r_ev = "tmux installed" if rc == 0 else "tmux not installed"
    r_state = "PASS" if (rc == 0 and has_lock) else ("FAIL" if rc == 0 else "NOT_CHECKED")

    out.append(ProbeResult(
        "PRB-SESS-002", "SESSION_LOCK", "tmux configured for session locking",
        "medium", ["RHEL-09-412030"], c_state, r_state,
        f"Config: {c_ev} | Runtime: {r_ev}",
        "Configure 'set -g lock-after-time 900' and 'set -g lock-command vlock' in /etc/tmux.conf",
        False, ["CCI-000056"],
    ))

    return out
