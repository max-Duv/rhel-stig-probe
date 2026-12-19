from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd


def _load_chrony_lines() -> tuple[List[str], bool]:
    files = [Path("/etc/chrony.conf")]
    dropin = Path("/etc/chrony.d")
    if dropin.is_dir():
        files.extend(sorted(dropin.glob("*.conf")))
    lines: List[str] = []
    perm_denied = False
    for f in files:
        txt = read_text(str(f))
        if txt == "__PERMISSION_DENIED__":
            perm_denied = True
            continue
        if not txt:
            continue
        for ln in txt.splitlines():
            s = ln.split("#", 1)[0].strip()
            if s:
                lines.append(s)
    return lines, perm_denied


def run_time_sync_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-TIM-001", "TIME_SYNC", "chronyd active and synchronized", "medium",
                        ["RHEL-08-030740", "RHEL-09-252010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "systemctl enable --now chronyd && chronyc sources -v", False, ["CCI-001891"]),
            ProbeResult("PRB-TIM-002", "TIME_SYNC", "chrony maxpoll <= 16 (NTS preferred)", "low",
                        ["RHEL-08-030742", "RHEL-09-252020"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Configure server/pool with maxpoll 16 in /etc/chrony.conf", False, ["CCI-001891"]),
        ]

    out: List[ProbeResult] = []
    rc_act, act_out, _ = run_cmd(["systemctl", "is-active", "chronyd"])
    rc_trk, trk_out, trk_err = run_cmd(["chronyc", "tracking"])
    synced = False
    if rc_trk == 0:
        for ln in trk_out.splitlines():
            if ln.lower().startswith("leap status") and "normal" in ln.lower():
                synced = True
                break
    out.append(ProbeResult(
        "PRB-TIM-001", "TIME_SYNC", "chronyd active and synchronized", "medium",
        ["RHEL-08-030740", "RHEL-09-252010"],
        "PASS" if (rc_act == 0 and act_out == "active") else "FAIL",
        "PASS" if synced else "FAIL",
        f"is-active={act_out or rc_act} | chronyc_tracking={'normal' if synced else (trk_err or 'not_synced')}",
        "systemctl enable --now chronyd; verify reachable time servers with chronyc sources -v", False, ["CCI-001891"],
    ))

    active_lines, perm_denied = _load_chrony_lines()
    src_lines = [ln for ln in active_lines if re.match(r"^(server|pool)\s+", ln, re.IGNORECASE)]
    has_src = len(src_lines) > 0
    has_nts = any(bool(re.search(r"\bnts\b", ln, re.IGNORECASE)) for ln in src_lines)
    maxpolls: List[int] = []
    all_maxpoll_ok = has_src
    for ln in src_lines:
        m = re.search(r"\bmaxpoll\s+(\d+)", ln, re.IGNORECASE)
        if not m:
            all_maxpoll_ok = False
        else:
            mp = int(m.group(1))
            maxpolls.append(mp)
            if mp > 16:
                all_maxpoll_ok = False

    c_tim = "NEEDS_PRIVILEGE" if (perm_denied and not src_lines) else ("PASS" if all_maxpoll_ok else "FAIL")
    r_tim = "PASS" if (all_maxpoll_ok and synced) else "FAIL"
    out.append(ProbeResult(
        "PRB-TIM-002", "TIME_SYNC", "chrony maxpoll <= 16 (NTS preferred)", "low",
        ["RHEL-08-030742", "RHEL-09-252020"], c_tim, r_tim,
        f"sources={len(src_lines)} | maxpolls={maxpolls or 'unset'} | nts={has_nts}",
        "Add 'maxpoll 16' (and 'nts' where supported) to server/pool lines in /etc/chrony.conf", False, ["CCI-001891"],
    ))
    return out
