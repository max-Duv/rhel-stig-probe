from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd


def _check_rsyslog_remote(conf_paths: List[str]) -> tuple[bool, str]:
    """Check if rsyslog is configured to forward logs to a remote server."""
    for path in conf_paths:
        txt = read_text(path)
        if not txt or txt == "__PERMISSION_DENIED__":
            continue
        for ln in txt.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if re.search(r"@@?\S+:\d+", s):
                return True, f"remote forwarding in {Path(path).name}: {s[:80]}"
            if re.search(r"action\s*\(.*type\s*=\s*\"omfwd\"", s, re.I):
                return True, f"omfwd action in {Path(path).name}: {s[:80]}"
    return False, "no remote forwarding rule found in rsyslog configs"


def run_logging_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        for pid, title, refs, ccis in [
            ("PRB-LOG-001", "rsyslog service active", ["RHEL-09-652010"], ["CCI-001851"]),
            ("PRB-LOG-002", "rsyslog remote log forwarding configured", ["RHEL-09-652015"], ["CCI-001851"]),
            ("PRB-LOG-003", "journald persistent storage configured", ["RHEL-09-652020"], ["CCI-001851"]),
        ]:
            out.append(ProbeResult(pid, "LOGGING", title, "medium", refs,
                                   "NOT_APPLICABLE", "NOT_APPLICABLE",
                                   "Skipped on non-Linux host", "", False, ccis))
        return out

    # PRB-LOG-001: rsyslog enabled and active
    rc_en, en_out, _ = run_cmd(["systemctl", "is-enabled", "rsyslog"])
    rc_act, act_out, _ = run_cmd(["systemctl", "is-active", "rsyslog"])
    if rc_en == 127:
        c_state = r_state = "NOT_CHECKED"
        ev = "systemctl not available"
    else:
        c_state = "PASS" if "enabled" in en_out.lower() else "FAIL"
        r_state = "PASS" if "active" in act_out.lower() and "inactive" not in act_out.lower() else "FAIL"
        ev = f"is-enabled: {en_out} | is-active: {act_out}"
    out.append(ProbeResult(
        "PRB-LOG-001", "LOGGING", "rsyslog service active", "medium",
        ["RHEL-09-652010"], c_state, r_state, ev,
        "Enable rsyslog: systemctl enable --now rsyslog", False, ["CCI-001851"],
    ))

    # PRB-LOG-002: remote log forwarding
    conf_paths = ["/etc/rsyslog.conf"]
    rsyslog_d = Path("/etc/rsyslog.d")
    if rsyslog_d.is_dir():
        conf_paths.extend(str(f) for f in sorted(rsyslog_d.glob("*.conf")))
    has_remote, remote_ev = _check_rsyslog_remote(conf_paths)
    out.append(ProbeResult(
        "PRB-LOG-002", "LOGGING", "rsyslog remote log forwarding configured", "medium",
        ["RHEL-09-652015"], "PASS" if has_remote else "FAIL", "NOT_CHECKED", remote_ev,
        "Add remote forwarding to /etc/rsyslog.d/99-remote.conf: *.* @@<log-server>:514",
        False, ["CCI-001851"],
    ))

    # PRB-LOG-003: journald persistent storage
    jd_txt = read_text("/etc/systemd/journald.conf")
    if jd_txt == "__PERMISSION_DENIED__":
        c_state = "NEEDS_PRIVILEGE"
        jd_ev = "journald.conf: permission denied"
    elif not jd_txt:
        c_state = "FAIL"
        jd_ev = "/etc/systemd/journald.conf not found"
    else:
        storage_val = ""
        for ln in jd_txt.splitlines():
            s = ln.strip()
            if s.startswith("#") or not s or "=" not in s:
                continue
            k, v = s.split("=", 1)
            if k.strip().lower() == "storage":
                storage_val = v.strip().lower()
        if storage_val == "persistent":
            c_state = "PASS"
        elif storage_val == "auto":
            c_state = "PASS"
            jd_ev = f"Storage={storage_val} (auto persists if /var/log/journal exists)"
        elif storage_val:
            c_state = "FAIL"
        else:
            c_state = "FAIL"
            storage_val = "<unset>"
        jd_ev = f"journald.conf Storage={storage_val}"
    out.append(ProbeResult(
        "PRB-LOG-003", "LOGGING", "journald persistent storage configured", "medium",
        ["RHEL-09-652020"], c_state, "NOT_CHECKED", jd_ev,
        "Set Storage=persistent in /etc/systemd/journald.conf and restart systemd-journald",
        False, ["CCI-001851"],
    ))

    return out
