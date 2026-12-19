from __future__ import annotations

import glob
from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

AIDE_DB_PATHS = (
    "/var/lib/aide/aide.db.gz",
    "/var/lib/aide/aide.db",
    "/var/lib/aide/aide.db.new.gz",
)

AIDE_CRON_PATHS = (
    "/etc/cron.daily/aide",
    "/etc/cron.d/aide",
)
AIDE_CRON_GLOB = "/etc/cron.d/*"


def run_aide_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        for pid, title, refs, ccis in [
            ("PRB-AIDE-001", "AIDE package installed", ["RHEL-09-651010"], ["CCI-001744"]),
            ("PRB-AIDE-002", "AIDE database initialized", ["RHEL-09-651015"], ["CCI-001744"]),
            ("PRB-AIDE-003", "AIDE scheduled for periodic execution", ["RHEL-09-651020"], ["CCI-001744"]),
        ]:
            out.append(ProbeResult(pid, "AIDE_IDS", title, "medium", refs,
                                   "NOT_APPLICABLE", "NOT_APPLICABLE",
                                   "Skipped on non-Linux host", "", False, ccis))
        return out

    # PRB-AIDE-001: AIDE installed
    rc, stdout, _ = run_cmd(["rpm", "-q", "aide"])
    if rc == 0:
        r_state = "PASS"
        ev = f"aide installed: {stdout}"
    elif rc == 127:
        r_state = "NOT_CHECKED"
        ev = "rpm command not available"
    else:
        r_state = "FAIL"
        ev = "aide package not installed"
    out.append(ProbeResult(
        "PRB-AIDE-001", "AIDE_IDS", "AIDE package installed",
        "medium", ["RHEL-09-651010"], "NOT_CHECKED", r_state, ev,
        "Install AIDE: dnf install -y aide",
        False, ["CCI-001744"],
    ))

    # PRB-AIDE-002: AIDE database exists
    db_found = ""
    for dbp in AIDE_DB_PATHS:
        if Path(dbp).is_file():
            db_found = dbp
            break
    if db_found:
        c_state = "PASS"
        ev = f"AIDE database found: {db_found}"
    else:
        c_state = "FAIL"
        ev = f"No AIDE database at: {', '.join(AIDE_DB_PATHS)}"
    out.append(ProbeResult(
        "PRB-AIDE-002", "AIDE_IDS", "AIDE database initialized",
        "medium", ["RHEL-09-651015"], c_state, "NOT_CHECKED", ev,
        "Initialize AIDE database: aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz",
        False, ["CCI-001744"],
    ))

    # PRB-AIDE-003: AIDE scheduled
    cron_found = ""
    for cp in AIDE_CRON_PATHS:
        if Path(cp).is_file():
            cron_found = cp
            break
    if not cron_found:
        for path in sorted(glob.glob(AIDE_CRON_GLOB)):
            txt = read_text(path)
            if txt and txt != "__PERMISSION_DENIED__" and "aide" in txt.lower():
                cron_found = path
                break

    timer_state = "NOT_CHECKED"
    rc, stdout, _ = run_cmd(["systemctl", "is-enabled", "aidecheck.timer"])
    if rc == 0 and "enabled" in stdout.lower():
        timer_state = "PASS"
    elif rc != 127:
        timer_state = "FAIL"

    if cron_found:
        c_state = "PASS"
        ev = f"AIDE cron job found: {cron_found}"
    elif timer_state == "PASS":
        c_state = "PASS"
        ev = "aidecheck.timer systemd timer enabled"
    else:
        c_state = "FAIL"
        ev = "No AIDE cron job or systemd timer found"

    out.append(ProbeResult(
        "PRB-AIDE-003", "AIDE_IDS", "AIDE scheduled for periodic execution",
        "medium", ["RHEL-09-651020"], c_state, timer_state if timer_state != "NOT_CHECKED" else "NOT_CHECKED",
        ev,
        "Schedule AIDE: echo '0 5 * * * root /usr/sbin/aide --check' > /etc/cron.d/aide",
        False, ["CCI-001744"],
    ))

    return out
