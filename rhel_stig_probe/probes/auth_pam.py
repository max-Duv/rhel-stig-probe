from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, strip_inline_comment


def _get_kv_last(texts: List[str], key: str, sep: str = "=") -> str:
    val = ""
    for text in texts:
        if not text or text == "__PERMISSION_DENIED__":
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if sep == "=":
                if "=" in s:
                    k, v = s.split("=", 1)
                    if k.strip().lower() == key.lower():
                        val = strip_inline_comment(v)
            else:
                parts = re.split(r"\s+", s, maxsplit=1)
                if len(parts) == 2 and parts[0].lower() == key.lower():
                    val = strip_inline_comment(parts[1])
    return val


def run_auth_pam_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-AUTH-001", "AUTH_PAM", "/etc/shadow permissions == 0000 and root:root", "high",
                        ["RHEL-08-010010", "RHEL-09-232250"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "chown root:root /etc/shadow && chmod 0000 /etc/shadow", False, ["CCI-000366"]),
            ProbeResult("PRB-AUTH-002", "AUTH_PAM", "pwquality minlen >= 15", "medium",
                        ["RHEL-08-020230", "RHEL-09-611085"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set minlen = 15 in /etc/security/pwquality.conf", False, ["CCI-000205"]),
            ProbeResult("PRB-AUTH-003", "AUTH_PAM", "login.defs PASS_MAX_DAYS <= 60", "medium",
                        ["RHEL-08-020200", "RHEL-09-611135"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set PASS_MAX_DAYS 60 in /etc/login.defs", False, ["CCI-000199"]),
        ]

    out: List[ProbeResult] = []
    try:
        st = os.stat("/etc/shadow")
        mode = stat.S_IMODE(st.st_mode)
        is_rhel9 = (ctx.host.major_version or 0) >= 9
        # RHEL 9 STIG allows 0000 or 0640 with root ownership
        if is_rhel9:
            ok = mode in (0, 0o640) and st.st_uid == 0
            expected_desc = "0000 or 0640, root-owned"
        else:
            ok = mode == 0 and st.st_uid == 0 and st.st_gid == 0
            expected_desc = "0000 root:root"
        out.append(ProbeResult(
            "PRB-AUTH-001", "AUTH_PAM", "/etc/shadow permissions compliant", "high",
            ["RHEL-08-010010", "RHEL-09-232250"], "PASS" if ok else "FAIL", "PASS" if ok else "FAIL",
            f"mode=0{mode:03o} uid={st.st_uid} gid={st.st_gid} (expected {expected_desc})",
            "chown root:root /etc/shadow && chmod 0000 /etc/shadow", False, ["CCI-000366"],
        ))
    except OSError as ex:
        out.append(ProbeResult(
            "PRB-AUTH-001", "AUTH_PAM", "/etc/shadow permissions == 0000 and root:root", "high",
            ["RHEL-08-010010", "RHEL-09-232250"], "NEEDS_PRIVILEGE", "NEEDS_PRIVILEGE",
            str(ex), "chown root:root /etc/shadow && chmod 0000 /etc/shadow", False, ["CCI-000366"],
        ))

    pw_texts: List[str] = [read_text("/etc/security/pwquality.conf") or ""]
    pw_drop = Path("/etc/security/pwquality.conf.d")
    if pw_drop.is_dir():
        for cf in sorted(pw_drop.glob("*.conf")):
            pw_texts.append(read_text(str(cf)) or "")
    minlen = _get_kv_last(pw_texts, "minlen", "=")
    try:
        pw_ok = int(minlen) >= 15
    except ValueError:
        pw_ok = False
    out.append(ProbeResult(
        "PRB-AUTH-002", "AUTH_PAM", "pwquality minlen >= 15", "medium",
        ["RHEL-08-020230", "RHEL-09-611085"], "PASS" if pw_ok else "FAIL", "PASS" if pw_ok else "FAIL",
        f"effective minlen={minlen or '<unset>'} (checked pwquality.conf + .d/*.conf, expected >=15)",
        "Set 'minlen = 15' in /etc/security/pwquality.conf.d/99-stig.conf", False, ["CCI-000205"],
    ))

    ld_raw = read_text("/etc/login.defs")
    if ld_raw == "__PERMISSION_DENIED__":
        pm_state = "NEEDS_PRIVILEGE"
        ev = "/etc/login.defs unreadable"
    else:
        pmax = _get_kv_last([ld_raw or ""], "PASS_MAX_DAYS", "ws")
        try:
            pm_ok = 0 < int(pmax) <= 60
        except ValueError:
            pm_ok = False
        pm_state = "PASS" if pm_ok else "FAIL"
        ev = f"login.defs PASS_MAX_DAYS={pmax or '<unset>'} (expected 1..60)"
    out.append(ProbeResult(
        "PRB-AUTH-003", "AUTH_PAM", "login.defs PASS_MAX_DAYS <= 60", "medium",
        ["RHEL-08-020200", "RHEL-09-611135"], pm_state, pm_state, ev,
        "Set 'PASS_MAX_DAYS 60' in /etc/login.defs", False, ["CCI-000199"],
    ))
    return out
