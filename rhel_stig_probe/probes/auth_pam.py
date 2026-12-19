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
            ProbeResult("PRB-AUTH-004", "AUTH_PAM", "faillock deny <= 3 and unlock_time compliant", "medium",
                        ["RHEL-09-411075", "RHEL-09-411080"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set deny=3 and unlock_time=0 in /etc/security/faillock.conf", False, ["CCI-000044"]),
            ProbeResult("PRB-AUTH-005", "AUTH_PAM", "pwquality complexity (dcredit/ucredit/lcredit/ocredit)", "medium",
                        ["RHEL-09-611070", "RHEL-09-611075"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1 in /etc/security/pwquality.conf", False, ["CCI-000194"]),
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

    # PRB-AUTH-004: faillock deny <= 3, unlock_time
    fl_texts: List[str] = [read_text("/etc/security/faillock.conf") or ""]
    fl_deny = _get_kv_last(fl_texts, "deny", "=")
    fl_unlock = _get_kv_last(fl_texts, "unlock_time", "=")
    fl_even_root = _get_kv_last(fl_texts, "even_deny_root", "=")
    try:
        deny_ok = 0 < int(fl_deny) <= 3
    except ValueError:
        deny_ok = False
    try:
        unlock_val = int(fl_unlock)
        unlock_ok = unlock_val == 0 or unlock_val >= 900
    except ValueError:
        unlock_ok = False
    fl_ok = deny_ok and unlock_ok
    fl_ev = (f"deny={fl_deny or '<unset>'} (expected 1..3) | "
             f"unlock_time={fl_unlock or '<unset>'} (expected 0 or >=900) | "
             f"even_deny_root={fl_even_root or '<unset>'}")
    out.append(ProbeResult(
        "PRB-AUTH-004", "AUTH_PAM", "faillock deny <= 3 and unlock_time compliant", "medium",
        ["RHEL-09-411075", "RHEL-09-411080"], "PASS" if fl_ok else "FAIL",
        "PASS" if fl_ok else "FAIL", fl_ev,
        "Set 'deny = 3' and 'unlock_time = 0' in /etc/security/faillock.conf",
        False, ["CCI-000044"],
    ))

    # PRB-AUTH-005: pwquality complexity (dcredit, ucredit, lcredit, ocredit)
    complexity_checks = {
        "dcredit": ("digit credit", "CCI-000194"),
        "ucredit": ("uppercase credit", "CCI-000192"),
        "lcredit": ("lowercase credit", "CCI-000193"),
        "ocredit": ("special char credit", "CCI-001619"),
    }
    all_complexity_ok = True
    complexity_parts = []
    for key, (desc, _cci) in complexity_checks.items():
        val = _get_kv_last(pw_texts, key, "=")
        try:
            ok = int(val) <= -1
        except ValueError:
            ok = False
        if not ok:
            all_complexity_ok = False
        complexity_parts.append(f"{key}={val or '<unset>'}")
    complexity_ev = " | ".join(complexity_parts) + " (expected each <= -1)"
    out.append(ProbeResult(
        "PRB-AUTH-005", "AUTH_PAM", "pwquality complexity (dcredit/ucredit/lcredit/ocredit)", "medium",
        ["RHEL-09-611070", "RHEL-09-611075"], "PASS" if all_complexity_ok else "FAIL",
        "PASS" if all_complexity_ok else "FAIL", complexity_ev,
        "Set dcredit=-1, ucredit=-1, lcredit=-1, ocredit=-1 in /etc/security/pwquality.conf",
        False, ["CCI-000194"],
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
