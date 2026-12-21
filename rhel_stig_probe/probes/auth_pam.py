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
            ProbeResult("PRB-AUTH-004", "AUTH_PAM", "No accounts with blank passwords", "high",
                        ["RHEL-09-411050", "RHEL-08-010121"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Lock or set passwords for blank accounts", False, ["CCI-000366"]),
            ProbeResult("PRB-AUTH-005", "AUTH_PAM", "Account lockout after failed attempts (faillock deny <= 5)", "high",
                        ["RHEL-09-411075", "RHEL-08-020010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set deny = 3 in /etc/security/faillock.conf", False, ["CCI-000044"]),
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

    # PRB-AUTH-004: No accounts with blank passwords in /etc/shadow
    shadow_raw = read_text("/etc/shadow")
    if shadow_raw == "__PERMISSION_DENIED__":
        blank_state = "NEEDS_PRIVILEGE"
        blank_ev = "/etc/shadow unreadable"
    elif shadow_raw:
        blank_users = []
        for line in shadow_raw.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[1] == "":
                blank_users.append(parts[0])
        blank_state = "FAIL" if blank_users else "PASS"
        blank_ev = f"blank password accounts: {', '.join(blank_users)}" if blank_users else "no blank password accounts"
    else:
        blank_state = "NOT_CHECKED"
        blank_ev = "/etc/shadow not found"
    out.append(ProbeResult(
        "PRB-AUTH-004", "AUTH_PAM", "No accounts with blank passwords", "high",
        ["RHEL-09-411050", "RHEL-08-010121"],
        blank_state, blank_state, blank_ev,
        "Lock or set passwords for all accounts: passwd -l <user> or passwd <user>",
        False, ["CCI-000366"],
    ))

    # PRB-AUTH-005: faillock configured for account lockout
    faillock_conf = read_text("/etc/security/faillock.conf")
    pam_faillock = read_text("/etc/pam.d/system-auth") or ""
    pam_pw = read_text("/etc/pam.d/password-auth") or ""

    deny_val = ""
    if faillock_conf and faillock_conf != "__PERMISSION_DENIED__":
        for line in faillock_conf.splitlines():
            s = line.strip()
            if s.startswith("deny") and "=" in s:
                deny_val = s.split("=", 1)[1].strip()
    if not deny_val:
        for pam_text in (pam_faillock, pam_pw):
            for line in pam_text.splitlines():
                if "pam_faillock" in line and "deny=" in line:
                    m = re.search(r"deny=(\d+)", line)
                    if m:
                        deny_val = m.group(1)
                        break
            if deny_val:
                break

    try:
        faillock_ok = 0 < int(deny_val) <= 5
    except (ValueError, TypeError):
        faillock_ok = False

    fl_state = "PASS" if faillock_ok else "FAIL"
    fl_ev = f"faillock deny={deny_val or '<unset>'} (expected 1..5)"
    if faillock_conf == "__PERMISSION_DENIED__":
        fl_state = "NEEDS_PRIVILEGE"
        fl_ev = "/etc/security/faillock.conf unreadable"

    out.append(ProbeResult(
        "PRB-AUTH-005", "AUTH_PAM", "Account lockout after failed attempts (faillock deny <= 5)", "high",
        ["RHEL-09-411075", "RHEL-08-020010"],
        fl_state, fl_state, fl_ev,
        "Set 'deny = 3' in /etc/security/faillock.conf",
        False, ["CCI-000044"],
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
