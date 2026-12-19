from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

GRUB_CFG_PATHS = (
    "/boot/grub2/grub.cfg",
    "/boot/efi/EFI/redhat/grub.cfg",
    "/boot/efi/EFI/centos/grub.cfg",
)

GRUB_USER_CFG = "/boot/grub2/user.cfg"


def _check_grub_password() -> tuple[str, str, str]:
    for gpath in GRUB_CFG_PATHS:
        txt = read_text(gpath)
        if txt == "__PERMISSION_DENIED__":
            return "NEEDS_PRIVILEGE", "", f"{gpath}: permission denied"
        if not txt:
            continue
        has_superusers = bool(re.search(r"^\s*set\s+superusers\s*=", txt, re.M))
        has_pbkdf2 = "password_pbkdf2" in txt
        if has_superusers and has_pbkdf2:
            return "PASS", gpath, f"{gpath}: superusers set, password_pbkdf2 present"
        if has_superusers or has_pbkdf2:
            return "FAIL", gpath, f"{gpath}: partial config (superusers={has_superusers}, pbkdf2={has_pbkdf2})"

    user_cfg = read_text(GRUB_USER_CFG)
    if user_cfg and user_cfg != "__PERMISSION_DENIED__":
        if "GRUB2_PASSWORD=" in user_cfg:
            return "PASS", GRUB_USER_CFG, f"{GRUB_USER_CFG}: GRUB2_PASSWORD hash present"

    return "FAIL", "", "No GRUB2 superuser password found in any grub.cfg or user.cfg"


def run_grub_boot_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-BOOT-001", "GRUB_BOOT", "GRUB2 superuser password set",
                        "high", ["RHEL-09-215100"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "", False, ["CCI-000213"]),
            ProbeResult("PRB-BOOT-002", "GRUB_BOOT", "UEFI Secure Boot enabled",
                        "high", ["RHEL-09-211010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "", False, ["CCI-000366"]),
        ]

    c_state, c_path, c_ev = _check_grub_password()
    out.append(ProbeResult(
        "PRB-BOOT-001", "GRUB_BOOT", "GRUB2 superuser password set",
        "high", ["RHEL-09-215100"],
        c_state, c_state,
        c_ev,
        "Run grub2-setpassword to set a GRUB2 boot password",
        False, ["CCI-000213"],
    ))

    efi_dir = Path("/sys/firmware/efi")
    if not efi_dir.is_dir():
        out.append(ProbeResult(
            "PRB-BOOT-002", "GRUB_BOOT", "UEFI Secure Boot enabled",
            "high", ["RHEL-09-211010"],
            "NOT_APPLICABLE", "NOT_APPLICABLE",
            "System booted in legacy BIOS mode (no /sys/firmware/efi)",
            "", False, ["CCI-000366"],
        ))
    else:
        rc, stdout, stderr = run_cmd(["mokutil", "--sb-state"])
        if rc == 127:
            r_state = "NOT_CHECKED"
            ev = "mokutil not installed; cannot verify Secure Boot state"
        elif "enabled" in stdout.lower():
            r_state = "PASS"
            ev = f"mokutil --sb-state: {stdout}"
        elif "disabled" in stdout.lower():
            r_state = "FAIL"
            ev = f"mokutil --sb-state: {stdout}"
        else:
            r_state = "NOT_CHECKED"
            ev = f"mokutil --sb-state: unexpected output: {stdout} {stderr}"

        out.append(ProbeResult(
            "PRB-BOOT-002", "GRUB_BOOT", "UEFI Secure Boot enabled",
            "high", ["RHEL-09-211010"],
            "NOT_CHECKED", r_state,
            ev,
            "Enable Secure Boot in UEFI firmware settings",
            False, ["CCI-000366"],
        ))

    return out
