from __future__ import annotations

import json
import re
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

SKIP_FSTYPES = {"tmpfs", "devtmpfs", "sysfs", "proc", "cgroup", "cgroup2",
                "securityfs", "pstore", "efivarfs", "bpf", "debugfs",
                "tracefs", "hugetlbfs", "mqueue", "configfs", "fusectl",
                "autofs", "binfmt_misc", "devpts", "ramfs", "overlay", "squashfs"}
SKIP_MOUNTS = {"/boot", "/boot/efi"}


def _get_block_devices() -> tuple[list[dict], str]:
    rc, stdout, stderr = run_cmd(["lsblk", "-Jno", "NAME,FSTYPE,MOUNTPOINT,TYPE"])
    if rc != 0:
        return [], f"lsblk failed: {stderr or rc}"
    try:
        data = json.loads(stdout)
        return data.get("blockdevices", []), ""
    except (json.JSONDecodeError, KeyError) as e:
        return [], f"lsblk parse error: {e}"


def _check_crypttab() -> tuple[set, str]:
    txt = read_text("/etc/crypttab")
    names: set = set()
    if txt == "__PERMISSION_DENIED__":
        return names, "crypttab: permission denied"
    if not txt:
        return names, "no /etc/crypttab found"
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if parts:
            names.add(parts[0])
    return names, f"crypttab entries: {', '.join(sorted(names)) or 'none'}"


def _walk_devices(devs: list[dict]) -> tuple[list[str], list[str]]:
    encrypted: list[str] = []
    unencrypted: list[str] = []

    def walk(dev: dict, parent_crypt: bool = False) -> None:
        name = dev.get("name", "")
        fstype = (dev.get("fstype") or "").lower()
        mp = dev.get("mountpoint") or ""
        dtype = (dev.get("type") or "").lower()

        is_crypt = fstype == "crypto_luks" or dtype == "crypt"

        children = dev.get("children", [])
        if children:
            for child in children:
                walk(child, parent_crypt or is_crypt)
            return

        if not mp or mp in SKIP_MOUNTS or fstype in SKIP_FSTYPES:
            return

        if is_crypt or parent_crypt:
            encrypted.append(f"{name} ({mp})")
        else:
            unencrypted.append(f"{name} ({mp})")

    for dev in devs:
        walk(dev)
    return encrypted, unencrypted


def run_disk_encrypt_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [ProbeResult(
            "PRB-DISK-001", "DISK_ENCRYPT",
            "Non-boot partitions use LUKS encryption", "high",
            ["RHEL-09-231190"], "NOT_APPLICABLE", "NOT_APPLICABLE",
            "Skipped on non-Linux host", "", False, ["CCI-001199"],
        )]

    crypt_names, ct_note = _check_crypttab()
    c_state = "PASS" if crypt_names else "FAIL"
    c_ev = ct_note

    devs, lsblk_err = _get_block_devices()
    if lsblk_err:
        r_state = "NOT_CHECKED"
        r_ev = lsblk_err
    else:
        encrypted, unencrypted = _walk_devices(devs)
        if unencrypted:
            r_state = "FAIL"
            r_ev = f"Unencrypted mounts: {'; '.join(unencrypted)}"
        elif encrypted:
            r_state = "PASS"
            r_ev = f"All data mounts encrypted: {'; '.join(encrypted)}"
        else:
            r_state = "NOT_CHECKED"
            r_ev = "No qualifying data mounts found to check"

    ev = f"Config: {c_ev} | Runtime: {r_ev}"
    return [ProbeResult(
        "PRB-DISK-001", "DISK_ENCRYPT",
        "Non-boot partitions use LUKS encryption", "high",
        ["RHEL-09-231190"], c_state, r_state, ev,
        "Encrypt all non-boot partitions with LUKS via cryptsetup luksFormat",
        False, ["CCI-001199"],
    )]
