from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
from typing import Dict, List, Set

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

MOUNT_TARGETS = [
    ("PRB-MNT-001", "/tmp", {"nodev", "nosuid", "noexec"}, ["RHEL-08-040121", "RHEL-09-231170"], ["CCI-001764"]),
    ("PRB-MNT-002", "/dev/shm", {"nodev", "nosuid", "noexec"}, ["RHEL-08-040120", "RHEL-09-231070"], ["CCI-001764"]),
    ("PRB-MNT-003", "/var/tmp", {"nodev", "nosuid", "noexec"}, ["RHEL-08-040132", "RHEL-09-231190"], ["CCI-001764"]),
]


def _unescape_mount(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def _parse_mounts(text: str) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 4:
            mp = _unescape_mount(parts[1])
            opts = {opt.strip() for opt in parts[3].split(",") if opt.strip()}
            out[mp] = opts
    return out


def _intrusive_noexec_test(target: str) -> str:
    """Checks executable bit + attempts safe harmless exec using fchmod (no path TOCTOU)."""
    fd = None
    path = None
    try:
        fd, path = tempfile.mkstemp(prefix=".stig_noexec_", suffix=".sh", dir=target)
        os.write(fd, b"#!/bin/sh\nexit 0\n")
        os.fchmod(fd, stat.S_IRWXU)
        os.close(fd)
        fd = None
        try:
            proc = subprocess.run([path], capture_output=True, timeout=3)
            return "FAIL:script_executed" if proc.returncode == 0 else f"WARN:exec_returned_{proc.returncode}"
        except subprocess.TimeoutExpired:
            return "WARN:exec_timed_out"
        except PermissionError:
            return "PASS:exec_blocked_EACCES"
        except OSError as ex:
            return f"PASS:exec_blocked_{ex.errno}"
    except OSError as ex:
        return f"SKIP:{ex}"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if path:
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            except OSError:
                pass


def run_mount_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult(pid, "MOUNTS_FS", f"Mount {tgt} enforces nodev,nosuid,noexec", "medium",
                        refs, "NOT_APPLICABLE", "NOT_APPLICABLE", "Skipped on non-Linux host",
                        f"Add nodev,nosuid,noexec to {tgt} in /etc/fstab and remount", False, ccis)
            for pid, tgt, _, refs, ccis in MOUNT_TARGETS
        ]

    fstab_txt = read_text("/etc/fstab")
    live_txt = read_text("/proc/mounts")
    fstab = _parse_mounts(fstab_txt if fstab_txt and fstab_txt != "__PERMISSION_DENIED__" else "")
    live = _parse_mounts(live_txt if live_txt and live_txt != "__PERMISSION_DENIED__" else "")

    out: List[ProbeResult] = []
    for pid, tgt, req, refs, ccis in MOUNT_TARGETS:
        f_opts = fstab.get(tgt, set())
        l_opts = live.get(tgt, set())
        f_miss = sorted(req - f_opts)
        l_miss = sorted(req - l_opts)
        if fstab_txt == "__PERMISSION_DENIED__":
            c_state = "NEEDS_PRIVILEGE"
        elif tgt in fstab and not f_miss:
            c_state = "PASS"
        elif tgt == "/tmp":
            rc_tm, tm_out, _ = run_cmd(["systemctl", "is-enabled", "tmp.mount"])
            c_state = "PASS" if (rc_tm == 0 and "enabled" in tm_out and not l_miss) else "FAIL"
        else:
            c_state = "FAIL"

        r_state = "NEEDS_PRIVILEGE" if live_txt == "__PERMISSION_DENIED__" else ("PASS" if (tgt in live and not l_miss) else "FAIL")

        intrusive_note = ""
        intrusive_used = False
        if ctx.allow_intrusive and tgt in live:
            intrusive_used = True
            res = _intrusive_noexec_test(tgt)
            intrusive_note = f" | intrusive_noexec={res}"
            if res.startswith("FAIL"):
                r_state = "FAIL"

        ev = f"fstab_missing={f_miss or 'none'} | live_missing={l_miss or 'none'}{intrusive_note}"
        rem = f"Configure {tgt} with {', '.join(sorted(req))} in /etc/fstab and run: mount -o remount {tgt}"
        out.append(ProbeResult(pid, "MOUNTS_FS", f"Mount {tgt} enforces nodev,nosuid,noexec",
                               "medium", refs, c_state, r_state, ev, rem, intrusive_used, ccis))
    return out
