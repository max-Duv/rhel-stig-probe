from __future__ import annotations

import glob
import re
from pathlib import Path
from typing import Dict, List, Set

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

SSH_CHECKS = [
    ("PRB-SSH-001", "SSH PermitRootLogin disabled", "high", ["RHEL-08-010550", "RHEL-09-255040"], "permitrootlogin", "no", ["CCI-000770"]),
    ("PRB-SSH-002", "SSH PermitEmptyPasswords disabled", "high", ["RHEL-08-010290", "RHEL-09-255035"], "permitemptypasswords", "no", ["CCI-000766"]),
    ("PRB-SSH-003", "SSH ClientAliveInterval <= 600", "medium", ["RHEL-08-010200", "RHEL-09-255090"], "clientaliveinterval", "<=600", ["CCI-001133"]),
    ("PRB-SSH-004", "SSH Banner configured", "medium", ["RHEL-08-010040", "RHEL-09-255010"], "banner", "not_none", ["CCI-000048"]),
    ("PRB-SSH-005", "SSH X11Forwarding disabled", "medium", ["RHEL-08-010540", "RHEL-09-255060"], "x11forwarding", "no", ["CCI-000366"]),
]


def _parse_sshd_file(path: Path, vals: Dict[str, str], seen: Set[Path], notes: List[str]) -> bool:
    rp = path.resolve() if path.exists() else path
    if rp in seen:
        return False
    seen.add(rp)
    txt = read_text(str(path))
    if txt == "__PERMISSION_DENIED__":
        return True
    if not txt:
        return False

    perm_denied = False
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = re.split(r"\s+", s, maxsplit=1)
        if len(parts) != 2:
            continue
        k = parts[0].lower()
        v = parts[1].strip()
        if k == "match":
            notes.append(f"Match block present in {path.name} (verify effective rules)")
            break
        if k == "include":
            pattern = v if v.startswith("/") else str(Path("/etc/ssh") / v)
            for inc in sorted(glob.glob(pattern)):
                if _parse_sshd_file(Path(inc), vals, seen, notes):
                    perm_denied = True
            continue
        # OpenSSH uses FIRST-MATCH-WINS semantics!
        vals.setdefault(k, v.lower())
    return perm_denied


def _parse_sshd_config_files() -> tuple[Dict[str, str], bool, List[str]]:
    vals: Dict[str, str] = {}
    seen: Set[Path] = set()
    notes: List[str] = []
    perm_denied = _parse_sshd_file(Path("/etc/ssh/sshd_config"), vals, seen, notes)
    return vals, perm_denied, notes


def _eval_ssh_val(actual: str, expected: str) -> str:
    if not actual:
        return "FAIL"
    if expected == "not_none":
        return "PASS" if actual not in ("none", "") else "FAIL"
    if expected.startswith("<="):
        try:
            lim = int(expected[2:])
            iv = int(actual)
            return "PASS" if 0 < iv <= lim else "FAIL"
        except ValueError:
            return "FAIL"
    return "PASS" if actual.lower() == expected.lower() else "FAIL"


def run_ssh_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        return [
            ProbeResult(pid, "SSH", title, sev, refs, "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", f"Check sshd -T for {key}", False, ccis)
            for pid, title, sev, refs, key, _, ccis in SSH_CHECKS
        ]

    cfg_map, cfg_perm_denied, notes = _parse_sshd_config_files()
    rc, stdout, stderr = run_cmd(["sshd", "-T"])
    rt_map: Dict[str, str] = {}
    need_priv = False
    if rc == 0:
        for line in stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                rt_map[parts[0].lower()] = parts[1].strip().lower()
    elif rc != 127 and ("permission" in stderr.lower() or not ctx.host.is_root):
        need_priv = True

    note_suffix = f" | {'; '.join(notes)}" if notes else ""
    for pid, title, sev, refs, key, exp, ccis in SSH_CHECKS:
        c_val = cfg_map.get(key, "")
        c_state = "NEEDS_PRIVILEGE" if (cfg_perm_denied and not c_val) else (_eval_ssh_val(c_val, exp) if c_val else "FAIL")
        if need_priv:
            r_state = "NEEDS_PRIVILEGE"
            ev = f"config({key})={c_val or '<unset>'}; runtime sshd -T requires root{note_suffix}"
        elif rc != 0:
            r_state = "NOT_CHECKED"
            ev = f"config({key})={c_val or '<unset>'}; sshd -T unavailable ({stderr or rc}){note_suffix}"
        else:
            r_val = rt_map.get(key, "")
            r_state = _eval_ssh_val(r_val, exp)
            ev = f"config({key})={c_val or '<unset>'} | live(sshd -T)={r_val or '<unset>'} (expected {exp}){note_suffix}"

        rem = f"Set '{key}' in /etc/ssh/sshd_config.d/00-stig.conf (first-match-wins) and run: systemctl reload sshd"
        out.append(ProbeResult(pid, "SSH", title, sev, refs, c_state, r_state, ev, rem, False, ccis))
    return out
