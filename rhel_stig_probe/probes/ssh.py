from __future__ import annotations

import glob
import re
from pathlib import Path
from typing import Dict, List, Set

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

STIG_APPROVED_CIPHERS = {
    "aes256-ctr", "aes192-ctr", "aes128-ctr",
    "aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
    "chacha20-poly1305@openssh.com",
}
STIG_APPROVED_MACS = {
    "hmac-sha2-512", "hmac-sha2-256",
    "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
}
STIG_APPROVED_KEXS = {
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    "curve25519-sha256", "curve25519-sha256@libssh.org",
}

SSH_CHECKS = [
    ("PRB-SSH-001", "SSH PermitRootLogin disabled", "high", ["RHEL-08-010550", "RHEL-09-255040"], "permitrootlogin", "no", ["CCI-000770"]),
    ("PRB-SSH-002", "SSH PermitEmptyPasswords disabled", "high", ["RHEL-08-010290", "RHEL-09-255035"], "permitemptypasswords", "no", ["CCI-000766"]),
    ("PRB-SSH-003", "SSH ClientAliveInterval <= 600", "medium", ["RHEL-08-010200", "RHEL-09-255090"], "clientaliveinterval", "<=600", ["CCI-001133"]),
    ("PRB-SSH-004", "SSH Banner configured", "medium", ["RHEL-08-010040", "RHEL-09-255010"], "banner", "not_none", ["CCI-000048"]),
    ("PRB-SSH-005", "SSH X11Forwarding disabled", "medium", ["RHEL-08-010540", "RHEL-09-255060"], "x11forwarding", "no", ["CCI-000366"]),
    ("PRB-SSH-006", "SSH MaxAuthTries <= 4", "medium", ["RHEL-08-010380", "RHEL-09-255070"], "maxauthtries", "<=4", ["CCI-000044"]),
    ("PRB-SSH-007", "SSH LoginGraceTime <= 120", "medium", ["RHEL-08-010385", "RHEL-09-255075"], "logingracetime", "<=120", ["CCI-000366"]),
    ("PRB-SSH-008", "SSH HostbasedAuthentication disabled", "high", ["RHEL-08-010300", "RHEL-09-255045"], "hostbasedauthentication", "no", ["CCI-000366"]),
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
            notes.append(f"Match block present in {path.name}: '{v}' (verify effective rules)")
            continue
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
    has_match_blocks = any("Match block present" in n for n in notes)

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

    # If Match blocks exist, also test the worst-case context (root from any host)
    rt_root_map: Dict[str, str] = {}
    if has_match_blocks and rc == 0:
        rc2, stdout2, _ = run_cmd(["sshd", "-T", "-C", "user=root,host=0.0.0.0,addr=0.0.0.0"])
        if rc2 == 0:
            for line in stdout2.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2:
                    rt_root_map[parts[0].lower()] = parts[1].strip().lower()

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
            ev = f"config({key})={c_val or '<unset>'} | live(sshd -T)={r_val or '<unset>'} (expected {exp})"

            # Check root-context if Match blocks present — if the root context
            # is worse than the default context, that's the real runtime state
            if rt_root_map:
                r_root_val = rt_root_map.get(key, "")
                r_root_state = _eval_ssh_val(r_root_val, exp)
                ev += f" | live(sshd -T -C root)={r_root_val or '<unset>'}"
                if r_root_state == "FAIL" and r_state == "PASS":
                    r_state = "FAIL"
                    ev += " [!Match block overrides default to non-compliant value]"
            ev += note_suffix

        rem = f"Set '{key}' in /etc/ssh/sshd_config.d/00-stig.conf (first-match-wins) and run: systemctl reload sshd"
        out.append(ProbeResult(pid, "SSH", title, sev, refs, c_state, r_state, ev, rem, False, ccis))

    crypto_checks = [
        ("PRB-SSH-009", "SSH uses STIG-approved Ciphers", "high",
         ["RHEL-08-010291", "RHEL-09-255050"], "ciphers", STIG_APPROVED_CIPHERS, ["CCI-001453"]),
        ("PRB-SSH-010", "SSH uses STIG-approved MACs", "high",
         ["RHEL-08-010292", "RHEL-09-255055"], "macs", STIG_APPROVED_MACS, ["CCI-001453"]),
        ("PRB-SSH-011", "SSH uses STIG-approved KexAlgorithms", "medium",
         ["RHEL-08-010293", "RHEL-09-255065"], "kexalgorithms", STIG_APPROVED_KEXS, ["CCI-001453"]),
    ]
    for pid, title, sev, refs, key, approved, ccis in crypto_checks:
        c_val = cfg_map.get(key, "")
        r_val = rt_map.get(key, "")

        def _check_list(val_str: str, approved_set: set) -> tuple[str, list[str]]:
            if not val_str:
                return "FAIL", ["<unset>"]
            items = [x.strip() for x in val_str.split(",") if x.strip()]
            bad = [i for i in items if i not in approved_set]
            return ("PASS" if not bad else "FAIL"), bad

        if cfg_perm_denied and not c_val:
            c_state = "NEEDS_PRIVILEGE"
        else:
            c_state, c_bad = _check_list(c_val, approved)
        if need_priv:
            r_state = "NEEDS_PRIVILEGE"
            ev = f"config({key})={c_val or '<unset>'}; runtime sshd -T requires root{note_suffix}"
        elif rc != 0:
            r_state = "NOT_CHECKED"
            ev = f"config({key})={c_val or '<unset>'}; sshd -T unavailable{note_suffix}"
        else:
            r_state, r_bad = _check_list(r_val, approved)
            bad_items = r_bad if r_state == "FAIL" else []
            ev = f"config({key})={c_val or '<unset>'} | live({key})={r_val or '<unset>'}"
            if bad_items and bad_items != ["<unset>"]:
                ev += f" | non-approved: {', '.join(bad_items)}"
            ev += note_suffix

        rem = f"Set '{key}' to only STIG-approved algorithms in /etc/ssh/sshd_config.d/00-stig.conf and run: systemctl reload sshd"
        out.append(ProbeResult(pid, "SSH", title, sev, refs, c_state, r_state, ev, rem, False, ccis))

    return out
