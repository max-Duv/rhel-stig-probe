from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd, strip_inline_comment

SYSCTL_CHECKS = [
    ("PRB-SYS-001", "Kernel ASLR enabled (randomize_va_space=2)", "medium", ["RHEL-08-010600", "RHEL-09-213035"], "kernel.randomize_va_space", "2", ["CCI-000366"]),
    ("PRB-SYS-002", "dmesg_restrict enabled (=1)", "low", ["RHEL-08-010375", "RHEL-09-213015"], "kernel.dmesg_restrict", "1", ["CCI-001314"]),
    ("PRB-SYS-003", "kptr_restrict hardened (>=1)", "low", ["RHEL-08-010374", "RHEL-09-213020"], "kernel.kptr_restrict", ">=1", ["CCI-001082"]),
    ("PRB-SYS-004", "IPv4 rp_filter strict (=1)", "medium", ["RHEL-08-040282", "RHEL-09-253055"], "net.ipv4.conf.all.rp_filter", "1", ["CCI-000366"]),
    ("PRB-SYS-005", "IPv4 accept_redirects disabled (=0)", "medium", ["RHEL-08-040270", "RHEL-09-253035"], "net.ipv4.conf.all.accept_redirects", "0", ["CCI-000366"]),
    ("PRB-SYS-006", "IPv4 send_redirects disabled (=0)", "medium", ["RHEL-08-040230", "RHEL-09-253050"], "net.ipv4.conf.all.send_redirects", "0", ["CCI-000366"]),
]

# systemd-sysctl precedence order (higher priority dir wins on identical basename).
SYSCTL_DIRS = (
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
)


def _load_sysctl_files() -> Dict[str, str]:
    by_basename: Dict[str, Path] = {}
    for d in SYSCTL_DIRS:
        dp = Path(d)
        if not dp.is_dir():
            continue
        for f in sorted(dp.glob("*.conf")):
            if f.name not in by_basename:
                by_basename[f.name] = f

    ordered_files = [by_basename[name] for name in sorted(by_basename.keys())]
    main_conf = Path("/etc/sysctl.conf")
    if main_conf.is_file():
        ordered_files.append(main_conf)

    vals: Dict[str, str] = {}
    for f in ordered_files:
        txt = read_text(str(f))
        if not txt or txt == "__PERMISSION_DENIED__":
            continue
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith(("#", ";")) or "=" not in s:
                continue
            k, v = s.split("=", 1)
            norm_k = k.strip().lstrip("-").replace("/", ".")
            vals[norm_k] = strip_inline_comment(v)
    return vals


def _check_val(actual: str, expected: str) -> str:
    if actual == "":
        return "FAIL"
    if expected.startswith(">="):
        try:
            return "PASS" if int(actual) >= int(expected[2:]) else "FAIL"
        except ValueError:
            return "FAIL"
    return "PASS" if actual == expected else "FAIL"


def run_sysctl_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []
    if not ctx.is_linux:
        return [
            ProbeResult(pid, "KERNEL_SYSCTL", title, sev, refs, "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", f"sysctl -w {key}={exp}", False, ccis)
            for pid, title, sev, refs, key, exp, ccis in SYSCTL_CHECKS
        ]

    cfg = _load_sysctl_files()
    for pid, title, sev, refs, key, exp, ccis in SYSCTL_CHECKS:
        c_val = cfg.get(key, "")
        c_state = _check_val(c_val, exp) if c_val else "FAIL"
        rc, r_val, err = run_cmd(["sysctl", "-n", key])
        r_state = _check_val(r_val, exp) if rc == 0 else "NOT_CHECKED"
        ev = f"config({key})={c_val or '<unset>'} | live={r_val if rc==0 else err} (expected {exp})"
        rem = f"Add '{key} = {exp.lstrip('>=')}' to /etc/sysctl.d/99-stig.conf and run: sysctl --system"
        out.append(ProbeResult(pid, "KERNEL_SYSCTL", title, sev, refs, c_state, r_state, ev, rem, False, ccis))
    return out
