from __future__ import annotations

from pathlib import Path
from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, strip_inline_comment


def _check_ini_flag(text: str, key: str, expected: str, section: str = "main") -> str:
    """Return the last value for key within the given INI section."""
    val = ""
    in_section = False
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            in_section = s[1:-1].strip().lower() == section.lower()
            continue
        if not in_section or "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip().lower() == key.lower():
            val = strip_inline_comment(v)
    return val


def run_software_pkg_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-PKG-001", "PACKAGES", "dnf.conf enforces gpgcheck=1 and localpkg_gpgcheck=1", "high",
                        ["RHEL-08-010370", "RHEL-09-214010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set gpgcheck=1 and localpkg_gpgcheck=1 in /etc/dnf/dnf.conf", False, ["CCI-001749"]),
            ProbeResult("PRB-PKG-002", "PACKAGES", "All /etc/yum.repos.d/*.repo enforce gpgcheck=1", "high",
                        ["RHEL-08-010371", "RHEL-09-214015"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Set gpgcheck=1 in every enabled repo under /etc/yum.repos.d/", False, ["CCI-001749"]),
        ]

    out: List[ProbeResult] = []
    dnf_raw = read_text("/etc/dnf/dnf.conf")
    if dnf_raw == "__PERMISSION_DENIED__":
        out.append(ProbeResult("PRB-PKG-001", "PACKAGES", "dnf.conf enforces gpgcheck=1 and localpkg_gpgcheck=1", "high",
                               ["RHEL-08-010370", "RHEL-09-214010"], "NEEDS_PRIVILEGE", "NEEDS_PRIVILEGE",
                               "/etc/dnf/dnf.conf unreadable", "Set gpgcheck=1 and localpkg_gpgcheck=1 in /etc/dnf/dnf.conf", False, ["CCI-001749"]))
    else:
        txt = dnf_raw or ""
        g = _check_ini_flag(txt, "gpgcheck", "1")
        lg = _check_ini_flag(txt, "localpkg_gpgcheck", "1")
        ok = g == "1" and lg == "1"
        out.append(ProbeResult("PRB-PKG-001", "PACKAGES", "dnf.conf enforces gpgcheck=1 and localpkg_gpgcheck=1", "high",
                               ["RHEL-08-010370", "RHEL-09-214010"], "PASS" if ok else "FAIL", "PASS" if ok else "FAIL",
                               f"gpgcheck={g or '<unset>'} | localpkg_gpgcheck={lg or '<unset>'}",
                               "Set gpgcheck=1 and localpkg_gpgcheck=1 under [main] in /etc/dnf/dnf.conf", False, ["CCI-001749"]))

    bad_repos: List[str] = []
    checked = 0
    repo_dir = Path("/etc/yum.repos.d")
    if repo_dir.is_dir():
        for rf in sorted(repo_dir.glob("*.repo")):
            txt = read_text(str(rf))
            if not txt or txt == "__PERMISSION_DENIED__":
                continue
            cur_sec = ""
            sec_enabled = True
            sec_gpg = ""
            for ln in txt.splitlines() + ["[__END__]"]:
                s = ln.strip()
                if s.startswith("[") and s.endswith("]"):
                    if cur_sec and sec_enabled:
                        checked += 1
                        if sec_gpg == "0":
                            bad_repos.append(f"{rf.name}:{cur_sec}")
                    cur_sec = s[1:-1]
                    sec_enabled = True
                    sec_gpg = ""
                elif s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    kl = k.strip().lower()
                    vl = strip_inline_comment(v)
                    if kl == "enabled":
                        sec_enabled = vl != "0"
                    elif kl == "gpgcheck":
                        sec_gpg = vl
    r_ok = len(bad_repos) == 0
    out.append(ProbeResult("PRB-PKG-002", "PACKAGES", "All enabled /etc/yum.repos.d/*.repo enforce gpgcheck", "high",
                           ["RHEL-08-010371", "RHEL-09-214015"], "PASS" if r_ok else "FAIL", "PASS" if r_ok else "FAIL",
                           f"checked_enabled_repos={checked} | gpgcheck=0_found={bad_repos or 'none'}",
                           "Set gpgcheck=1 in every enabled repo under /etc/yum.repos.d/", False, ["CCI-001749"]))
    return out
