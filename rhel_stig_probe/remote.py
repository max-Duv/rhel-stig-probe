"""Remote SSH-based scanning support.

Generates a self-contained Python collector script, pipes it over SSH,
and parses the JSON results back into the local classification pipeline.
"""
from __future__ import annotations

import json
import subprocess
import textwrap
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class RemoteHost:
    hostname: str
    user: str = "root"
    port: int = 22
    ssh_key: Optional[str] = None
    ssh_opts: List[str] = field(default_factory=list)

    @classmethod
    def from_spec(cls, spec: str, ssh_key: Optional[str] = None,
                  port: int = 22, ssh_opts: Optional[List[str]] = None) -> "RemoteHost":
        user = "root"
        host = spec
        p = port
        if "@" in spec:
            user, host = spec.rsplit("@", 1)
        if ":" in host:
            host, port_s = host.rsplit(":", 1)
            try:
                p = int(port_s)
            except ValueError:
                p = port
        return cls(hostname=host, user=user, port=p, ssh_key=ssh_key,
                   ssh_opts=ssh_opts or [])

    @property
    def display(self) -> str:
        return f"{self.user}@{self.hostname}:{self.port}"

    def ssh_cmd(self) -> List[str]:
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
               "-p", str(self.port)]
        if self.ssh_key:
            cmd.extend(["-i", self.ssh_key])
        cmd.extend(self.ssh_opts)
        cmd.append(f"{self.user}@{self.hostname}")
        return cmd


_COLLECTOR_SCRIPT = textwrap.dedent(r'''
import json, os, platform, re, socket, subprocess, sys
from pathlib import Path

def _run(args, timeout=10):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"{args[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{args[0]} timed out"
    except OSError as e:
        return 126, "", str(e)

def _read(path):
    p = Path(path)
    if not p.is_file():
        return None
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        return "__PERMISSION_DENIED__"
    except OSError:
        return None

def _os_release():
    txt = _read("/etc/os-release") or ""
    data = {}
    for line in txt.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        data[k.strip()] = val
    return data

def _host_info():
    osr = _os_release()
    os_id = osr.get("ID", platform.system()).strip().lower()
    os_ver = osr.get("VERSION_ID", platform.release())
    pretty = osr.get("PRETTY_NAME", f"{platform.system()} {platform.release()}")
    major = None
    m = re.match(r"^(\d+)", str(os_ver))
    if m and os_id in ("rhel", "centos", "rocky", "almalinux", "ol"):
        major = int(m.group(1))
    return {
        "hostname": socket.gethostname(),
        "os_id": os_id,
        "os_version": os_ver,
        "major_version": major,
        "pretty_name": pretty,
        "is_root": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
        "platform": platform.system(),
    }

results = []

def _add(probe_id, domain, title, severity, rule_refs, cfg, rt, evidence, remediation="", cci_ids=None):
    results.append({
        "probe_id": probe_id, "domain": domain, "title": title,
        "severity": severity, "rule_refs": rule_refs,
        "config_state": cfg, "runtime_state": rt,
        "evidence": evidence, "remediation": remediation,
        "intrusive": False, "cci_ids": cci_ids or [],
    })

# --- SSH checks ---
def _ssh_probes():
    sshd_cfg = _read("/etc/ssh/sshd_config") or ""
    cfg_map = {}
    for line in sshd_cfg.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if len(parts) == 2:
            k = parts[0].lower()
            if k != "match" and k != "include":
                cfg_map.setdefault(k, parts[1].strip().lower())

    rc, rt_out, _ = _run(["sshd", "-T"])
    rt_map = {}
    if rc == 0:
        for line in rt_out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                rt_map[parts[0].lower()] = parts[1].strip().lower()

    checks = [
        ("PRB-SSH-001", "SSH PermitRootLogin disabled", "high",
         ["RHEL-08-010550", "RHEL-09-255040"], "permitrootlogin", "no", ["CCI-000770"]),
        ("PRB-SSH-002", "SSH PermitEmptyPasswords disabled", "high",
         ["RHEL-08-010290", "RHEL-09-255035"], "permitemptypasswords", "no", ["CCI-000766"]),
        ("PRB-SSH-008", "SSH HostbasedAuthentication disabled", "high",
         ["RHEL-08-010300", "RHEL-09-255045"], "hostbasedauthentication", "no", ["CCI-000366"]),
        ("PRB-SSH-003", "SSH ClientAliveInterval <= 600", "medium",
         ["RHEL-08-010200", "RHEL-09-255090"], "clientaliveinterval", "<=600", ["CCI-001133"]),
        ("PRB-SSH-005", "SSH X11Forwarding disabled", "medium",
         ["RHEL-08-010540", "RHEL-09-255060"], "x11forwarding", "no", ["CCI-000366"]),
    ]
    for pid, title, sev, refs, key, exp, ccis in checks:
        c_val = cfg_map.get(key, "")
        r_val = rt_map.get(key, "")
        def _eval(actual, expected):
            if not actual:
                return "FAIL"
            if expected.startswith("<="):
                try:
                    return "PASS" if 0 < int(actual) <= int(expected[2:]) else "FAIL"
                except ValueError:
                    return "FAIL"
            return "PASS" if actual.lower() == expected.lower() else "FAIL"
        c_st = _eval(c_val, exp) if c_val else "FAIL"
        r_st = _eval(r_val, exp) if rc == 0 else "NOT_CHECKED"
        _add(pid, "SSH", title, sev, refs, c_st, r_st,
             f"config({key})={c_val or '<unset>'} | live={r_val or '<unset>'} (expected {exp})",
             f"Set {key} to {exp} in /etc/ssh/sshd_config", ccis)

_ssh_probes()

# --- FIPS / crypto ---
proc_fips_raw = _read("/proc/sys/crypto/fips_enabled")
proc_fips = "" if proc_fips_raw in (None, "__PERMISSION_DENIED__") else proc_fips_raw.strip()
rc_f, fips_out, fips_err = _run(["fips-mode-setup", "--check"])
c_fips = "PASS" if rc_f == 0 and "fips mode is enabled" in fips_out.lower() else "FAIL"
r_fips = "NEEDS_PRIVILEGE" if proc_fips_raw == "__PERMISSION_DENIED__" else ("PASS" if proc_fips == "1" else "FAIL")
_add("PRB-CRP-001", "CRYPTO_FIPS", "FIPS mode enabled", "high",
     ["RHEL-08-010020", "RHEL-09-671010"], c_fips, r_fips,
     f"fips-mode-setup='{fips_out or fips_err}' | /proc/sys/crypto/fips_enabled={proc_fips or '<none>'}",
     "fips-mode-setup --enable && reboot", ["CCI-000803"])

rc_cp, live_pol, _ = _run(["update-crypto-policies", "--show"])
cfg_pol_raw = _read("/etc/crypto-policies/config")
cfg_pol = "" if cfg_pol_raw in (None, "__PERMISSION_DENIED__") else cfg_pol_raw.strip().upper()
live_pol_u = live_pol.strip().upper()
def _fips_ok(p):
    return p.startswith("FIPS") and not any(w in p for w in ("AD-SUPPORT", "LEGACY", "SHA1", "TEST-PQ"))
c_cp = "NEEDS_PRIVILEGE" if cfg_pol_raw == "__PERMISSION_DENIED__" else ("PASS" if _fips_ok(cfg_pol) else "FAIL")
r_cp = "PASS" if rc_cp == 0 and _fips_ok(live_pol_u) else "FAIL"
_add("PRB-CRP-002", "CRYPTO_FIPS", "System crypto-policy enforces FIPS", "high",
     ["RHEL-08-010022", "RHEL-09-672010"], c_cp, r_cp,
     f"config={cfg_pol or '<unset>'} | live={live_pol_u}",
     "update-crypto-policies --set FIPS", ["CCI-001453"])

# --- SELinux ---
rc_se, se_out, _ = _run(["getenforce"])
se_cfg_raw = _read("/etc/selinux/config") or ""
se_cfg = ""
for line in se_cfg_raw.splitlines():
    s = line.strip()
    if s.startswith("SELINUX="):
        se_cfg = s.split("=", 1)[1].strip().lower()
c_se = "PASS" if se_cfg == "enforcing" else "FAIL"
r_se = "PASS" if rc_se == 0 and se_out.strip().lower() == "enforcing" else "FAIL"
_add("PRB-SEL-001", "SELINUX_FW", "SELinux Enforcing", "high",
     ["RHEL-08-010170", "RHEL-09-431010"], c_se, r_se,
     f"config={se_cfg or '<unset>'} | getenforce={se_out.strip()}",
     "Set SELINUX=enforcing in /etc/selinux/config", ["CCI-002165"])

# --- Firewall ---
rc_fw, fw_out, _ = _run(["firewall-cmd", "--state"])
rc_en, en_out, _ = _run(["systemctl", "is-enabled", "firewalld"])
c_fw = "PASS" if en_out.strip() == "enabled" else "FAIL"
r_fw = "PASS" if rc_fw == 0 and "running" in fw_out.lower() else "FAIL"
_add("PRB-SEL-002", "SELINUX_FW", "Firewall running", "medium",
     ["RHEL-08-040090", "RHEL-09-251010"], c_fw, r_fw,
     f"is-enabled={en_out.strip()} | state={fw_out.strip()}",
     "systemctl enable --now firewalld", ["CCI-000366"])

# --- Auditd ---
rc_as, as_out, _ = _run(["auditctl", "-s"])
rc_ae, ae_out, _ = _run(["systemctl", "is-enabled", "auditd"])
rc_aa, aa_out, _ = _run(["systemctl", "is-active", "auditd"])
c_aud = "PASS" if ae_out.strip() == "enabled" else "FAIL"
r_aud = "PASS" if aa_out.strip() == "active" else "FAIL"
_add("PRB-AUD-001", "AUDIT", "Auditd service active", "medium",
     ["RHEL-08-030180", "RHEL-09-653010"], c_aud, r_aud,
     f"is-enabled={ae_out.strip()} | is-active={aa_out.strip()}",
     "systemctl enable --now auditd", ["CCI-000169"])

immutable = "FAIL"
if rc_as == 0:
    for line in as_out.splitlines():
        if "enabled" in line.lower():
            val = line.split()[-1] if line.split() else ""
            if val == "2":
                immutable = "PASS"
            break
_add("PRB-AUD-002", "AUDIT", "Audit rules immutable (-e 2)", "medium",
     ["RHEL-08-030121", "RHEL-09-653070"], immutable, immutable,
     f"auditctl -s: enabled={immutable}",
     "Add -e 2 as final line in /etc/audit/rules.d/99-finalize.rules", ["CCI-000163"])

# --- Shadow perms ---
import stat as _stat
shadow = Path("/etc/shadow")
if shadow.exists():
    try:
        mode = shadow.stat().st_mode & 0o7777
        osr = _os_release()
        major = None
        m = re.match(r"^(\d+)", osr.get("VERSION_ID", ""))
        if m:
            major = int(m.group(1))
        ok_modes = {0o0000, 0o0640} if (major and major >= 9) else {0o0000}
        c_shd = "PASS" if mode in ok_modes else "FAIL"
        _add("PRB-PAM-001", "AUTH_PAM", "/etc/shadow permissions", "medium",
             ["RHEL-08-010120", "RHEL-09-232080"], c_shd, c_shd,
             f"/etc/shadow mode=0o{mode:04o} (expected 0000 or 0640 on RHEL 9+)",
             "chmod 0000 /etc/shadow", ["CCI-000366"])
    except OSError:
        pass

# --- GRUB password ---
grub_cfg_paths = ["/boot/grub2/user.cfg", "/boot/efi/EFI/redhat/user.cfg"]
grub_pass = False
for gp in grub_cfg_paths:
    txt = _read(gp)
    if txt and "GRUB2_PASSWORD" in txt:
        grub_pass = True
        break
_add("PRB-GRB-001", "GRUB_BOOT", "GRUB2 boot password set", "high",
     ["RHEL-08-010150", "RHEL-09-212010"], "PASS" if grub_pass else "FAIL",
     "PASS" if grub_pass else "FAIL",
     f"GRUB2_PASSWORD found={grub_pass}",
     "grub2-setpassword", ["CCI-000366"])

# --- Secure Boot ---
rc_sb, sb_out, _ = _run(["mokutil", "--sb-state"])
sb_ok = rc_sb == 0 and "secureboot enabled" in sb_out.lower()
_add("PRB-GRB-002", "GRUB_BOOT", "UEFI Secure Boot enabled", "medium",
     ["RHEL-09-212020"], "PASS" if sb_ok else ("NOT_CHECKED" if rc_sb == 127 else "FAIL"),
     "PASS" if sb_ok else ("NOT_CHECKED" if rc_sb == 127 else "FAIL"),
     f"mokutil --sb-state: {sb_out or 'unavailable'}",
     "Enable Secure Boot in UEFI firmware", ["CCI-000366"])

doc = {
    "collector": "rhel-stig-probe-remote-collector",
    "collector_version": "0.2.0",
    "host": _host_info(),
    "probe_results": results,
}
print(json.dumps(doc))
''').lstrip()


def generate_remote_collector() -> str:
    return _COLLECTOR_SCRIPT


def remote_scan(host: RemoteHost, timeout: int = 300) -> Dict[str, Any]:
    collector = generate_remote_collector()
    cmd = host.ssh_cmd() + ["python3", "-"]
    try:
        proc = subprocess.run(
            cmd, input=collector, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"error": f"SSH timeout ({timeout}s) connecting to {host.display}",
                "host_spec": host.display}
    except OSError as e:
        return {"error": f"SSH failed for {host.display}: {e}",
                "host_spec": host.display}

    if proc.returncode != 0:
        return {"error": f"Remote collector failed on {host.display}: {proc.stderr[:500]}",
                "host_spec": host.display, "returncode": proc.returncode}

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        return {"error": f"Invalid JSON from {host.display}: {e}",
                "host_spec": host.display, "raw_stdout": proc.stdout[:1000]}


def remote_scan_multi(
    hosts: List[RemoteHost],
    timeout: int = 300,
    workers: int = 1,
) -> List[Dict[str, Any]]:
    if workers <= 1:
        return [remote_scan(h, timeout) for h in hosts]

    results: List[Tuple[int, Dict[str, Any]]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(remote_scan, h, timeout): i
                   for i, h in enumerate(hosts)}
        for f in as_completed(futures):
            results.append((futures[f], f.result()))
    results.sort(key=lambda x: x[0])
    return [r for _, r in results]
