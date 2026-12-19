from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

_MAX_XML_SIZE = 256 * 1024 * 1024  # 256 MiB


def _safe_parse_bytes(raw: bytes) -> ET.Element:
    if len(raw) > _MAX_XML_SIZE:
        raise ValueError(f"XML input exceeds {_MAX_XML_SIZE} bytes — refusing to parse")
    text = raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
    if "<!ENTITY" in text or "<!DOCTYPE" in text and "ENTITY" in text:
        raise ValueError("XML contains entity declarations — rejecting to prevent entity expansion attacks")
    return ET.fromstring(raw)


def _safe_parse_file(path: str) -> ET.Element:
    data = Path(path).read_bytes()
    return _safe_parse_bytes(data)
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import ScapRuleResult

DOMAIN_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("SSH", re.compile(r"\b(ssh|sshd|banner)\b", re.IGNORECASE)),
    ("CRYPTO_FIPS", re.compile(r"\b(fips|crypto|openssl|tls|cipher|ciphers|mac|macs|kex|pkcs)\b", re.IGNORECASE)),
    ("AUDIT", re.compile(r"\b(audit|auditd|aide|rsyslog|journal|journald)\b", re.IGNORECASE)),
    ("KERNEL_SYSCTL", re.compile(r"\b(sysctl|kernel|kdump|core_dump|ptrace|bpf|aslr|ipv4|ipv6)\b", re.IGNORECASE)),
    ("MOUNTS_FS", re.compile(r"\b(mount|fstab|noexec|nosuid|nodev|tmpfs)\b|/tmp|/dev/shm", re.IGNORECASE)),
    ("SELINUX_FW", re.compile(r"\b(selinux|firewall|firewalld|nftables|iptables|zone|fapolicyd)\b", re.IGNORECASE)),
    ("AUTH_PAM", re.compile(r"\b(pam|pwquality|faillock|shadow|passwd|sudo|sudoers|login|tmux|session)\b", re.IGNORECASE)),
    ("TIME_SYNC", re.compile(r"\b(chrony|chronyd|ntp|nts|time_sync)\b", re.IGNORECASE)),
]


def _local_name(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def infer_domain(text: str) -> str:
    s = text or ""
    for dom, pat in DOMAIN_PATTERNS:
        if pat.search(s):
            return dom
    return "SYSTEM"


def _extract_stig_vuln(rule_id: str, idents: List[str]) -> Tuple[str, str]:
    stig_id = ""
    vuln_id = ""
    for ident in idents:
        if not stig_id and re.match(r"^RHEL-\d{2}-\d+", ident, re.IGNORECASE):
            stig_id = ident.upper()
        elif not vuln_id and re.match(r"^V-\d+", ident, re.IGNORECASE):
            vuln_id = ident.upper()
    if not stig_id:
        m = re.search(r"(RHEL-\d{2}-\d+)", rule_id, re.IGNORECASE)
        if m:
            stig_id = m.group(1).upper()
    if not vuln_id:
        m = re.search(r"(V-\d+)", rule_id, re.IGNORECASE)
        if m:
            vuln_id = m.group(1).upper()
    return stig_id or rule_id, vuln_id or "V-000000"


def _parse_xml_root(root: ET.Element) -> List[ScapRuleResult]:
    rule_meta: Dict[str, Dict[str, object]] = {}
    for elem in root.iter():
        if _local_name(elem.tag) == "Rule":
            rid = elem.attrib.get("id", "")
            if not rid:
                continue
            sev = elem.attrib.get("severity", "medium").lower()
            title = ""
            desc = ""
            fix_text = ""
            check_text = ""
            idents: List[str] = []
            ccis: List[str] = []
            for child in elem:
                ln = _local_name(child.tag)
                if ln == "title":
                    title = "".join(child.itertext()).strip()
                elif ln == "description":
                    desc = "".join(child.itertext()).strip()
                elif ln == "fixtext":
                    fix_text = "".join(child.itertext()).strip()
                elif ln == "ident":
                    val = "".join(child.itertext()).strip()
                    if val:
                        idents.append(val)
                        if val.upper().startswith("CCI-"):
                            ccis.append(val.upper())
                elif ln == "check":
                    check_text = " ".join("".join(child.itertext()).split())
            rule_meta[rid] = {
                "severity": sev,
                "title": title,
                "desc": desc,
                "fix_text": fix_text,
                "check_text": check_text,
                "idents": idents,
                "ccis": sorted(set(ccis)),
            }

    # Prefer the final TestResult if multiple exist (e.g., ARF wrapper) and deduplicate by idref.
    test_results = [e for e in root.iter() if _local_name(e.tag) == "TestResult"]
    scan_scope = test_results[-1] if test_results else root

    dedup: Dict[str, ScapRuleResult] = {}
    for elem in scan_scope.iter():
        if _local_name(elem.tag) == "rule-result":
            rid = elem.attrib.get("idref", "")
            if not rid:
                continue
            res_text = "unknown"
            local_idents: List[str] = []
            for child in elem:
                ln = _local_name(child.tag)
                if ln == "result":
                    res_text = (child.text or "unknown").strip().lower()
                elif ln == "ident":
                    val = "".join(child.itertext()).strip()
                    if val:
                        local_idents.append(val)
            meta = rule_meta.get(rid, {})
            sev = elem.attrib.get("severity") or str(meta.get("severity", "medium"))
            all_idents = list(meta.get("idents", [])) + local_idents
            ccis = sorted(set(list(meta.get("ccis", [])) + [i.upper() for i in local_idents if i.upper().startswith("CCI-")]))
            stig_id, vuln_id = _extract_stig_vuln(rid, all_idents)
            title = str(meta.get("title", "") or stig_id)
            dom = infer_domain(f"{rid} {stig_id} {title}")
            dedup[rid] = ScapRuleResult(
                rule_id=rid,
                stig_id=stig_id,
                vuln_id=vuln_id,
                title=title,
                severity=sev.lower(),
                result=res_text,
                domain=dom,
                cci_ids=ccis,
                description=str(meta.get("desc", "")),
                check_text=str(meta.get("check_text", "")),
                fix_text=str(meta.get("fix_text", "")),
            )
    return list(dedup.values())


def parse_xccdf_results(path: str) -> List[ScapRuleResult]:
    """Parses OpenSCAP / DISA STIG XCCDF Results XML, ARF XML, or a DISA .zip directly."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"XCCDF results file not found: {path}")

    if p.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(p, "r") as zf:
                xml_members = [
                    n for n in zf.namelist()
                    if n.lower().endswith(("-xccdf.xml", "-ds.xml", ".xml")) and not n.startswith("__MACOSX")
                ]
                preferred = sorted(
                    xml_members,
                    key=lambda n: (0 if "xccdf" in n.lower() else (1 if "-ds" in n.lower() else 2), len(n)),
                )
                if not preferred:
                    raise ValueError(f"No XCCDF/XML files found inside archive: {path}")
                raw = zf.read(preferred[0])
                root = _safe_parse_bytes(raw)
        except (zipfile.BadZipFile, ET.ParseError) as ex:
            raise ValueError(f"Failed to parse XCCDF ZIP '{path}': {ex}") from ex
        return _parse_xml_root(root)

    try:
        root = _safe_parse_file(str(p))
    except ET.ParseError as ex:
        raise ValueError(f"Malformed XCCDF XML '{path}': {ex}") from ex
    return _parse_xml_root(root)


def default_ssg_datastream(major_version: Optional[int]) -> Optional[str]:
    if major_version is None:
        return None
    candidates = [
        f"/usr/share/xml/scap/ssg/content/ssg-rhel{major_version}-ds.xml",
        f"/usr/share/xml/scap/ssg/content/ssg-rhel{major_version}-xccdf.xml",
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    return None


def run_oscap_scan(
    benchmark_path: str,
    profile: str,
    results_out: str,
    arf_out: Optional[str] = None,
    timeout_sec: int = 600,
) -> Tuple[bool, str]:
    """Executes OpenSCAP (`oscap`) if installed on RHEL 8/9+."""
    oscap = shutil.which("oscap")
    if not oscap:
        return False, "oscap binary not found (install: dnf install openscap-scanner scap-security-guide)"
    cmd = [oscap, "xccdf", "eval", "--profile", profile, "--results", results_out]
    if arf_out:
        cmd.extend(["--results-arf", arf_out])
    cmd.append(benchmark_path)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        return False, f"oscap timed out after {timeout_sec}s"
    except OSError as ex:
        return False, f"Failed to execute oscap: {ex}"

    if proc.returncode in (0, 2) and Path(results_out).is_file():
        return True, f"oscap completed (exit={proc.returncode})"
    return False, f"oscap failed (exit={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
