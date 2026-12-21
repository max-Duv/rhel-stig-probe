from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

DOD_CA_SUBJECTS = [
    "DoD Root CA",
    "DOD ID CA",
    "DOD EMAIL CA",
    "DOD SW CA",
    "DOD ID SW CA",
]


def _check_trust_store() -> tuple[str, str, str]:
    """Check trust list for DoD PKI CA certificates."""
    rc, stdout, stderr = run_cmd(["trust", "list"], timeout_sec=15)
    if rc == 127:
        return "NOT_CHECKED", "", "trust command not found"
    if rc != 0:
        return "FAIL", "", f"trust list failed: {stderr}"

    found = []
    for subj in DOD_CA_SUBJECTS:
        if re.search(re.escape(subj), stdout, re.IGNORECASE):
            found.append(subj)

    if found:
        return "PASS", ", ".join(found), f"{len(found)} DoD CAs in trust store"
    return "FAIL", "", "No DoD CAs found in trust list output"


def _check_anchor_dir() -> tuple[str, List[str]]:
    """Check /etc/pki/ca-trust/source/anchors/ for DoD root certs."""
    anchor_dir = Path("/etc/pki/ca-trust/source/anchors")
    if not anchor_dir.is_dir():
        return "NOT_CHECKED", []
    certs = list(anchor_dir.glob("*.pem")) + list(anchor_dir.glob("*.crt"))
    dod_certs = []
    for cert_path in certs:
        content = read_text(str(cert_path))
        if content and content != "__PERMISSION_DENIED__":
            if any(s.lower() in content.lower() for s in ("dod root", "dod id", "department of defense")):
                dod_certs.append(cert_path.name)
    return ("PASS" if dod_certs else "FAIL"), dod_certs


def _check_tls_min_version() -> tuple[str, str, str]:
    """Check that crypto-policies enforce TLS 1.2 minimum."""
    rc, stdout, stderr = run_cmd(["update-crypto-policies", "--show"])
    if rc == 127:
        policy_raw = read_text("/etc/crypto-policies/config")
        if not policy_raw or policy_raw == "__PERMISSION_DENIED__":
            return "NOT_CHECKED", "", "Cannot determine crypto policy"
        policy = policy_raw.strip().upper()
    elif rc == 0:
        policy = stdout.strip().upper()
    else:
        return "NOT_CHECKED", "", f"crypto-policies check failed: {stderr}"

    tls12_policies = {"FIPS", "FUTURE", "FIPS:OSPP", "DEFAULT"}
    tls_weak = {"LEGACY"}
    base = policy.split(":")[0] if ":" in policy else policy

    if base in tls_weak:
        return "FAIL", policy, f"Policy {policy} allows TLS < 1.2"
    if base in tls12_policies or policy.startswith("FIPS"):
        return "PASS", policy, f"Policy {policy} enforces TLS >= 1.2"

    backend_conf = read_text("/etc/crypto-policies/back-ends/opensslcnf.config")
    if backend_conf and backend_conf != "__PERMISSION_DENIED__":
        if "MinProtocol = TLSv1.2" in backend_conf or "MinProtocol = TLSv1.3" in backend_conf:
            return "PASS", policy, f"OpenSSL backend enforces TLS >= 1.2"
    return "FAIL", policy, f"Cannot confirm TLS >= 1.2 for policy {policy}"


def _parse_openssl_text(text: str) -> dict:
    """Parse key fields from `openssl x509 -text` output."""
    info: dict = {}
    m = re.search(r"Not After\s*:\s*(.+)", text)
    if m:
        info["not_after"] = m.group(1).strip()
    m = re.search(r"Issuer:\s*(.+)", text)
    if m:
        info["issuer"] = m.group(1).strip()
    m = re.search(r"Subject:\s*(.+)", text)
    if m:
        info["subject"] = m.group(1).strip()
    m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
    if m:
        info["key_bits"] = int(m.group(1))
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if m:
        info["key_algo"] = m.group(1).strip()
    depth_match = re.search(r"X509v3 Basic Constraints:.*?CA:TRUE.*?pathlen:(\d+)", text, re.DOTALL)
    if depth_match:
        info["pathlen"] = int(depth_match.group(1))
    if re.search(r"X509v3 Basic Constraints:.*?CA:TRUE", text, re.DOTALL):
        info["is_ca"] = True
    return info


def _scan_cert_files(dirs: List[str]) -> List[Tuple[str, dict]]:
    """Scan directories for PEM certificate files and parse each."""
    results: List[Tuple[str, dict]] = []
    for d in dirs:
        dirp = Path(d)
        if not dirp.is_dir():
            continue
        for ext in ("*.pem", "*.crt", "*.cer"):
            for cert_path in dirp.glob(ext):
                content = read_text(str(cert_path))
                if not content or content == "__PERMISSION_DENIED__":
                    continue
                if "BEGIN CERTIFICATE" not in content:
                    continue
                rc, stdout, _ = run_cmd(
                    ["openssl", "x509", "-in", str(cert_path), "-text", "-noout"],
                    timeout_sec=10,
                )
                if rc == 0 and stdout:
                    info = _parse_openssl_text(stdout)
                    info["path"] = str(cert_path)
                    results.append((cert_path.name, info))
    return results


def _check_chain_depth(certs: List[Tuple[str, dict]]) -> Tuple[str, str]:
    """Flag CA certs with chain depth > 4."""
    violations = []
    for name, info in certs:
        if info.get("is_ca") and info.get("pathlen", 0) > 4:
            violations.append(f"{name} (pathlen={info['pathlen']})")
    if not certs:
        return "NOT_CHECKED", "No certificates found to check"
    if violations:
        return "FAIL", f"Chain depth > 4: {', '.join(violations)}"
    ca_count = sum(1 for _, i in certs if i.get("is_ca"))
    return "PASS", f"{ca_count} CA certs checked, all pathlen <= 4"


def _check_cert_expiration(certs: List[Tuple[str, dict]]) -> Tuple[str, str]:
    """Flag certificates expiring within 30 days."""
    import datetime as dt
    expiring = []
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    threshold = now + dt.timedelta(days=30)
    for name, info in certs:
        not_after = info.get("not_after", "")
        if not not_after:
            continue
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z",
                    "%b %d %H:%M:%S %Y"):
            try:
                exp_date = dt.datetime.strptime(not_after.rstrip(" GMT"), fmt)
                break
            except ValueError:
                continue
        else:
            continue
        if exp_date < now:
            expiring.append(f"{name} (EXPIRED: {not_after})")
        elif exp_date < threshold:
            days_left = (exp_date - now).days
            expiring.append(f"{name} (expires in {days_left}d: {not_after})")
    if not certs:
        return "NOT_CHECKED", "No certificates found to check"
    if expiring:
        return "FAIL", f"Expiring/expired: {'; '.join(expiring[:5])}"
    return "PASS", f"{len(certs)} certificates checked, none expiring within 30 days"


def _check_selfsigned_anchors() -> Tuple[str, str]:
    """Check /etc/pki/ca-trust/source/anchors/ for unexpected self-signed certs."""
    anchor_dir = Path("/etc/pki/ca-trust/source/anchors")
    if not anchor_dir.is_dir():
        return "NOT_CHECKED", "Anchor directory does not exist"
    selfsigned = []
    checked = 0
    for ext in ("*.pem", "*.crt", "*.cer"):
        for cert_path in anchor_dir.glob(ext):
            content = read_text(str(cert_path))
            if not content or content == "__PERMISSION_DENIED__":
                continue
            if "BEGIN CERTIFICATE" not in content:
                continue
            rc, stdout, _ = run_cmd(
                ["openssl", "x509", "-in", str(cert_path), "-text", "-noout"],
                timeout_sec=10,
            )
            if rc != 0:
                continue
            checked += 1
            info = _parse_openssl_text(stdout)
            issuer = info.get("issuer", "")
            subject = info.get("subject", "")
            if issuer and subject and issuer == subject:
                is_dod = any(s.lower() in subject.lower() for s in ("dod", "department of defense"))
                if not is_dod:
                    selfsigned.append(cert_path.name)
    if checked == 0:
        return "NOT_CHECKED", "No certificates in anchors directory"
    if selfsigned:
        return "FAIL", f"Non-DoD self-signed CAs: {', '.join(selfsigned[:5])}"
    return "PASS", f"{checked} anchor certs checked, no unexpected self-signed CAs"


def _check_key_sizes(certs: List[Tuple[str, dict]]) -> Tuple[str, str]:
    """Flag RSA keys < 2048 bits or EC keys < 256 bits."""
    weak = []
    for name, info in certs:
        algo = info.get("key_algo", "").lower()
        bits = info.get("key_bits", 0)
        if not bits:
            continue
        if "rsa" in algo and bits < 2048:
            weak.append(f"{name} (RSA {bits}-bit)")
        elif ("ec" in algo or "ecdsa" in algo) and bits < 256:
            weak.append(f"{name} (EC {bits}-bit)")
    if not certs:
        return "NOT_CHECKED", "No certificates found to check"
    if weak:
        return "FAIL", f"Weak keys: {'; '.join(weak[:5])}"
    return "PASS", f"{len(certs)} certificates checked, all key sizes adequate"


def run_pki_cert_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []

    if not ctx.is_linux:
        na = "NOT_APPLICABLE"
        skip = "Skipped on non-Linux host"
        return [
            ProbeResult("PRB-PKI-001", "PKI_CERTS", "DoD PKI CA certificates in trust store", "high",
                        ["RHEL-09-611180"], na, na, skip,
                        "Install DoD root CAs into /etc/pki/ca-trust/source/anchors/ and run update-ca-trust",
                        False, ["CCI-000185"]),
            ProbeResult("PRB-PKI-002", "PKI_CERTS", "TLS 1.2 minimum enforced by crypto-policy", "high",
                        ["RHEL-09-672015"], na, na, skip,
                        "update-crypto-policies --set FIPS",
                        False, ["CCI-001453"]),
            ProbeResult("PRB-PKI-003", "PKI_CERTS", "Certificate chain depth within limits", "medium",
                        ["RHEL-09-611180"], na, na, skip,
                        "Review CA certificates with pathlen > 4",
                        False, ["CCI-000185"]),
            ProbeResult("PRB-PKI-004", "PKI_CERTS", "No certificates expiring within 30 days", "medium",
                        ["RHEL-09-611180"], na, na, skip,
                        "Renew expiring certificates before they lapse",
                        False, ["CCI-001453"]),
            ProbeResult("PRB-PKI-005", "PKI_CERTS", "No unexpected self-signed CAs in trust anchors", "medium",
                        ["RHEL-09-611180"], na, na, skip,
                        "Remove unauthorized self-signed CA certs from /etc/pki/ca-trust/source/anchors/",
                        False, ["CCI-000185"]),
            ProbeResult("PRB-PKI-006", "PKI_CERTS", "Certificate key sizes meet minimum requirements", "high",
                        ["RHEL-09-672015"], na, na, skip,
                        "Replace certificates with RSA >= 2048 or EC >= 256 bit keys",
                        False, ["CCI-001453"]),
        ]

    # PRB-PKI-001: DoD CA certificates in trust store
    anchor_state, dod_files = _check_anchor_dir()
    trust_state, trust_found, trust_ev = _check_trust_store()

    if anchor_state == "PASS" or trust_state == "PASS":
        combined_state = "PASS"
    elif anchor_state == "FAIL" and trust_state == "FAIL":
        combined_state = "FAIL"
    elif "NOT_CHECKED" in (anchor_state, trust_state):
        combined_state = trust_state if anchor_state == "NOT_CHECKED" else anchor_state
    else:
        combined_state = "FAIL"

    ev_parts = []
    if dod_files:
        ev_parts.append(f"anchors: {', '.join(dod_files[:5])}")
    if trust_found:
        ev_parts.append(f"trust list: {trust_found}")
    if not ev_parts:
        ev_parts.append("No DoD CAs found in anchors dir or trust list")

    out.append(ProbeResult(
        "PRB-PKI-001", "PKI_CERTS", "DoD PKI CA certificates in trust store", "high",
        ["RHEL-09-611180"],
        anchor_state if anchor_state != "NOT_CHECKED" else combined_state,
        trust_state,
        " | ".join(ev_parts),
        "Install DoD root CAs into /etc/pki/ca-trust/source/anchors/ and run update-ca-trust",
        False, ["CCI-000185"],
    ))

    # PRB-PKI-002: TLS 1.2 minimum
    tls_state, tls_policy, tls_ev = _check_tls_min_version()
    out.append(ProbeResult(
        "PRB-PKI-002", "PKI_CERTS", "TLS 1.2 minimum enforced by crypto-policy", "high",
        ["RHEL-09-672015"],
        tls_state, tls_state,
        f"policy={tls_policy} | {tls_ev}",
        "update-crypto-policies --set FIPS",
        False, ["CCI-001453"],
    ))

    # Scan certificate files for chain depth, expiration, and key size checks
    cert_dirs = ["/etc/pki/tls/certs", "/etc/pki/ca-trust/source/anchors"]
    certs = _scan_cert_files(cert_dirs)

    # PRB-PKI-003: Certificate chain depth
    chain_state, chain_ev = _check_chain_depth(certs)
    out.append(ProbeResult(
        "PRB-PKI-003", "PKI_CERTS", "Certificate chain depth within limits", "medium",
        ["RHEL-09-611180"],
        chain_state, chain_state,
        chain_ev,
        "Review CA certificates with pathlen > 4",
        False, ["CCI-000185"],
    ))

    # PRB-PKI-004: Certificate expiration
    exp_state, exp_ev = _check_cert_expiration(certs)
    out.append(ProbeResult(
        "PRB-PKI-004", "PKI_CERTS", "No certificates expiring within 30 days", "medium",
        ["RHEL-09-611180"],
        exp_state, exp_state,
        exp_ev,
        "Renew expiring certificates before they lapse",
        False, ["CCI-001453"],
    ))

    # PRB-PKI-005: Self-signed anchors
    ss_state, ss_ev = _check_selfsigned_anchors()
    out.append(ProbeResult(
        "PRB-PKI-005", "PKI_CERTS", "No unexpected self-signed CAs in trust anchors", "medium",
        ["RHEL-09-611180"],
        ss_state, ss_state,
        ss_ev,
        "Remove unauthorized self-signed CA certs from /etc/pki/ca-trust/source/anchors/",
        False, ["CCI-000185"],
    ))

    # PRB-PKI-006: Key sizes
    key_state, key_ev = _check_key_sizes(certs)
    out.append(ProbeResult(
        "PRB-PKI-006", "PKI_CERTS", "Certificate key sizes meet minimum requirements", "high",
        ["RHEL-09-672015"],
        key_state, key_state,
        key_ev,
        "Replace certificates with RSA >= 2048 or EC >= 256 bit keys",
        False, ["CCI-001453"],
    ))

    return out
