from __future__ import annotations

import re
from pathlib import Path
from typing import List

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


def run_pki_cert_probes(ctx: ProbeContext) -> List[ProbeResult]:
    out: List[ProbeResult] = []

    if not ctx.is_linux:
        return [
            ProbeResult("PRB-PKI-001", "PKI_CERTS", "DoD PKI CA certificates in trust store", "high",
                        ["RHEL-09-611180"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host",
                        "Install DoD root CAs into /etc/pki/ca-trust/source/anchors/ and run update-ca-trust",
                        False, ["CCI-000185"]),
            ProbeResult("PRB-PKI-002", "PKI_CERTS", "TLS 1.2 minimum enforced by crypto-policy", "high",
                        ["RHEL-09-672015"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host",
                        "update-crypto-policies --set FIPS",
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

    return out
