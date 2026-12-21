from __future__ import annotations

from typing import List

from ..models import ProbeResult
from .common import ProbeContext, read_text, run_cmd

WEAK_SUBPOLICIES = ("AD-SUPPORT", "LEGACY", "SHA1", "TEST-PQ")


def _is_fips_policy_ok(pol: str) -> bool:
    p = (pol or "").strip().upper()
    if not p.startswith("FIPS"):
        return False
    return not any(tok in p for tok in WEAK_SUBPOLICIES)


def run_crypto_probes(ctx: ProbeContext) -> List[ProbeResult]:
    if not ctx.is_linux:
        return [
            ProbeResult("PRB-CRP-001", "CRYPTO_FIPS", "FIPS mode enabled", "high",
                        ["RHEL-08-010020", "RHEL-09-671010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "fips-mode-setup --enable && reboot", False, ["CCI-000803"]),
            ProbeResult("PRB-CRP-002", "CRYPTO_FIPS", "System crypto-policy enforces FIPS (no weak subpolicies)", "high",
                        ["RHEL-08-010022", "RHEL-09-672010"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "update-crypto-policies --set FIPS", False, ["CCI-001453"]),
            ProbeResult("PRB-CRP-003", "CRYPTO_FIPS", "OpenSSL operates in FIPS mode", "high",
                        ["RHEL-09-672035"], "NOT_APPLICABLE", "NOT_APPLICABLE",
                        "Skipped on non-Linux host", "Ensure FIPS mode is enabled system-wide", False, ["CCI-000803"]),
        ]

    out: List[ProbeResult] = []
    proc_fips_raw = read_text("/proc/sys/crypto/fips_enabled")
    proc_fips = "" if proc_fips_raw in (None, "__PERMISSION_DENIED__") else proc_fips_raw.strip()
    rc, fips_out, fips_err = run_cmd(["fips-mode-setup", "--check"])
    c_state = "PASS" if rc == 0 and "fips mode is enabled" in fips_out.lower() else "FAIL"
    r_state = "NEEDS_PRIVILEGE" if proc_fips_raw == "__PERMISSION_DENIED__" else ("PASS" if proc_fips == "1" else "FAIL")
    out.append(ProbeResult(
        "PRB-CRP-001", "CRYPTO_FIPS", "FIPS mode enabled", "high",
        ["RHEL-08-010020", "RHEL-09-671010"], c_state, r_state,
        f"fips-mode-setup='{fips_out or fips_err}' | /proc/sys/crypto/fips_enabled={proc_fips or '<none>'}",
        "Run: fips-mode-setup --enable && reboot", False, ["CCI-000803"],
    ))

    cfg_pol_raw = read_text("/etc/crypto-policies/config")
    cfg_pol = "" if cfg_pol_raw in (None, "__PERMISSION_DENIED__") else cfg_pol_raw.strip().upper()
    rc_p, live_pol, err_p = run_cmd(["update-crypto-policies", "--show"])
    live_pol_u = live_pol.strip().upper()
    c_pol = "NEEDS_PRIVILEGE" if cfg_pol_raw == "__PERMISSION_DENIED__" else ("PASS" if _is_fips_policy_ok(cfg_pol) else "FAIL")
    r_pol = "PASS" if (rc_p == 0 and _is_fips_policy_ok(live_pol_u)) else "FAIL"
    out.append(ProbeResult(
        "PRB-CRP-002", "CRYPTO_FIPS", "System crypto-policy enforces FIPS (no weak subpolicies)", "high",
        ["RHEL-08-010022", "RHEL-09-672010"], c_pol, r_pol,
        f"config={cfg_pol or '<unset>'} | live={live_pol_u or err_p}",
        "Run: update-crypto-policies --set FIPS (or FIPS:OSPP); avoid AD-SUPPORT/LEGACY subpolicies",
        False, ["CCI-001453"],
    ))

    # PRB-CRP-003: OpenSSL FIPS mode
    rc_ossl, ossl_out, ossl_err = run_cmd(["openssl", "list", "-providers"], timeout_sec=5)
    if rc_ossl == 127:
        ossl_fips_conf = read_text("/etc/pki/tls/openssl.cnf")
        if ossl_fips_conf and ossl_fips_conf != "__PERMISSION_DENIED__":
            ossl_has_fips = "fips" in ossl_fips_conf.lower()
            ossl_state = "PASS" if ossl_has_fips else "FAIL"
            ossl_ev = f"openssl.cnf references FIPS={ossl_has_fips} (openssl binary not found)"
        else:
            ossl_state = "NOT_CHECKED"
            ossl_ev = "openssl not found, cannot verify FIPS provider"
    elif rc_ossl == 0:
        ossl_has_fips = "fips" in ossl_out.lower()
        ossl_state = "PASS" if ossl_has_fips else "FAIL"
        ossl_ev = f"openssl providers: {'FIPS loaded' if ossl_has_fips else 'FIPS NOT loaded'}"
    else:
        ossl_state = "FAIL"
        ossl_ev = f"openssl list -providers failed: {ossl_err}"
    out.append(ProbeResult(
        "PRB-CRP-003", "CRYPTO_FIPS", "OpenSSL operates in FIPS mode", "high",
        ["RHEL-09-672035"], ossl_state, ossl_state, ossl_ev,
        "Ensure FIPS mode is enabled system-wide: fips-mode-setup --enable && reboot",
        False, ["CCI-000803"],
    ))

    return out
