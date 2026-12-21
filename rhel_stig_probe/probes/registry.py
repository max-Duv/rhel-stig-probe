from __future__ import annotations

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, List

from ..models import ProbeResult
from .aide_ids import run_aide_probes
from .auditd import run_auditd_probes
from .auth_pam import run_auth_pam_probes
from .common import ProbeContext
from .crypto_fips import run_crypto_probes
from .disk_encrypt import run_disk_encrypt_probes
from .grub_boot import run_grub_boot_probes
from .kernel_modules import run_kernel_module_probes
from .pki_certs import run_pki_cert_probes
from .mounts import run_mount_probes
from .selinux_fw import run_selinux_fw_probes
from .session_lock import run_session_lock_probes
from .software_pkgs import run_software_pkg_probes
from .ssh import run_ssh_probes
from .sudo_cfg import run_sudo_probes
from .sysctl_kernel import run_sysctl_probes
from .time_sync import run_time_sync_probes
from .usb_guard import run_usb_guard_probes

ProbeFn = Callable[[ProbeContext], List[ProbeResult]]

ALL_PROBE_MODULES: List[tuple[str, ProbeFn]] = [
    ("SSH", run_ssh_probes),
    ("KERNEL_SYSCTL", run_sysctl_probes),
    ("KERNEL_MODULES", run_kernel_module_probes),
    ("AUDIT", run_auditd_probes),
    ("MOUNTS_FS", run_mount_probes),
    ("CRYPTO_FIPS", run_crypto_probes),
    ("SELINUX_FW", run_selinux_fw_probes),
    ("AUTH_PAM", run_auth_pam_probes),
    ("PACKAGES", run_software_pkg_probes),
    ("TIME_SYNC", run_time_sync_probes),
    ("GRUB_BOOT", run_grub_boot_probes),
    ("SUDO", run_sudo_probes),
    ("DISK_ENCRYPT", run_disk_encrypt_probes),
    ("SESSION_LOCK", run_session_lock_probes),
    ("AIDE_IDS", run_aide_probes),
    ("USB_GUARD", run_usb_guard_probes),
    ("PKI_CERTS", run_pki_cert_probes),
]

_print_lock = threading.Lock()


def _summarize_probe(results: List[ProbeResult]) -> str:
    counts: dict[str, int] = {}
    for r in results:
        for state in (r.config_state, r.runtime_state):
            s = state.upper() if state else "NOT_CHECKED"
            if s == "PASS":
                counts["PASS"] = counts.get("PASS", 0) + 1
            elif s == "FAIL":
                counts["FAIL"] = counts.get("FAIL", 0) + 1
            elif s != "NOT_CHECKED":
                counts[s] = counts.get(s, 0) + 1
    parts = []
    for key in ("PASS", "FAIL", "NOT_CHECKED", "NEEDS_PRIVILEGE", "NOT_APPLICABLE"):
        n = counts.get(key, 0)
        if n:
            parts.append(f"{n} {key}")
    return ", ".join(parts) if parts else "no checks"


def _vlog(msg: str) -> None:
    with _print_lock:
        print(msg, file=sys.stderr, flush=True)


def run_all_probes(
    ctx: ProbeContext,
    verbose: bool = False,
    workers: int = 1,
    skip_domains: List[str] | None = None,
) -> List[ProbeResult]:
    results: List[ProbeResult] = []
    skip = set(d.upper() for d in (skip_domains or []))
    modules = [(n, fn) for n, fn in ALL_PROBE_MODULES if n not in skip]

    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {}
            for name, fn in modules:
                if verbose:
                    _vlog(f"[PROBE] {name} ... queued")
                futures[pool.submit(_run_one, name, fn, ctx, verbose)] = name
            for f in as_completed(futures):
                probe_results = f.result()
                results.extend(probe_results)
    else:
        for name, fn in modules:
            probe_results = _run_one(name, fn, ctx, verbose)
            results.extend(probe_results)

    return results


def _run_one(
    name: str,
    fn: ProbeFn,
    ctx: ProbeContext,
    verbose: bool,
) -> List[ProbeResult]:
    if verbose:
        _vlog(f"[PROBE] {name} ...")
    t0 = time.monotonic()
    probe_results = fn(ctx)
    elapsed = time.monotonic() - t0
    if verbose:
        summary = _summarize_probe(probe_results)
        _vlog(f"[PROBE] {name} ... {len(probe_results)} checks ({summary}) [{elapsed:.2f}s]")
    return probe_results
