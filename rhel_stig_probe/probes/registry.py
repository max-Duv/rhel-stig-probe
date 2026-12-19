from __future__ import annotations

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
]


def run_all_probes(ctx: ProbeContext) -> List[ProbeResult]:
    results: List[ProbeResult] = []
    for _, fn in ALL_PROBE_MODULES:
        results.extend(fn(ctx))
    return results
