"""Offline STIG ID → human-readable title database.

Covers critical RHEL 8/9 DISA STIG rule IDs (CAT I and high-impact CAT II)
across all 17 probe domains. Titles match DISA STIG benchmark publications.
"""
from __future__ import annotations

from typing import Dict

STIG_TITLES: Dict[str, str] = {
    # ── SSH ──────────────────────────────────────────────────────────
    "RHEL-09-255040": "RHEL 9 must not permit direct logons to the root account using remote access via SSH",
    "RHEL-09-255050": "RHEL 9 must implement DOD-approved encryption ciphers to protect the confidentiality of SSH connections",
    "RHEL-09-255055": "RHEL 9 SSH daemon must be configured to use only MACs employing FIPS 140-3 validated cryptographic hash algorithms",
    "RHEL-09-255060": "RHEL 9 must implement DOD-approved key exchange algorithms in SSH",
    "RHEL-09-255070": "RHEL 9 must display the Standard Mandatory DOD Notice and Consent Banner before granting local or remote access via SSH",
    "RHEL-09-255080": "RHEL 9 must configure the SSH daemon to use system-wide crypto policies",
    "RHEL-09-255085": "RHEL 9 SSH daemon must perform strict mode checking of home directory configuration files",
    "RHEL-09-255090": "RHEL 9 SSH daemon must not allow authentication using known hosts authentication",
    "RHEL-09-255095": "RHEL 9 SSH daemon must not allow GSSAPI authentication",
    "RHEL-09-255100": "RHEL 9 SSH daemon must not allow Kerberos authentication",
    "RHEL-09-255105": "RHEL 9 SSH daemon must disable host-based authentication",
    "RHEL-09-255150": "RHEL 9 SSH daemon must be configured with a timeout interval",
    "RHEL-09-255155": "RHEL 9 SSH daemon must set a count for validating the client is alive",
    "RHEL-08-010200": "RHEL 8 must implement DOD-approved encryption ciphers for SSH",
    "RHEL-08-010290": "RHEL 8 SSH daemon must not permit root login",
    "RHEL-08-010291": "RHEL 8 SSH daemon must not allow GSSAPI authentication",
    "RHEL-08-010292": "RHEL 8 SSH daemon must not allow Kerberos authentication",

    # ── KERNEL_SYSCTL ───────────────────────────────────────────────
    "RHEL-09-253010": "RHEL 9 must use reverse path filtering on all IPv4 interfaces",
    "RHEL-09-253015": "RHEL 9 must not forward IPv4 source-routed packets by default",
    "RHEL-09-253020": "RHEL 9 must not forward IPv4 source-routed packets",
    "RHEL-09-253025": "RHEL 9 must not accept IPv4 ICMP redirect messages",
    "RHEL-09-253030": "RHEL 9 must ignore IPv4 ICMP redirect messages",
    "RHEL-09-253035": "RHEL 9 must not send IPv4 ICMP redirects",
    "RHEL-09-253040": "RHEL 9 must log IPv4 Martian packets",
    "RHEL-09-254010": "RHEL 9 must not accept router advertisements on all IPv6 interfaces",
    "RHEL-09-254015": "RHEL 9 must not forward IPv6 source-routed packets by default",
    "RHEL-08-040279": "RHEL 8 must use reverse path filtering on all IPv4 interfaces",
    "RHEL-08-040285": "RHEL 8 must not send ICMPv4 redirects",

    # ── AUDIT ───────────────────────────────────────────────────────
    "RHEL-09-653010": "RHEL 9 audit system must be configured to audit all use of the execve system call",
    "RHEL-09-653015": "RHEL 9 audit system must protect auditing rules from unauthorized change",
    "RHEL-09-653020": "RHEL 9 audit system must protect logon UIDs from unauthorized change",
    "RHEL-09-654010": "RHEL 9 must have the audit package installed",
    "RHEL-09-654015": "RHEL 9 audit service must be enabled",
    "RHEL-08-030000": "RHEL 8 must have the audit package installed",
    "RHEL-08-030010": "RHEL 8 audit service must be enabled",

    # ── MOUNTS_FS ───────────────────────────────────────────────────
    "RHEL-09-231015": "RHEL 9 must mount /home with the nosuid option",
    "RHEL-09-231020": "RHEL 9 must mount /tmp with the nodev option",
    "RHEL-09-231025": "RHEL 9 must mount /tmp with the nosuid option",
    "RHEL-09-231030": "RHEL 9 must mount /tmp with the noexec option",
    "RHEL-09-231035": "RHEL 9 must mount /var/tmp with the nodev option",
    "RHEL-09-231040": "RHEL 9 must mount /var/tmp with the nosuid option",
    "RHEL-09-231045": "RHEL 9 must mount /var/tmp with the noexec option",

    # ── CRYPTO_FIPS ─────────────────────────────────────────────────
    "RHEL-09-672035": "RHEL 9 must employ FIPS 140-3 approved cryptographic hashing algorithms for all stored passwords",
    "RHEL-09-672040": "RHEL 9 must be configured to use the FIPS crypto policy",
    "RHEL-09-672010": "RHEL 9 FIPS mode must be enabled",
    "RHEL-08-010020": "RHEL 8 must implement NIST FIPS-validated cryptography",

    # ── SELINUX_FW ──────────────────────────────────────────────────
    "RHEL-09-431010": "RHEL 9 must have SELinux configured to enforcing mode",
    "RHEL-09-431015": "RHEL 9 must have the SELinux targeted policy configured",
    "RHEL-09-251010": "RHEL 9 must have firewalld installed",
    "RHEL-09-251015": "RHEL 9 must have the firewalld service running",
    "RHEL-08-010170": "RHEL 8 must use a Linux Security Module configured to enforce SELinux",
    "RHEL-08-040100": "RHEL 8 must have firewalld installed",

    # ── AUTH_PAM ────────────────────────────────────────────────────
    "RHEL-09-611010": "RHEL 9 must enforce password complexity by requiring at least one uppercase character",
    "RHEL-09-611015": "RHEL 9 must enforce password complexity by requiring at least one lowercase character",
    "RHEL-09-611020": "RHEL 9 must enforce password complexity by requiring at least one numeric character",
    "RHEL-09-611025": "RHEL 9 must enforce password complexity by requiring at least one special character",
    "RHEL-09-611030": "RHEL 9 must require the minimum number of characters be changed when a new password is created",
    "RHEL-09-611035": "RHEL 9 must enforce a minimum 15-character password length",
    "RHEL-09-611045": "RHEL 9 must enforce a 60-day maximum password lifetime",
    "RHEL-09-611050": "RHEL 9 must enforce a 24-hour minimum password lifetime",
    "RHEL-09-611065": "RHEL 9 must not allow passwords to be reused for a minimum of five generations",
    "RHEL-09-612010": "RHEL 9 must configure the use of the pam_faillock.so module in the /etc/pam.d/system-auth file",
    "RHEL-09-612015": "RHEL 9 must configure the use of the pam_faillock.so module in the /etc/pam.d/password-auth file",
    "RHEL-09-612020": "RHEL 9 must automatically lock an account after three unsuccessful logon attempts",
    "RHEL-08-020010": "RHEL 8 must enforce a minimum 15-character password length",
    "RHEL-08-020013": "RHEL 8 must require the maximum number of repeating characters not be exceeded",

    # ── TIME_SYNC ───────────────────────────────────────────────────
    "RHEL-09-252010": "RHEL 9 must have the chrony package installed",
    "RHEL-09-252015": "RHEL 9 chronyd service must be enabled and running",
    "RHEL-09-252020": "RHEL 9 must have an authoritative time source configured",
    "RHEL-09-252025": "RHEL 9 must enable NTS for network time synchronization",
    "RHEL-08-030740": "RHEL 8 must have the chrony package installed",

    # ── SOFTWARE_PKGS ───────────────────────────────────────────────
    "RHEL-09-214010": "RHEL 9 must configure DNF to perform a GPG signature check on packages",
    "RHEL-09-214015": "RHEL 9 must have local GPG keys configured for DNF package verification",
    "RHEL-09-214020": "RHEL 9 must have gpgcheck enabled for all repositories",
    "RHEL-08-010019": "RHEL 8 must have gpgcheck enabled for all repositories",

    # ── KERNEL_MODULES ──────────────────────────────────────────────
    "RHEL-09-291010": "RHEL 9 must disable the ability to load the USB storage kernel module",
    "RHEL-09-291015": "RHEL 9 must disable the ability to load the SCTP kernel module",
    "RHEL-09-291020": "RHEL 9 must disable the ability to load the TIPC kernel module",
    "RHEL-09-291025": "RHEL 9 must disable the ability to load the ATM kernel module",
    "RHEL-09-291030": "RHEL 9 must disable the ability to load the CAN kernel module",
    "RHEL-09-291035": "RHEL 9 must disable the ability to load the FireWire kernel module",
    "RHEL-08-040021": "RHEL 8 must disable the ability to load the USB storage kernel module",
    "RHEL-08-040022": "RHEL 8 must disable the ability to load the CAN protocol kernel module",

    # ── GRUB_BOOT ───────────────────────────────────────────────────
    "RHEL-09-212010": "RHEL 9 must require a boot loader superuser password",
    "RHEL-09-212015": "RHEL 9 must require a unique superuser name for the boot loader",
    "RHEL-09-212020": "RHEL 9 must enable UEFI Secure Boot",
    "RHEL-08-010140": "RHEL 8 must require a boot loader superuser password",

    # ── SUDO_CFG ────────────────────────────────────────────────────
    "RHEL-09-432010": "RHEL 9 must require reauthentication when using the sudo command",
    "RHEL-09-432015": "RHEL 9 must use the invoking user's password for privilege escalation when using sudo",
    "RHEL-09-432020": "RHEL 9 must require users to reauthenticate for privilege escalation with sudo",
    "RHEL-09-432025": "RHEL 9 must configure sudo to use a pseudo terminal",
    "RHEL-08-010380": "RHEL 8 must require users to reauthenticate for privilege escalation",

    # ── DISK_ENCRYPT ────────────────────────────────────────────────
    "RHEL-09-231190": "RHEL 9 local disk partitions must implement cryptographic mechanisms to prevent unauthorized disclosure",
    "RHEL-08-010030": "RHEL 8 must employ FIPS 140-2 approved cryptographic algorithms for disk encryption",

    # ── SESSION_LOCK ────────────────────────────────────────────────
    "RHEL-09-412010": "RHEL 9 must automatically terminate a user session after inactivity time-outs have expired",
    "RHEL-09-412015": "RHEL 9 must automatically lock command-line user sessions after 15 minutes of inactivity",
    "RHEL-09-412020": "RHEL 9 must enable the tmux terminal multiplexer",
    "RHEL-08-020040": "RHEL 8 must automatically lock the terminal after 15 minutes of inactivity",

    # ── AIDE_IDS ────────────────────────────────────────────────────
    "RHEL-09-651010": "RHEL 9 must have AIDE installed",
    "RHEL-09-651015": "RHEL 9 AIDE must have a database to compare against",
    "RHEL-09-651020": "RHEL 9 must routinely check the baseline configuration for unauthorized changes",
    "RHEL-08-010359": "RHEL 8 must have AIDE installed",

    # ── USB_GUARD ───────────────────────────────────────────────────
    "RHEL-09-291040": "RHEL 9 must have the USBGuard package installed",
    "RHEL-09-291045": "RHEL 9 must enable the USBGuard service",
    "RHEL-09-291050": "RHEL 9 must configure USBGuard to implement a default deny policy",
    "RHEL-08-040139": "RHEL 8 must have the USBGuard package installed",

    # ── PKI_CERTS ───────────────────────────────────────────────────
    "RHEL-09-671010": "RHEL 9 must use DOD PKI-established certificate authorities for verification",
    "RHEL-09-671015": "RHEL 9 must have the DOD root Certificate Authority installed",
    "RHEL-09-671020": "RHEL 9 must use TLS 1.2 or greater for all networked connections",
    "RHEL-08-010090": "RHEL 8 must use DOD PKI-established certificate authorities for verification",
}


def get_stig_title(stig_id: str) -> str:
    """Return the human-readable title for a STIG ID, or the ID itself if unknown."""
    return STIG_TITLES.get(stig_id, stig_id)
