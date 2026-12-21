"""Example custom probe plugin for rhel-stig-probe.

Place in your plugin directory and pass --plugin-dir to scan:

    sudo python3 -m rhel_stig_probe scan --plugin-dir /etc/stig-probe/plugins.d/

Plugin requirements:
  - PLUGIN_META dict with: name, version, author, description
  - run_probes(ctx) function returning List[ProbeResult]
"""
from rhel_stig_probe.models import ProbeResult
from rhel_stig_probe.probes.common import ProbeContext, read_text

PLUGIN_META = {
    "name": "motd-banner-check",
    "version": "1.0.0",
    "author": "Your Organization",
    "description": "Checks if /etc/motd contains a DoD login banner",
}

DOD_BANNER_KEYWORDS = [
    "you are accessing a u.s. government",
    "dod information system",
    "consent to monitoring",
]


def run_probes(ctx: ProbeContext):
    motd = read_text("/etc/motd")
    if motd == "__PERMISSION_DENIED__":
        return [
            ProbeResult(
                probe_id="PLG-MOTD-001",
                domain="CUSTOM_BANNER",
                title="DoD login banner in /etc/motd",
                severity="medium",
                rule_refs=["RHEL-08-010060", "RHEL-09-271010"],
                config_state="NEEDS_PRIVILEGE",
                runtime_state="NOT_CHECKED",
                evidence="/etc/motd: permission denied",
                remediation="Ensure /etc/motd contains the Standard Mandatory DoD Notice and Consent Banner.",
                cci_ids=["CCI-000048"],
            )
        ]

    lower = motd.lower()
    has_banner = any(kw in lower for kw in DOD_BANNER_KEYWORDS)
    return [
        ProbeResult(
            probe_id="PLG-MOTD-001",
            domain="CUSTOM_BANNER",
            title="DoD login banner in /etc/motd",
            severity="medium",
            rule_refs=["RHEL-08-010060", "RHEL-09-271010"],
            config_state="PASS" if has_banner else "FAIL",
            runtime_state="PASS" if has_banner else "FAIL",
            evidence=f"/etc/motd: {'banner found' if has_banner else 'no DoD banner keywords found'} ({len(motd)} bytes)",
            remediation="" if has_banner else "Add the Standard Mandatory DoD Notice and Consent Banner to /etc/motd.",
            cci_ids=["CCI-000048"],
        )
    ]
