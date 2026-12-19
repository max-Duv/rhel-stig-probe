# `rhel_stig_probe`

Air-gapped, **zero-dependency Python 3** RHEL 8/9+ DISA STIG validator that combines **OpenSCAP / XCCDF** scan ingestion with **active runtime probes** to catch config-vs-runtime drift across **CAT I, CAT II, and CAT III** controls.

## Features
- **100% Python 3 standard library** — runs directly on air-gapped RHEL 8/9+ boxes with zero `pip install` requirements.
- **Auto-detects RHEL 8 vs. 9+** via `/etc/os-release` and locates local `scap-security-guide` datastreams (or accepts any DISA STIG XCCDF XML/ZIP-extracted benchmark from Cyber.mil).
- **Active Runtime Probes** (catches `CONFIG_PASS_RUNTIME_FAIL` & `RUNTIME_PASS_CONFIG_FAIL` drift):
  - `SSH`: `sshd -T` effective config vs. `/etc/ssh/sshd_config(.d)`
  - `KERNEL_SYSCTL`: live `sysctl -n` vs. `/etc/sysctl.d/*.conf`
  - `AUDIT`: `auditctl -s` immutable flag (`-e 2`) & `systemctl` vs. `/etc/audit/rules.d/`
  - `MOUNTS_FS`: `/proc/mounts` vs. `/etc/fstab` (+ opt-in `--allow-intrusive` safe ephemeral `noexec` test in `/tmp`, `/dev/shm`, `/var/tmp`)
  - `CRYPTO_FIPS`: `fips-mode-setup --check` & `update-crypto-policies --show` vs. `/proc/sys/crypto/fips_enabled`
  - `SELINUX_FW`: `getenforce` vs. `/etc/selinux/config`, `firewall-cmd --state` vs. `is-enabled`
  - `AUTH_PAM`: `/etc/shadow` perms, `pwquality.conf`, `login.defs`
  - `TIME_SYNC`: `chronyc tracking` / NTS vs. `/etc/chrony.conf`
- **Waivers / Exceptions (`--exceptions`):** JSON waiver file with approver, reason, and automatic expiration check.
- **Scan-to-Scan Diffing (`--compare`):** Highlights regressions, remediated controls, and new drift between runs.
- **Outputs Generated Per Scan (11 artifacts):**
  - `stig_report.json` & `stig_report.csv`
  - **DISA STIG Viewer `.ckl` (v2 XML)** & **`.cklb` (v3 JSON)**
  - **MITRE SAF / Heimdall `.ohdf.json`** (drop directly into Heimdall Lite/Server)
  - **NIST OSCAL 1.1.2 Assessment Results `.oscal.json`** (for cATO / RMF pipelines)
  - **NIST OSCAL 1.1.2 POA&M `_poam.oscal.json`** (Plan of Action & Milestones for open findings — feeds directly into cATO / RMF / FedRAMP workflows)
  - **SARIF 2.1.0 `.sarif.json`** (GitHub Code Scanning / Azure DevOps / VS Code SARIF Viewer integration)
  - **Remediation Artifacts:** `remediate_stig_report.sh` (dry-run by default) & `remediate_stig_report.yml` (tagged Ansible playbook skeleton skipping waived controls)
  - **Offline Single-File HTML Report** (zero CDN calls) with **5 audience-switchable views**:
    1. **Sponsor / Stakeholder** — overall rating, compliance %, CAT I open, drift count, changes since prior scan
    2. **ISSM** — CAT I/II/III risk table + exceptions/waivers register
    3. **ISSO** — searchable control-by-control evidence, V-IDs, CCIs, config/runtime states
    4. **Security Architect** — systemic domain coverage breakdown
    5. **Systems Administrator** — actionable open/drift remediation queue

## Quick Start (RHEL 8 / 9+)

```bash
# Install OpenSCAP + SSG content if available from local repo/Artifactory
sudo dnf install -y openscap-scanner scap-security-guide

# Run OpenSCAP + active runtime probes (read-only)
sudo python3 -m rhel_stig_probe scan --run-oscap --out-dir ./stig_out

# Include safe ephemeral intrusive probes + waivers + comparison to prior scan
sudo python3 -m rhel_stig_probe scan --run-oscap --allow-intrusive \
  --exceptions examples/exceptions.example.json \
  --compare ./prior_out/stig_report.json \
  --out-dir ./stig_out

# Or parse an existing DISA / OpenSCAP XCCDF results XML offline
python3 -m rhel_stig_probe scan \
  --xccdf-results examples/sample_oscap_results.xml \
  --exceptions examples/exceptions.example.json \
  --out-dir ./demo_out
```

## Run Tests
```bash
python3 -m unittest discover -s tests -v
```
