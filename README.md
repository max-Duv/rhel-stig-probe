# `rhel-stig-probe`

Air-gapped, **zero-dependency Python 3** RHEL 8/9+ DISA STIG validator that combines **OpenSCAP / XCCDF** scan ingestion with **active runtime probes** to catch config-vs-runtime drift across **CAT I, CAT II, and CAT III** controls.

[![CI](https://github.com/max-Duv/rhel-stig-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/max-Duv/rhel-stig-probe/actions/workflows/ci.yml)

## Features

- **100% Python 3.8+ standard library** — runs on air-gapped RHEL 8/9+ with zero `pip install`.
- **Auto-detects RHEL 8 vs. 9+** via `/etc/os-release` and locates local `scap-security-guide` datastreams (or accepts any DISA STIG XCCDF XML/ZIP benchmark from Cyber.mil).
- **17 Active Runtime Probe Domains** (catches `CONFIG_PASS_RUNTIME_FAIL` & `RUNTIME_PASS_CONFIG_FAIL` drift):

  | Domain | What It Checks | CAT |
  |--------|---------------|-----|
  | `SSH` | `sshd -T` effective config vs. `/etc/ssh/sshd_config(.d)` — 8 checks incl. Ciphers, MACs, KexAlgorithms, Match block analysis | I/II |
  | `KERNEL_SYSCTL` | live `sysctl -n` vs. `/etc/sysctl.d/*.conf` | II |
  | `AUDIT` | `auditctl -s` immutable flag (`-e 2`) & `systemctl` vs. `/etc/audit/rules.d/` | II |
  | `MOUNTS_FS` | `/proc/mounts` vs. `/etc/fstab` (+ opt-in `--allow-intrusive` ephemeral `noexec` test) | II |
  | `CRYPTO_FIPS` | `fips-mode-setup --check` & `update-crypto-policies --show` vs. `/proc/sys/crypto/fips_enabled` | I |
  | `SELINUX_FW` | `getenforce` vs. `/etc/selinux/config`, `firewall-cmd --state` vs. `is-enabled` | II |
  | `AUTH_PAM` | `/etc/shadow` perms (0640 on RHEL 9+), `pwquality.conf`, `login.defs` | I/II |
  | `TIME_SYNC` | `chronyc tracking` / NTS vs. `/etc/chrony.conf` (maxpoll 10 compliant) | II |
  | `SOFTWARE_PKGS` | INI-aware `dnf.conf` parsing, `gpgcheck`, repo config | II |
  | `KERNEL_MODULES` | `/etc/modprobe.d/`, `/usr/lib/modprobe.d/`, `/run/modprobe.d/` blacklists | II |
  | `GRUB_BOOT` | GRUB2 password protection + UEFI Secure Boot verification | I |
  | `SUDO_CFG` | `timestamp_timeout`, `use_pty`, password policy | I |
  | `DISK_ENCRYPT` | LUKS encryption via `lsblk` + `/etc/crypttab` | I |
  | `SESSION_LOCK` | `TMOUT` + tmux lock-after-time | II |
  | `AIDE_IDS` | AIDE install, DB freshness, cron scheduling | II |
  | `USB_GUARD` | USBGuard service + default deny policy | II |

- **Waivers / Exceptions (`--exceptions`):** JSON waiver file with approver, reason, automatic expiration, and RHEL-version-scoped V-ID matching.
- **Scan-to-Scan Diffing (`--compare`):** Highlights regressions, remediated controls, and new drift between runs; keys by `stig_id` for cross-RHEL-version stability.
- **Parallel Execution (`-j N`):** ThreadPoolExecutor-based parallel probe domains with thread-safe verbose logging.
- **Structured Exit Codes:** 0 = all pass, 1 = CAT I open, 3 = CAT II/III only, 2 = error. `--strict` exits 1 on any open finding.
- **Config File Support (`--config`):** INI config file for persistent scan settings; `dump-config` subcommand generates a sample.
- **NIST 800-Series Compliance Framework:**
  - **800-53 Rev 5**: 150+ CCI-to-control mappings covering all RHEL STIG CCIs
  - **800-53B**: Control baselines (LOW/MODERATE/HIGH impact levels)
  - **800-171 Rev 2**: 80+ CUI protection requirements cross-referenced to 800-53 controls
  - **800-Series Cross-References**: Links to 800-92, 800-123, 800-128, 800-137, 800-70, 800-53A, 800-30, 800-37, 800-52, 800-63B, 800-57, 800-77, 800-175B, 800-40, 800-83, 800-46, 800-114
- **Fleet Aggregation (`aggregate`):** Merge multiple scan JSONs into fleet-level compliance reports with systemic/outlier finding classification.
- **Remote Scanning (`remote-scan`):** Scan remote hosts over SSH with a self-contained probe collector — no installation required on target hosts.
- **Plugin Architecture (`--plugin-dir`):** Load custom probe modules from a directory; validated metadata, error isolation.
- **Selective Output (`--formats`):** Generate only the output formats you need (e.g., `--formats json,sarif`) instead of all 15.
- **Terminal Report (`show`):** Pretty-print scan results with Unicode tables, ANSI color, severity/status filters.
- **Scripting Summary (`summary`):** One-line compliance status per host; `--json` for pipeline integration.
- **Shell Completions (`completions`):** Bash/zsh tab-completion scripts, embeddable via `eval "$(rhel-stig-probe completions bash)"`.
- **Dry Run (`--dry-run`):** Preview what probes, formats, and settings would be used without executing anything.
- **Validate (`validate`):** Check config and exceptions files for errors, unknown formats, unknown domains, and expired waivers.
- **Expired Waiver Warnings:** Scan warns about expired waivers that won't be applied.
- **XML Entity Expansion Protection:** defused XML parsing in SCAP ingestion.

### Output Artifacts (15 per scan)

| Output | File | Use |
|--------|------|-----|
| JSON | `stig_report.json` | Machine-readable findings + metadata |
| CSV | `stig_report.csv` | Spreadsheet import |
| CKL v2 | `stig_report.ckl` | DISA STIG Viewer (XML) |
| CKLB v3 | `stig_report.cklb` | DISA STIG Viewer (JSON) |
| OHDF | `stig_report.ohdf.json` | MITRE SAF / Heimdall Lite/Server |
| OSCAL AR | `stig_report.oscal.json` | NIST OSCAL 1.1.2 Assessment Results (cATO / RMF) |
| OSCAL POA&M | `stig_report_poam.oscal.json` | NIST OSCAL 1.1.2 Plan of Action & Milestones |
| SARIF | `stig_report.sarif.json` | GitHub Code Scanning / Azure DevOps / VS Code |
| JSON Lines | `stig_report.jsonl` | SIEM ingestion (one finding per line) |
| CEF | `stig_report.cef` | ArcSight / QRadar / Splunk (Common Event Format) |
| Syslog | `stig_report.syslog` | RFC 5424 syslog with structured data |
| Shell | `remediate_stig_report.sh` | Dry-run remediation script |
| Ansible | `remediate_stig_report.yml` | Tagged playbook skeleton (skips waived) |
| XCCDF Results | `stig_report_xccdf_results.xml` | XCCDF 1.2 Results XML for SCAP toolchain round-trip |
| HTML | `stig_report.html` | Offline single-file report with 6 audience views |

**HTML Report Views:**
1. **Sponsor / Stakeholder** — compliance %, CAT I open, drift count, prior-scan delta
2. **ISSM** — CAT I/II/III risk table + waivers register
3. **ISSO** — searchable control evidence, V-IDs, CCIs, config/runtime states
4. **Security Architect** — domain coverage breakdown + pass/open bar chart
5. **Systems Administrator** — actionable remediation queue
6. **NIST 800 Series** — 800-53 heatmap with 800-53B baselines, 800-171 CUI requirements, 800-series cross-reference map

## Quick Start

```bash
# Install OpenSCAP + SSG content if available
sudo dnf install -y openscap-scanner scap-security-guide

# Run probes + OpenSCAP (read-only by default)
sudo python3 -m rhel_stig_probe scan --run-oscap --out-dir ./stig_out -v

# Full scan with parallel probes, waivers, and prior-scan comparison
sudo python3 -m rhel_stig_probe scan --run-oscap --allow-intrusive \
  --exceptions exceptions.json \
  --compare ./prior_out/stig_report.json \
  --out-dir ./stig_out -j4 -v

# Parse existing XCCDF results offline
python3 -m rhel_stig_probe scan \
  --xccdf-results results.xml \
  --out-dir ./demo_out

# Compare two scans
python3 -m rhel_stig_probe compare prior.json current.json

# List registered probe domains
python3 -m rhel_stig_probe list-probes

# Verify evidence bundle integrity
python3 -m rhel_stig_probe verify-bundle stig_out/stig_report_evidence.tar.gz

# Fleet aggregation — merge scans from multiple hosts
python3 -m rhel_stig_probe aggregate host1/stig_report.json host2/stig_report.json \
  --out-dir ./fleet_out

# Remote scanning over SSH
python3 -m rhel_stig_probe remote-scan root@host1 root@host2 \
  --ssh-key ~/.ssh/id_rsa --out-dir ./remote_out -j4

# Generate NIST 800-53 control mapping
python3 -m rhel_stig_probe scan --run-oscap --nist-map --out-dir ./stig_out

# Use a config file
python3 -m rhel_stig_probe dump-config > stig-probe.conf  # generate sample
python3 -m rhel_stig_probe scan --config stig-probe.conf

# Load custom probe plugins
python3 -m rhel_stig_probe scan --plugin-dir ./my_probes --out-dir ./stig_out

# Generate only JSON + SARIF (skip the other 13 formats)
python3 -m rhel_stig_probe scan --run-oscap --formats json,sarif --out-dir ./stig_out

# Pretty-print a scan report in the terminal
python3 -m rhel_stig_probe show stig_out/stig_report.json
python3 -m rhel_stig_probe show stig_out/stig_report.json --cat I --no-color

# One-liner compliance summary (great for scripts)
python3 -m rhel_stig_probe summary stig_out/*.json
python3 -m rhel_stig_probe summary stig_out/stig_report.json --json

# Enable shell tab-completion
eval "$(python3 -m rhel_stig_probe completions bash)"

# Dry run — see what would happen without executing probes
python3 -m rhel_stig_probe scan --run-oscap --dry-run

# Validate config and exceptions files
python3 -m rhel_stig_probe validate --config stig-probe.conf --exceptions exceptions.json
```

## Development

```bash
# Run the test suite (stdlib only, no pytest needed)
python3 -m unittest discover -s tests -v

# CI runs Python 3.8–3.12 on every push/PR
```

## Project Structure

```
rhel_stig_probe/
├── cli.py              # CLI orchestration, 10 subcommands
├── models.py           # HostInfo, ScapRuleResult, ProbeResult dataclasses
├── classify.py         # State classification, waiver application, summarization
├── compare.py          # Scan-to-scan diffing
├── config.py           # INI config file loader
├── aggregate.py        # Fleet-level scan aggregation
├── remote.py           # SSH-based remote host scanning
├── plugins.py          # Custom probe plugin loader
├── nist_map.py         # NIST 800-series mapping (800-53, 800-53B, 800-171, xrefs)
├── show.py             # Terminal report display (show + summary)
├── shell_completions.py # Embedded bash/zsh completion scripts
├── os_detect.py        # /etc/os-release parser, RHEL version detection
├── scap_parser.py      # XCCDF XML parser (defused), OpenSCAP invocation
├── bundle.py           # Evidence bundle creation/verification (tar.gz + SHA-256)
├── exceptions.py       # Waiver/exception JSON loader
├── probes/
│   ├── registry.py     # Probe domain registry + parallel executor
│   ├── common.py       # ProbeContext, run_cmd(), read_text()
│   └── *.py            # 17 probe domain modules
└── reporters/
    ├── json_csv.py     # JSON + CSV output
    ├── ckl.py          # CKL v2 (XML) + CKLB v3 (JSON)
    ├── ohdf.py         # MITRE Heimdall OHDF
    ├── oscal.py        # NIST OSCAL 1.1.2 Assessment Results
    ├── oscal_poam.py   # NIST OSCAL 1.1.2 POA&M
    ├── sarif.py        # SARIF 2.1.0
    ├── siem.py         # JSON Lines, CEF, RFC 5424 Syslog
    ├── remediate.py    # Shell + Ansible remediation
    └── html_report.py  # Offline single-file HTML report
```

## License

MIT
