# Changelog

## [1.1.0] - 2026-12-21

### Added
- **Selective output formats** (`--formats json,csv,sarif`) — generate only the outputs you need instead of all 15
- **`show` subcommand** — pretty-print a scan JSON in the terminal with Unicode table, ANSI colors, severity/status filters
- **`summary` subcommand** — one-line compliance summary per host for scripting; supports `--json` output
- **`completions` subcommand** — emit bash/zsh completion scripts for air-gapped installs
- **Shell completion scripts** in `completions/` directory (bash + zsh)
- **NIST 800 Series tab** in HTML report — comprehensive multi-framework compliance view:
  - **800-53 Rev 5**: 150+ CCI→control mappings, compliance heatmap, expandable per-family findings
  - **800-53B**: Control baselines (LOW/MODERATE/HIGH) shown per family and per finding
  - **800-171 Rev 2**: 80+ CUI protection requirements mapped to 800-53 controls with compliance %
  - **800-Series Cross-References**: 17 publications (800-92, 800-123, 800-128, 800-137, etc.)
  - Overview KPIs, baseline badges, expandable 800-171 sections, publication reference map
- **Domain coverage bar chart** in Security Architect HTML tab — pass/open ratio per probe domain
- **`--dry-run` mode** — preview what probes/formats/settings would be used without executing
- **`validate` subcommand** — check config and exceptions files for errors, unknown formats, expired waivers
- **Expired waiver warnings** — scan prints warnings for expired exceptions that won't be applied
- **Config file `--formats`** — `[output] formats` setting now properly applied to scan args
- **308 unit tests** (up from 232)

## [1.0.0] - 2026-12-20

### Added
- **XCCDF Results XML writer** — round-trip XCCDF output for STIG Viewer / SCAP toolchain import
- **`__main__.py`** — `python -m rhel_stig_probe` now works
- **155 unit tests** (up from 152): XCCDF writer validation

### Changed
- Version bump to 1.0.0 — production-stable
- pyproject.toml classifier: "Development Status :: 5 - Production/Stable"
- 15 output artifacts per scan (added XCCDF Results XML)

## [0.3.0] - 2026-12-20

### Added
- **SIEM output formats**: JSON Lines (`.jsonl`), CEF (`.cef`), RFC 5424 Syslog (`.syslog`) — 14 output artifacts per scan
- **Fleet aggregation** (`aggregate` subcommand): merge multiple scan JSONs into fleet-level compliance summary with systemic/outlier classification, fleet JSON + CSV output
- **Plugin architecture** (`--plugin-dir`): load custom probe modules from a directory; validated metadata, error isolation, example plugin included
- **Remote scanning** (`remote-scan` subcommand): scan remote hosts over SSH with self-contained probe collector; parallel multi-host support (`-j N`)
- **Packaging**: `pyproject.toml` with full metadata/classifiers, MIT license, comprehensive changelog
- **152 unit tests** (up from 90): SIEM, aggregate, plugin, remote scanning tests

## [0.2.0] - 2026-12-20

### Added
- **16 probe domains** (up from 10): GRUB boot, sudo config, disk encryption, session lock, AIDE/IDS, USBGuard
- **Expanded SSH probes**: Ciphers, MACs, KexAlgorithms, MaxAuthTries, LoginGraceTime, HostbasedAuthentication, Match block analysis
- **OSCAL POA&M reporter** (NIST OSCAL 1.1.2 Plan of Action & Milestones)
- **SARIF 2.1.0 reporter** (GitHub Code Scanning / Azure DevOps integration)
- **NIST 800-53 Rev 5 mapping** (`--nist-map` flag, 90+ CCI-to-control mappings)
- **Config file support** (`--config`, INI format, `dump-config` subcommand)
- **Skip domains** (`skip_domains` in config, filters probe modules at runtime)
- **Parallel probe execution** (`-j N` flag, ThreadPoolExecutor-based)
- **Structured exit codes**: 0=pass, 1=CAT I open, 3=CAT II/III only, 2=error
- **`--strict` mode**: exit 1 on any open finding
- **Verbose logging** (`-v` flag with timing for each phase)
- **Output directory writability check** before expensive probe work
- **XML entity expansion protection** in SCAP parser (defused parsing)
- **GitHub Actions CI** with Python 3.8-3.12 matrix
- **90 unit tests** covering probes, classification, reporters, config, NIST mapping

### Fixed
- `/etc/shadow` mode 0640 accepted on RHEL 9+ (AUTH_PAM)
- Chrony `maxpoll 10` default treated as compliant (TIME_SYNC)
- INI section-aware `dnf.conf` parsing (SOFTWARE_PKGS)
- Kernel modules checks `/usr/lib/modprobe.d/` and `/run/modprobe.d/` (KERNEL_MODULES)
- `NEEDS_PRIVILEGE` on `/proc/modules` permission denied instead of crash
- Compare keys by `stig_id` for cross-RHEL-version stability
- V-ID waiver scope includes version guard
- `MANUAL_REVIEW` added to open states
- OHDF waiver_data emitted for waived controls
- OSCAL `published` field added to metadata

### Changed
- Probe registry expanded from 10 to 16 domains
- Warning on conflicting `--xccdf-results` + `--run-oscap` flags

## [0.1.0] - 2026-12-19

### Added
- Initial release
- 10 active runtime probe domains (SSH, sysctl, auditd, mounts, FIPS, SELinux, auth/PAM, chrony, software packages, kernel modules)
- OpenSCAP/XCCDF scan ingestion with auto-detection of RHEL 8/9 SSG
- 8 output formats: JSON, CSV, CKL, CKLB, OHDF, OSCAL AR, shell remediation, Ansible remediation
- HTML report with 5 audience-switchable views
- Waivers/exceptions with automatic expiration
- Scan-to-scan diffing
- Evidence bundle with SHA-256 manifest
