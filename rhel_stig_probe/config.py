"""INI config file support for rhel-stig-probe."""
from __future__ import annotations

import configparser
from pathlib import Path
from typing import Any, Dict, List, Optional

SEARCH_PATHS = [
    Path("./stig-probe.conf"),
    Path("/etc/stig-probe/stig-probe.conf"),
]

SAMPLE_CONFIG = """\
# rhel-stig-probe configuration file
# Place at ./stig-probe.conf or /etc/stig-probe/stig-probe.conf
# CLI arguments take precedence over values set here.

[scan]
# out_dir = ./stig_out
# stem = stig_report
# xccdf_results =
# benchmark =
# profile = xccdf_org.ssgproject.content_profile_stig
# allow_intrusive = false
# skip_probes = false
# bundle = false
# sign_key =
# verbose = false
# parallel = 1
# strict = false

[output]
# Comma-separated list of output formats (all enabled by default):
#   json, csv, ckl, cklb, ohdf, oscal, poam, sarif, xccdf,
#   sh, yml, html, jsonl, cef, syslog
# formats = json,csv,ckl,cklb,ohdf,oscal,poam,sarif,xccdf,sh,yml,html,jsonl,cef,syslog

[probes]
# Comma-separated list of probe domain names to skip:
#   SSH, KERNEL_SYSCTL, KERNEL_MODULES, AUDIT, MOUNTS_FS, CRYPTO_FIPS,
#   SELINUX_FW, AUTH_PAM, PACKAGES, TIME_SYNC, GRUB_BOOT, SUDO,
#   DISK_ENCRYPT, SESSION_LOCK, AIDE_IDS, USB_GUARD
# skip_domains =
# plugin_dir =

[exceptions]
# path = /path/to/exceptions.json
"""

_BOOL_KEYS = {"allow_intrusive", "skip_probes", "bundle", "verbose", "strict"}
_INT_KEYS = {"parallel"}


def find_config(explicit_path: Optional[str] = None) -> Optional[Path]:
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return p
        return None
    for p in SEARCH_PATHS:
        if p.is_file():
            return p
    return None


def load_config(path: Path) -> Dict[str, Any]:
    cp = configparser.ConfigParser()
    cp.read(str(path), encoding="utf-8")
    result: Dict[str, Any] = {}

    if cp.has_section("scan"):
        for key in ("out_dir", "stem", "xccdf_results", "benchmark",
                     "profile", "sign_key"):
            if cp.has_option("scan", key):
                val = cp.get("scan", key).strip()
                if val:
                    result[key] = val
        for key in _BOOL_KEYS:
            if cp.has_option("scan", key):
                result[key] = cp.getboolean("scan", key)
        for key in _INT_KEYS:
            if cp.has_option("scan", key):
                result[key] = cp.getint("scan", key)

    if cp.has_section("output"):
        if cp.has_option("output", "formats"):
            raw = cp.get("output", "formats").strip()
            if raw:
                result["formats"] = [f.strip() for f in raw.split(",") if f.strip()]

    if cp.has_section("probes"):
        if cp.has_option("probes", "skip_domains"):
            raw = cp.get("probes", "skip_domains").strip()
            if raw:
                result["skip_domains"] = [d.strip().upper() for d in raw.split(",") if d.strip()]
        if cp.has_option("probes", "plugin_dir"):
            val = cp.get("probes", "plugin_dir").strip()
            if val:
                result["plugin_dir"] = val

    if cp.has_section("exceptions"):
        if cp.has_option("exceptions", "path"):
            val = cp.get("exceptions", "path").strip()
            if val:
                result["exceptions_path"] = val

    return result


def apply_config_defaults(args: Any, config: Dict[str, Any]) -> None:
    mapping = {
        "out_dir": "out_dir",
        "stem": "stem",
        "xccdf_results": "xccdf_results",
        "benchmark": "benchmark",
        "profile": "profile",
        "sign_key": "sign_key",
        "allow_intrusive": "allow_intrusive",
        "skip_probes": "skip_probes",
        "bundle": "bundle",
        "verbose": "verbose",
        "parallel": "parallel",
        "strict": "strict",
        "exceptions_path": "exceptions",
    }
    for cfg_key, attr in mapping.items():
        if cfg_key not in config:
            continue
        current = getattr(args, attr, None)
        if cfg_key in _BOOL_KEYS and current is True:
            continue
        if cfg_key in _BOOL_KEYS and current is False:
            setattr(args, attr, config[cfg_key])
            continue
        if cfg_key in _INT_KEYS:
            default_val = 1 if attr == "parallel" else None
            if current == default_val:
                setattr(args, attr, config[cfg_key])
            continue
        if current is None or (isinstance(current, str) and attr in ("out_dir", "stem", "profile")):
            if attr == "out_dir" and current == "./stig_out":
                setattr(args, attr, config[cfg_key])
            elif attr == "stem" and current == "stig_report":
                setattr(args, attr, config[cfg_key])
            elif attr == "profile" and current == "xccdf_org.ssgproject.content_profile_stig":
                setattr(args, attr, config[cfg_key])
            elif current is None:
                setattr(args, attr, config[cfg_key])

    if "skip_domains" in config:
        if not hasattr(args, "skip_domains") or not args.skip_domains:
            args.skip_domains = config["skip_domains"]

    if "plugin_dir" in config:
        if not getattr(args, "plugin_dir", None):
            args.plugin_dir = config["plugin_dir"]

    if "formats" in config:
        if not getattr(args, "formats", None):
            args.formats = ",".join(config["formats"])
