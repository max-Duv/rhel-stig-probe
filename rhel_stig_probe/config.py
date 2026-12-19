from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

CONFIG_PATHS = [
    Path("/etc/rhel-stig-probe/config.toml"),
    Path(os.path.expanduser("~/.config/rhel-stig-probe.toml")),
    Path("./rhel-stig-probe.toml"),
]

_BOOL_KEYS = {"allow_intrusive", "bundle", "verbose", "strict", "skip_probes"}
_INT_KEYS = {"parallel"}
_STR_KEYS = {"out_dir", "stem", "exceptions", "profile", "benchmark", "sign_key"}


def _parse_simple_toml(text: str) -> Dict[str, str]:
    """Minimal TOML/INI parser for flat key=value pairs under [scan]."""
    result: Dict[str, str] = {}
    in_scan = False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("["):
            in_scan = s.strip("[] ").lower() == "scan"
            continue
        if not in_scan or "=" not in s:
            continue
        k, v = s.split("=", 1)
        key = k.strip().lower().replace("-", "_")
        val = v.strip().strip('"').strip("'")
        result[key] = val
    return result


def _load_toml(path: Path) -> Dict[str, str]:
    text = path.read_text(encoding="utf-8")
    try:
        import tomllib
        full = tomllib.loads(text)
        scan = full.get("scan", {})
        return {str(k): str(v) for k, v in scan.items()}
    except ImportError:
        return _parse_simple_toml(text)


def load_config() -> Dict[str, Any]:
    for p in CONFIG_PATHS:
        if p.is_file():
            try:
                return _load_toml(p)
            except Exception:
                print(f"WARNING: Failed to parse config {p}, ignoring.", file=sys.stderr)
    return {}


def apply_config_defaults(args: Any) -> None:
    """Apply config file values as defaults where CLI args were not explicitly set."""
    cfg = load_config()
    if not cfg:
        return
    for key, val in cfg.items():
        if not hasattr(args, key):
            continue
        current = getattr(args, key)
        if key in _BOOL_KEYS:
            if current is False:
                setattr(args, key, val.lower() in ("true", "1", "yes"))
        elif key in _INT_KEYS:
            if current in (None, 1):
                try:
                    setattr(args, key, int(val))
                except ValueError:
                    pass
        elif key in _STR_KEYS:
            if current is None or current == build_default(key):
                setattr(args, key, val)


def build_default(key: str) -> Optional[str]:
    defaults = {
        "out_dir": "./stig_out",
        "stem": "stig_report",
        "profile": "xccdf_org.ssgproject.content_profile_stig",
    }
    return defaults.get(key)
