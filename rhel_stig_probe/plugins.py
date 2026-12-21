"""Plugin architecture for custom probes."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .models import ProbeResult
from .probes.common import ProbeContext

REQUIRED_META_KEYS = {"name", "version", "author", "description"}
DEFAULT_PLUGIN_DIR = Path("/etc/stig-probe/plugins.d")


def discover_plugins(plugin_dir: Path) -> List[Path]:
    if not plugin_dir.is_dir():
        return []
    return sorted(p for p in plugin_dir.glob("*.py") if p.is_file() and not p.name.startswith("_"))


def load_plugin(path: Path) -> Tuple[Optional[dict], Optional[object], Optional[str]]:
    mod_name = f"stig_plugin_{path.stem}"
    try:
        spec = importlib.util.spec_from_file_location(mod_name, str(path))
        if spec is None or spec.loader is None:
            return None, None, f"cannot create module spec from {path.name}"
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    except Exception as exc:
        return None, None, f"failed to load {path.name}: {exc}"

    meta = getattr(mod, "PLUGIN_META", None)
    if not isinstance(meta, dict):
        return None, None, f"{path.name}: PLUGIN_META must be a dict"
    missing = REQUIRED_META_KEYS - set(meta.keys())
    if missing:
        return None, None, f"{path.name}: PLUGIN_META missing keys: {', '.join(sorted(missing))}"

    fn = getattr(mod, "run_probes", None)
    if not callable(fn):
        return None, None, f"{path.name}: must define a callable run_probes(ctx)"

    return meta, mod, None


def run_plugin_probes(
    plugin_dir: Path,
    ctx: ProbeContext,
    verbose: bool = False,
) -> Tuple[List[ProbeResult], List[str]]:
    results: List[ProbeResult] = []
    errors: List[str] = []

    paths = discover_plugins(plugin_dir)
    if not paths and verbose:
        print(f"[PLUGIN] No plugins found in {plugin_dir}", file=sys.stderr, flush=True)
        return results, errors

    for path in paths:
        meta, mod, err = load_plugin(path)
        if err:
            errors.append(err)
            if verbose:
                print(f"[PLUGIN] SKIP {path.name}: {err}", file=sys.stderr, flush=True)
            continue

        plugin_name = meta.get("name", path.stem)
        if verbose:
            print(f"[PLUGIN] Running {plugin_name} ({path.name}) ...", file=sys.stderr, flush=True)

        try:
            probe_results = mod.run_probes(ctx)
        except Exception as exc:
            err_msg = f"{plugin_name}: run_probes raised {type(exc).__name__}: {exc}"
            errors.append(err_msg)
            if verbose:
                print(f"[PLUGIN] ERROR {err_msg}", file=sys.stderr, flush=True)
            continue

        if not isinstance(probe_results, list):
            errors.append(f"{plugin_name}: run_probes must return a list")
            continue

        valid = []
        for r in probe_results:
            if isinstance(r, ProbeResult):
                valid.append(r)
            else:
                errors.append(f"{plugin_name}: run_probes returned non-ProbeResult: {type(r).__name__}")
        results.extend(valid)

        if verbose:
            print(f"[PLUGIN] {plugin_name}: {len(valid)} checks", file=sys.stderr, flush=True)

    return results, errors
