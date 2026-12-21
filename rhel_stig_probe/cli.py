from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from . import __version__
from .bundle import create_evidence_bundle, verify_evidence_bundle
from .classify import classify_all, summarize_findings
from .compare import compare_scans
from .config import SAMPLE_CONFIG, apply_config_defaults, find_config, load_config
from .exceptions import load_exceptions
from .os_detect import detect_host, read_boot_id
from .probes.common import ProbeContext
from .probes.registry import ALL_PROBE_MODULES, run_all_probes
from .reporters.ckl import write_ckl, write_cklb
from .reporters.html_report import write_html_report
from .reporters.json_csv import write_csv_report, write_json_report
from .reporters.ohdf import write_ohdf
from .reporters.oscal import write_oscal_ar
from .reporters.oscal_poam import write_oscal_poam
from .reporters.remediate import write_remediation_ansible, write_remediation_sh
from .reporters.sarif import write_sarif
from .reporters.xccdf_results import write_xccdf_results
from .reporters.siem import write_cef, write_jsonlines, write_syslog
from .aggregate import aggregate_scans, write_fleet_csv, write_fleet_json
from .nist_map import nist_summary, NIST_800_SERIES_XREFS
from .remote import RemoteHost, remote_scan_multi
from .plugins import run_plugin_probes
from .scap_parser import default_ssg_datastream, parse_xccdf_results, run_oscap_scan
from .shell_completions import BASH_COMPLETION, ZSH_COMPLETION
from .show import format_show, format_summary_json, format_summary_line, load_scan

OPEN_STATES = {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW"}

ALL_FORMATS = frozenset({
    "json", "csv", "ckl", "cklb", "ohdf", "oscal", "poam",
    "sarif", "xccdf", "sh", "yml", "html", "jsonl", "cef", "syslog",
})


def _vlog(msg: str, verbose: bool) -> None:
    if verbose:
        print(msg, file=sys.stderr, flush=True)


def _check_outdir_writable(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    test_file = out_dir / ".stig_probe_write_test"
    try:
        test_file.write_text("test", encoding="utf-8")
        test_file.unlink()
    except OSError as e:
        sys.exit(f"ERROR: --out-dir '{out_dir}' is not writable: {e}")


def _dry_run(args: argparse.Namespace, host: Any, out_dir: Path) -> int:
    """Print what a scan would do without executing anything."""
    skip = set(d.upper() for d in (getattr(args, "skip_domains", None) or []))
    modules = [(n, fn) for n, fn in ALL_PROBE_MODULES if n not in skip]

    fmt_arg = getattr(args, "formats", None)
    if fmt_arg:
        raw = {f.strip().lower() for f in fmt_arg.split(",")}
        formats = sorted(raw - {"all"}) if "all" not in raw else sorted(ALL_FORMATS)
    else:
        formats = sorted(ALL_FORMATS)

    print(f"DRY RUN — no probes will execute, no files will be written.\n")
    print(f"Host:       {host.hostname} ({host.pretty_name})")
    print(f"Root:       {'yes' if host.is_root else 'no'}")
    print(f"Output dir: {out_dir}/")
    print(f"Stem:       {args.stem}")
    print(f"Intrusive:  {'yes' if args.allow_intrusive else 'no'}")
    print(f"Workers:    {getattr(args, 'parallel', 1)}")

    if args.xccdf_results:
        print(f"\nSCAP source: --xccdf-results {args.xccdf_results}")
    elif args.run_oscap:
        print(f"\nSCAP source: --run-oscap (benchmark: {args.benchmark or 'auto-detect'})")
    else:
        print(f"\nSCAP source: none (probes only)")

    if args.skip_probes:
        print(f"\nProbe domains: SKIPPED (--skip-probes)")
    else:
        print(f"\nProbe domains ({len(modules)}):")
        for name, _ in modules:
            print(f"  - {name}")
        if skip:
            print(f"  (skipping: {', '.join(sorted(skip))})")

    plugin_dir = getattr(args, "plugin_dir", None)
    if plugin_dir:
        print(f"\nPlugin dir: {plugin_dir}")

    print(f"\nOutput formats ({len(formats)}):")
    print(f"  {', '.join(formats)}")

    if args.exceptions:
        print(f"\nExceptions: {args.exceptions}")
    if args.compare:
        print(f"Compare to: {args.compare}")
    if args.bundle:
        print(f"Bundle:     yes{' (signed: ' + args.sign_key + ')' if args.sign_key else ''}")
    if getattr(args, "nist_map", False):
        print(f"NIST map:   yes")
    if getattr(args, "strict", False):
        print(f"Strict:     yes (exit 1 on any open finding)")

    return 0


def _fix_output_ownership(out_dir: Path, verbose: bool = False) -> None:
    """When run under sudo, chown output dir + files back to the invoking user."""
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if not sudo_uid:
        return
    try:
        uid = int(sudo_uid)
        gid = int(sudo_gid or sudo_uid)
    except ValueError:
        return
    try:
        os.chown(str(out_dir), uid, gid)
        for item in out_dir.rglob("*"):
            os.chown(str(item), uid, gid)
        _vlog(f"[OUTPUT] Fixed ownership to uid={uid} gid={gid}", verbose)
    except (OSError, AttributeError):
        pass


def _determine_exit_code(findings: list, summary: Dict[str, Any], strict: bool) -> int:
    cat_i_open = summary.get("by_cat", {}).get("CAT I", {}).get("open", 0)
    cat_ii_open = summary.get("by_cat", {}).get("CAT II", {}).get("open", 0)
    cat_iii_open = summary.get("by_cat", {}).get("CAT III", {}).get("open", 0)
    total_open = cat_i_open + cat_ii_open + cat_iii_open

    if strict and total_open > 0:
        parts = []
        if cat_i_open:
            parts.append(f"{cat_i_open} CAT I")
        if cat_ii_open:
            parts.append(f"{cat_ii_open} CAT II")
        if cat_iii_open:
            parts.append(f"{cat_iii_open} CAT III")
        print(f"EXIT 1: {total_open} open findings ({', '.join(parts)}) [--strict]", file=sys.stderr)
        return 1

    if cat_i_open > 0:
        print(f"EXIT 1: {cat_i_open} CAT I open findings", file=sys.stderr)
        return 1

    if cat_ii_open > 0 or cat_iii_open > 0:
        parts = []
        if cat_ii_open:
            parts.append(f"{cat_ii_open} CAT II")
        if cat_iii_open:
            parts.append(f"{cat_iii_open} CAT III")
        print(f"EXIT 3: {cat_ii_open + cat_iii_open} open findings ({', '.join(parts)}), no CAT I", file=sys.stderr)
        return 3

    return 0


def _print_summary(summary: Dict[str, Any], paths: Dict[str, str], out_dir: Path) -> None:
    by_status = summary.get("by_status", {})
    by_cat = summary.get("by_cat", {})
    total = summary["total"]
    pass_count = by_status.get("VERIFIED_PASS", 0)
    fail_count = sum(by_status.get(s, 0) for s in ("CONFIRMED_FAIL",))
    drift_count = sum(by_status.get(s, 0) for s in ("CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"))
    waived_count = by_status.get("WAIVED", 0)
    na_count = by_status.get("NOT_APPLICABLE", 0)

    cat_i = by_cat.get("CAT I", {}).get("open", 0)
    cat_ii = by_cat.get("CAT II", {}).get("open", 0)
    cat_iii = by_cat.get("CAT III", {}).get("open", 0)

    exts = sorted(paths.keys())
    ext_str = ", ".join(f".{e}" for e in exts[:5])
    if len(exts) > 5:
        ext_str += f" +{len(exts) - 5} more"

    bar = "─" * 48
    print(f"\n─── STIG Probe Summary {bar}", file=sys.stderr)
    print(f"  Total: {total} │ Pass: {pass_count} │ Fail: {fail_count} │ Drift: {drift_count} │ Waived: {waived_count} │ N/A: {na_count}", file=sys.stderr)
    print(f"  CAT I: {cat_i} open │ CAT II: {cat_ii} open │ CAT III: {cat_iii} open", file=sys.stderr)
    print(f"  Outputs: {out_dir}/ ({ext_str})", file=sys.stderr)
    print(f"─" * 68, file=sys.stderr)


def _write_all_outputs(
    doc: Dict[str, Any],
    out_dir: Path,
    stem: str = "stig_report",
    verbose: bool = False,
    formats: "frozenset[str] | None" = None,
) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    n = len(doc.get("findings", []))
    all_paths = {
        "json": str(out_dir / f"{stem}.json"),
        "csv": str(out_dir / f"{stem}.csv"),
        "ckl": str(out_dir / f"{stem}.ckl"),
        "cklb": str(out_dir / f"{stem}.cklb"),
        "ohdf": str(out_dir / f"{stem}.ohdf.json"),
        "oscal": str(out_dir / f"{stem}.oscal.json"),
        "poam": str(out_dir / f"{stem}_poam.oscal.json"),
        "sarif": str(out_dir / f"{stem}.sarif.json"),
        "sh": str(out_dir / f"remediate_{stem}.sh"),
        "yml": str(out_dir / f"remediate_{stem}.yml"),
        "html": str(out_dir / f"{stem}.html"),
        "jsonl": str(out_dir / f"{stem}.jsonl"),
        "cef": str(out_dir / f"{stem}.cef"),
        "syslog": str(out_dir / f"{stem}.syslog"),
        "xccdf": str(out_dir / f"{stem}_xccdf_results.xml"),
    }

    want = formats if formats is not None else ALL_FORMATS
    paths = {k: v for k, v in all_paths.items() if k in want}

    writers = [
        ("json", write_json_report),
        ("csv", write_csv_report),
        ("ckl", write_ckl),
        ("cklb", write_cklb),
        ("ohdf", write_ohdf),
        ("oscal", write_oscal_ar),
        ("sh", write_remediation_sh),
        ("yml", write_remediation_ansible),
        ("html", write_html_report),
        ("jsonl", write_jsonlines),
        ("cef", write_cef),
        ("syslog", write_syslog),
    ]
    for key, fn in writers:
        if key not in want:
            continue
        t0 = time.monotonic()
        fn(doc, paths[key])
        elapsed = time.monotonic() - t0
        _vlog(f"[OUTPUT] {Path(paths[key]).name} ({n} findings) [{elapsed:.2f}s]", verbose)
    if "poam" in want:
        t0 = time.monotonic()
        write_oscal_poam(doc.get("findings", []), doc, Path(paths["poam"]))
        _vlog(f"[OUTPUT] {Path(paths['poam']).name} ({n} findings) [{time.monotonic() - t0:.2f}s]", verbose)
    if "sarif" in want:
        t0 = time.monotonic()
        write_sarif(doc.get("findings", []), doc, Path(paths["sarif"]))
        _vlog(f"[OUTPUT] {Path(paths['sarif']).name} ({n} findings) [{time.monotonic() - t0:.2f}s]", verbose)
    if "xccdf" in want:
        t0 = time.monotonic()
        write_xccdf_results(doc, paths["xccdf"])
        _vlog(f"[OUTPUT] {Path(paths['xccdf']).name} ({n} findings) [{time.monotonic() - t0:.2f}s]", verbose)
    return paths


def cmd_scan(args: argparse.Namespace) -> int:
    cfg_path = find_config(getattr(args, "config", None))
    if cfg_path:
        config = load_config(cfg_path)
        apply_config_defaults(args, config)

    verbose = getattr(args, "verbose", False)

    if cfg_path:
        _vlog(f"[CONFIG] Loaded {cfg_path}", verbose)

    if not args.stem or Path(args.stem).name != args.stem or args.stem in (".", ".."):
        print(f"ERROR: Invalid --stem '{args.stem}' (must be a plain filename without path separators).", file=sys.stderr)
        return 2

    if args.xccdf_results and args.run_oscap:
        print("WARNING: Both --xccdf-results and --run-oscap specified; using --xccdf-results, ignoring --run-oscap.", file=sys.stderr)

    host = detect_host()
    out_dir = Path(args.out_dir)

    if getattr(args, "dry_run", False):
        return _dry_run(args, host, out_dir)

    _check_outdir_writable(out_dir)

    scap_results = []
    try:
        if args.xccdf_results:
            t0 = time.monotonic()
            scap_results = parse_xccdf_results(args.xccdf_results)
            _vlog(f"[SCAP] Parsed {len(scap_results)} rules from {Path(args.xccdf_results).name} [{time.monotonic() - t0:.2f}s]", verbose)
        elif args.run_oscap:
            bench = args.benchmark or default_ssg_datastream(host.major_version)
            if not bench:
                print("ERROR: No SCAP benchmark found. Pass --benchmark <path> (e.g., DISA STIG XCCDF XML/ZIP).", file=sys.stderr)
                return 2
            out_dir.mkdir(parents=True, exist_ok=True)
            res_xml = str(out_dir / "oscap_results.xml")
            arf_xml = str(out_dir / "oscap_arf.xml")
            _vlog("[SCAP] Running OpenSCAP scan ...", verbose)
            ok, msg = run_oscap_scan(bench, args.profile, res_xml, arf_xml)
            print(msg)
            if not ok:
                print("ERROR: OpenSCAP execution failed.", file=sys.stderr)
                return 2
            t0 = time.monotonic()
            scap_results = parse_xccdf_results(res_xml)
            _vlog(f"[SCAP] Parsed {len(scap_results)} rules from oscap_results.xml [{time.monotonic() - t0:.2f}s]", verbose)

        exceptions = load_exceptions(args.exceptions) if args.exceptions else {}
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2

    expired_waivers = [e for e in exceptions.values() if e.expired]
    if expired_waivers:
        print(f"WARNING: {len(expired_waivers)} expired waiver(s) — these findings will NOT be waived:", file=sys.stderr)
        for w in expired_waivers:
            print(f"  - {w.rule_id} (expired: {w.expires}, approver: {w.approver})", file=sys.stderr)

    ctx = ProbeContext(host=host, allow_intrusive=args.allow_intrusive)
    workers = getattr(args, "parallel", 1) or 1
    skip_domains = getattr(args, "skip_domains", None) or []
    if args.skip_probes:
        probe_results = []
        _vlog("[PROBE] Skipped (--skip-probes)", verbose)
    else:
        _vlog(f"[PROBE] Running {len(ALL_PROBE_MODULES)} probe domains (workers={workers}) ...", verbose)
        if skip_domains:
            _vlog(f"[PROBE] Skipping domains: {', '.join(skip_domains)}", verbose)
        t0 = time.monotonic()
        probe_results = run_all_probes(ctx, verbose=verbose, workers=workers, skip_domains=skip_domains)
        _vlog(f"[PROBE] Done: {len(probe_results)} total checks [{time.monotonic() - t0:.2f}s]", verbose)

    plugin_dir = getattr(args, "plugin_dir", None)
    if plugin_dir:
        t0 = time.monotonic()
        plugin_results, plugin_errors = run_plugin_probes(Path(plugin_dir), ctx, verbose=verbose)
        probe_results.extend(plugin_results)
        for err in plugin_errors:
            print(f"WARNING: plugin: {err}", file=sys.stderr)
        _vlog(f"[PLUGIN] {len(plugin_results)} checks from plugins [{time.monotonic() - t0:.2f}s]", verbose)

    findings = classify_all(scap_results, probe_results, exceptions)
    summary = summarize_findings(findings)

    doc: Dict[str, Any] = {
        "tool": "rhel-stig-probe",
        "version": __version__,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "allow_intrusive": bool(args.allow_intrusive),
        "boot_id": read_boot_id(),
        "host": host.to_dict(),
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }

    if args.compare:
        try:
            doc["comparison"] = compare_scans(doc["findings"], args.compare)
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
            print(f"ERROR: {ex}", file=sys.stderr)
            return 2

    formats = None
    if getattr(args, "formats", None):
        raw = {f.strip().lower() for f in args.formats.split(",")}
        if "all" not in raw:
            unknown = raw - ALL_FORMATS
            if unknown:
                print(f"ERROR: Unknown format(s): {', '.join(sorted(unknown))}. Available: {', '.join(sorted(ALL_FORMATS))}", file=sys.stderr)
                return 2
            formats = frozenset(raw)

    paths = _write_all_outputs(doc, out_dir, args.stem, verbose=verbose, formats=formats)

    if getattr(args, "nist_map", False):
        nist_path = str(out_dir / f"{args.stem}_nist_map.json")
        t0 = time.monotonic()
        nist_data = nist_summary(doc["findings"])
        nist_output = {
            "nist_800_53_rev5": nist_data,
            "nist_800_series_xrefs": {
                fam: [{"pub": r["pub"], "title": r["title"], "relevance": r["relevance"]}
                      for r in refs]
                for fam, refs in NIST_800_SERIES_XREFS.items()
            },
        }
        Path(nist_path).write_text(
            json.dumps(nist_output, indent=2),
            encoding="utf-8",
        )
        paths["nist"] = nist_path
        _vlog(f"[OUTPUT] {Path(nist_path).name} [{time.monotonic() - t0:.2f}s]", verbose)

    print(f"Host: {host.hostname} ({host.pretty_name}) root={host.is_root}")
    print(f"Findings: {summary['total']} total | {summary['compliance_pct']}% compliance | Hardening Index: {summary['hardening_index']}/100 (Risk: {summary['risk_score']})")
    for kind, p in paths.items():
        print(f"  {kind.upper():5s}: {p}")

    if args.bundle:
        bundle_file = str(out_dir / f"{args.stem}_evidence.tar.gz")
        b_path, sig = create_evidence_bundle(
            [Path(v) for v in paths.values()],
            bundle_file,
            metadata={"hostname": host.hostname, "timestamp_utc": doc["timestamp_utc"], "boot_id": doc["boot_id"]},
            gpg_key=args.sign_key,
        )
        print(f"  BNDL : {b_path}")
        if sig:
            print(f"  SIG  : {sig}")

    _fix_output_ownership(out_dir, verbose=verbose)
    _print_summary(summary, paths, out_dir)

    strict = getattr(args, "strict", False)
    return _determine_exit_code(findings, summary, strict)


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    try:
        ok, errs = verify_evidence_bundle(args.bundle)
    except Exception as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2
    if ok:
        print(f"VERIFIED: {args.bundle} (all SHA-256 checksums match)")
        return 0
    print(f"FAILED: {args.bundle}", file=sys.stderr)
    for e in errs:
        print(f"  - {e}", file=sys.stderr)
    return 1


def cmd_list_probes(_: argparse.Namespace) -> int:
    print("Registered active probe domains:")
    for name, _ in ALL_PROBE_MODULES:
        print(f"  - {name}")
    return 0


def cmd_dump_config(_: argparse.Namespace) -> int:
    print(SAMPLE_CONFIG, end="")
    return 0


def cmd_aggregate(args: argparse.Namespace) -> int:
    scan_files = args.scans
    if not scan_files:
        print("ERROR: No scan JSON files provided.", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = args.stem
    try:
        result = aggregate_scans(scan_files)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2
    json_path = str(out_dir / f"{stem}.json")
    csv_path = str(out_dir / f"{stem}.csv")
    write_fleet_json(result, json_path)
    write_fleet_csv(result, csv_path)
    n = result["total_hosts"]
    systemic = len(result["systemic"])
    outlier = len(result["outliers"])
    print(f"Fleet: {n} hosts | Compliance: {result['fleet_compliance_pct']}% | Hardening: {result['fleet_hardening_index']}/100")
    print(f"  Systemic findings (>{n // 2} hosts): {systemic}")
    print(f"  Outlier findings (1 host only):  {outlier}")
    print(f"  JSON: {json_path}")
    print(f"  CSV:  {csv_path}")
    _fix_output_ownership(out_dir)
    return 0


def cmd_remote_scan(args: argparse.Namespace) -> int:
    verbose = getattr(args, "verbose", False)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    hosts = [
        RemoteHost.from_spec(
            spec,
            ssh_key=args.ssh_key,
            port=args.ssh_port,
            ssh_opts=args.ssh_opts.split() if args.ssh_opts else [],
        )
        for spec in args.targets
    ]

    workers = getattr(args, "parallel", 1) or 1
    _vlog(f"[REMOTE] Scanning {len(hosts)} host(s), workers={workers}, timeout={args.timeout}s", verbose)

    results = remote_scan_multi(hosts, timeout=args.timeout, workers=workers)

    errors = 0
    for i, (host, result) in enumerate(zip(hosts, results)):
        if "error" in result:
            print(f"ERROR [{host.display}]: {result['error']}", file=sys.stderr)
            errors += 1
            continue

        host_name = result.get("host", {}).get("hostname", host.hostname)
        out_path = out_dir / f"{host_name}_remote_probes.json"
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        n_probes = len(result.get("probe_results", []))
        print(f"  {host.display} -> {out_path} ({n_probes} probes)")
        _vlog(f"[REMOTE] {host.display}: {n_probes} probe results collected", verbose)

    print(f"\nRemote scan complete: {len(hosts) - errors} succeeded, {errors} failed")
    _fix_output_ownership(out_dir, verbose=verbose)
    return 1 if errors == len(hosts) else 0


def cmd_compare(args: argparse.Namespace) -> int:
    prior = args.prior
    current = args.current
    if getattr(args, "swap", False):
        prior, current = current, prior
    try:
        curr_doc = json.loads(Path(current).read_text(encoding="utf-8"))
        if not isinstance(curr_doc, dict) or not isinstance(curr_doc.get("findings"), list):
            raise ValueError(f"Current scan JSON missing valid 'findings' list: {current}")
        diff = compare_scans(curr_doc["findings"], prior)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2
    print(json.dumps(diff, indent=2))
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    try:
        doc = load_scan(args.scan)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2
    output = format_show(
        doc,
        cat_filter=getattr(args, "cat", None),
        status_filter=getattr(args, "status", None),
        no_color=getattr(args, "no_color", False),
    )
    print(output)
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    docs = []
    for path in args.scans:
        try:
            docs.append(load_scan(path))
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
            print(f"ERROR: {ex}", file=sys.stderr)
            return 2
    if getattr(args, "json_out", False):
        print(format_summary_json(docs))
    else:
        for doc in docs:
            print(format_summary_line(doc))
    return 0


def cmd_completions(args: argparse.Namespace) -> int:
    shell = args.shell.lower()
    if shell == "bash":
        print(BASH_COMPLETION.strip())
    elif shell == "zsh":
        print(ZSH_COMPLETION.strip())
    else:
        print(f"ERROR: Unknown shell '{shell}'. Use 'bash' or 'zsh'.", file=sys.stderr)
        return 2
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate config and/or exceptions files for errors."""
    errors = 0

    if args.config:
        cfg_path = find_config(args.config)
        if not cfg_path:
            print(f"ERROR: Config file not found: {args.config}", file=sys.stderr)
            errors += 1
        else:
            try:
                config = load_config(cfg_path)
                print(f"Config: {cfg_path} — OK")
                if config.get("formats"):
                    unknown = set(config["formats"]) - ALL_FORMATS
                    if unknown:
                        print(f"  WARNING: Unknown format(s) in config: {', '.join(sorted(unknown))}", file=sys.stderr)
                        errors += 1
                if config.get("skip_domains"):
                    known_domains = {n for n, _ in ALL_PROBE_MODULES}
                    unknown_dom = set(config["skip_domains"]) - known_domains
                    if unknown_dom:
                        print(f"  WARNING: Unknown skip_domains in config: {', '.join(sorted(unknown_dom))}", file=sys.stderr)
                for k, v in sorted(config.items()):
                    if isinstance(v, list):
                        print(f"  {k} = {', '.join(str(x) for x in v)}")
                    else:
                        print(f"  {k} = {v}")
            except Exception as ex:
                print(f"ERROR: Config parse failed: {ex}", file=sys.stderr)
                errors += 1

    if args.exceptions:
        try:
            exceptions = load_exceptions(args.exceptions)
            expired = [e for e in exceptions.values() if e.expired]
            active = [e for e in exceptions.values() if not e.expired]
            print(f"Exceptions: {args.exceptions} — {len(exceptions)} entries")
            print(f"  Active: {len(active)}, Expired: {len(expired)}")
            for e in expired:
                print(f"  EXPIRED: {e.rule_id} (expires: {e.expires}, approver: {e.approver})")
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
            print(f"ERROR: Exceptions file: {ex}", file=sys.stderr)
            errors += 1

    if not args.config and not args.exceptions:
        print("Usage: rhel-stig-probe validate --config <path> [--exceptions <path>]")
        return 2

    return 1 if errors else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rhel-stig-probe", description="Air-gapped RHEL 8/9+ STIG validator with active runtime probing")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="Run OpenSCAP/XCCDF ingestion + active runtime probes and generate reports")
    sc.add_argument("--config", help="Path to INI config file (default: ./stig-probe.conf or /etc/stig-probe/stig-probe.conf)")
    sc.add_argument("--out-dir", default="./stig_out", help="Output directory (default: ./stig_out)")
    sc.add_argument("--stem", default="stig_report", help="Output filename stem (default: stig_report)")
    sc.add_argument("--xccdf-results", help="Parse an existing OpenSCAP/DISA XCCDF Results XML file")
    sc.add_argument("--run-oscap", action="store_true", help="Invoke local `oscap` against RHEL SSG or --benchmark")
    sc.add_argument("--benchmark", help="Path to SCAP/XCCDF benchmark XML (auto-detects RHEL 8/9 SSG if omitted)")
    sc.add_argument("--profile", default="xccdf_org.ssgproject.content_profile_stig", help="XCCDF profile ID")
    sc.add_argument("--exceptions", help="Path to JSON exceptions/waivers file")
    sc.add_argument("--compare", help="Path to prior scan JSON to compute regressions & drift")
    sc.add_argument("--allow-intrusive", action="store_true", help="Enable safe ephemeral probes (e.g., /tmp noexec test)")
    sc.add_argument("--skip-probes", action="store_true", help="Skip live host probes (parse XCCDF only)")
    sc.add_argument("--bundle", action="store_true", help="Package all artifacts into a SHA-256 manifest .tar.gz bundle")
    sc.add_argument("--sign-key", help="Optional GPG key ID to detached-sign the evidence bundle")
    sc.add_argument("-v", "--verbose", action="store_true", help="Print detailed progress to stderr")
    sc.add_argument("-j", "--parallel", type=int, default=1, metavar="N",
                    help="Run N probe domains in parallel (default: 1 = sequential)")
    sc.add_argument("--strict", action="store_true",
                    help="Exit 1 on ANY open finding, not just CAT I")
    sc.add_argument("--nist-map", action="store_true",
                    help="Write NIST 800-series mapping JSON (800-53 Rev 5, 800-53B baselines, 800-171, cross-refs)")
    sc.add_argument("--plugin-dir", help="Directory containing custom probe plugins (*.py)")
    sc.add_argument("--formats",
                    help="Comma-separated output formats (default: all). "
                         "Available: json,csv,ckl,cklb,ohdf,oscal,poam,sarif,xccdf,sh,yml,html,jsonl,cef,syslog,all")
    sc.add_argument("--dry-run", action="store_true",
                    help="Show what would be scanned and generated without executing anything")
    sc.set_defaults(func=cmd_scan)

    vb = sub.add_parser("verify-bundle", help="Verify SHA-256 integrity of a generated evidence bundle")
    vb.add_argument("bundle", help="Path to *_evidence.tar.gz bundle")
    vb.set_defaults(func=cmd_verify_bundle)

    lp = sub.add_parser("list-probes", help="List registered active runtime probe domains")
    lp.set_defaults(func=cmd_list_probes)

    dc = sub.add_parser("dump-config", help="Print a sample INI config file to stdout")
    dc.set_defaults(func=cmd_dump_config)

    ag = sub.add_parser("aggregate", help="Merge multiple scan JSONs into a fleet-level summary")
    ag.add_argument("scans", nargs="+", help="Paths to scan JSON files (supports shell glob expansion)")
    ag.add_argument("--out-dir", default="./fleet_out", help="Output directory (default: ./fleet_out)")
    ag.add_argument("--stem", default="fleet_summary", help="Output filename stem (default: fleet_summary)")
    ag.set_defaults(func=cmd_aggregate)

    rs = sub.add_parser("remote-scan", help="Scan remote hosts over SSH using a self-contained probe collector")
    rs.add_argument("targets", nargs="+", help="One or more user@host or user@host:port specs")
    rs.add_argument("--ssh-key", help="Path to SSH private key")
    rs.add_argument("--ssh-port", type=int, default=22, help="SSH port (default: 22)")
    rs.add_argument("--ssh-opts", help="Extra SSH options as a space-separated string")
    rs.add_argument("--out-dir", default="./remote_out", help="Output directory (default: ./remote_out)")
    rs.add_argument("--timeout", type=int, default=300, help="Per-host timeout in seconds (default: 300)")
    rs.add_argument("-j", "--parallel", type=int, default=1, metavar="N",
                    help="Scan N hosts in parallel (default: 1)")
    rs.add_argument("-v", "--verbose", action="store_true", help="Print progress to stderr")
    rs.set_defaults(func=cmd_remote_scan)

    cp = sub.add_parser("compare", help="Diff two scan JSON files for regressions and drift")
    cp.add_argument("prior", help="Path to PRIOR scan JSON (the baseline)")
    cp.add_argument("current", help="Path to CURRENT scan JSON (the new scan)")
    cp.add_argument("--swap", action="store_true",
                    help="Swap prior/current arguments (if you passed them in the wrong order)")
    cp.set_defaults(func=cmd_compare)

    sh = sub.add_parser("show", help="Pretty-print a scan JSON report in the terminal")
    sh.add_argument("scan", help="Path to scan JSON file")
    sh.add_argument("--cat", help="Filter by severity: I, II, III (comma-separated)")
    sh.add_argument("--status", help="Filter by status: open, drift, pass, waived, na (comma-separated)")
    sh.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    sh.set_defaults(func=cmd_show)

    sm = sub.add_parser("summary", help="One-line compliance summary per scan (for scripting)")
    sm.add_argument("scans", nargs="+", help="Paths to scan JSON files")
    sm.add_argument("--json", dest="json_out", action="store_true",
                    help="Output as JSON instead of plain text")
    sm.set_defaults(func=cmd_summary)

    co = sub.add_parser("completions", help="Output shell completion script for bash or zsh")
    co.add_argument("shell", choices=["bash", "zsh"], help="Shell type (bash or zsh)")
    co.set_defaults(func=cmd_completions)

    va = sub.add_parser("validate", help="Validate config and/or exceptions files for errors")
    va.add_argument("--config", help="Path to INI config file to validate")
    va.add_argument("--exceptions", help="Path to JSON exceptions/waivers file to validate")
    va.set_defaults(func=cmd_validate)

    return p


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
