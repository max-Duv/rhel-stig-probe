from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from . import __version__
from .bundle import create_evidence_bundle, verify_evidence_bundle
from .classify import classify_all, summarize_findings
from .compare import compare_scans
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
from .scap_parser import default_ssg_datastream, parse_xccdf_results, run_oscap_scan


def _write_all_outputs(doc: Dict[str, Any], out_dir: Path, stem: str = "stig_report") -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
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
    }
    write_json_report(doc, paths["json"])
    write_csv_report(doc, paths["csv"])
    write_ckl(doc, paths["ckl"])
    write_cklb(doc, paths["cklb"])
    write_ohdf(doc, paths["ohdf"])
    write_oscal_ar(doc, paths["oscal"])
    write_oscal_poam(doc.get("findings", []), doc, Path(paths["poam"]))
    write_sarif(doc.get("findings", []), doc, Path(paths["sarif"]))
    write_remediation_sh(doc, paths["sh"])
    write_remediation_ansible(doc, paths["yml"])
    write_html_report(doc, paths["html"])
    return paths


def cmd_scan(args: argparse.Namespace) -> int:
    if not args.stem or Path(args.stem).name != args.stem or args.stem in (".", ".."):
        print(f"ERROR: Invalid --stem '{args.stem}' (must be a plain filename without path separators).", file=sys.stderr)
        return 2

    host = detect_host()
    out_dir = Path(args.out_dir)

    scap_results = []
    try:
        if args.xccdf_results:
            scap_results = parse_xccdf_results(args.xccdf_results)
        elif args.run_oscap:
            bench = args.benchmark or default_ssg_datastream(host.major_version)
            if not bench:
                print("ERROR: No SCAP benchmark found. Pass --benchmark <path> (e.g., DISA STIG XCCDF XML/ZIP).", file=sys.stderr)
                return 2
            out_dir.mkdir(parents=True, exist_ok=True)
            res_xml = str(out_dir / "oscap_results.xml")
            arf_xml = str(out_dir / "oscap_arf.xml")
            ok, msg = run_oscap_scan(bench, args.profile, res_xml, arf_xml)
            print(msg)
            if not ok:
                print("ERROR: OpenSCAP execution failed.", file=sys.stderr)
                return 2
            scap_results = parse_xccdf_results(res_xml)

        exceptions = load_exceptions(args.exceptions) if args.exceptions else {}
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2

    ctx = ProbeContext(host=host, allow_intrusive=args.allow_intrusive)
    probe_results = [] if args.skip_probes else run_all_probes(ctx)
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

    paths = _write_all_outputs(doc, out_dir, args.stem)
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
    return 0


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


def cmd_compare(args: argparse.Namespace) -> int:
    try:
        curr_doc = json.loads(Path(args.current).read_text(encoding="utf-8"))
        if not isinstance(curr_doc, dict) or not isinstance(curr_doc.get("findings"), list):
            raise ValueError(f"Current scan JSON missing valid 'findings' list: {args.current}")
        diff = compare_scans(curr_doc["findings"], args.prior)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        return 2
    print(json.dumps(diff, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rhel-stig-probe", description="Air-gapped RHEL 8/9+ STIG validator with active runtime probing")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="Run OpenSCAP/XCCDF ingestion + active runtime probes and generate reports")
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
    sc.set_defaults(func=cmd_scan)

    vb = sub.add_parser("verify-bundle", help="Verify SHA-256 integrity of a generated evidence bundle")
    vb.add_argument("bundle", help="Path to *_evidence.tar.gz bundle")
    vb.set_defaults(func=cmd_verify_bundle)

    lp = sub.add_parser("list-probes", help="List registered active runtime probe domains")
    lp.set_defaults(func=cmd_list_probes)

    cp = sub.add_parser("compare", help="Diff two scan JSON files for regressions and drift")
    cp.add_argument("prior", help="Prior scan JSON path")
    cp.add_argument("current", help="Current scan JSON path")
    cp.set_defaults(func=cmd_compare)
    return p


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
