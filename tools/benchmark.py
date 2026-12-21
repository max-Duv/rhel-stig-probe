#!/usr/bin/env python3
"""Performance benchmark for rhel-stig-probe pipeline.

Generates synthetic XCCDF results XML with configurable rule counts,
then times the full pipeline: XCCDF parsing → classification →
summarization → all 15 output writers. Reports per-phase timings
and peak memory usage.

Usage:
    python tools/benchmark.py --rules 500
    python tools/benchmark.py --rules 100 500 1000 2000
    python tools/benchmark.py --rules 500 --json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from rhel_stig_probe.classify import classify_all, summarize_findings
from rhel_stig_probe.models import Finding
from rhel_stig_probe.scap_parser import parse_xccdf_results

# Import all writers
from rhel_stig_probe.reporters.ckl import write_ckl, write_cklb
from rhel_stig_probe.reporters.html_report import write_html_report
from rhel_stig_probe.reporters.json_csv import write_csv_report, write_json_report
from rhel_stig_probe.reporters.ohdf import write_ohdf
from rhel_stig_probe.reporters.oscal import write_oscal_ar
from rhel_stig_probe.reporters.oscal_poam import write_oscal_poam
from rhel_stig_probe.reporters.remediate import write_remediation_ansible, write_remediation_sh
from rhel_stig_probe.reporters.sarif import write_sarif
from rhel_stig_probe.reporters.siem import write_cef, write_jsonlines, write_syslog
from rhel_stig_probe.reporters.xccdf_results import write_xccdf_results

DOMAINS = [
    ("SSH", "ssh"), ("KERNEL_SYSCTL", "sysctl"), ("AUDIT", "audit"),
    ("MOUNTS_FS", "mount"), ("CRYPTO_FIPS", "fips"), ("SELINUX_FW", "selinux"),
    ("AUTH_PAM", "pam"), ("TIME_SYNC", "chrony"), ("SYSTEM", "system"),
]

CCI_POOL = [
    "CCI-000044", "CCI-000048", "CCI-000056", "CCI-000057", "CCI-000169",
    "CCI-000171", "CCI-000185", "CCI-000199", "CCI-000205", "CCI-000213",
    "CCI-000366", "CCI-000381", "CCI-000766", "CCI-000770", "CCI-000803",
    "CCI-001082", "CCI-001133", "CCI-001199", "CCI-001314", "CCI-001453",
    "CCI-001744", "CCI-001749", "CCI-001764", "CCI-001891", "CCI-001958",
    "CCI-002038", "CCI-002165", "CCI-002421", "CCI-002450", "CCI-002476",
]

SEVERITIES = ["high", "medium", "medium", "medium", "low"]
RESULTS = ["pass", "pass", "pass", "fail", "fail", "notchecked"]


def _generate_xccdf_xml(rule_count: int) -> str:
    """Generate a synthetic XCCDF results XML with the given number of rules."""
    rules_xml = []
    results_xml = []
    for i in range(rule_count):
        dom_name, dom_kw = DOMAINS[i % len(DOMAINS)]
        sev = SEVERITIES[i % len(SEVERITIES)]
        result = RESULTS[i % len(RESULTS)]
        rule_num = 100000 + i
        stig_id = f"RHEL-09-{rule_num}"
        vuln_id = f"V-{200000 + i}"
        cci = CCI_POOL[i % len(CCI_POOL)]
        rule_id = f"xccdf_org.ssgproject.content_rule_{dom_kw}_check_{i:04d}"
        title = f"Benchmark rule {i}: {dom_kw} {sev} check"

        rules_xml.append(f"""    <Rule id="{rule_id}" severity="{sev}">
      <title>{title}</title>
      <description>Synthetic benchmark rule {i} for {dom_name}.</description>
      <ident system="https://nist.gov/cci">{cci}</ident>
      <ident system="https://public.cyber.mil/stigs/cci">{stig_id}</ident>
      <ident system="http://cce.mitre.org">{vuln_id}</ident>
      <fixtext>Fix: apply {dom_kw} hardening for rule {i}.</fixtext>
    </Rule>""")

        results_xml.append(f"""      <rule-result idref="{rule_id}" severity="{sev}">
        <result>{result}</result>
        <ident system="https://nist.gov/cci">{cci}</ident>
        <ident system="https://public.cyber.mil/stigs/cci">{stig_id}</ident>
        <ident system="http://cce.mitre.org">{vuln_id}</ident>
      </rule-result>""")

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="benchmark_synthetic">
  <title>Synthetic RHEL 9 STIG Benchmark ({rule_count} rules)</title>
  <version>1</version>
{"".join(rules_xml)}
  <TestResult id="test_result_1">
    <benchmark href="#benchmark_synthetic"/>
{"".join(results_xml)}
  </TestResult>
</Benchmark>
"""


def _build_doc(findings: List[Finding]) -> Dict[str, Any]:
    """Build a scan document from findings, mimicking cli.py."""
    summary = summarize_findings(findings)
    return {
        "tool": "rhel-stig-probe",
        "version": "1.2.0",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "allow_intrusive": False,
        "boot_id": "bench-0000",
        "host": {
            "hostname": "bench-host",
            "os_id": "rhel",
            "os_version": "9.3",
            "major_version": 9,
            "pretty_name": "Red Hat Enterprise Linux 9.3 (Plow)",
            "is_root": True,
            "platform": "linux",
        },
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }


def _time_phase(name: str, fn, *args, **kwargs) -> Tuple[str, float, Any]:
    """Time a phase and return (name, elapsed_seconds, result)."""
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed = time.perf_counter() - t0
    return name, elapsed, result


def _run_writers(doc: Dict[str, Any], out_dir: Path, stem: str) -> List[Tuple[str, float]]:
    """Run all 15 output writers and return per-writer timings."""
    timings = []
    findings_list = doc.get("findings", [])
    n = len(findings_list)

    writers_doc = [
        ("json", write_json_report, str(out_dir / f"{stem}.json")),
        ("csv", write_csv_report, str(out_dir / f"{stem}.csv")),
        ("ckl", write_ckl, str(out_dir / f"{stem}.ckl")),
        ("cklb", write_cklb, str(out_dir / f"{stem}.cklb")),
        ("ohdf", write_ohdf, str(out_dir / f"{stem}.ohdf.json")),
        ("oscal", write_oscal_ar, str(out_dir / f"{stem}.oscal.json")),
        ("sh", write_remediation_sh, str(out_dir / f"{stem}_remediate.sh")),
        ("yml", write_remediation_ansible, str(out_dir / f"{stem}_remediate.yml")),
        ("html", write_html_report, str(out_dir / f"{stem}.html")),
        ("jsonl", write_jsonlines, str(out_dir / f"{stem}.jsonl")),
        ("cef", write_cef, str(out_dir / f"{stem}.cef")),
        ("syslog", write_syslog, str(out_dir / f"{stem}.syslog")),
    ]
    for key, fn, path in writers_doc:
        t0 = time.perf_counter()
        fn(doc, path)
        elapsed = time.perf_counter() - t0
        timings.append((key, elapsed))

    # Writers that take (findings, doc, Path)
    t0 = time.perf_counter()
    write_oscal_poam(findings_list, doc, Path(out_dir / f"{stem}_poam.oscal.json"))
    timings.append(("poam", time.perf_counter() - t0))

    t0 = time.perf_counter()
    write_sarif(findings_list, doc, Path(out_dir / f"{stem}.sarif.json"))
    timings.append(("sarif", time.perf_counter() - t0))

    t0 = time.perf_counter()
    write_xccdf_results(doc, str(out_dir / f"{stem}_xccdf_results.xml"))
    timings.append(("xccdf", time.perf_counter() - t0))

    return timings


def benchmark_one(rule_count: int, keep_output: bool = False) -> Dict[str, Any]:
    """Run a full benchmark for a given rule count."""
    tracemalloc.start()

    # Phase 1: Generate XML
    _, gen_time, xml_text = _time_phase("generate", _generate_xccdf_xml, rule_count)
    xml_bytes = len(xml_text.encode("utf-8"))

    # Write to temp file
    tmp_dir = tempfile.mkdtemp(prefix="stig_bench_")
    xml_path = os.path.join(tmp_dir, "synthetic_xccdf.xml")
    Path(xml_path).write_text(xml_text, encoding="utf-8")

    # Phase 2: Parse XCCDF
    _, parse_time, scap_results = _time_phase("parse", parse_xccdf_results, xml_path)

    # Phase 3: Classify
    _, classify_time, findings = _time_phase("classify", classify_all, scap_results, [], {})

    # Phase 4: Summarize
    _, summarize_time, _ = _time_phase("summarize", summarize_findings, findings)

    # Phase 5: Build doc
    _, doc_time, doc = _time_phase("build_doc", _build_doc, findings)

    # Phase 6: Write all 15 outputs
    out_dir = Path(tmp_dir) / "output"
    out_dir.mkdir()
    writer_timings = _run_writers(doc, out_dir, "bench")
    total_write = sum(t for _, t in writer_timings)

    # Memory
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_time = gen_time + parse_time + classify_time + summarize_time + doc_time + total_write

    # Count output files and total size
    output_files = list(out_dir.iterdir())
    total_output_bytes = sum(f.stat().st_size for f in output_files if f.is_file())

    result = {
        "rules": rule_count,
        "findings": len(findings),
        "xml_bytes": xml_bytes,
        "output_files": len(output_files),
        "output_bytes": total_output_bytes,
        "peak_memory_mb": round(peak / 1024 / 1024, 2),
        "total_seconds": round(total_time, 4),
        "phases": {
            "generate_xml": round(gen_time, 4),
            "parse_xccdf": round(parse_time, 4),
            "classify": round(classify_time, 4),
            "summarize": round(summarize_time, 4),
            "build_doc": round(doc_time, 4),
            "write_total": round(total_write, 4),
        },
        "writers": {k: round(t, 4) for k, t in writer_timings},
    }

    if not keep_output:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return result


def _format_bytes(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / 1024 / 1024:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def _format_time(s: float) -> str:
    if s >= 1.0:
        return f"{s:.3f}s"
    return f"{s * 1000:.1f}ms"


def print_table(results: List[Dict[str, Any]]) -> None:
    """Print a formatted results table."""
    # Header
    print()
    print("=" * 88)
    print(f"{'Rules':>7}  {'Findings':>8}  {'XML Size':>10}  {'Out Size':>10}  "
          f"{'Peak Mem':>9}  {'Total':>8}  {'Parse':>8}  {'Write':>8}")
    print("-" * 88)

    for r in results:
        print(f"{r['rules']:>7}  {r['findings']:>8}  "
              f"{_format_bytes(r['xml_bytes']):>10}  "
              f"{_format_bytes(r['output_bytes']):>10}  "
              f"{r['peak_memory_mb']:>7.1f}MB  "
              f"{_format_time(r['total_seconds']):>8}  "
              f"{_format_time(r['phases']['parse_xccdf']):>8}  "
              f"{_format_time(r['phases']['write_total']):>8}")

    print("=" * 88)
    print()

    # Per-writer breakdown for the largest run
    biggest = results[-1]
    print(f"Per-writer breakdown ({biggest['rules']} rules, {biggest['findings']} findings):")
    print("-" * 50)
    sorted_writers = sorted(biggest["writers"].items(), key=lambda x: -x[1])
    for name, t in sorted_writers:
        bar_len = int(t / max(biggest["phases"]["write_total"], 0.001) * 30)
        bar = "#" * bar_len
        print(f"  {name:>7}  {_format_time(t):>8}  {bar}")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark rhel-stig-probe pipeline with synthetic XCCDF data"
    )
    parser.add_argument(
        "--rules", type=int, nargs="+", default=[100, 500, 1000],
        help="Number of rules to generate (default: 100 500 1000)"
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output results as JSON instead of a table"
    )
    parser.add_argument(
        "--keep", action="store_true",
        help="Keep temporary output files for inspection"
    )
    args = parser.parse_args()

    results = []
    for count in args.rules:
        sys.stderr.write(f"Benchmarking {count} rules... ")
        sys.stderr.flush()
        r = benchmark_one(count, keep_output=args.keep)
        sys.stderr.write(f"done ({_format_time(r['total_seconds'])})\n")
        results.append(r)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_table(results)


if __name__ == "__main__":
    main()
