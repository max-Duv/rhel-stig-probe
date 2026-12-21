"""Terminal-friendly scan report display (show + summary subcommands)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO

from .stig_titles import get_stig_title


OPEN_STATES = {"CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW"}
DRIFT_STATES = {"CONFIG_PASS_RUNTIME_FAIL", "RUNTIME_PASS_CONFIG_FAIL"}

_SEV_ORDER = {"CAT I": 0, "CAT II": 1, "CAT III": 2}


class _Colors:
    RED = "\033[31m"
    YELLOW = "\033[33m"
    GREEN = "\033[32m"
    CYAN = "\033[36m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


class _NoColors:
    RED = YELLOW = GREEN = CYAN = BOLD = DIM = RESET = ""


def _get_colors(no_color: bool, out: TextIO) -> Any:
    if no_color:
        return _NoColors()
    try:
        if not out.isatty():
            return _NoColors()
    except AttributeError:
        return _NoColors()
    return _Colors()


def load_scan(path: str) -> Dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    doc = json.loads(text)
    if not isinstance(doc, dict) or "findings" not in doc:
        raise ValueError(f"Not a valid scan JSON (missing 'findings'): {path}")
    return doc


def _cat_label(finding: Dict[str, Any]) -> str:
    return finding.get("cat", "CAT II")


def _filter_findings(
    findings: List[Dict[str, Any]],
    cat_filter: Optional[str],
    status_filter: Optional[str],
) -> List[Dict[str, Any]]:
    result = findings
    if cat_filter:
        allowed_cats = set()
        for c in cat_filter.split(","):
            c = c.strip().upper()
            if c in ("I", "1"):
                allowed_cats.add("CAT I")
            elif c in ("II", "2"):
                allowed_cats.add("CAT II")
            elif c in ("III", "3"):
                allowed_cats.add("CAT III")
        if allowed_cats:
            result = [f for f in result if _cat_label(f) in allowed_cats]
    if status_filter:
        tokens = {t.strip().lower() for t in status_filter.split(",")}
        allowed_statuses = set()
        for t in tokens:
            if t == "open":
                allowed_statuses |= OPEN_STATES
            elif t == "drift":
                allowed_statuses |= DRIFT_STATES
            elif t == "pass":
                allowed_statuses.add("VERIFIED_PASS")
            elif t == "waived":
                allowed_statuses.add("WAIVED")
            elif t == "na":
                allowed_statuses.add("NOT_APPLICABLE")
            else:
                allowed_statuses.add(t.upper())
        if allowed_statuses:
            result = [f for f in result if f.get("status", "") in allowed_statuses]
    return result


def _make_table(by_cat: Dict[str, Dict[str, int]]) -> str:
    rows = []
    for cat in ("CAT I", "CAT II", "CAT III"):
        b = by_cat.get(cat, {})
        total = b.get("total", 0)
        pass_n = b.get("pass", 0)
        open_n = b.get("open", 0)
        drift_n = b.get("drift", 0)
        waived = 0
        na = total - pass_n - open_n
        if na < 0:
            na = 0
        rows.append((cat, total, pass_n, open_n, waived, na))

    hdr = ("", "Total", "Pass", "Open", "Waived", "N/A")
    widths = [max(len(str(r[i])) for r in rows + [hdr]) for i in range(6)]
    widths[0] = max(widths[0], 7)
    for i in range(1, 6):
        widths[i] = max(widths[i], 6)

    def row_str(vals, left="│", sep="│", right="│"):
        cells = []
        for i, v in enumerate(vals):
            s = str(v)
            if i == 0:
                cells.append(f" {s:<{widths[i]}} ")
            else:
                cells.append(f" {s:>{widths[i]}} ")
        return left + sep.join(cells) + right

    def border(left, mid, right, fill="─"):
        segs = []
        for w in widths:
            segs.append(fill * (w + 2))
        return left + mid.join(segs) + right

    lines = [
        border("┌", "┬", "┐"),
        row_str(hdr),
        border("├", "┼", "┤"),
    ]
    for r in rows:
        lines.append(row_str(r))
    lines.append(border("└", "┴", "┘"))
    return "\n".join(lines)


def format_show(
    doc: Dict[str, Any],
    cat_filter: Optional[str] = None,
    status_filter: Optional[str] = None,
    no_color: bool = False,
    out: TextIO = sys.stdout,
) -> str:
    c = _get_colors(no_color, out)
    host = doc.get("host", {})
    summary = doc.get("summary", {})
    findings = doc.get("findings", [])
    version = doc.get("version", "?")
    timestamp = doc.get("timestamp_utc", "")

    hostname = host.get("hostname", "unknown")
    pretty = host.get("pretty_name", "")
    is_root = "yes" if host.get("is_root") else "no"

    comp_pct = summary.get("compliance_pct", 0)
    hardening = summary.get("hardening_index", 0)
    risk = summary.get("risk_score", 0)
    by_cat = summary.get("by_cat", {})

    bar = "═" * 65
    lines = [
        f"{c.BOLD}{bar}{c.RESET}",
        f"{c.BOLD}rhel-stig-probe v{version} Scan Report{c.RESET}",
        f"Host: {c.CYAN}{hostname}{c.RESET} ({pretty})  Root: {is_root}",
        f"Date: {timestamp}",
        f"{c.BOLD}{bar}{c.RESET}",
        "",
        f"Compliance: {c.BOLD}{comp_pct}%{c.RESET} | Hardening Index: {c.BOLD}{hardening}/100{c.RESET} | Risk Score: {risk}",
        "",
        _make_table(by_cat),
    ]

    filtered = _filter_findings(findings, cat_filter, status_filter)

    open_findings = [f for f in filtered if f.get("status") in OPEN_STATES]
    drift_findings = [f for f in filtered if f.get("status") in DRIFT_STATES]

    if open_findings:
        lines.append("")
        lines.append(f"{c.BOLD}Open Findings ({len(open_findings)}):{c.RESET}")
        by_cat_grouped: Dict[str, List[Dict[str, Any]]] = {}
        for f in open_findings:
            cat = _cat_label(f)
            by_cat_grouped.setdefault(cat, []).append(f)
        for cat in sorted(by_cat_grouped, key=lambda x: _SEV_ORDER.get(x, 9)):
            cat_color = c.RED if cat == "CAT I" else c.YELLOW if cat == "CAT II" else c.DIM
            lines.append(f"  {cat_color}{cat}:{c.RESET}")
            for f in by_cat_grouped[cat]:
                stig = f.get("stig_id", f.get("id", "?"))
                title = f.get("title") or get_stig_title(stig)
                domain = f.get("domain", "")
                mark = f"{cat_color}✗{c.RESET}"
                lines.append(f"    {mark} {stig:<18s} {title:<42s} [{domain}]")

    if drift_findings:
        non_open_drift = [f for f in drift_findings if f not in open_findings]
        if drift_findings:
            lines.append("")
            lines.append(f"{c.BOLD}Drift Detected ({len(drift_findings)}):{c.RESET}")
            for f in drift_findings:
                stig = f.get("stig_id", f.get("id", "?"))
                title = f.get("title") or get_stig_title(stig)
                domain = f.get("domain", "")
                status = f.get("status", "")
                if status == "CONFIG_PASS_RUNTIME_FAIL":
                    drift_desc = "Config PASS but runtime FAIL"
                else:
                    drift_desc = "Runtime PASS but config FAIL"
                lines.append(f"    {c.YELLOW}⚡{c.RESET} {stig:<18s} {drift_desc:<42s} [{domain}]")

    pass_count = sum(1 for f in filtered if f.get("status") == "VERIFIED_PASS")
    waived_count = sum(1 for f in filtered if f.get("status") == "WAIVED")
    na_count = sum(1 for f in filtered if f.get("status") == "NOT_APPLICABLE")
    if not open_findings and not drift_findings:
        lines.append("")
        lines.append(f"{c.GREEN}No open findings or drift detected.{c.RESET}")

    lines.append("")
    lines.append(f"{c.DIM}Pass: {pass_count} | Waived: {waived_count} | N/A: {na_count} | Showing: {len(filtered)} of {len(findings)} findings{c.RESET}")

    return "\n".join(lines)


def format_summary_line(doc: Dict[str, Any]) -> str:
    host = doc.get("host", {})
    summary = doc.get("summary", {})
    by_cat = summary.get("by_cat", {})

    hostname = host.get("hostname", "unknown")
    comp_pct = summary.get("compliance_pct", 0)
    hardening = summary.get("hardening_index", 0)
    cat_i = by_cat.get("CAT I", {}).get("open", 0)
    cat_ii = by_cat.get("CAT II", {}).get("open", 0)
    cat_iii = by_cat.get("CAT III", {}).get("open", 0)

    parts = [f"{hostname}: {comp_pct}% compliant, {hardening}/100 hardening"]
    if cat_i:
        parts.append(f"{cat_i} CAT-I open")
    if cat_ii:
        parts.append(f"{cat_ii} CAT-II open")
    if cat_iii:
        parts.append(f"{cat_iii} CAT-III open")
    if not cat_i and not cat_ii and not cat_iii:
        parts.append("0 open")

    return ", ".join(parts)


def format_summary_json(docs: List[Dict[str, Any]]) -> str:
    out = []
    for doc in docs:
        host = doc.get("host", {})
        summary = doc.get("summary", {})
        by_cat = summary.get("by_cat", {})
        out.append({
            "hostname": host.get("hostname", "unknown"),
            "compliance_pct": summary.get("compliance_pct", 0),
            "hardening_index": summary.get("hardening_index", 0),
            "risk_score": summary.get("risk_score", 0),
            "cat_i_open": by_cat.get("CAT I", {}).get("open", 0),
            "cat_ii_open": by_cat.get("CAT II", {}).get("open", 0),
            "cat_iii_open": by_cat.get("CAT III", {}).get("open", 0),
            "total_findings": summary.get("total", 0),
        })
    return json.dumps(out if len(out) > 1 else out[0] if out else {}, indent=2)
