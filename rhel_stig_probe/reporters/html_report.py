from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict

from ..nist_map import (
    CCI_TO_CONTROL, CONTROL_FAMILIES, CONTROL_BASELINES,
    SP800_171_MAP, NIST_800_SERIES_XREFS,
)


def write_html_report(doc: Dict[str, Any], path: str) -> None:
    """Writes a 100% offline, zero-CDN, print-ready HTML report with 6 audience views."""
    payload = json.dumps(doc).replace("</", "<\\/").replace("<!--", "\\u003c!--")
    nist_payload = json.dumps({
        "cci_map": CCI_TO_CONTROL,
        "families": CONTROL_FAMILIES,
        "baselines": CONTROL_BASELINES,
        "sp800_171": {k: {"title": v[0], "controls": v[1]} for k, v in SP800_171_MAP.items()},
        "xrefs": NIST_800_SERIES_XREFS,
    }).replace("</", "<\\/")
    host = doc.get("host", {})
    title = html.escape(f"RHEL STIG Probe Report — {host.get('hostname', 'host')}")

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{title}</title>
<style>
  :root {{
    --bg: #0d1117; --panel: #161b22; --panel2: #1c222b; --line: #2d3643;
    --text: #e6edf3; --muted: #8b949e; --ok: #3fb950; --warn: #d29922;
    --err: #f85149; --info: #58a6ff; --track: #212832;
    --mono: "Cascadia Code", Consolas, "Liberation Mono", ui-monospace, Menlo, monospace;
    --sans: "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif;
  }}
  [data-theme="light"] {{
    --bg: #f6f8fa; --panel: #ffffff; --panel2: #f0f3f6; --line: #d0d7de;
    --text: #1f2328; --muted: #57606a; --ok: #1a7f37; --warn: #9a6700;
    --err: #cf222e; --info: #0969da; --track: #e5e7eb;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 13px; line-height: 1.48; }}
  .num {{ font-variant-numeric: tabular-nums; font-family: var(--mono); }}

  header {{
    position: sticky; top: 0; z-index: 30;
    background: var(--panel); border-bottom: 1px solid var(--line);
    padding: 12px 20px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
  }}
  h1 {{ font-size: 16px; font-weight: 700; letter-spacing: 0.01em; }}
  .sub {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}
  .hdr-actions {{ display: flex; align-items: center; gap: 8px; }}
  .icon-btn {{
    background: var(--panel2); border: 1px solid var(--line); color: var(--text);
    padding: 5px 10px; border-radius: 4px; font-family: var(--mono); font-size: 11px; cursor: pointer;
  }}
  .icon-btn:hover {{ border-color: var(--info); }}

  nav {{
    position: sticky; top: 59px; z-index: 25;
    display: flex; gap: 6px; padding: 8px 20px; background: var(--panel2);
    border-bottom: 1px solid var(--line); flex-wrap: wrap; align-items: center;
  }}
  .tab {{
    padding: 6px 12px; background: var(--panel); border: 1px solid var(--line); color: var(--muted);
    cursor: pointer; font-weight: 600; font-size: 12px; border-radius: 4px; display: inline-flex; align-items: center; gap: 6px;
  }}
  .tab.active {{ background: var(--info); color: #ffffff; border-color: var(--info); }}
  .tab .cnt {{ font-family: var(--mono); font-size: 10px; padding: 1px 5px; border-radius: 10px; background: rgba(128,128,128,0.18); }}
  .tab .kcap {{ font-family: var(--mono); font-size: 9.5px; opacity: 0.65; }}

  main {{ padding: 18px 20px; max-width: 1420px; margin: 0 auto; }}
  .view {{ display: none; }}
  .view.active {{ display: block; }}

  .hero-grid {{ display: grid; grid-template-columns: 220px 220px 1fr; gap: 12px; margin-bottom: 14px; align-items: stretch; }}
  .gauge-card {{
    background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
    padding: 10px 12px 6px; display: flex; flex-direction: column; align-items: center; justify-content: center;
  }}
  .kpis {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; display: flex; flex-direction: column; justify-content: center; }}
  .kpi .k {{ font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi .v {{ font-family: var(--mono); font-size: 22px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }}

  .card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 6px; margin-bottom: 14px; overflow: hidden; break-inside: avoid; }}
  .card-h {{ padding: 9px 14px; background: var(--panel2); border-bottom: 1px solid var(--line); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); display: flex; justify-content: space-between; align-items: center; }}
  .card-b {{ padding: 12px 14px; }}

  .delta-strip {{ display: flex; flex-wrap: wrap; gap: 10px; }}
  .delta-pill {{ border: 1px solid var(--line); border-radius: 5px; padding: 7px 12px; background: var(--panel2); font-family: var(--mono); font-size: 12px; }}

  .stacked-row {{ display: grid; grid-template-columns: 64px 1fr 120px; gap: 10px; align-items: center; margin-bottom: 8px; }}
  .stacked-row svg {{ width: 100%; height: 22px; display: block; cursor: pointer; }}
  .legend {{ display: flex; gap: 14px; font-size: 11px; color: var(--muted); margin-top: 6px; flex-wrap: wrap; }}
  .legend i {{ display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 4px; vertical-align: middle; }}

  .hm-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 10px; }}
  .hm-cell {{ border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; cursor: pointer; background: var(--panel2); transition: border-color 0.12s; }}
  .hm-cell:hover {{ border-color: var(--info); }}
  .hm-ok {{ border-left: 4px solid var(--ok); }}
  .hm-warn {{ border-left: 4px solid var(--warn); }}
  .hm-err {{ border-left: 4px solid var(--err); }}
  .hm-name {{ font-family: var(--mono); font-weight: 700; font-size: 12px; margin-bottom: 4px; }}
  .hm-meta {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}

  .toolbar {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; align-items: center; }}
  input, select {{ background: var(--bg); border: 1px solid var(--line); color: var(--text); padding: 6px 9px; border-radius: 4px; font-family: var(--mono); font-size: 11.5px; }}
  input:focus, select:focus {{ outline: none; border-color: var(--info); }}

  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th {{ text-align: left; padding: 8px 10px; background: var(--panel2); color: var(--muted); font-family: var(--mono); font-size: 10.5px; border-bottom: 1px solid var(--line); text-transform: uppercase; letter-spacing: 0.04em; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }}
  tr.data-row {{ cursor: pointer; break-inside: avoid; }}
  tr.data-row:hover {{ background: rgba(128,128,128,0.06); }}
  tr.drawer-row {{ display: none; background: var(--panel2); }}
  tr.drawer-row.open {{ display: table-row; }}

  pre.cmd {{
    background: var(--bg); border: 1px solid var(--line); border-radius: 4px;
    padding: 7px 9px; font-family: var(--mono); font-size: 11px; white-space: pre-wrap; word-break: break-word; color: var(--text);
  }}
  .copy-btn {{
    margin-top: 5px; background: var(--panel2); border: 1px solid var(--line); color: var(--text);
    font-family: var(--mono); font-size: 10px; padding: 3px 8px; border-radius: 3px; cursor: pointer;
  }}
  .copy-btn:hover {{ border-color: var(--info); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 3px; font-family: var(--mono); font-size: 10px; font-weight: 700; border: 1px solid; print-color-adjust: exact; -webkit-print-color-adjust: exact; }}
  .b-ok {{ color: var(--ok); border-color: var(--ok); background: rgba(63,185,80,0.12); }}
  .b-err {{ color: var(--err); border-color: var(--err); background: rgba(248,81,73,0.12); }}
  .b-warn {{ color: var(--warn); border-color: var(--warn); background: rgba(210,153,34,0.12); }}
  .b-info {{ color: var(--info); border-color: var(--info); background: rgba(88,166,255,0.12); }}

  @media (max-width: 960px) {{ .hero-grid {{ grid-template-columns: 1fr; }} }}
  @page {{ margin: 12mm; size: letter landscape; }}
  @media print {{
    :root {{
      --bg: #ffffff; --panel: #ffffff; --panel2: #f0f3f6; --line: #c7ced6;
      --text: #000000; --muted: #333333; --ok: #1a7f37; --warn: #9a6700;
      --err: #cf222e; --info: #0969da; --track: #e5e7eb;
    }}
    header {{ position: static; }}
    nav, .toolbar, .no-print, .copy-btn {{ display: none !important; }}
    .view {{ display: block !important; break-before: page; }}
    .view:first-of-type {{ break-before: auto; }}
    tr.drawer-row {{ display: table-row !important; }}
  }}
</style>
</head>
<body>
<header>
  <div>
    <h1>RHEL STIG Probe — Compliance &amp; Runtime Drift Report</h1>
    <div class="sub" id="hdrMeta"></div>
  </div>
  <div class="hdr-actions no-print">
    <span class="sub" id="hdrTime"></span>
    <button class="icon-btn" id="themeBtn" title="Toggle Dark/Light Theme">Theme</button>
    <button class="icon-btn" id="printBtn" title="Print / Save PDF">Print / PDF</button>
  </div>
</header>
<nav>
  <button class="tab active" data-v="sponsor"><span class="kcap">1</span>Sponsor / Stakeholder</button>
  <button class="tab" data-v="issm"><span class="kcap">2</span>ISSM</button>
  <button class="tab" data-v="isso"><span class="kcap">3</span>ISSO <span class="cnt" id="cntIsso">0</span></button>
  <button class="tab" data-v="architect"><span class="kcap">4</span>Security Architect</button>
  <button class="tab" data-v="sysadmin"><span class="kcap">5</span>Systems Admin <span class="cnt" id="cntSys">0</span></button>
  <button class="tab" data-v="nist"><span class="kcap">6</span>NIST 800 Series</button>
</nav>
<main>
  <section class="view active" id="v-sponsor"></section>
  <section class="view" id="v-issm"></section>
  <section class="view" id="v-isso"></section>
  <section class="view" id="v-architect"></section>
  <section class="view" id="v-sysadmin"></section>
  <section class="view" id="v-nist"></section>
</main>
<script>
const DOC = {payload};
const NIST = {nist_payload};
const S = DOC.summary || {{}};
const F = DOC.findings || [];
const OPEN = new Set(["CONFIRMED_FAIL","CONFIG_PASS_RUNTIME_FAIL","RUNTIME_PASS_CONFIG_FAIL"]);
const DRIFT = new Set(["CONFIG_PASS_RUNTIME_FAIL","RUNTIME_PASS_CONFIG_FAIL"]);
const $ = id => document.getElementById(id);

function esc(s) {{ return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c])); }}
function badge(st) {{
  const cls = st==="VERIFIED_PASS"?"b-ok":(OPEN.has(st)?"b-err":(st==="WAIVED"?"b-warn":"b-info"));
  return `<span class="badge ${{cls}}">${{esc(st)}}</span>`;
}}
function gaugeSvg(val, label, forceErr) {{
  const pct = Math.max(0, Math.min(100, Number(val) || 0));
  const arc = 251.33;
  const off = arc * (1 - pct / 100);
  const col = forceErr || pct < 60 ? "var(--err)" : (pct < 85 ? "var(--warn)" : "var(--ok)");
  return `<svg viewBox="0 0 220 128" width="190" height="112" role="img" aria-label="${{esc(label)}} ${{pct}}">
    <title>${{esc(label)}}: ${{pct}}</title>
    <path d="M 30 105 A 80 80 0 0 1 190 105" fill="none" stroke="var(--track)" stroke-width="14" stroke-linecap="round"/>
    <path d="M 30 105 A 80 80 0 0 1 190 105" fill="none" stroke="${{col}}" stroke-width="14" stroke-linecap="round"
      stroke-dasharray="${{arc}}" stroke-dashoffset="${{off.toFixed(2)}}"/>
    <text x="110" y="88" text-anchor="middle" fill="var(--text)" font-size="28" font-weight="700" font-family="var(--mono)">${{pct}}</text>
    <text x="110" y="110" text-anchor="middle" fill="var(--muted)" font-size="10" font-family="var(--mono)" letter-spacing="0.06em">${{esc(label)}}</text>
  </svg>`;
}}
function catBarsHtml() {{
  return ["CAT I","CAT II","CAT III"].map(c => {{
    const d = S.by_cat?.[c] || {{total:0,pass:0,open:0,drift:0}};
    const nonDriftOpen = Math.max(0, d.open - d.drift);
    const other = Math.max(0, d.total - d.pass - d.open);
    const tot = Math.max(1, d.total);
    const segs = [
      [d.pass, "var(--ok)", "PASS", "VERIFIED_PASS"],
      [d.drift, "var(--warn)", "DRIFT", "DRIFT"],
      [nonDriftOpen, "var(--err)", "OPEN", "OPEN"],
      [other, "var(--track)", "OTHER", "ALL"]
    ];
    let x = 0;
    const rects = segs.map(([n, col, lbl, flt]) => {{
      const w = (n / tot) * 420;
      const r = w > 0 ? `<rect x="${{x.toFixed(1)}}" y="0" width="${{w.toFixed(1)}}" height="22" fill="${{col}}" data-jump-cat="${{c}}" data-jump-st="${{flt}}"><title>${{c}} ${{lbl}}: ${{n}}</title></rect>` : "";
      x += w; return r;
    }}).join("");
    return `<div class="stacked-row"><b class="num">${{c}}</b>
      <svg viewBox="0 0 420 22" preserveAspectRatio="none"><rect width="420" height="22" fill="var(--track)"/>${{rects}}</svg>
      <span class="num" style="text-align:right;font-size:11px;color:var(--muted)">${{d.pass}} ok / ${{d.open}} open</span></div>`;
  }}).join("") + `<div class="legend"><span><i style="background:var(--ok)"></i>Verified Pass</span><span><i style="background:var(--warn)"></i>Runtime Drift</span><span><i style="background:var(--err)"></i>Confirmed Open</span><span><i style="background:var(--track)"></i>Waived / Manual / N/A</span></div>`;
}}

function switchTab(v) {{
  document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.dataset.v === v));
  document.querySelectorAll(".view").forEach(sec => sec.classList.toggle("active", sec.id === "v-" + v));
}}
function copyText(txt, btn) {{
  const done = () => {{ const old = btn.textContent; btn.textContent = "Copied"; setTimeout(() => btn.textContent = old, 1400); }};
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(txt, done));
  }} else fallbackCopy(txt, done);
}}
function fallbackCopy(txt, cb) {{
  const ta = document.createElement("textarea"); ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  try {{ document.execCommand("copy"); cb(); }} finally {{ document.body.removeChild(ta); }}
}}

$("hdrMeta").textContent = `${{DOC.host?.hostname || "host"}}  |  ${{DOC.host?.pretty_name || ""}}  |  root=${{DOC.host?.is_root}}  |  intrusive=${{DOC.allow_intrusive}}`;
$("hdrTime").textContent = `UTC: ${{DOC.timestamp_utc || ""}}`;
$("cntIsso").textContent = F.length;
const actionItems = F.filter(f => OPEN.has(f.status) || f.status === "NEEDS_PRIVILEGE");
$("cntSys").textContent = actionItems.length;

try {{
  const saved = localStorage.getItem("stig_theme");
  if (saved) document.documentElement.setAttribute("data-theme", saved);
}} catch (_) {{}}
$("themeBtn").onclick = () => {{
  const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  try {{ localStorage.setItem("stig_theme", next); }} catch (_) {{}}
}};
$("printBtn").onclick = () => window.print();

function renderSponsor() {{
  const openCnt = F.filter(f => OPEN.has(f.status)).length;
  const cat1Open = (S.by_cat?.["CAT I"]?.open) || 0;
  const driftCnt = F.filter(f => DRIFT.has(f.status)).length;
  const waivedCnt = S.by_status?.WAIVED || 0;
  const scored = S.scored ?? 0;
  const rating = scored === 0 ? "NO DATA" : (cat1Open > 0 ? "AT RISK" : (openCnt > 5 ? "CONDITIONAL" : "STRONG"));
  const rCol = scored === 0 ? "var(--info)" : (cat1Open > 0 ? "var(--err)" : (openCnt > 5 ? "var(--warn)" : "var(--ok)"));
  let cmpHtml = "";
  if (DOC.comparison) {{
    const reg = (DOC.comparison.regressions || []).length;
    const rem = (DOC.comparison.remediated || []).length;
    const dr = (DOC.comparison.new_drift || []).length;
    const rm = (DOC.comparison.removed || []).length;
    cmpHtml = `<div class="card"><div class="card-h">Change Since Prior Scan</div><div class="card-b"><div class="delta-strip">
      <div class="delta-pill" style="color:${{reg?"var(--err)":"var(--muted)"}}">+${{reg}} Regressions</div>
      <div class="delta-pill" style="color:${{rem?"var(--ok)":"var(--muted)"}}">−${{rem}} Remediated</div>
      <div class="delta-pill" style="color:${{dr?"var(--warn)":"var(--muted)"}}">Δ${{dr}} New Drift</div>
      <div class="delta-pill">${{rm}} Removed</div>
      <div class="delta-pill">${{DOC.comparison.unchanged_open ?? 0}} Unchanged Open</div>
    </div></div></div>`;
  }}
  $("v-sponsor").innerHTML = `
    <div class="hero-grid">
      <div class="gauge-card">${{gaugeSvg(S.hardening_index ?? 0, "HARDENING INDEX", cat1Open > 0)}}</div>
      <div class="gauge-card">${{gaugeSvg(S.compliance_pct ?? 0, "COMPLIANCE %", false)}}</div>
      <div class="kpis">
        <div class="kpi"><div class="k">Overall Posture</div><div class="v" style="color:${{rCol}}">${{rating}}</div></div>
        <div class="kpi"><div class="k">CAT I Open</div><div class="v" style="color:${{cat1Open?"var(--err)":"var(--ok)"}}">${{cat1Open}}</div></div>
        <div class="kpi"><div class="k">Config/Runtime Drift</div><div class="v" style="color:${{driftCnt?"var(--warn)":"var(--ok)"}}">${{driftCnt}}</div></div>
        <div class="kpi"><div class="k">Approved Waivers</div><div class="v">${{waivedCnt}}</div></div>
      </div>
    </div>
    ${{cmpHtml}}
    <div class="card"><div class="card-h">CAT I – III Breakdown (Click Segment to Filter ISSO)</div><div class="card-b">${{catBarsHtml()}}</div></div>
    <div class="card"><div class="card-h">Executive Summary</div><div class="card-b">
      Out of <b class="num">${{scored}}</b> scored controls, <b class="num">${{S.by_status?.VERIFIED_PASS || 0}}</b> verified pass on both disk and runtime, <b class="num">${{openCnt}}</b> remain open, and <b class="num">${{driftCnt}}</b> exhibit silent drift between configuration files and live kernel/service state.
      ${{cat1Open > 0 ? "<br/><br/><b style='color:var(--err)'>Priority Action:</b> Remediate or formally waive open CAT I findings before ATO decision." : ""}}
    </div></div>`;
}}

function renderISSM() {{
  const cats = ["CAT I","CAT II","CAT III"].map(c => {{
    const d = S.by_cat?.[c] || {{total:0,pass:0,open:0,drift:0}};
    const sc = d.pass + d.open;
    const pct = sc ? `${{Math.round(d.pass / sc * 100)}}%` : "N/A";
    return `<tr><td><b>${{c}}</b></td><td class="num">${{esc(d.total)}}</td><td class="num" style="color:var(--ok)">${{esc(d.pass)}}</td><td class="num" style="color:var(--err)">${{esc(d.open)}}</td><td class="num" style="color:var(--warn)">${{esc(d.drift)}}</td><td class="num">${{pct}}</td></tr>`;
  }}).join("");
  const waivers = F.filter(f => f.waiver);
  const wRows = waivers.length ? waivers.map(f => `<tr><td class="num"><b>${{esc(f.stig_id)}}</b></td><td>${{esc(f.waiver.reason)}}</td><td>${{esc(f.waiver.approver)}}</td><td class="num">${{esc(f.waiver.expires)}}</td><td>${{f.waiver.expired?'<span class="badge b-err">EXPIRED</span>':'<span class="badge b-warn">ACTIVE</span>'}}</td></tr>`).join("") : `<tr><td colspan="5" style="color:var(--muted)">No exceptions/waivers loaded.</td></tr>`;
  $("v-issm").innerHTML = `
    <div class="card"><div class="card-h">Severity Distribution</div><div class="card-b">${{catBarsHtml()}}</div></div>
    <div class="card"><div class="card-h">CAT I – III Summary Table</div><div class="card-b">
      <table><thead><tr><th>Category</th><th>Total</th><th>Pass</th><th>Open</th><th>Drift</th><th>% Pass</th></tr></thead><tbody>${{cats}}</tbody></table>
    </div></div>
    <div class="card"><div class="card-h">Exceptions &amp; Waivers Register</div><div class="card-b">
      <table><thead><tr><th>STIG ID</th><th>Reason</th><th>Approver</th><th>Expires</th><th>State</th></tr></thead><tbody>${{wRows}}</tbody></table>
    </div></div>`;
}}

function renderISSO() {{
  $("v-isso").innerHTML = `
    <div class="card"><div class="card-h"><span>Control-by-Control Evidence (Click Row for Details)</span><span class="num">${{F.length}} controls</span></div>
    <div class="card-b">
      <div class="toolbar">
        <input id="issoQ" placeholder="Search STIG ID, V-ID, CCI, title...  (/)" style="min-width:240px;" />
        <select id="issoSt"><option value="ALL">All Statuses</option><option value="OPEN">Open Only</option><option value="DRIFT">Drift Only</option><option value="VERIFIED_PASS">Pass</option><option value="WAIVED">Waived</option><option value="MANUAL_REVIEW">Manual Review</option></select>
        <select id="issoCat"><option value="ALL">All CATs</option><option value="CAT I">CAT I</option><option value="CAT II">CAT II</option><option value="CAT III">CAT III</option></select>
      </div>
      <table><thead><tr><th>STIG / V-ID</th><th>CAT</th><th>Domain</th><th>CCI</th><th>Status</th><th>CFG / RT</th></tr></thead><tbody id="issoBody"></tbody></table>
    </div></div>`;
  const fill = () => {{
    const q = $("issoQ").value.toLowerCase();
    const sf = $("issoSt").value;
    const cf = $("issoCat").value;
    const rows = F.filter(f => {{
      if (sf === "OPEN" && !OPEN.has(f.status)) return false;
      if (sf === "DRIFT" && !DRIFT.has(f.status)) return false;
      if (!["ALL","OPEN","DRIFT"].includes(sf) && f.status !== sf) return false;
      if (cf !== "ALL" && f.cat !== cf) return false;
      return !q || `${{f.id}} ${{f.stig_id}} ${{f.vuln_id}} ${{f.domain}} ${{f.title}} ${{(f.cci_ids||[]).join(" ")}}`.toLowerCase().includes(q);
    }});
    $("issoBody").innerHTML = rows.map((f, idx) => `
      <tr class="data-row" data-drw="${{idx}}">
        <td class="num"><b>${{esc(f.stig_id)}}</b><br/><span style="color:var(--muted)">${{esc(f.vuln_id)}}</span></td>
        <td class="num">${{esc(f.cat)}}</td>
        <td class="num">${{esc(f.domain)}}</td>
        <td class="num">${{esc((f.cci_ids||[]).join(", "))}}</td>
        <td>${{badge(f.status)}}</td>
        <td class="num">${{esc(f.config_state)}} / ${{esc(f.runtime_state)}}</td>
      </tr>
      <tr class="drawer-row" id="drw-${{idx}}"><td colspan="6">
        <div style="margin-bottom:6px;"><b>${{esc(f.title)}}</b></div>
        <div class="sub" style="margin-bottom:6px;">Evidence: ${{esc(f.evidence)}}</div>
        ${{f.remediation ? `<pre class="cmd">${{esc(f.remediation)}}</pre><button class="copy-btn no-print" data-cmd="${{esc(f.remediation)}}">Copy Remediation</button>` : ""}}
      </td></tr>`).join("");
  }};
  $("issoQ").oninput = fill; $("issoSt").onchange = fill; $("issoCat").onchange = fill;
  fill();
  window._issoFilter = (cat, st) => {{ switchTab("isso"); $("issoCat").value = cat || "ALL"; $("issoSt").value = st || "ALL"; fill(); }};
  window._issoDomain = dom => {{ switchTab("isso"); $("issoQ").value = dom; $("issoSt").value = "ALL"; $("issoCat").value = "ALL"; fill(); }};
}}

function renderArchitect() {{
  const entries = Object.entries(S.by_domain || {{}}).sort((a,b) => b[1].open - a[1].open);
  const cells = entries.map(([dom, d]) => {{
    const sc = d.pass + d.open;
    const pct = sc ? Math.round(d.pass / sc * 100) : 100;
    const cls = d.open > 0 && pct < 70 ? "hm-err" : (d.drift > 0 || d.open > 0 ? "hm-warn" : "hm-ok");
    return `<div class="hm-cell ${{cls}}" data-dom="${{esc(dom)}}">
      <div class="hm-name">${{esc(dom)}}</div>
      <div class="hm-meta">${{d.pass}}/${{sc}} (${{pct}}%) · ${{d.open}} open · ${{d.drift}} drift</div>
    </div>`;
  }}).join("");
  const rows = entries.map(([dom, d]) => {{
    const sc = d.pass + d.open;
    const pct = sc ? `${{Math.round(d.pass / sc * 100)}}%` : "N/A";
    return `<tr><td class="num"><b>${{esc(dom)}}</b></td><td class="num">${{esc(d.total)}}</td><td class="num" style="color:var(--ok)">${{esc(d.pass)}}</td><td class="num" style="color:var(--err)">${{esc(d.open)}}</td><td class="num" style="color:var(--warn)">${{esc(d.drift)}}</td><td class="num">${{esc(d.waived)}}</td><td class="num">${{pct}}</td></tr>`;
  }}).join("");
  const barRows = entries.map(([dom, d]) => {{
    const sc = Math.max(1, d.pass + d.open);
    const pW = (d.pass / sc * 100).toFixed(1);
    const oW = (d.open / sc * 100).toFixed(1);
    return `<div style="display:grid;grid-template-columns:120px 1fr 60px;gap:8px;align-items:center;margin-bottom:4px;">
      <span class="num" style="font-size:11px;font-weight:600;">${{esc(dom)}}</span>
      <div style="height:18px;background:var(--track);border-radius:3px;overflow:hidden;display:flex;">
        <div style="width:${{pW}}%;background:var(--ok);height:100%;"></div>
        <div style="width:${{oW}}%;background:var(--err);height:100%;"></div>
      </div>
      <span class="num" style="font-size:10px;color:var(--muted);text-align:right;">${{d.pass}}/${{sc}}</span>
    </div>`;
  }}).join("");
  $("v-architect").innerHTML = `
    <div class="card"><div class="card-h">Domain Risk Heatmap (Click to Drill Down)</div><div class="card-b"><div class="hm-grid">${{cells}}</div></div></div>
    <div class="card"><div class="card-h">Domain Coverage Bars</div><div class="card-b">
      ${{barRows}}
      <div class="legend" style="margin-top:8px;"><span><i style="background:var(--ok)"></i>Pass</span><span><i style="background:var(--err)"></i>Open</span><span><i style="background:var(--track)"></i>Waived / N/A</span></div>
    </div></div>
    <div class="card"><div class="card-h">Domain Coverage Matrix</div><div class="card-b">
      <table><thead><tr><th>Domain</th><th>Total</th><th>Pass</th><th>Open</th><th>Drift</th><th>Waived</th><th>% Pass</th></tr></thead><tbody>${{rows}}</tbody></table>
    </div></div>`;
}}

function renderSysAdmin() {{
  const rank = f => f.cat === "CAT I" ? 0 : (DRIFT.has(f.status) ? 1 : (f.cat === "CAT II" ? 2 : 3));
  const sorted = [...actionItems].sort((a,b) => rank(a) - rank(b));
  const rows = sorted.map(f => `<tr>
    <td class="num"><b>${{esc(f.stig_id)}}</b><br/><span style="color:var(--muted)">${{esc(f.cat)}}</span></td>
    <td>${{badge(f.status)}}</td>
    <td><b>${{esc(f.title)}}</b><br/><span class="sub">${{esc(f.evidence)}}</span></td>
    <td><pre class="cmd">${{esc(f.remediation || "See STIG fix text")}}</pre><button class="copy-btn no-print" data-cmd="${{esc(f.remediation || "")}}">Copy Fix</button></td>
  </tr>`).join("");
  $("v-sysadmin").innerHTML = `
    <div class="card"><div class="card-h"><span>Prioritized Remediation Queue (CAT I → Drift → CAT II → CAT III)</span><span class="num">${{sorted.length}} items</span></div>
    <div class="card-b">
      <table><thead><tr><th>Control</th><th>Status</th><th>Finding &amp; Live Evidence</th><th>Remediation</th></tr></thead><tbody>${{rows || '<tr><td colspan="4" style="color:var(--ok)">No open remediation items.</td></tr>'}}</tbody></table>
    </div></div>`;
}}

document.addEventListener("click", ev => {{
  const tab = ev.target.closest(".tab");
  if (tab) {{ switchTab(tab.dataset.v); return; }}
  const cbtn = ev.target.closest(".copy-btn");
  if (cbtn) {{ ev.stopPropagation(); copyText(cbtn.dataset.cmd || "", cbtn); return; }}
  const jseg = ev.target.closest("[data-jump-cat]");
  if (jseg && window._issoFilter) {{ window._issoFilter(jseg.dataset.jumpCat, jseg.dataset.jumpSt); return; }}
  const hcell = ev.target.closest(".hm-cell");
  if (hcell && window._issoDomain) {{ window._issoDomain(hcell.dataset.dom); return; }}
  const nistCell = ev.target.closest("[data-nist-fam]");
  if (nistCell) {{
    const fc = nistCell.dataset.nistFam;
    const drw = $("nist-drw-" + fc);
    if (drw) drw.classList.toggle("open");
    return;
  }}
  const drow = ev.target.closest("tr.data-row");
  if (drow) {{
    const drw = $("drw-" + drow.dataset.drw);
    if (drw) drw.classList.toggle("open");
    const ndrw = $("nist-drw-" + drow.dataset.nistDrw);
    if (ndrw) ndrw.classList.toggle("open");
  }}
}});

window.addEventListener("keydown", ev => {{
  if (["INPUT","SELECT","TEXTAREA"].includes((document.activeElement?.tagName || ""))) {{
    if (ev.key === "Escape") document.activeElement.blur();
    return;
  }}
  const map = {{"1":"sponsor","2":"issm","3":"isso","4":"architect","5":"sysadmin","6":"nist"}};
  if (map[ev.key]) switchTab(map[ev.key]);
  else if (ev.key === "/") {{ ev.preventDefault(); switchTab("isso"); $("issoQ")?.focus(); }}
}});

function renderNist() {{
  const cci = NIST.cci_map || {{}};
  const fams = NIST.families || {{}};
  const baselines = NIST.baselines || {{}};
  const sp171 = NIST.sp800_171 || {{}};
  const xrefs = NIST.xrefs || {{}};
  const famData = {{}};
  F.forEach(f => {{
    const ccis = f.cci_ids || [];
    const seenFam = new Set();
    let mapped = false;
    ccis.forEach(c => {{
      const ctrl = cci[c];
      if (!ctrl) return;
      mapped = true;
      const fc = ctrl.split("-")[0];
      if (seenFam.has(fc)) return;
      seenFam.add(fc);
      if (!famData[fc]) famData[fc] = {{name: fams[fc] || fc, controls: new Set(), baseLevels: new Set(), pass: 0, open: 0, waived: 0, other: 0, total: 0, findings: []}};
      famData[fc].controls.add(ctrl);
      const bl = baselines[ctrl];
      if (bl) famData[fc].baseLevels.add(bl);
      famData[fc].total++;
      famData[fc].findings.push(f);
      if (f.status === "VERIFIED_PASS") famData[fc].pass++;
      else if (OPEN.has(f.status)) famData[fc].open++;
      else if (f.status === "WAIVED") famData[fc].waived++;
      else famData[fc].other++;
    }});
    if (!mapped && ccis.length === 0) {{
      if (!famData["--"]) famData["--"] = {{name: "Unmapped", controls: new Set(), baseLevels: new Set(), pass: 0, open: 0, waived: 0, other: 0, total: 0, findings: []}};
      famData["--"].total++;
      famData["--"].findings.push(f);
      if (f.status === "VERIFIED_PASS") famData["--"].pass++;
      else if (OPEN.has(f.status)) famData["--"].open++;
      else if (f.status === "WAIVED") famData["--"].waived++;
      else famData["--"].other++;
    }}
  }});

  // 800-171 mapping: which 171 reqs are touched by our findings
  const allCtrls = new Set();
  Object.values(famData).forEach(d => d.controls.forEach(c => allCtrls.add(c)));
  const matched171 = {{}};
  Object.entries(sp171).forEach(([rid, v]) => {{
    const hit = (v.controls || []).filter(c => allCtrls.has(c));
    if (hit.length) matched171[rid] = {{title: v.title, controls: v.controls, matched: hit}};
  }});
  const matched171List = Object.entries(matched171).sort((a,b) => a[0].localeCompare(b[0]));

  // Compute 171 family groups (3.1.x → 3.1 Access Control, etc.)
  const fam171Names = {{"3.1":"Access Control","3.3":"Audit and Accountability","3.4":"Configuration Management","3.5":"Identification and Authentication","3.7":"Maintenance","3.8":"Media Protection","3.11":"Risk Assessment","3.12":"Security Assessment","3.13":"System and Communications Protection","3.14":"System and Information Integrity"}};
  const fam171Groups = {{}};
  matched171List.forEach(([rid, v]) => {{
    const gk = rid.split(".").slice(0,2).join(".");
    if (!fam171Groups[gk]) fam171Groups[gk] = {{name: fam171Names[gk] || gk, reqs: [], pass: 0, open: 0}};
    fam171Groups[gk].reqs.push({{id: rid, ...v}});
    const anyOpen = v.matched.some(c => {{
      const fc = c.split("-")[0];
      return famData[fc] && famData[fc].open > 0;
    }});
    if (anyOpen) fam171Groups[gk].open++; else fam171Groups[gk].pass++;
  }});

  const sorted = Object.entries(famData).sort((a,b) => b[1].open - a[1].open || a[0].localeCompare(b[0]));

  // 800-53 Heatmap
  const heatCells = sorted.map(([fc, d]) => {{
    const sc = d.pass + d.open;
    const pct = sc ? Math.round(d.pass / sc * 100) : 100;
    const cls = pct >= 90 ? "hm-ok" : (pct >= 50 ? "hm-warn" : "hm-err");
    const blStr = d.baseLevels.size ? [...d.baseLevels].sort((a,b) => {{"LOW":0,"MODERATE":1,"HIGH":2}}[a]-{{"LOW":0,"MODERATE":1,"HIGH":2}}[b]).join("/") : "";
    return `<div class="hm-cell ${{cls}}" data-nist-fam="${{esc(fc)}}">
      <div class="hm-name">${{esc(fc)}} — ${{esc(d.name)}}</div>
      <div class="hm-meta">${{d.controls.size}} controls · ${{pct}}% · ${{d.open}} open${{blStr ? ` · ${{blStr}}` : ""}}</div>
    </div>`;
  }}).join("");

  // 800-53 Family table with baselines
  const tableRows = sorted.map(([fc, d]) => {{
    const sc = d.pass + d.open;
    const pct = sc ? Math.round(d.pass / sc * 100) : 100;
    const ctrlList = [...d.controls].sort().join(", ");
    const blBadges = [...d.baseLevels].sort((a,b) => {{"LOW":0,"MODERATE":1,"HIGH":2}}[a]-{{"LOW":0,"MODERATE":1,"HIGH":2}}[b])
      .map(b => `<span class="badge ${{b==="HIGH"?"b-err":(b==="MODERATE"?"b-warn":"b-info")}}" style="margin-right:3px">${{b}}</span>`).join("");
    const famXrefs = xrefs[fc] || [];
    const xrefHtml = famXrefs.length ? `<div style="margin-top:4px;font-size:10px;color:var(--muted)">` +
      famXrefs.map(x => `<span style="margin-right:8px;">SP ${{esc(x.pub)}}: ${{esc(x.title)}}</span>`).join("") + `</div>` : "";
    return `<tr class="data-row" data-nist-drw="${{esc(fc)}}">
      <td class="num"><b>${{esc(fc)}}</b></td><td>${{esc(d.name)}}${{xrefHtml}}</td>
      <td class="num" style="max-width:200px;word-break:break-word">${{esc(ctrlList) || "—"}}</td>
      <td>${{blBadges || "—"}}</td>
      <td class="num" style="color:var(--ok)">${{d.pass}}</td><td class="num" style="color:var(--err)">${{d.open}}</td>
      <td class="num">${{d.waived}}</td><td class="num">${{pct}}%</td>
    </tr>
    <tr class="drawer-row" id="nist-drw-${{esc(fc)}}"><td colspan="8">
      <table style="font-size:11px;"><thead><tr><th>STIG ID</th><th>Title</th><th>Status</th><th>Domain</th><th>800-53B Baseline</th></tr></thead><tbody>
      ${{d.findings.map(f => {{
        const fCtrls = (f.cci_ids||[]).map(c => cci[c]).filter(Boolean);
        const fBls = [...new Set(fCtrls.map(c => baselines[c]).filter(Boolean))].sort((a,b) => {{"LOW":0,"MODERATE":1,"HIGH":2}}[a]-{{"LOW":0,"MODERATE":1,"HIGH":2}}[b]);
        const blStr = fBls.join(", ") || "—";
        return `<tr><td class="num">${{esc(f.stig_id)}}</td><td>${{esc(f.title)}}</td><td>${{badge(f.status)}}</td><td class="num">${{esc(f.domain)}}</td><td class="num">${{blStr}}</td></tr>`;
      }}).join("")}}
      </tbody></table>
    </td></tr>`;
  }}).join("");

  // 800-171 table
  const sp171Rows = Object.entries(fam171Groups).sort((a,b) => a[0].localeCompare(b[0])).map(([gk, g]) => {{
    const pct = g.reqs.length ? Math.round(g.pass / g.reqs.length * 100) : 100;
    const cls = pct >= 90 ? "b-ok" : (pct >= 50 ? "b-warn" : "b-err");
    const reqRows = g.reqs.map(r => `<tr>
      <td class="num"><b>${{esc(r.id)}}</b></td><td>${{esc(r.title)}}</td>
      <td class="num" style="font-size:10px;max-width:160px;word-break:break-word">${{r.matched.join(", ")}}</td>
    </tr>`).join("");
    return `<tr class="data-row" data-nist-drw="171-${{esc(gk)}}">
      <td class="num"><b>§${{esc(gk)}}</b></td><td>${{esc(g.name)}}</td>
      <td class="num">${{g.reqs.length}}</td><td class="num" style="color:var(--ok)">${{g.pass}}</td>
      <td class="num" style="color:var(--err)">${{g.open}}</td>
      <td><span class="badge ${{cls}}">${{pct}}%</span></td>
    </tr>
    <tr class="drawer-row" id="nist-drw-171-${{esc(gk)}}"><td colspan="6">
      <table style="font-size:11px;"><thead><tr><th>Req</th><th>Title</th><th>Matched 800-53 Controls</th></tr></thead>
      <tbody>${{reqRows}}</tbody></table>
    </td></tr>`;
  }}).join("");

  // 800-series cross-reference cards
  const allXrefs = {{}};
  Object.entries(xrefs).forEach(([fc, refs]) => {{
    refs.forEach(r => {{
      if (!allXrefs[r.pub]) allXrefs[r.pub] = {{title: r.title, families: []}};
      allXrefs[r.pub].families.push({{code: fc, name: fams[fc] || fc, relevance: r.relevance}});
    }});
  }});
  const xrefCards = Object.entries(allXrefs).sort((a,b) => a[0].localeCompare(b[0])).map(([pub, v]) => {{
    const famList = v.families.map(f => `<div style="margin-bottom:2px"><b class="num">${{esc(f.code)}}</b> ${{esc(f.name)}} — <span style="color:var(--muted)">${{esc(f.relevance)}}</span></div>`).join("");
    return `<div class="hm-cell hm-ok" style="cursor:default;border-left-color:var(--info);">
      <div class="hm-name">SP ${{esc(pub)}}</div>
      <div style="font-size:11px;color:var(--muted);margin-bottom:6px;">${{esc(v.title)}}</div>
      ${{famList}}
    </div>`;
  }}).join("");

  const totalCtrls = allCtrls.size;
  const total171 = matched171List.length;

  $("v-nist").innerHTML = `
    <div class="card"><div class="card-h">Overview — NIST 800 Series Coverage</div><div class="card-b" style="display:flex;gap:12px;flex-wrap:wrap;">
      <div class="kpi" style="flex:1;min-width:150px;"><div class="k">800-53 Rev 5 Controls</div><div class="v num">${{totalCtrls}}</div></div>
      <div class="kpi" style="flex:1;min-width:150px;"><div class="k">800-53B Baselines Covered</div><div class="v num">LOW/MOD/HIGH</div></div>
      <div class="kpi" style="flex:1;min-width:150px;"><div class="k">800-171 Rev 2 Requirements</div><div class="v num">${{total171}}</div></div>
      <div class="kpi" style="flex:1;min-width:150px;"><div class="k">800-Series Cross-Refs</div><div class="v num">${{Object.keys(allXrefs).length}} pubs</div></div>
    </div></div>
    <div class="card"><div class="card-h">NIST 800-53 Rev 5 — Control Family Compliance Heatmap (Click to Drill Down)</div>
      <div class="card-b"><div class="hm-grid">${{heatCells}}</div></div></div>
    <div class="card"><div class="card-h">800-53 Rev 5 / 800-53B Baseline — Control Family Detail</div><div class="card-b">
      <table><thead><tr><th>Family</th><th>Name / 800-Series Refs</th><th>Controls</th><th>Baseline</th><th>Pass</th><th>Open</th><th>Waived</th><th>Compliance</th></tr></thead><tbody>${{tableRows}}</tbody></table>
    </div></div>
    <div class="card"><div class="card-h">NIST 800-171 Rev 2 — CUI Protection Requirements (Click Row to Expand)</div><div class="card-b">
      ${{matched171List.length ? `<table><thead><tr><th>Section</th><th>Family</th><th>Reqs</th><th>Satisfied</th><th>Open</th><th>%</th></tr></thead><tbody>${{sp171Rows}}</tbody></table>` : `<div style="color:var(--muted)">No 800-171 requirements mapped to current findings.</div>`}}
    </div></div>
    <div class="card"><div class="card-h">NIST 800-Series Publication Cross-Reference Map</div><div class="card-b">
      <div class="hm-grid">${{xrefCards}}</div>
    </div></div>`;
}}

renderSponsor(); renderISSM(); renderISSO(); renderArchitect(); renderSysAdmin(); renderNist();
</script>
</body>
</html>
"""
    Path(path).write_text(page, encoding="utf-8")
