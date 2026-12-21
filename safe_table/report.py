"""Self-contained Markdown, JSON, and HTML audit report renderers."""

import html
import json
from dataclasses import asdict
from typing import Any, Dict

from .engine import MaskResult

VERIFICATION_SCOPE_NOTE = (
    "Verification scope: This leak check verifies only that exact raw values from classified "
    "sensitive columns and regex-detected free-text tokens do not appear verbatim in masked "
    "outputs. It does not detect unclassified columns, standalone unstructured prose names, "
    "or quasi-identifier re-identification risk."
)


def build_audit_dict(result: MaskResult) -> Dict[str, Any]:
    return {
        "salt_fingerprint": result.salt_fingerprint,
        "tables": [
            {
                "name": t.name,
                "rows": len(t.rows),
                "columns": len(t.columns),
                "actions": result.column_actions.get(t.name, {}),
            }
            for t in result.masked_tables
        ],
        "join_integrity": [asdict(j) for j in result.join_checks],
        "jitter_summary": [asdict(js) for js in result.jitter_summaries],
        "leak_check": asdict(result.leak_check),
        "vault_entries": len(result.vault.get("reverse_map", {})),
    }


def _fmt_summary_sum(val: Any, exact_str: Any) -> str:
    if val is not None:
        return f"{val:,.2f}"
    if exact_str:
        return f"{exact_str} (>float64)"
    return "N/A (>float64)"


def _fmt_summary_pct(val: Any, signed: bool = False) -> str:
    if val is None:
        return "N/A"
    return f"{val:+.3f}%" if signed else f"{val:.3f}%"


def render_json_report(result: MaskResult) -> str:
    return json.dumps(build_audit_dict(result), indent=2, allow_nan=False)


def render_markdown_report(result: MaskResult) -> str:
    lc = result.leak_check
    if lc.status == "pass":
        leak_line = f"PASS (0 verbatim residual matches across {lc.checked_values} inspected raw values)"
    elif lc.status == "inconclusive":
        leak_line = f"INCONCLUSIVE ({lc.checked_values} raw values inspected; verification could not confirm coverage)"
    else:
        leak_line = f"FAIL ({len(lc.leaks_found)} residual match(es) detected across {lc.checked_values} inspected raw values)"

    lines = [
        "# safe-table Pseudonymization Audit Report",
        "",
        f"- **Leak Check:** {leak_line}",
        f"- **Salt Fingerprint:** `{result.salt_fingerprint}`",
        f"- **Vault Mapping Entries:** {len(result.vault.get('reverse_map', {}))}",
        "",
        f"> {VERIFICATION_SCOPE_NOTE}",
        "",
    ]

    if lc.warnings:
        lines.extend(["## Verification Warnings", ""])
        for w in lc.warnings:
            lines.append(f"- {w}")
        lines.append("")

    lines.extend(
        [
            "## Column Masking Plan",
            "",
            "| Table | Rows | Column | Action |",
            "| :--- | ---: | :--- | :--- |",
        ]
    )
    for t in result.masked_tables:
        actions = result.column_actions.get(t.name, {})
        for col in t.columns:
            lines.append(f"| `{t.name}` | {len(t.rows)} | `{col}` | `{actions.get(col, 'keep')}` |")

    if result.join_checks:
        lines.extend(
            [
                "",
                "## Cross-Table Join Integrity",
                "",
                "| Join Key | Tables | Source Distinct | Masked Distinct | Source Overlap | Masked Overlap | Status |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | :--- |",
            ]
        )
        for j in result.join_checks:
            status = "PRESERVED" if j.preserved else "MISMATCH"
            lines.append(
                f"| `{j.key_column}` | {', '.join(j.tables)} | {j.source_distinct_union} | "
                f"{j.masked_distinct_union} | {j.source_intersection} | {j.masked_intersection} | **{status}** |"
            )

    if result.jitter_summaries:
        lines.extend(
            [
                "",
                "## Numeric Distribution Drift (Jitter)",
                "",
                "| Table | Column | Jittered | Unchanged | Source Sum | Masked Sum | Sum Delta % | Max Row Delta % |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        jitter_warnings = []
        for js in result.jitter_summaries:
            src_disp = _fmt_summary_sum(js.source_sum, js.source_sum_decimal)
            msk_disp = _fmt_summary_sum(js.masked_sum, js.masked_sum_decimal)
            delta_disp = _fmt_summary_pct(js.sum_delta_pct, signed=True)
            max_disp = _fmt_summary_pct(js.max_row_delta_pct, signed=False)
            lines.append(
                f"| `{js.table}` | `{js.column}` | {js.count} | {js.skipped_unparsed} | {src_disp} | "
                f"{msk_disp} | {delta_disp} | {max_disp} |"
            )
            jitter_warnings.extend(js.warnings)
        if jitter_warnings:
            lines.extend(["", "### Numeric Parsing Warnings", ""])
            for w in jitter_warnings:
                lines.append(f"- {w}")

    return "\n".join(lines) + "\n"


def render_html_report(result: MaskResult) -> str:
    esc = html.escape
    total_rows = sum(len(t.rows) for t in result.masked_tables)
    lc = result.leak_check

    if lc.status == "pass":
        leak_badge = '<span class="badge pass">PASS &middot; 0 Residual Matches</span>'
    elif lc.status == "inconclusive":
        leak_badge = '<span class="badge warn">INCONCLUSIVE &middot; Unverified</span>'
    else:
        leak_badge = f'<span class="badge fail">FAIL &middot; {len(lc.leaks_found)} Match(es)</span>'

    if not result.join_checks:
        join_badge = '<span class="badge neutral">N/A &middot; No Join Keys</span>'
    elif all(j.preserved for j in result.join_checks):
        join_badge = f'<span class="badge pass">Preserved ({len(result.join_checks)} key(s))</span>'
    else:
        join_badge = '<span class="badge fail">Mismatch</span>'

    warnings_section = ""
    if lc.warnings:
        w_items = "".join(f"<li>{esc(w)}</li>" for w in lc.warnings)
        warnings_section = f"""
        <section class="card warn-card">
          <h2>Verification Warnings</h2>
          <ul>{w_items}</ul>
        </section>"""

    col_rows_html = []
    for t in result.masked_tables:
        actions = result.column_actions.get(t.name, {})
        for col in t.columns:
            act = actions.get(col, "keep")
            cls = "pill-keep" if act == "keep" else ("pill-jitter" if act.startswith(("jitter", "shift")) else "pill-mask")
            col_rows_html.append(
                f"<tr><td><code>{esc(t.name)}</code></td>"
                f"<td><code>{esc(col)}</code></td>"
                f'<td><span class="pill {cls}">{esc(act)}</span></td></tr>'
            )

    join_section = ""
    if result.join_checks:
        j_rows = []
        for j in result.join_checks:
            st = '<span class="badge pass">PRESERVED</span>' if j.preserved else '<span class="badge fail">MISMATCH</span>'
            j_rows.append(
                f"<tr><td><code>{esc(j.key_column)}</code></td>"
                f"<td>{esc(', '.join(j.tables))}</td>"
                f"<td>{j.source_distinct_union} &rarr; {j.masked_distinct_union}</td>"
                f"<td>{j.source_intersection} &rarr; {j.masked_intersection}</td>"
                f"<td>{st}</td></tr>"
            )
        join_section = f"""
        <section class="card">
          <h2>Cross-Table Join Integrity</h2>
          <table>
            <thead><tr><th>Join Key</th><th>Tables</th><th>Distinct Keys</th><th>Shared Overlap</th><th>Status</th></tr></thead>
            <tbody>{''.join(j_rows)}</tbody>
          </table>
        </section>"""

    jitter_section = ""
    if result.jitter_summaries:
        js_rows = []
        jitter_warnings = []
        for js in result.jitter_summaries:
            src_disp = _fmt_summary_sum(js.source_sum, js.source_sum_decimal)
            msk_disp = _fmt_summary_sum(js.masked_sum, js.masked_sum_decimal)
            delta_disp = _fmt_summary_pct(js.sum_delta_pct, signed=True)
            max_disp = _fmt_summary_pct(js.max_row_delta_pct, signed=False)
            js_rows.append(
                f"<tr><td><code>{esc(js.table)}</code></td>"
                f"<td><code>{esc(js.column)}</code></td>"
                f"<td>{js.count}</td>"
                f"<td>{js.skipped_unparsed}</td>"
                f"<td>{esc(src_disp)}</td>"
                f"<td>{esc(msk_disp)}</td>"
                f"<td>{esc(delta_disp)}</td>"
                f"<td>{esc(max_disp)}</td></tr>"
            )
            jitter_warnings.extend(js.warnings)
        jw_html = ""
        if jitter_warnings:
            jw_items = "".join(f"<li>{esc(w)}</li>" for w in jitter_warnings)
            jw_html = f'<div class="warn-sub"><h3>Numeric Parsing Warnings</h3><ul>{jw_items}</ul></div>'
        jitter_section = f"""
        <section class="card">
          <h2>Numeric Distribution Drift (Jitter)</h2>
          <table>
            <thead><tr><th>Table</th><th>Column</th><th>Jittered</th><th>Unchanged</th><th>Source Sum</th><th>Masked Sum</th><th>Sum Delta</th><th>Max Row Delta</th></tr></thead>
            <tbody>{''.join(js_rows)}</tbody>
          </table>
          {jw_html}
        </section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>safe-table Pseudonymization Audit Report</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --text: #f1f5f9; --muted: #94a3b8;
    --border: #334155; --accent: #38bdf8; --pass: #10b981; --fail: #ef4444; --warn: #f59e0b;
  }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; line-height: 1.5; }}
  .wrap {{ max-width: 1000px; margin: 0 auto; }}
  h1 {{ margin: 0 0 .25rem; font-size: 1.75rem; }}
  h2 {{ margin: 0 0 1rem; font-size: 1.15rem; color: var(--accent); }}
  .sub {{ color: var(--muted); margin-bottom: 1.25rem; font-size: .95rem; }}
  .scope-note {{ background: rgba(56,189,248,.08); border: 1px solid rgba(56,189,248,.25); border-radius: 8px; padding: .75rem 1rem; margin-bottom: 1.25rem; font-size: .88rem; color: #cbd5e1; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
  .kpi-label {{ font-size: .8rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
  .kpi-val {{ font-size: 1.35rem; font-weight: 700; margin-top: .35rem; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1.25rem; }}
  .warn-card {{ border-color: rgba(245,158,11,.5); }}
  .warn-card h2 {{ color: #fcd34d; }}
  .warn-card ul {{ margin: 0; padding-left: 1.25rem; color: #fde68a; font-size: .9rem; }}
  .warn-sub {{ margin-top: 1rem; padding: .75rem 1rem; border-radius: 8px; border: 1px solid rgba(245,158,11,.45); background: rgba(245,158,11,.08); }}
  .warn-sub h3 {{ margin: 0 0 .5rem; font-size: .95rem; color: #fcd34d; }}
  .warn-sub ul {{ margin: 0; padding-left: 1.25rem; color: #fde68a; font-size: .86rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
  th, td {{ text-align: left; padding: .6rem .75rem; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; font-size: .8rem; text-transform: uppercase; }}
  code {{ background: rgba(15,23,42,.6); padding: .15rem .4rem; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85rem; }}
  .badge {{ display: inline-block; padding: .2rem .6rem; border-radius: 999px; font-size: .78rem; font-weight: 700; }}
  .badge.pass {{ background: rgba(16,185,129,.18); color: #34d399; border: 1px solid rgba(16,185,129,.4); }}
  .badge.fail {{ background: rgba(239,68,68,.18); color: #f87171; border: 1px solid rgba(239,68,68,.4); }}
  .badge.warn {{ background: rgba(245,158,11,.18); color: #fcd34d; border: 1px solid rgba(245,158,11,.45); }}
  .badge.neutral {{ background: rgba(148,163,184,.18); color: #cbd5e1; border: 1px solid rgba(148,163,184,.4); }}
  .pill {{ display: inline-block; padding: .15rem .55rem; border-radius: 6px; font-size: .8rem; font-weight: 600; }}
  .pill-mask {{ background: rgba(56,189,248,.16); color: #7dd3fc; }}
  .pill-jitter {{ background: rgba(245,158,11,.16); color: #fcd34d; }}
  .pill-keep {{ background: rgba(148,163,184,.14); color: #cbd5e1; }}
  footer {{ color: var(--muted); font-size: .8rem; text-align: center; margin-top: 1.5rem; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>safe-table Pseudonymization Audit Report</h1>
  <div class="sub">Salt fingerprint: <code>{esc(result.salt_fingerprint)}</code> &middot; Inspected {lc.checked_values} raw sensitive values</div>

  <div class="scope-note">{esc(VERIFICATION_SCOPE_NOTE)}</div>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">Leak Check</div><div class="kpi-val">{leak_badge}</div></div>
    <div class="kpi"><div class="kpi-label">Join Integrity</div><div class="kpi-val">{join_badge}</div></div>
    <div class="kpi"><div class="kpi-label">Tables / Rows</div><div class="kpi-val">{len(result.masked_tables)} / {total_rows}</div></div>
    <div class="kpi"><div class="kpi-label">Vault Entries</div><div class="kpi-val">{len(result.vault.get('reverse_map', {}))}</div></div>
  </div>

  {warnings_section}
  {join_section}
  {jitter_section}

  <section class="card">
    <h2>Column Masking Plan</h2>
    <table>
      <thead><tr><th>Table</th><th>Column</th><th>Applied Action</th></tr></thead>
      <tbody>{''.join(col_rows_html)}</tbody>
    </table>
  </section>

  <footer>Generated offline by <strong>safe-table</strong> &middot; Zero-dependency join-preserving dataset pseudonymizer</footer>
</div>
</body>
</html>
"""
