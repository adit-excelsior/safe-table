"""Self-contained Markdown, JSON, and HTML audit report renderers."""

import html
import json
from dataclasses import asdict
from typing import Any, Dict

from .engine import MaskResult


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


def render_json_report(result: MaskResult) -> str:
    return json.dumps(build_audit_dict(result), indent=2)


def render_markdown_report(result: MaskResult) -> str:
    lines = [
        "# safe-table Anonymization Audit Report",
        "",
        f"- **Leak Verification:** {'PASS (0 raw PII leaks across ' + str(result.leak_check.checked_values) + ' checked values)' if result.leak_check.passed else 'FAIL (' + str(len(result.leak_check.leaks_found)) + ' leak(s) detected)'}",
        f"- **Salt Fingerprint:** `{result.salt_fingerprint}`",
        f"- **Vault Mapping Entries:** {len(result.vault.get('reverse_map', {}))}",
        "",
        "## Column Masking Plan",
        "",
        "| Table | Rows | Column | Action |",
        "| :--- | ---: | :--- | :--- |",
    ]
    for t in result.masked_tables:
        actions = result.column_actions.get(t.name, {})
        for col in t.columns:
            lines.append(f"| `{t.name}` | {len(t.rows)} | `{col}` | `{actions.get(col, 'keep')}` |")

    if result.join_checks:
        lines.extend(
            [
                "",
                "## Cross-Table Join Integrity Proof",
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
                "| Table | Column | Rows | Source Sum | Masked Sum | Sum Delta % | Max Row Delta % |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for js in result.jitter_summaries:
            lines.append(
                f"| `{js.table}` | `{js.column}` | {js.count} | {js.source_sum:,.2f} | "
                f"{js.masked_sum:,.2f} | {js.sum_delta_pct:+.3f}% | {js.max_row_delta_pct:.3f}% |"
            )

    return "\n".join(lines) + "\n"


def render_html_report(result: MaskResult) -> str:
    esc = html.escape
    total_rows = sum(len(t.rows) for t in result.masked_tables)
    all_joins_ok = all(j.preserved for j in result.join_checks) if result.join_checks else True
    leak_badge = (
        '<span class="badge pass">PASS &middot; 0 Leaks</span>'
        if result.leak_check.passed
        else f'<span class="badge fail">FAIL &middot; {len(result.leak_check.leaks_found)} Leak(s)</span>'
    )
    join_badge = (
        '<span class="badge pass">100% Preserved</span>'
        if all_joins_ok
        else '<span class="badge fail">Mismatch</span>'
    )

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
        for js in result.jitter_summaries:
            js_rows.append(
                f"<tr><td><code>{esc(js.table)}</code></td>"
                f"<td><code>{esc(js.column)}</code></td>"
                f"<td>{js.count}</td>"
                f"<td>{js.source_sum:,.2f}</td>"
                f"<td>{js.masked_sum:,.2f}</td>"
                f"<td>{js.sum_delta_pct:+.3f}%</td>"
                f"<td>{js.max_row_delta_pct:.3f}%</td></tr>"
            )
        jitter_section = f"""
        <section class="card">
          <h2>Numeric Distribution Preservation (Jitter)</h2>
          <table>
            <thead><tr><th>Table</th><th>Column</th><th>Rows</th><th>Source Sum</th><th>Masked Sum</th><th>Sum Delta</th><th>Max Row Delta</th></tr></thead>
            <tbody>{''.join(js_rows)}</tbody>
          </table>
        </section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>safe-table Audit Report</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --text: #f1f5f9; --muted: #94a3b8;
    --border: #334155; --accent: #38bdf8; --pass: #10b981; --fail: #ef4444; --warn: #f59e0b;
  }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; line-height: 1.5; }}
  .wrap {{ max-width: 1000px; margin: 0 auto; }}
  h1 {{ margin: 0 0 .25rem; font-size: 1.75rem; }}
  h2 {{ margin: 0 0 1rem; font-size: 1.15rem; color: var(--accent); }}
  .sub {{ color: var(--muted); margin-bottom: 1.5rem; font-size: .95rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }}
  .kpi-label {{ font-size: .8rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
  .kpi-val {{ font-size: 1.35rem; font-weight: 700; margin-top: .35rem; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1.25rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
  th, td {{ text-align: left; padding: .6rem .75rem; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; font-size: .8rem; text-transform: uppercase; }}
  code {{ background: rgba(15,23,42,.6); padding: .15rem .4rem; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85rem; }}
  .badge {{ display: inline-block; padding: .2rem .6rem; border-radius: 999px; font-size: .78rem; font-weight: 700; }}
  .badge.pass {{ background: rgba(16,185,129,.18); color: #34d399; border: 1px solid rgba(16,185,129,.4); }}
  .badge.fail {{ background: rgba(239,68,68,.18); color: #f87171; border: 1px solid rgba(239,68,68,.4); }}
  .pill {{ display: inline-block; padding: .15rem .55rem; border-radius: 6px; font-size: .8rem; font-weight: 600; }}
  .pill-mask {{ background: rgba(56,189,248,.16); color: #7dd3fc; }}
  .pill-jitter {{ background: rgba(245,158,11,.16); color: #fcd34d; }}
  .pill-keep {{ background: rgba(148,163,184,.14); color: #cbd5e1; }}
  footer {{ color: var(--muted); font-size: .8rem; text-align: center; margin-top: 1.5rem; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>safe-table Anonymization Audit Report</h1>
  <div class="sub">Salt fingerprint: <code>{esc(result.salt_fingerprint)}</code> &middot; Checked {result.leak_check.checked_values} raw sensitive values</div>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">Leak Verification</div><div class="kpi-val">{leak_badge}</div></div>
    <div class="kpi"><div class="kpi-label">Join Integrity</div><div class="kpi-val">{join_badge}</div></div>
    <div class="kpi"><div class="kpi-label">Tables / Rows</div><div class="kpi-val">{len(result.masked_tables)} / {total_rows}</div></div>
    <div class="kpi"><div class="kpi-label">Vault Entries</div><div class="kpi-val">{len(result.vault.get('reverse_map', {}))}</div></div>
  </div>

  {join_section}
  {jitter_section}

  <section class="card">
    <h2>Column Masking Plan</h2>
    <table>
      <thead><tr><th>Table</th><th>Column</th><th>Applied Action</th></tr></thead>
      <tbody>{''.join(col_rows_html)}</tbody>
    </table>
  </section>

  <footer>Generated offline by <strong>safe-table</strong> &middot; Zero-dependency join-preserving dataset anonymizer</footer>
</div>
</body>
</html>
"""
