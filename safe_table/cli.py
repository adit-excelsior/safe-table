"""Command-line interface for safe-table."""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .detector import scan_table
from .engine import MaskConfig, MaskingEngine, unmask_rows, verify_no_leaks
from .io_utils import (
    discover_table_files,
    infer_shared_keys,
    load_tables,
    save_table,
    save_tables,
)
from .report import render_html_report, render_json_report, render_markdown_report
from .xlsx_io import write_xlsx_sheets


def _parse_csv_arg(val: str) -> List[str]:
    return [x.strip() for x in val.split(",") if x.strip()]


def _parse_jitter_args(items: List[str]) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for item in items:
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            if ":" not in part:
                raise ValueError(f"Invalid --jitter spec '{part}'. Use 'column:fraction' (e.g., revenue:0.05).")
            col, frac_str = part.split(":", 1)
            frac = float(frac_str)
            if frac < 0 or frac > 1:
                raise ValueError(f"Jitter fraction for '{col}' must be between 0 and 1 (got {frac}).")
            out[col.strip()] = frac
    return out


def _load_all_tables(paths: List[Path], sheets: Optional[List[str]] = None):
    tables = []
    for p in paths:
        tables.extend(load_tables(p, sheets=sheets))
    return tables


def _cmd_scan(args: argparse.Namespace) -> int:
    paths = discover_table_files([Path(p) for p in args.files])
    if not paths:
        print("Error: no supported table files found (.csv, .tsv, .json, .jsonl, .xlsx).", file=sys.stderr)
        return 2

    selected_sheets = _parse_csv_arg(args.sheets) if args.sheets else None
    tables = _load_all_tables(paths, sheets=selected_sheets)
    explicit_keys = _parse_csv_arg(args.keys) if args.keys else []
    shared_keys = infer_shared_keys(tables)
    effective_keys = sorted(set(explicit_keys) | set(shared_keys))
    scans = [scan_table(t, explicit_keys=effective_keys) for t in tables]

    if args.format == "json":
        payload = {
            "inferred_shared_keys": shared_keys,
            "tables": [s.to_dict() for s in scans],
        }
        print(json.dumps(payload, indent=2))
        return 0

    for s in scans:
        print(f"=== {s.table_name} ({s.row_count} rows, {s.column_count} cols) ===")
        if not s.findings:
            print("  No PII or sensitive columns detected.")
        else:
            for f in s.findings:
                print(
                    f"  [{f.confidence.upper():<6}] {f.column:<20} -> {f.category:<12} "
                    f"({f.recommended_action}) | {f.reason}"
                )
        print()

    if shared_keys:
        print(f"Suggested shared join keys (--keys): {','.join(shared_keys)}")
        sample_files = " ".join(str(p) for p in paths)
        print(f"Suggested command: safe-table mask {sample_files} --keys {','.join(shared_keys)} --out masked/")

    if args.fail_on_pii and any(
        f.recommended_action in {"pseudonymize", "scrub_text"}
        for s in scans
        for f in s.findings
    ):
        return 1
    return 0


def _cmd_mask(args: argparse.Namespace) -> int:
    paths = discover_table_files([Path(p) for p in args.files])
    if not paths:
        print("Error: no supported table files found (.csv, .tsv, .json, .jsonl, .xlsx).", file=sys.stderr)
        return 2

    cfg_data: Dict[str, object] = {}
    if args.config:
        cfg_data = json.loads(Path(args.config).read_text(encoding="utf-8"))

    selected_sheets = _parse_csv_arg(args.sheets) if args.sheets else (list(cfg_data.get("sheets", [])) or None)
    tables = _load_all_tables(paths, sheets=selected_sheets)

    keys = _parse_csv_arg(args.keys) if args.keys else list(cfg_data.get("keys", []))
    if not keys and not args.no_auto_keys:
        keys = infer_shared_keys(tables)

    mask_cols = _parse_csv_arg(args.mask) if args.mask else list(cfg_data.get("mask_columns", []))
    keep_cols = _parse_csv_arg(args.keep) if args.keep else list(cfg_data.get("keep_columns", []))
    scrub_cols = _parse_csv_arg(args.scrub) if args.scrub else list(cfg_data.get("scrub_columns", []))
    jitter_map: Dict[str, float] = dict(cfg_data.get("jitter", {}))
    if args.jitter:
        jitter_map.update(_parse_jitter_args(args.jitter))

    config = MaskConfig(
        salt=args.salt or cfg_data.get("salt"),
        keys=keys,
        mask_columns=mask_cols,
        keep_columns=keep_cols,
        scrub_columns=scrub_cols,
        jitter=jitter_map,
        jitter_amounts=args.jitter_amounts if args.jitter_amounts is not None else float(cfg_data.get("jitter_amounts", 0.0)),
        shift_dates_days=args.shift_dates if args.shift_dates is not None else int(cfg_data.get("shift_dates_days", 0)),
        style=args.style or str(cfg_data.get("style", "realistic")),
        preserve_domain=bool(args.preserve_domain or cfg_data.get("preserve_domain", False)),
    )

    engine = MaskingEngine(config)
    result = engine.process_tables(tables)

    out_dir = Path(args.out)
    written_files = save_tables(result.masked_tables, out_dir)

    if args.vault:
        vault_path = Path(args.vault)
        vault_path.parent.mkdir(parents=True, exist_ok=True)
        vault_path.write_text(json.dumps(result.vault, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.report:
        rep_path = Path(args.report)
        rep_path.parent.mkdir(parents=True, exist_ok=True)
        ext = rep_path.suffix.lower()
        if ext == ".html":
            rep_path.write_text(render_html_report(result), encoding="utf-8")
        elif ext == ".json":
            rep_path.write_text(render_json_report(result), encoding="utf-8")
        else:
            rep_path.write_text(render_markdown_report(result), encoding="utf-8")

    print(f"Masked {len(result.masked_tables)} table/sheet(s) into {len(written_files)} file(s) -> {out_dir}")
    if result.join_checks:
        for jc in result.join_checks:
            st = "PRESERVED" if jc.preserved else "MISMATCH"
            print(
                f"  Join key '{jc.key_column}' across {', '.join(jc.tables)}: "
                f"distinct {jc.source_distinct_union}->{jc.masked_distinct_union}, "
                f"overlap {jc.source_intersection}->{jc.masked_intersection} [{st}]"
            )
    if result.jitter_summaries:
        for js in result.jitter_summaries:
            print(
                f"  Jitter {js.table}.{js.column}: sum {js.source_sum:,.2f} -> {js.masked_sum:,.2f} "
                f"({js.sum_delta_pct:+.3f}%)"
            )
    leak_status = "PASS (0 leaks)" if result.leak_check.passed else f"FAIL ({len(result.leak_check.leaks_found)} leaks)"
    print(f"  Leak verification ({result.leak_check.checked_values} raw values checked): {leak_status}")
    if args.vault:
        print(f"  Reversible vault written to: {args.vault} (keep this file local and gitignored!)")
    if args.report:
        print(f"  Audit report written to: {args.report}")

    return 0 if result.leak_check.passed else 1


def _cmd_unmask(args: argparse.Namespace) -> int:
    vault = json.loads(Path(args.vault).read_text(encoding="utf-8"))
    src_path = Path(args.file)
    selected_sheets = _parse_csv_arg(args.sheets) if args.sheets else None
    tables = load_tables(src_path, sheets=selected_sheets)
    cols = _parse_csv_arg(args.columns) if args.columns else None
    dest = Path(args.out)

    total_replacements = 0
    restored_tables = []
    for tbl in tables:
        unmasked, count = unmask_rows(tbl, vault, columns=cols)
        restored_tables.append(unmasked)
        total_replacements += count

    if dest.suffix.lower() == ".xlsx" or (len(restored_tables) > 1 and restored_tables[0].fmt == "xlsx"):
        sheet_payload = [
            (t.sheet_name or f"Sheet{idx}", t.columns, t.rows)
            for idx, t in enumerate(restored_tables, start=1)
        ]
        write_xlsx_sheets(dest, sheet_payload)
        print(
            f"Unmasked {total_replacements} token replacement(s) across {len(restored_tables)} sheet(s) "
            f"in '{src_path.name}' -> {dest}"
        )
    else:
        save_table(restored_tables[0], dest)
        print(f"Unmasked {total_replacements} token replacement(s) in '{src_path.name}' -> {dest}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    src_paths = discover_table_files([Path(args.source)])
    msk_paths = discover_table_files([Path(args.masked)])
    if not src_paths or not msk_paths:
        print("Error: both --source and --masked must point to valid file(s) or directories.", file=sys.stderr)
        return 2
    src_tables = _load_all_tables(src_paths)
    msk_tables = _load_all_tables(msk_paths)
    res = verify_no_leaks(src_tables, msk_tables)
    if res.passed:
        print(f"PASS: 0 raw PII values leaked across {len(msk_tables)} masked table/sheet(s) ({res.checked_values} values checked).")
        return 0
    print(f"FAIL: Detected {len(res.leaks_found)} potential raw PII leak(s):", file=sys.stderr)
    for leak in res.leaks_found:
        print(f"  - {leak['table']} row {leak['row']} col '{leak['column']}': {leak['detail']}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safe-table",
        description="Zero-dependency, join-preserving dataset anonymizer for data analysts and LLM workflows.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan CSV/TSV/JSON/JSONL/XLSX files for PII and suggest join keys")
    p_scan.add_argument("files", nargs="+", help="Files or directories to scan")
    p_scan.add_argument("--keys", default="", help="Comma-separated join key columns")
    p_scan.add_argument("--sheets", default="", help="Comma-separated worksheet names to include for .xlsx files")
    p_scan.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    p_scan.add_argument("--fail-on-pii", action="store_true", help="Exit with code 1 if PII is detected (for CI gates)")
    p_scan.set_defaults(func=_cmd_scan)

    p_mask = sub.add_parser("mask", help="Anonymize one or more related tables/workbooks while preserving joins")
    p_mask.add_argument("files", nargs="+", help="Files or directories to mask")
    p_mask.add_argument("--out", required=True, help="Output directory for masked tables/workbooks")
    p_mask.add_argument("--keys", default="", help="Comma-separated join keys to pseudonymize consistently across tables/sheets")
    p_mask.add_argument("--sheets", default="", help="Comma-separated worksheet names to include for .xlsx files")
    p_mask.add_argument("--no-auto-keys", action="store_true", help="Disable automatic inference of shared join keys")
    p_mask.add_argument("--mask", default="", help="Extra comma-separated columns to force-pseudonymize")
    p_mask.add_argument("--keep", default="", help="Comma-separated columns to keep untouched")
    p_mask.add_argument("--scrub", default="", help="Extra free-text columns to scrub for embedded PII")
    p_mask.add_argument("--jitter", action="append", default=[], help="Numeric jitter spec: col:fraction (e.g., annual_revenue:0.05)")
    p_mask.add_argument("--jitter-amounts", type=float, default=None, help="Auto-jitter all detected financial/amount columns by fraction (e.g., 0.05)")
    p_mask.add_argument("--shift-dates", type=int, default=None, help="Deterministically shift ISO date columns by +/-N days per entity")
    p_mask.add_argument("--style", choices=["realistic", "token"], default=None, help="Pseudonym style (default: realistic)")
    p_mask.add_argument("--preserve-domain", action="store_true", help="Keep original email domains when masking emails")
    p_mask.add_argument("--salt", default=None, help="Explicit HMAC salt for reproducible runs across sessions")
    p_mask.add_argument("--vault", default=None, help="Write local reversible mapping JSON file (for unmask)")
    p_mask.add_argument("--report", default=None, help="Write audit report (.html, .md, or .json)")
    p_mask.add_argument("--config", default=None, help="Optional JSON policy file")
    p_mask.set_defaults(func=_cmd_mask)

    p_unmask = sub.add_parser("unmask", help="Reverse-map pseudonyms in an AI/vendor output table or workbook using a local vault")
    p_unmask.add_argument("file", help="Masked CSV/TSV/JSON/JSONL/XLSX file to restore")
    p_unmask.add_argument("--vault", required=True, help="Path to local vault JSON created by 'mask --vault'")
    p_unmask.add_argument("--out", required=True, help="Output file path")
    p_unmask.add_argument("--columns", default="", help="Optional comma-separated subset of columns to unmask")
    p_unmask.add_argument("--sheets", default="", help="Optional comma-separated worksheet names for .xlsx files")
    p_unmask.set_defaults(func=_cmd_unmask)

    p_verify = sub.add_parser("verify", help="Verify masked output files contain zero raw PII from source files")
    p_verify.add_argument("--source", required=True, help="Source file or directory")
    p_verify.add_argument("--masked", required=True, help="Masked file or directory")
    p_verify.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
