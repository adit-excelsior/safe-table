"""Command-line interface for safe-table."""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .csv_io import validate_delimiter, validate_encoding
from .detector import scan_table
from .engine import MaskConfig, MaskingEngine, _verify_no_leaks_impl, unmask_rows, verify_no_leaks
from .io_utils import (
    discover_table_files,
    infer_shared_keys,
    load_tables,
    save_table,
    save_tables,
)
from .numeric import VALID_NUMBER_FORMATS, validate_jitter_fraction, validate_number_format
from .report import render_html_report, render_json_report, render_markdown_report
from .xlsx_io import validate_header_row, write_xlsx_sheets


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
            col_clean = col.strip()
            frac_dec = validate_jitter_fraction(frac_str, label=col_clean)
            out[col_clean] = float(frac_dec)
    return out


def _parse_delimiter_arg(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    if raw == r"\t":
        return "\t"
    return validate_delimiter(raw)


def _parse_encoding_arg(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    return validate_encoding(raw)


def _parse_header_row_cli(raw: Optional[str], flag_name: str = "--header-row") -> Optional[int]:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(
            f"Invalid {flag_name} value {raw!r}: must be a positive 1-based integer (1 or greater)."
        )
    if cleaned[0] in "+-":
        digits_ok = len(cleaned) > 1 and cleaned[1:].isdigit()
    else:
        digits_ok = cleaned.isdigit()
    if not digits_ok:
        raise ValueError(
            f"Invalid {flag_name} value {raw!r}: must be a positive 1-based integer (1 or greater)."
        )
    return validate_header_row(int(cleaned), label=flag_name)


def _resolve_header_row(
    cli_val: Optional[str],
    cfg_val: object,
    flag_name: str = "--header-row",
    cfg_key: str = "header_row",
) -> Optional[int]:
    if cli_val is not None:
        return _parse_header_row_cli(cli_val, flag_name=flag_name)
    if cfg_val is not None:
        return validate_header_row(cfg_val, label=cfg_key)
    return None


def _load_all_tables(
    paths: List[Path],
    sheets: Optional[List[str]] = None,
    delimiter: Optional[str] = None,
    encoding: Optional[str] = None,
    header_row: Optional[int] = None,
):
    tables = []
    for p in paths:
        tables.extend(
            load_tables(
                p,
                sheets=sheets,
                delimiter=delimiter,
                encoding=encoding,
                header_row=header_row,
            )
        )
    return tables


def _format_checked_cols(col_map: Dict[str, List[str]]) -> str:
    if not col_map:
        return "none"
    return "; ".join(f"{t}: {', '.join(cols)}" for t, cols in col_map.items())


def _write_vault_file(vault_path: Path, vault_data: Dict[str, object]) -> None:
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(vault_data, indent=2, ensure_ascii=False) + "\n"
    if os.name == "posix":
        fd = os.open(str(vault_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.chmod(vault_path, 0o600)
    else:
        vault_path.write_text(payload, encoding="utf-8")


def _cmd_scan(args: argparse.Namespace) -> int:
    paths = discover_table_files([Path(p) for p in args.files])
    if not paths:
        print("Error: no supported table files found (.csv, .tsv, .json, .jsonl, .xlsx).", file=sys.stderr)
        return 2

    selected_sheets = _parse_csv_arg(args.sheets) if args.sheets else None
    delimiter = _parse_delimiter_arg(args.delimiter)
    encoding = _parse_encoding_arg(args.encoding)
    header_row = _parse_header_row_cli(args.header_row, flag_name="--header-row")
    tables = _load_all_tables(
        paths,
        sheets=selected_sheets,
        delimiter=delimiter,
        encoding=encoding,
        header_row=header_row,
    )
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
        extra_flags = ""
        if args.delimiter is not None:
            extra_flags += f" --delimiter {args.delimiter!r}"
        if encoding is not None:
            extra_flags += f" --encoding {encoding}"
        if header_row is not None:
            extra_flags += f" --header-row {header_row}"
        print(f"Suggested command: safe-table mask {sample_files} --keys {','.join(shared_keys)}{extra_flags} --out masked/")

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
    raw_delim = args.delimiter if args.delimiter is not None else cfg_data.get("delimiter")
    raw_enc = args.encoding if args.encoding is not None else cfg_data.get("encoding")
    delimiter = _parse_delimiter_arg(raw_delim if raw_delim is None else str(raw_delim))
    encoding = _parse_encoding_arg(raw_enc if raw_enc is None else str(raw_enc))
    header_row = _resolve_header_row(
        args.header_row,
        cfg_data.get("header_row"),
        flag_name="--header-row",
        cfg_key="header_row",
    )
    tables = _load_all_tables(
        paths,
        sheets=selected_sheets,
        delimiter=delimiter,
        encoding=encoding,
        header_row=header_row,
    )

    keys = _parse_csv_arg(args.keys) if args.keys else list(cfg_data.get("keys", []))
    if not keys and not args.no_auto_keys:
        keys = infer_shared_keys(tables)

    mask_cols = _parse_csv_arg(args.mask) if args.mask else list(cfg_data.get("mask_columns", []))
    keep_cols = _parse_csv_arg(args.keep) if args.keep else list(cfg_data.get("keep_columns", []))
    scrub_cols = _parse_csv_arg(args.scrub) if args.scrub else list(cfg_data.get("scrub_columns", []))
    raw_cfg_jitter = cfg_data.get("jitter", {})
    jitter_map: Dict[str, float] = {}
    if isinstance(raw_cfg_jitter, dict):
        for j_col, j_val in raw_cfg_jitter.items():
            jitter_map[str(j_col)] = float(validate_jitter_fraction(j_val, label=str(j_col)))
    if args.jitter:
        jitter_map.update(_parse_jitter_args(args.jitter))

    env_salt = os.environ.get("SAFE_TABLE_SALT") or None
    cfg_salt = cfg_data.get("salt") or None
    if args.salt:
        resolved_salt: Optional[str] = args.salt
    elif env_salt:
        resolved_salt = env_salt
    elif cfg_salt:
        resolved_salt = str(cfg_salt)
        print(
            "Warning: Reading 'salt' from --config JSON file. Storing salts in config files risks accidental Git commits; prefer the SAFE_TABLE_SALT environment variable.",
            file=sys.stderr,
        )
    else:
        resolved_salt = None

    raw_jitter_amounts = args.jitter_amounts if args.jitter_amounts is not None else cfg_data.get("jitter_amounts", 0.0)
    resolved_jitter_amounts = float(validate_jitter_fraction(raw_jitter_amounts, label="jitter_amounts"))
    resolved_num_fmt = validate_number_format(
        args.number_format if args.number_format is not None else str(cfg_data.get("number_format", "dot"))
    )

    config = MaskConfig(
        salt=resolved_salt,
        keys=keys,
        mask_columns=mask_cols,
        keep_columns=keep_cols,
        scrub_columns=scrub_cols,
        jitter=jitter_map,
        jitter_amounts=resolved_jitter_amounts,
        shift_dates_days=args.shift_dates if args.shift_dates is not None else int(cfg_data.get("shift_dates_days", 0)),
        style=args.style or str(cfg_data.get("style", "realistic")),
        preserve_domain=bool(args.preserve_domain or cfg_data.get("preserve_domain", False)),
        number_format=resolved_num_fmt,
    )

    engine = MaskingEngine(config)
    result = engine.process_tables(tables)

    out_dir = Path(args.out)
    written_files = save_tables(result.masked_tables, out_dir, delimiter=delimiter)

    if args.vault:
        _write_vault_file(Path(args.vault), result.vault)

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
            unchanged_note = f", unchanged={js.skipped_unparsed}" if js.skipped_unparsed else ""
            src_disp = f"{js.source_sum:,.2f}" if js.source_sum is not None else (js.source_sum_decimal or "N/A (>float64)")
            msk_disp = f"{js.masked_sum:,.2f}" if js.masked_sum is not None else (js.masked_sum_decimal or "N/A (>float64)")
            delta_disp = f"{js.sum_delta_pct:+.3f}%" if js.sum_delta_pct is not None else "N/A"
            print(
                f"  Jitter {js.table}.{js.column}: count={js.count}{unchanged_note}, "
                f"sum {src_disp} -> {msk_disp} ({delta_disp})"
            )
            if js.warnings:
                for w in js.warnings:
                    print(f"  Warning: {w}", file=sys.stderr)

    if result.warnings:
        for w in result.warnings:
            print(f"  Warning: {w}", file=sys.stderr)

    lc = result.leak_check
    if lc.status == "pass":
        print(
            f"  Leak check ({lc.checked_values} raw values inspected): PASS "
            f"(0 verbatim residual matches in inspected columns; not a guarantee of zero PII)"
        )
    elif lc.status == "inconclusive":
        print(
            f"  WARNING: Leak check is INCONCLUSIVE ({lc.checked_values} raw values inspected). "
            f"Masking completed, but verification could not confirm full coverage:"
        )
        for w in lc.warnings:
            print(f"    - {w}", file=sys.stderr)
    else:
        fail_parts: List[str] = []
        if lc.leaks_found:
            fail_parts.append(f"{len(lc.leaks_found)} residual match(es)")
        if lc.structural_issues:
            fail_parts.append(f"{len(lc.structural_issues)} structural failure(s)")
        fail_summary = " and ".join(fail_parts) or "verification failure"
        print(
            f"  Leak check ({lc.checked_values} raw values inspected): FAIL "
            f"({fail_summary} detected)"
        )
        for issue in lc.structural_issues:
            print(f"    - Structural failure: {issue}", file=sys.stderr)
        for w in lc.warnings:
            print(f"    - Warning: {w}", file=sys.stderr)

    if args.vault:
        print(
            f"  Reversible vault written to: {args.vault} "
            f"(UNENCRYPTED plaintext JSON; keep local, gitignored, and delete when no longer needed)"
        )
    if args.report:
        print(f"  Audit report written to: {args.report}")

    return 1 if lc.status == "fail" else 0


def _cmd_unmask(args: argparse.Namespace) -> int:
    vault = json.loads(Path(args.vault).read_text(encoding="utf-8"))
    src_path = Path(args.file)
    selected_sheets = _parse_csv_arg(args.sheets) if args.sheets else None
    delimiter = _parse_delimiter_arg(args.delimiter)
    encoding = _parse_encoding_arg(args.encoding)
    header_row = _parse_header_row_cli(args.header_row, flag_name="--header-row")
    tables = load_tables(
        src_path,
        sheets=selected_sheets,
        delimiter=delimiter,
        encoding=encoding,
        header_row=header_row,
    )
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
        save_table(restored_tables[0], dest, delimiter=delimiter)
        print(f"Unmasked {total_replacements} token replacement(s) in '{src_path.name}' -> {dest}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    src_inputs = args.source if isinstance(args.source, list) else [args.source]
    msk_inputs = args.masked if isinstance(args.masked, list) else [args.masked]
    src_paths = discover_table_files([Path(p) for p in src_inputs])
    msk_paths = discover_table_files([Path(p) for p in msk_inputs])
    if not src_paths or not msk_paths:
        print("Error: both --source and --masked must point to valid file(s) or directories.", file=sys.stderr)
        return 2

    cfg_data: Dict[str, object] = {}
    if args.config:
        cfg_data = json.loads(Path(args.config).read_text(encoding="utf-8"))

    selected_sheets = _parse_csv_arg(args.sheets) if args.sheets else (list(cfg_data.get("sheets", [])) or None)
    raw_delim = args.delimiter if args.delimiter is not None else cfg_data.get("delimiter")
    raw_src_enc = args.encoding if args.encoding is not None else cfg_data.get("encoding")
    raw_msk_enc = args.masked_encoding if args.masked_encoding is not None else cfg_data.get("masked_encoding")
    delimiter = _parse_delimiter_arg(raw_delim if raw_delim is None else str(raw_delim))
    src_encoding = _parse_encoding_arg(raw_src_enc if raw_src_enc is None else str(raw_src_enc))
    msk_encoding = _parse_encoding_arg(raw_msk_enc if raw_msk_enc is None else str(raw_msk_enc))
    src_header_row = _resolve_header_row(
        args.header_row,
        cfg_data.get("header_row"),
        flag_name="--header-row",
        cfg_key="header_row",
    )
    msk_header_row = _resolve_header_row(
        args.masked_header_row,
        cfg_data.get("masked_header_row"),
        flag_name="--masked-header-row",
        cfg_key="masked_header_row",
    )
    src_tables = _load_all_tables(
        src_paths,
        sheets=selected_sheets,
        delimiter=delimiter,
        encoding=src_encoding,
        header_row=src_header_row,
    )
    msk_tables = _load_all_tables(
        msk_paths,
        sheets=selected_sheets,
        delimiter=delimiter,
        encoding=msk_encoding,
        header_row=msk_header_row,
    )

    keys = _parse_csv_arg(args.keys) if args.keys else list(cfg_data.get("keys", []))
    if not keys and not args.no_auto_keys:
        keys = infer_shared_keys(src_tables)

    mask_cols = _parse_csv_arg(args.mask) if args.mask else list(cfg_data.get("mask_columns", []))
    keep_cols = _parse_csv_arg(args.keep) if args.keep else list(cfg_data.get("keep_columns", []))
    scrub_cols = _parse_csv_arg(args.scrub) if args.scrub else list(cfg_data.get("scrub_columns", []))

    verify_cfg = MaskConfig(
        keys=keys,
        mask_columns=mask_cols,
        keep_columns=keep_cols,
        scrub_columns=scrub_cols,
        preserve_domain=bool(cfg_data.get("preserve_domain", False)),
    )

    vault_warnings: List[str] = []
    vault_data: Optional[object] = None
    vault_provided = False
    if args.vault:
        vault_path = Path(args.vault)
        try:
            vault_data = json.loads(vault_path.read_text(encoding="utf-8"))
            vault_provided = True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            vault_warnings.append(
                f"Provided vault file '{vault_path}' could not be read or parsed as valid JSON; "
                "vault-assisted pseudonym matching was not applied."
            )

    if vault_provided or vault_warnings:
        res = _verify_no_leaks_impl(
            src_tables,
            msk_tables,
            config=verify_cfg,
            auto_infer_keys=False,
            extra_warnings=vault_warnings,
            vault_data=vault_data,
            vault_provided=vault_provided,
        )
    else:
        res = verify_no_leaks(src_tables, msk_tables, config=verify_cfg, auto_infer_keys=False)

    if res.status == "pass":
        print(
            f"PASS: 0 verbatim residual matches found across {res.checked_values} inspected raw value(s) "
            f"in {len(msk_tables)} masked table/sheet(s)."
        )
        print(f"  Inspected structured columns: {_format_checked_cols(res.checked_columns)}")
        print(f"  Inspected free-text columns : {_format_checked_cols(res.checked_free_text_columns)}")
        print(
            "  Scope note: PASS confirms one-to-one table/sheet structural parity (row counts and "
            "ordered column schemas) and that no inspected raw values or regex-detected free-text "
            "tokens appeared verbatim in the masked output; it does not guarantee zero PII in "
            "unclassified columns or standalone prose and does not prove record-by-record identity."
        )
        return 0

    if res.status == "inconclusive":
        print(
            f"INCONCLUSIVE: Verification could not confirm coverage "
            f"({res.checked_values} raw value(s) inspected across {len(msk_tables)} masked table/sheet(s)).",
            file=sys.stderr,
        )
        for w in res.warnings:
            print(f"  - {w}", file=sys.stderr)
        print(
            "  Hint: Pass --keys, --mask, --scrub, --sheets, or --config matching your mask command "
            "and ensure all source tables/sheets exist in --masked.",
            file=sys.stderr,
        )
        return 2

    if res.leaks_found and res.structural_issues:
        print(
            f"FAIL: Detected {len(res.leaks_found)} residual raw value match(es) and "
            f"{len(res.structural_issues)} structural integrity failure(s) across "
            f"{res.checked_values} inspected raw value(s):",
            file=sys.stderr,
        )
    elif res.structural_issues:
        print(
            f"FAIL: Detected {len(res.structural_issues)} structural integrity failure(s) across "
            f"{res.checked_values} inspected raw value(s):",
            file=sys.stderr,
        )
    else:
        print(
            f"FAIL: Detected {len(res.leaks_found)} residual raw value match(es) across "
            f"{res.checked_values} inspected raw value(s):",
            file=sys.stderr,
        )
    for leak in res.leaks_found:
        print(f"  - {leak['table']} row {leak['row']} col '{leak['column']}': {leak['detail']}", file=sys.stderr)
    for issue in res.structural_issues:
        print(f"  - Structural failure: {issue}", file=sys.stderr)
    for w in res.warnings:
        print(f"  - Warning: {w}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safe-table",
        description="Zero-dependency, offline, join-preserving dataset pseudonymizer for data analysts and LLM workflows.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan CSV/TSV/JSON/JSONL/XLSX files for PII and suggest join keys")
    p_scan.add_argument("files", nargs="+", help="Files or directories to scan")
    p_scan.add_argument("--keys", default="", help="Comma-separated join key columns")
    p_scan.add_argument("--sheets", default="", help="Comma-separated worksheet names to include for .xlsx files")
    p_scan.add_argument("--header-row", type=str, default=None, help="Explicit 1-based physical Excel row number containing headers for .xlsx files (default: first non-empty row)")
    p_scan.add_argument("--delimiter", default=None, help="Explicit single-character delimiter for CSV/TSV files (e.g., ';', '|', '\\t'; default ',' for CSV, tab for TSV)")
    p_scan.add_argument("--encoding", default=None, help="Explicit text encoding override for CSV/TSV files (e.g., cp1252, latin-1; default strict UTF-8 with UTF-8/UTF-16 BOM support)")
    p_scan.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    p_scan.add_argument("--fail-on-pii", action="store_true", help="Exit with code 1 if PII is detected (for CI gates)")
    p_scan.set_defaults(func=_cmd_scan)

    p_mask = sub.add_parser("mask", help="Pseudonymize one or more related tables/workbooks while preserving joins")
    p_mask.add_argument("files", nargs="+", help="Files or directories to mask")
    p_mask.add_argument("--out", required=True, help="Output directory for masked tables/workbooks")
    p_mask.add_argument("--keys", default="", help="Comma-separated join keys to pseudonymize consistently across tables/sheets")
    p_mask.add_argument("--sheets", default="", help="Comma-separated worksheet names to include for .xlsx files")
    p_mask.add_argument("--header-row", type=str, default=None, help="Explicit 1-based physical Excel row number containing headers for .xlsx files (default: first non-empty row; applies to all selected sheets)")
    p_mask.add_argument("--delimiter", default=None, help="Explicit single-character delimiter for CSV/TSV files (e.g., ';', '|', '\\t'; default ',' for CSV, tab for TSV)")
    p_mask.add_argument("--encoding", default=None, help="Explicit text encoding override for CSV/TSV input files (e.g., cp1252, latin-1; default strict UTF-8 with UTF-8/UTF-16 BOM support; outputs are written in UTF-8)")
    p_mask.add_argument("--no-auto-keys", action="store_true", help="Disable automatic inference of shared join keys")
    p_mask.add_argument("--mask", default="", help="Extra comma-separated columns to force-pseudonymize")
    p_mask.add_argument("--keep", default="", help="Comma-separated columns to keep untouched")
    p_mask.add_argument("--scrub", default="", help="Extra free-text columns to scrub for embedded PII")
    p_mask.add_argument("--jitter", action="append", default=[], help="Numeric jitter spec: col:fraction (e.g., annual_revenue:0.05)")
    p_mask.add_argument("--jitter-amounts", type=float, default=None, help="Auto-jitter all detected financial/amount columns by fraction (e.g., 0.05)")
    p_mask.add_argument("--number-format", choices=list(VALID_NUMBER_FORMATS), default=None, help="Numeric locale convention for jitter parsing: dot (default, 1,234.56), comma (1.234,56), indian (1,23,456.78), or auto (strictly unambiguous per cell)")
    p_mask.add_argument("--shift-dates", type=int, default=None, help="Deterministically shift ISO date columns by +/-N days per entity")
    p_mask.add_argument("--style", choices=["realistic", "token"], default=None, help="Pseudonym style (default: realistic)")
    p_mask.add_argument("--preserve-domain", action="store_true", help="Keep original email domains when masking emails")
    p_mask.add_argument("--salt", default=None, help="Explicit HMAC salt (or set SAFE_TABLE_SALT env var to avoid shell history)")
    p_mask.add_argument("--vault", default=None, help="Write local reversible mapping as UNENCRYPTED plaintext JSON (for unmask)")
    p_mask.add_argument("--report", default=None, help="Write audit report (.html, .md, or .json)")
    p_mask.add_argument("--config", default=None, help="Optional JSON policy file")
    p_mask.set_defaults(func=_cmd_mask)

    p_unmask = sub.add_parser("unmask", help="Reverse-map pseudonyms in an AI/vendor output table or workbook using a local vault")
    p_unmask.add_argument("file", help="Masked CSV/TSV/JSON/JSONL/XLSX file to restore")
    p_unmask.add_argument("--vault", required=True, help="Path to local vault JSON created by 'mask --vault'")
    p_unmask.add_argument("--out", required=True, help="Output file path")
    p_unmask.add_argument("--columns", default="", help="Optional comma-separated subset of columns to unmask")
    p_unmask.add_argument("--sheets", default="", help="Optional comma-separated worksheet names for .xlsx files")
    p_unmask.add_argument("--header-row", type=str, default=None, help="Explicit 1-based physical Excel row number containing headers for .xlsx files (default: first non-empty row)")
    p_unmask.add_argument("--delimiter", default=None, help="Explicit single-character delimiter for CSV/TSV files (e.g., ';', '|', '\\t'; default ',' for CSV, tab for TSV)")
    p_unmask.add_argument("--encoding", default=None, help="Explicit text encoding override for CSV/TSV input file (e.g., cp1252, latin-1; default strict UTF-8 with UTF-8/UTF-16 BOM support; output is written in UTF-8)")
    p_unmask.set_defaults(func=_cmd_unmask)

    p_verify = sub.add_parser("verify", help="Verify masked outputs contain no verbatim residual matches from inspected source columns")
    p_verify.add_argument("--source", nargs="+", required=True, help="Source file(s) or directory")
    p_verify.add_argument("--masked", nargs="+", required=True, help="Masked file(s) or directory")
    p_verify.add_argument("--keys", default="", help="Comma-separated join key columns to include in verification")
    p_verify.add_argument("--no-auto-keys", action="store_true", help="Disable automatic inference of shared join keys")
    p_verify.add_argument("--mask", default="", help="Extra comma-separated columns that were force-pseudonymized")
    p_verify.add_argument("--keep", default="", help="Comma-separated columns intentionally kept untouched")
    p_verify.add_argument("--scrub", default="", help="Extra free-text columns to include in verification")
    p_verify.add_argument("--sheets", default="", help="Comma-separated worksheet names to verify for .xlsx files")
    p_verify.add_argument("--header-row", type=str, default=None, help="Explicit 1-based physical Excel header row number for source .xlsx workbook(s) (default: first non-empty row)")
    p_verify.add_argument("--masked-header-row", type=str, default=None, help="Explicit 1-based physical Excel header row number for masked .xlsx workbook(s) (default: first non-empty row, typically 1)")
    p_verify.add_argument("--delimiter", default=None, help="Explicit single-character delimiter for CSV/TSV source and masked files (e.g., ';', '|', '\\t')")
    p_verify.add_argument("--encoding", default=None, help="Explicit text encoding override for CSV/TSV source files (e.g., cp1252, latin-1; default strict UTF-8 with UTF-8/UTF-16 BOM support)")
    p_verify.add_argument("--masked-encoding", default=None, help="Explicit text encoding override for CSV/TSV masked files (default strict UTF-8 with UTF-8/UTF-16 BOM support)")
    p_verify.add_argument("--vault", default=None, help="Optional matching local vault JSON from the mask run for pseudonym-aware span verification")
    p_verify.add_argument("--config", default=None, help="Optional JSON policy file matching your mask run")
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
