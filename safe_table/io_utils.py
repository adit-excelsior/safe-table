"""Zero-dependency readers and writers for CSV, TSV, JSON, JSONL, and multi-sheet XLSX tables."""

import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .xlsx_io import read_xlsx_sheets, write_xlsx_sheets


@dataclass
class TableData:
    name: str
    path: Path
    fmt: str  # "csv" | "tsv" | "json" | "jsonl" | "xlsx"
    columns: List[str]
    rows: List[Dict[str, str]]
    sheet_name: Optional[str] = None
    workbook_name: Optional[str] = None


def detect_format(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".tsv":
        return "tsv"
    if ext == ".json":
        return "json"
    if ext in {".jsonl", ".ndjson"}:
        return "jsonl"
    if ext == ".xlsx":
        return "xlsx"
    return "csv"


def _stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def load_tables(path: Path, sheets: Optional[List[str]] = None) -> List[TableData]:
    """
    Load one or more tables from a file.
    For .xlsx workbooks, returns one TableData per worksheet (filtered by `sheets` if provided).
    For CSV, TSV, JSON, and JSONL files, returns a 1-element list.
    """
    fmt = detect_format(path)
    if fmt == "xlsx":
        parsed_sheets = read_xlsx_sheets(path, selected_sheets=sheets)
        out: List[TableData] = []
        for s_name, cols, rows in parsed_sheets:
            out.append(
                TableData(
                    name=f"{path.name}::{s_name}",
                    path=path,
                    fmt="xlsx",
                    columns=cols,
                    rows=rows,
                    sheet_name=s_name,
                    workbook_name=path.name,
                )
            )
        return out
    return [load_table(path)]


def load_table(path: Path, sheet: Optional[str] = None) -> TableData:
    fmt = detect_format(path)
    if fmt == "xlsx":
        tables = load_tables(path, sheets=[sheet] if sheet else None)
        if not tables:
            raise ValueError(f"Workbook '{path}' contains no readable worksheets.")
        return tables[0]

    columns: List[str] = []
    rows: List[Dict[str, str]] = []

    if fmt in {"csv", "tsv"}:
        delimiter = "\t" if fmt == "tsv" else ","
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh, delimiter=delimiter)
            columns = list(reader.fieldnames or [])
            for raw in reader:
                row = {col: _stringify(raw.get(col, "")) for col in columns}
                rows.append(row)
    elif fmt == "json":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, list):
            raise ValueError(f"JSON file '{path}' must contain a top-level array of objects.")
        col_set = []
        seen = set()
        for item in data:
            if not isinstance(item, dict):
                raise ValueError(f"JSON file '{path}' contains a non-object row.")
            for k in item.keys():
                ks = str(k)
                if ks not in seen:
                    seen.add(ks)
                    col_set.append(ks)
        columns = col_set
        for item in data:
            rows.append({c: _stringify(item.get(c, "")) for c in columns})
    elif fmt == "jsonl":
        col_set = []
        seen = set()
        raw_items: List[Dict[str, Any]] = []
        for line_no, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if not isinstance(item, dict):
                raise ValueError(f"JSONL file '{path}' line {line_no} is not a JSON object.")
            raw_items.append(item)
            for k in item.keys():
                ks = str(k)
                if ks not in seen:
                    seen.add(ks)
                    col_set.append(ks)
        columns = col_set
        for item in raw_items:
            rows.append({c: _stringify(item.get(c, "")) for c in columns})

    return TableData(name=path.name, path=path, fmt=fmt, columns=columns, rows=rows)


def save_table(table: TableData, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fmt = detect_format(dest) if dest.suffix else table.fmt

    if fmt == "xlsx":
        s_name = table.sheet_name or "Sheet1"
        write_xlsx_sheets(dest, [(s_name, table.columns, table.rows)])
    elif fmt in {"csv", "tsv"}:
        delimiter = "\t" if fmt == "tsv" else ","
        with dest.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=table.columns, delimiter=delimiter)
            writer.writeheader()
            for row in table.rows:
                writer.writerow({c: row.get(c, "") for c in table.columns})
    elif fmt == "json":
        dest.write_text(json.dumps(table.rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif fmt == "jsonl":
        lines = [json.dumps(row, ensure_ascii=False) for row in table.rows]
        dest.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def save_tables(tables: List[TableData], out_dir: Path) -> List[Path]:
    """
    Save tables to `out_dir`, automatically reassembling sheets that belong to the
    same .xlsx workbook into a single multi-sheet Excel file.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    xlsx_groups: Dict[str, List[TableData]] = {}
    xlsx_order: List[str] = []

    for tbl in tables:
        if tbl.fmt == "xlsx":
            wb_name = tbl.workbook_name or (tbl.path.name if tbl.path.suffix.lower() == ".xlsx" else f"{tbl.name}.xlsx")
            if wb_name not in xlsx_groups:
                xlsx_groups[wb_name] = []
                xlsx_order.append(wb_name)
            xlsx_groups[wb_name].append(tbl)
        else:
            dest = out_dir / tbl.name
            save_table(tbl, dest)
            written.append(dest)

    for wb_name in xlsx_order:
        dest = out_dir / wb_name
        sheet_payload = [
            (t.sheet_name or f"Sheet{idx}", t.columns, t.rows)
            for idx, t in enumerate(xlsx_groups[wb_name], start=1)
        ]
        write_xlsx_sheets(dest, sheet_payload)
        written.append(dest)

    return written


def _is_json_table_array(path: Path) -> bool:
    """Return True if a .json file starts with a JSON array '[' (tabular records), skipping config/vault objects."""
    try:
        with path.open("r", encoding="utf-8-sig") as fh:
            chunk = fh.read(2048).lstrip()
            return chunk.startswith("[")
    except OSError:
        return False


def discover_table_files(paths: List[Path]) -> List[Path]:
    supported = {".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".xlsx"}
    found: List[Path] = []
    seen = set()
    for p in paths:
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file() and child.suffix.lower() in supported:
                    # Skip temporary Excel lock files (~$workbook.xlsx)
                    if child.name.startswith("~$"):
                        continue
                    if child.suffix.lower() == ".json" and not _is_json_table_array(child):
                        continue
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(child)
    return found


def infer_shared_keys(tables: List[TableData]) -> List[str]:
    """Identify likely join-key columns shared across 2+ tables or sheets."""
    if len(tables) < 2:
        return []
    col_counts: Dict[str, int] = {}
    for t in tables:
        for c in t.columns:
            col_counts[c] = col_counts.get(c, 0) + 1
    candidates: List[str] = []
    for col, count in col_counts.items():
        if count >= 2:
            low = col.lower()
            if (
                low == "id"
                or low.endswith("_id")
                or low.endswith("id")
                or low.endswith("_key")
                or low.endswith("_code")
                or "email" in low
                or "account" in low
            ):
                candidates.append(col)
    return sorted(candidates)
