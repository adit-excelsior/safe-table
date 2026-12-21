"""
safe-table: Zero-dependency, offline, join-preserving dataset pseudonymizer
for data analysts and LLM workflows (CSV, TSV, JSON, JSONL, and multi-sheet XLSX).
"""

__version__ = "0.2.1"

from .detector import ColumnFinding, TableScan, detect_pii_in_text, scan_table
from .engine import (
    LeakCheckResult,
    MaskConfig,
    MaskingEngine,
    MaskResult,
    build_column_plans,
    unmask_rows,
    verify_no_leaks,
)
from .io_utils import TableData, load_table, load_tables, save_table, save_tables
from .report import render_html_report, render_markdown_report
from .xlsx_io import read_xlsx_sheets, write_xlsx_sheets

__all__ = [
    "__version__",
    "ColumnFinding",
    "TableScan",
    "detect_pii_in_text",
    "scan_table",
    "LeakCheckResult",
    "MaskConfig",
    "MaskingEngine",
    "MaskResult",
    "build_column_plans",
    "unmask_rows",
    "verify_no_leaks",
    "TableData",
    "load_table",
    "load_tables",
    "save_table",
    "save_tables",
    "read_xlsx_sheets",
    "write_xlsx_sheets",
    "render_html_report",
    "render_markdown_report",
]
