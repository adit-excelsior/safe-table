"""
safe-table: Zero-dependency, join-preserving dataset anonymizer for data analysts
and LLM workflows.
"""

__version__ = "0.1.0"

from .detector import ColumnFinding, TableScan, detect_pii_in_text, scan_table
from .engine import MaskConfig, MaskingEngine, MaskResult, unmask_rows, verify_no_leaks
from .io_utils import load_table, save_table
from .report import render_html_report, render_markdown_report

__all__ = [
    "__version__",
    "ColumnFinding",
    "TableScan",
    "detect_pii_in_text",
    "scan_table",
    "MaskConfig",
    "MaskingEngine",
    "MaskResult",
    "unmask_rows",
    "verify_no_leaks",
    "load_table",
    "save_table",
    "render_html_report",
    "render_markdown_report",
]
