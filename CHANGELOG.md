# Changelog

All notable changes to `safe-table` will be documented in this file.

## [0.2.0] - 2026-12-18
### Added
- Zero-dependency multi-sheet Excel (`.xlsx`) reader and writer (`safe_table/xlsx_io.py`) built purely on Python's standard library (`zipfile` + `xml.etree.ElementTree`), with no `openpyxl` or `pandas` required.
- Cross-sheet and cross-format join preservation: masking a multi-sheet `.xlsx` workbook (or mixing `.xlsx` and `.csv` files) maps shared join keys identically across every sheet and file, then writes back a clean multi-sheet `.xlsx` workbook with bold headers, frozen panes, auto-filters, and auto-sized column widths.
- Excel serial date decoding (supporting both 1900 and 1904 date systems) so `--shift-dates` preserves inter-event intervals natively across Excel tabs.
- `--sheets` CLI flag on `scan`, `mask`, and `unmask` (plus optional `"sheets"` key in `policy.json`) to target specific worksheets.
- Full multi-sheet `.xlsx` support in `verify` and `unmask`.
- Bundled 3-sheet sample Excel workbook (`examples/crm_export.xlsx`: `Customers` 55 rows, `Orders` 85 rows, `SupportTickets` 55 rows) and 4 new multi-sheet Excel unit test suites.

## [0.1.1] - 2026-12-17
### Added
- Animated terminal walkthrough (`docs/demo.gif`) and dark-mode HTML audit report preview (`docs/audit-report-preview.png`) in `README.md`.
- Detailed analyst guide (`docs/USAGE.md`), reusable team policy (`examples/policy.json`), and pre-executed Jupyter Notebook walkthrough (`examples/walkthrough.ipynb`).
- Expanded example datasets to 195 linked rows (`customers.csv`: 55, `orders.csv`: 85, `support_tickets.csv`: 55).
### Fixed
- Prevented synthetic-vs-raw entity collisions on larger datasets and fixed cross-table free-text double-masking.
- Upgraded `verify_no_leaks()` to boundary-aware matching and skipped JSON config/vault objects during directory scans.

## [0.1.0] - 2026-12-17
### Added
- Initial release with multi-table join-preserving pseudonymization across `CSV`, `TSV`, `JSON`, and `JSONL`, automatic PII and inline free-text scrubbing, numeric jitter, date shifting, reversible local vault (`unmask`), `scan`/`verify` commands, HTML/Markdown/JSON audit reports, reusable PR PII Gate GitHub Action (`action.yml`), and CI matrix (Python 3.10-3.12).
