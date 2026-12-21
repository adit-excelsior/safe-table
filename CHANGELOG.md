# Changelog

All notable changes to `safe-table` will be documented in this file.

## [0.2.1] - 2026-12-21
### Fixed
- **Fail-closed verification (`verify_no_leaks` and `safe-table verify`):** Standalone `safe-table verify` now shares the exact column classification logic (`build_column_plans`) used by `mask`, accepts `--keys`, `--no-auto-keys`, `--mask`, `--keep`, `--scrub`, `--sheets`, `--config`, and multiple `--source`/`--masked` paths, checks free-text regex PII tokens extracted from source cells, checks short (`1..3` char) raw structured values in their corresponding column, and verifies that every source table/sheet exists in the masked output.
- **No false `PASS` on unchecked data:** Verification now returns `status="inconclusive"` (`passed=False`) whenever zero raw sensitive values were checked, no sensitive/free-text columns were classified, a source table/sheet is missing from masked outputs, or a configured sensitive/free-text column was skipped. `safe-table verify` exits `2` on `INCONCLUSIVE`, `1` on detected leaks, and `0` only on scoped `PASS`. `safe-table mask` exits `0` with a prominent warning (never printing `PASS`) when masking succeeds but the leak check is `INCONCLUSIVE`, and exits `1` on detected leaks.
- **Audit report accuracy (`safe_table/report.py`):** Renamed reports to `safe-table Pseudonymization Audit Report`, added `INCONCLUSIVE` and `N/A` (no join keys) KPI states instead of reporting `PASS` or `100% Preserved`, included verification warnings, and added an explicit verification scope notice.

### Added
- **Secret-handling hygiene:** Added `SAFE_TABLE_SALT` environment variable support (precedence: `--salt` > `SAFE_TABLE_SALT` > `--config` `"salt"` with a `stderr` warning > random 128-bit salt), restricted vault file permissions to `0o600` on POSIX systems (local OS access control, not encryption at rest), and added explicit unencrypted plaintext warnings for `--vault`.
- **Expanded documentation & CI:** Added `Known Limitations and Security Considerations` to `README.md`, qualified overbroad claims across `README.md`, `docs/USAGE.md`, `pyproject.toml`, `action.yml`, and `CONTRIBUTING.md`, documented the difference between successful masking and successful verification, and expanded the CI matrix to Python `3.9` through `3.13` with `.xlsx` smoke tests.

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
