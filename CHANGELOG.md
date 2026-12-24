# Changelog

All notable changes to `safe-table` will be documented in this file.

## [Unreleased]
### Added
- **Shared single-pass entity matcher (`safe_table/matcher.py`):** Added a pure standard-library tokenized prefix-trie matcher (`EntityMatcher`) built once per run and shared across free-text scrubbing (`scrub_free_text()`), leak-verification text matching (`verify_no_leaks()`), and vault unmasking (`unmask_rows()`). Supports leftmost-longest non-overlapping single-pass replacement, case-insensitive matching, flexible internal whitespace matching for multi-word entities, strict Unicode word/underscore and hyphenated-identifier boundaries, and deterministic normalisation-collision resolution with privacy-safe warnings surfaced on `MaskResult.warnings` and CLI `stderr`.

### Fixed
- **Free-text scrubbing correctness (`safe_table/engine.py`, `safe_table/matcher.py`):** Fixed substring corruption of ordinary words (e.g., `Mark` in `Marketing`, `Bill` in `Billing`, `C001` in `C001_suffix`, `C01` in `AC01`, `C01` in `C01-XYZ`, `CUST-1001` in `CUST-1001-EXT`), eliminated cascading double-replacement when a generated pseudonym contains another raw entity, enforced conservative case-sensitive matching by default for single-token `person_name` and `company` values (preventing false positives on ordinary English words like `mark` and `bill`), enabled safe token-bounded matching for 2-3 character digit-bearing join keys, and matched case and internal-whitespace variants consistently for multi-token names/companies and eligible identifiers across scrubbing and verification.
- **Email regex performance hardening (`safe_table/detector.py`):** Replaced `EMAIL_RE` with a linear-time pattern using a negative lookbehind on local-part characters and structured domain labels plus cheap `"@" in text` pre-filters, eliminating quadratic O(N^2) backtracking on long malformed strings without `@` or with malformed domains.

## [0.2.4] - 2026-12-23
### Added
- **Explicit 1-based Excel header-row selection (`safe_table/xlsx_io.py`, `safe_table/io_utils.py`, `safe_table/cli.py`):** Added optional `header_row` parameter to `read_xlsx_sheets()`, `load_tables()`, and `load_table()` (applies to `.xlsx` files only; CSV, TSV, JSON, and JSONL behavior is unchanged). Preserves actual physical worksheet row numbers via the OOXML `<row r="...">` attribute with sequential row-order fallback when `r` is absent, excludes rows before the selected header, and fails with a clear `ValueError` rather than falling back silently when the selected row is missing, blank, empty, or invalid (non-integer, boolean, zero, or negative).
- **CLI and policy support for Excel header rows:** Added `--header-row N` to `scan`, `mask`, `unmask`, and `verify` (for source workbooks), plus `--masked-header-row N` to `verify` (for masked workbooks, which are reconstructed with headers on row 1). Added optional `"header_row"` and `"masked_header_row"` properties to `policy.json` (CLI flags override policy values; one configured header row applies to all selected sheets).
- **Regression test coverage (`tests/test_safe_table.py`):** Added stdlib-generated OOXML `.xlsx` fixture tests (merged row-1 title, blank row 2, headers on row 3, sparse cell references, multi-sheet workbooks, and end-to-end CLI `scan` -> `mask` -> `verify` -> `unmask` workflows with policy precedence).

### Fixed
- **Prevented silent truncation of populated Excel cells beyond header width (`safe_table/xlsx_io.py`):** Both explicit `header_row` and default first-non-empty-row reading now check every data row after the header for populated cells beyond the header column width (including sparse OOXML cell references such as `F4`) and raise a privacy-safe `ValueError` naming the workbook, worksheet, physical row number, and offending cell reference(s) without exposing raw cell values. Empty trailing cells beyond header width are ignored.

## [0.2.3] - 2026-12-22
### Fixed
- **Streaming strict CSV/TSV encoding handling (`safe_table/csv_io.py`):** Replaced full-file buffering with BOM inspection on the first 4 bytes and streaming `io.TextIOWrapper(..., errors="strict", newline="")` fed directly to `csv.reader`. Supports UTF-8 (default when no recognised BOM is present), UTF-8 with BOM (automatically and under explicit `--encoding utf-8` or `--encoding utf-8-sig`), UTF-16 LE/BE with BOM, and explicit legacy overrides (`--encoding cp1252`, `--encoding latin-1`). Rejects conflicting BOM/encoding pairs (including UTF-8 BOM with `cp1252` or `latin-1`), invalid bytes, embedded NUL bytes, and unrecognised UTF-32 BOMs with privacy-safe diagnostics.
- **Explicit CSV/TSV delimiter handling:** Preserved `,` for CSV and tab (`\t`) for TSV by default while adding explicit `--delimiter` support (`;`, `|`, `\t`, or any safe single character) consistently across `scan`, `mask`, `verify`, `unmask`, `policy.json`, and the Python API (`load_table`, `load_tables`, `save_table`, `save_tables`). Ambiguous delimiters are never guessed silently.
- **Ragged-row rejection (no silent truncation or padding):** Replaced `csv.DictReader` silent truncation/padding with strict row-width verification that stops immediately on short or long rows and reports the file path, logical record number, physical line span (accounting for quoted multiline fields), expected field count, and actual field count without exposing raw cell values or PII.
- **Duplicate, blank, and padded header handling:** Stopped silently overwriting duplicate CSV/TSV columns or accepting blank/whitespace-only headers. Legitimate header names are preserved verbatim in outputs and join keys, while header-based PII detection normalises surrounding whitespace internally so padded headers (such as `" email "`, `" customer_name "`, `" phone_number "`) are still detected accurately.
- **Strict malformed-quoting detection:** Enabled Python stdlib `csv.reader(..., strict=True)` so unclosed quoted fields, unescaped quotes inside quoted values, and trailing characters after closing quotes fail safely with privacy-safe diagnostics while properly handling quoted commas, escaped quotes (`""`), quoted multiline fields, CRLF/LF line endings, and empty/trailing fields.

### Added
- **Shared CSV/TSV integrity layer (`safe_table/csv_io.py`):** Exported `CSVIntegrityError` from `safe_table` (keeping low-level reader/writer/validator helpers internal to `safe_table.csv_io`), plus optional `delimiter` and `encoding` fields on `TableData`.
- **Consistent CLI and policy options:** Added `--delimiter` and `--encoding` to `scan`, `mask`, `verify`, and `unmask` (plus `--masked-encoding` on `verify`, and `"delimiter"`, `"encoding"`, `"masked_encoding"` keys in `policy.json`). Masked and unmasked CSV/TSV outputs preserve the active delimiter and write strict UTF-8.
- **Comprehensive CSV/TSV regression test suite:** Added end-to-end tests across `scan`, `mask`, `verify`, `unmask`, and cross-table joins covering UTF-8/BOM/UTF-16/CP1252/Latin-1/invalid encodings, comma/tab/semicolon/pipe/invalid delimiters, short/long ragged rows, multiline quoted fields, embedded commas and escaped quotes, duplicate/blank headers, malformed quoting, CRLF/LF endings, empty/trailing fields, diagnostic privacy, and `0.2.2` compatibility.

## [0.2.2] - 2026-12-22
### Fixed
- **Decimal precision for financial jitter (`safe_table/numeric.py` and `safe_table/engine.py`):** Replaced binary `float` arithmetic in numeric jitter with Python standard-library `decimal.Decimal` inside an isolated `localcontext()` using explicit `ROUND_HALF_EVEN` (banker's rounding), eliminating binary floating-point drift on monetary values and high-precision decimals while keeping HMAC-SHA256 deterministic seeding compatible.
- **Negative and parenthesised currency formats:** Fixed parsing and round-trip formatting for signed currencies (`-$500.00`, `$-500.00`, `+$1,250.50`), trailing currency symbols (`99,50 €`), and accounting parentheses (`($120.00)`, `$(120.00)`, `(1,240.50)`), normalizing rounded negative zero cleanly to positive zero.
- **European decimal and Indian 3-2-2 grouping without silent corruption:** Fixed comma-decimal formats (`99,50`, `€99,50`, `1.234,56`, `-€1.234.567,89`) and Indian lakh/crore 3-2-2 grouping (`₹1,23,456.78`, `₹12,34,567.89`, `₹1,23,45,678.90`) with strict grouping validation so locale-mismatched values are left unchanged with warnings instead of silently corrupted.
- **Scientific notation preservation:** Fixed parsing and formatting for scientific notation (`2.5E+03`, `1e5`, `-3.14e-2`, `2,5E+03`), preserving `e`/`E` casing, exponent sign, exponent zero-padding width, mantissa precision, and clean rounding across exponent boundaries (e.g., `9.996E+02` -> `1.00E+03`).
- **Safe handling of finite Decimal values beyond IEEE-754 float64 range:** Prevented finite `Decimal` values exceeding float64 range from silently becoming `Infinity` in `JitterSummary`, JSON audit reports (enforced with `json.dumps(..., allow_nan=False)`), or `jitter_value()`. Summary sums report `null` with `sum_overflow=true`, compact `source_sum_decimal`/`masked_sum_decimal` strings, and an explicit warning; `jitter_value()` raises `OverflowError` directing callers to `jitter_value_decimal()` or `process_tables()`.
- **Input validation & non-finite safety:** Rejected `NaN`, `Infinity`, malformed groupings, invalid currency formats, and out-of-range jitter fractions (`< 0`, `> 1`, non-finite) cleanly instead of distorting values or crashing.

### Added
- **Explicit `--number-format {dot,comma,indian,auto}` option:** Added to `safe-table mask`, `MaskConfig.number_format`, and `policy.json` (defaults to `dot` for backward compatibility). Use `comma` for European formats, `indian` for Indian 3-2-2 grouping, or `auto` for strictly per-cell unambiguous parsing that refuses ambiguous values (such as `1,234` or `1.234`) instead of guessing.
- **Exact Decimal Python API (`MaskingEngine.jitter_value_decimal()`):** Added a Decimal-native single-cell jitter method for callers handling arbitrary-precision values or values beyond float64 range.
- **Privacy-safe jitter parse warnings:** Added `skipped_unparsed` and `warnings` fields to `JitterSummary` (surfaced in CLI `stderr` and JSON/Markdown/HTML audit reports) reporting table name, column name, row number, skip reason, and total skipped count without ever exposing raw cell values.
- **Comprehensive regression and boundary test suite:** Added synthetic financial tests covering backward compatibility, `Decimal` precision, `ROUND_HALF_EVEN` rounding, Indian 3-2-2 grouping, `auto` mixed-locale/ambiguity refusal, scientific notation exponent boundaries, float64 overflow handling (including strict JSON output), invalid currencies/jitter fractions, and warning privacy.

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
