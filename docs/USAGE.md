# `safe-table` Detailed Usage Guide

This guide walks through every command, flag, policy file option, and real-world analyst workflow in **`safe-table`** - from pseudonymizing exports for ChatGPT/Claude to running scoped post-masking residual leak checks.

---

## Table of Contents

1. [Installation](#1-installation)
2. [How `safe-table` Works (30-Second Mental Model)](#2-how-safe-table-works)
3. [Step-by-Step Playbook: Analyzing Confidential Data with ChatGPT / Claude / Codex](#3-step-by-step-playbook-analyzing-confidential-data-with-an-llm)
4. [Complete CLI Reference](#4-complete-cli-reference)
   - [`safe-table scan`](#safe-table-scan)
   - [`safe-table mask`](#safe-table-mask)
   - [`safe-table verify`](#safe-table-verify)
   - [`safe-table unmask`](#safe-table-unmask)
5. [Reusable Team Policies (`--config policy.json`)](#5-reusable-team-policies---config-policyjson)
6. [How Each Transformation Works](#6-how-each-transformation-works)
7. [Python Library Usage](#7-python-library-usage)
8. [CI/CD Integration (GitHub Actions PR PII Gate)](#8-cicd-integration-github-actions-pr-pii-gate)
9. [Security & Vault Hygiene Checklist](#9-security--vault-hygiene-checklist)
10. [Troubleshooting & FAQ](#10-troubleshooting--faq)

---

## 1. Installation

`safe-table` requires **Python 3.9+** and has **zero third-party dependencies** - everything runs 100% offline using the Python standard library.

```bash
git clone https://github.com/adit-excelsior/safe-table.git
cd safe-table
pip install .
```

Verify the installation:

```bash
safe-table --version
```

You can also run it directly without installing via `python -m safe_table ...` from the repository root.

---

## 2. How `safe-table` Works

When you pass multiple linked files (e.g., `customers.csv`, `orders.csv`, `support_tickets.csv`) into `safe-table mask`:

1. **Detection (`scan`):** Inspects both column headers and cell values to classify direct PII (`email`, `phone`, `ip_address`, `ssn`, `credit_card`), entity PII (`person_name`, `company`, `address`), financial metrics (`amount`), ISO dates (`date`), and unstructured text containing embedded PII (`free_text`).
2. **Pass 1 - Structured Masking:** Uses salted **HMAC-SHA256** across all input files within a run so identically named, consistently formatted join keys (such as `customer_id`) map to the same pseudonym everywhere.
3. **Pass 2  -  Cross-Table Free-Text Scrubbing:** Scans free-text columns (like `agent_notes`) using the complete entity map built in Pass 1 plus PII regexes - replacing `"Ananya Sharma"`, her email, phone, IP, and `"CUST-1001"` with the **exact same pseudonyms** used in `customers.csv`.
4. **Scoped Leak Check & Vault:** Automatically checks that no exact raw values from inspected structured columns or regex-detected source free-text tokens appear verbatim in masked outputs, optionally saves a local unencrypted `.vault.json` for `unmask`, and generates an HTML/Markdown/JSON audit report.

---

## 3. Step-by-Step Playbook: Analyzing Confidential Data with an LLM

Suppose you have three sensitive exports in `examples/` (`customers.csv` with 55 rows, `orders.csv` with 85 rows, and `support_tickets.csv` with 55 rows) and you want an LLM to identify high-value churn-risk accounts without ever exposing real names, emails, or exact revenues.

### Step 1: Dry-run scan before touching any data

```bash
safe-table scan examples/
```

Review the output to check:
* Which columns were auto-flagged as PII (`HIGH` / `MEDIUM`).
* Which free-text columns contain embedded emails, phones, or IPs.
* Which shared join keys were inferred (`customer_id`).

### Step 2: Mask all linked tables in a single pass

Pass all related files together so join keys and inline free-text references stay synchronized:

```bash
safe-table mask examples/customers.csv examples/orders.csv examples/support_tickets.csv   --keys customer_id   --jitter-amounts 0.05   --shift-dates 14   --out masked/   --vault .safe-table-vault.json   --report audit_report.html
```

Or use the reusable policy file bundled in `examples/policy.json`:

```bash
safe-table mask examples/   --config examples/policy.json   --out masked/   --vault .safe-table-vault.json   --report audit_report.html
```

### Step 3: Run standalone post-masking verification

Pass the same `--config` (or `--keys`/`--mask`/`--scrub`) used during `mask` so all intended columns are verified:

```bash
safe-table verify --source examples/ --masked masked/ --config examples/policy.json --vault .safe-table-vault.json
```

Expected output:

```text
PASS: 0 verbatim residual matches found across 330 inspected raw value(s) in 6 masked table/sheet(s).
  Inspected structured columns: ...
  Inspected free-text columns : ...
  Scope note: PASS confirms only that no exact raw values from the inspected columns or regex-detected free-text tokens appeared verbatim in the masked output; it does not guarantee zero PII in unclassified columns or standalone prose.
```

Open `audit_report.html` in your browser to inspect join overlap counts, aggregate revenue drift, and per-column actions - or attach it to your IT/InfoSec approval ticket.

### Step 4: Upload ONLY `masked/` to ChatGPT, Claude, or Codex

Upload the files inside `masked/` (never `.safe-table-vault.json`) and prompt your AI assistant normally:

> *"Join `customers.csv`, `orders.csv`, and `support_tickets.csv` on `customer_id`. Rank the top 10 Enterprise and Pro customers with high-priority tickets or refunded orders, summarize their `agent_notes`, and export the result as `churn_risk.csv`."*

### Step 5: Map the AI's output back to real accounts locally

Download `churn_risk.csv` from the AI assistant and restore the real customer IDs and names offline:

```bash
safe-table unmask churn_risk.csv   --vault .safe-table-vault.json   --out churn_risk_real.csv
```

Because `unmask` scans both exact cells and tokens embedded inside text summaries, every `CUST-XXXXXX` and pseudonymized name in the AI's recommendation column is restored cleanly.

---

## 4. Complete CLI Reference

Supported input/output formats: **`.csv`**, **`.tsv`**, **`.json`** (array of objects), **`.jsonl` / `.ndjson`**, and **multi-sheet Excel `.xlsx`** (zero external dependencies).

### `safe-table scan`

Inspects files or directories without modifying anything.

```bash
safe-table scan <files_or_dirs...> [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--keys COL1,COL2` | auto-inferred | Explicitly mark join key columns to highlight in the scan report |
| `--sheets TAB1,TAB2` | all sheets | Comma-separated worksheet names to scan inside `.xlsx` workbooks |
| `--header-row N` | first non-empty row | Explicit 1-based physical Excel row number containing column headers in `.xlsx` files (applies to all selected sheets; ignored for CSV/TSV/JSON/JSONL) |
| `--delimiter CHAR` | `,` (CSV) / `\t` (TSV) | Explicit single-character delimiter (e.g., `--delimiter ';'`, `--delimiter '\t'`, or pipe; see Section 4a); never guesses ambiguous delimiters |
| `--encoding CODEC` | strict UTF-8 (+ BOM) | Explicit text encoding override for legacy CSV/TSV files (e.g., `cp1252`, `latin-1`). UTF-8 BOM and UTF-16 LE/BE BOMs are handled automatically |
| `--format text \| json` | `text` | Print human-readable table or machine-readable JSON |
| `--fail-on-pii` | `false` | Exit with code `1` if any column requires pseudonymization or text scrubbing (useful for CI/CD gates) |

---

### `safe-table mask`

Pseudonymizes (masks) one or more related tables or workbooks simultaneously while preserving joins on identically named, normalized key columns within a run.

```bash
safe-table mask <files_or_dirs...> --out <dir> [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--out DIR` *(required)* |  -  | Destination directory for masked output files (filenames and formats are preserved) |
| `--keys COL1,COL2` | auto-inferred | Comma-separated join key columns pseudonymized identically across every table |
| `--sheets TAB1,TAB2` | all sheets | Comma-separated worksheet names to include from `.xlsx` workbooks |
| `--header-row N` | first non-empty row | Explicit 1-based physical Excel row number containing column headers in `.xlsx` files (applies to all selected sheets; also configurable via `"header_row"` in `policy.json`) |
| `--delimiter CHAR` | `,` (CSV) / `\t` (TSV) | Explicit single-character delimiter for CSV/TSV inputs and masked outputs (can also be set via `"delimiter"` in `policy.json`) |
| `--encoding CODEC` | strict UTF-8 (+ BOM) | Explicit text encoding override for CSV/TSV inputs (e.g., `cp1252`, `latin-1`; can also be set via `"encoding"` in `policy.json`). Masked outputs are written in UTF-8 |
| `--no-auto-keys` | `false` | Disable automatic inference of shared join keys when `--keys` is omitted |
| `--mask COL1,COL2` |  -  | Force-pseudonymize extra columns that were not auto-detected as PII |
| `--keep COL1,COL2` |  -  | Explicitly keep columns untouched (overrides auto-detection) |
| `--scrub COL1,COL2` |  -  | Force inline free-text PII scrubbing on additional text columns |
| `--jitter COL:FRAC` |  -  | Apply bounded deterministic noise to specific numeric columns (e.g., `--jitter annual_revenue:0.05 --jitter amount_usd:0.08`). Can be repeated or comma-separated |
| `--jitter-amounts FRAC` | `0.0` | Auto-jitter all detected financial/metric columns by `±FRAC` (e.g., `0.05` for `±5%`; must be finite in `[0, 1]`) |
| `--number-format MODE` | `dot` | Numeric locale convention for jitter parsing: `dot` (`1,234.56`), `comma` (`1.234,56`), `indian` (`1,23,456.78`), or `auto` (strictly unambiguous per-cell parsing; refuses ambiguous values like `1,234` with a privacy-safe warning) |
| `--shift-dates DAYS` | `0` | Deterministically shift ISO dates (`YYYY-MM-DD` / timestamps) by `±DAYS` using a consistent per-entity offset so inter-event intervals remain exact |
| `--style realistic \| token` | `realistic` | `realistic` generates fictional names/companies/streets; `token` emits compact tokens (`PERSON_A1B2C3D4`, `ORG_...`, `ADDR_...`) which reduce realistic-pool collisions but do not guarantee collision-free or order-independent mappings |
| `--preserve-domain` | `false` | Retain original email domains (`user_1a2b3c4d@company.com`) instead of `@example.invalid` |
| `--salt STRING` | random 128-bit | Explicit HMAC salt. Precedence: `--salt` > `SAFE_TABLE_SALT` environment variable > `--config` `"salt"` (emits warning) > random 128-bit salt. Prefer `SAFE_TABLE_SALT` over CLI flags or config files |
| `--vault FILE` | none | Write local reverse-mapping as **unencrypted plaintext JSON** (`0o600` on POSIX, not encryption at rest) for use with `unmask` |
| `--report FILE` | none | Write audit proof report; extension selects format: `.html`, `.md`, or `.json` |
| `--config FILE` | none | Load default options from a JSON policy file (CLI flags override policy values) |

---

### `safe-table verify`

Checks masked outputs against source files to confirm that no exact raw values from inspected structured columns or regex-detected source free-text tokens appear verbatim in the masked output. Verification is **fail-closed**: it never returns `PASS` when zero raw values were checked, when no sensitive/free-text columns were classified, when a source table or worksheet is missing from `--masked`, or when a configured sensitive/free-text column was skipped.

```bash
safe-table verify --source <file_or_dir...> --masked <file_or_dir...> [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--source PATH...` *(required)* | - | One or more source files or directories |
| `--masked PATH...` *(required)* | - | One or more masked files or directories |
| `--keys COL1,COL2` | auto-inferred | Join key columns to include in verification |
| `--no-auto-keys` | `false` | Disable automatic inference of shared join keys |
| `--mask COL1,COL2` | - | Extra columns that were force-pseudonymized |
| `--keep COL1,COL2` | - | Columns intentionally kept untouched |
| `--scrub COL1,COL2` | - | Extra free-text columns to include in verification |
| `--sheets TAB1,TAB2` | all sheets | Restrict verification to specific worksheets in `.xlsx` workbooks |
| `--header-row N` | first non-empty row | Explicit 1-based physical Excel header row for source `.xlsx` workbook(s) (also configurable via `"header_row"` in `policy.json`) |
| `--masked-header-row N` | first non-empty row | Explicit 1-based physical Excel header row for masked `.xlsx` workbook(s) (typically `1`, since masked workbooks start headers on row 1; also configurable via `"masked_header_row"` in `policy.json`) |
| `--delimiter CHAR` | `,` (CSV) / `\t` (TSV) | Explicit single-character delimiter for both source and masked CSV/TSV files (or `"delimiter"` in `policy.json`) |
| `--encoding CODEC` | strict UTF-8 (+ BOM) | Explicit text encoding override for source CSV/TSV files (e.g., `cp1252`, `latin-1`; or `"encoding"` in `policy.json`) |
| `--masked-encoding CODEC` | strict UTF-8 (+ BOM) | Explicit text encoding override for masked CSV/TSV files if they are not UTF-8 (default works automatically for `safe-table mask` outputs) |
| `--vault FILE` | none | Optional matching local vault JSON written by the relevant `mask --vault` run for pseudonym-aware span verification (malformed or inconsistent vaults are rejected as `INCONCLUSIVE`) |
| `--config FILE` | none | Policy JSON file matching your `mask` run |

#### Exit Codes: Successful Masking vs. Successful Verification

`safe-table` separates **masking completion** from **verification coverage**:

| Command | Exit `0` | Exit `1` | Exit `2` |
| :--- | :--- | :--- | :--- |
| **`safe-table mask`** | Masking completed with `PASS` **or** `INCONCLUSIVE` (for example, numeric-only `--jitter` with no PII columns; prints a prominent `WARNING: Leak check is INCONCLUSIVE` and never prints `PASS`) | Residual raw value leak(s) or structural failure(s) detected in masked output | Input/argument error (including duplicate input table/workbook basenames rejected before writing outputs) |
| **`safe-table verify`** | Scoped `PASS`: unambiguous 1-to-1 table/sheet match, row counts and ordered schemas intact on every table, at least one sensitive column/value inspected, and 0 residual matches found | Residual raw value leak(s) **or** confirmed structural failure (missing/extra table or worksheet, row-count mismatch, missing/extra/reordered columns, duplicate columns) | `INCONCLUSIVE` (duplicate/ambiguous table identities, ambiguous multi-workbook renames, malformed or inconsistent `--vault`, 0 sensitive columns/values inspected, or skipped configured sensitive column) or input/argument error |

#### Table Identity, Renaming, and Structural Integrity Rules (`verify`)

* **One-to-one identity matching & duplicate rejection:** `safe-table mask` rejects duplicate input basenames (for example `dir_a/customers.csv` and `dir_b/customers.csv`) before writing output files so outputs cannot silently overwrite each other. `safe-table verify` matches source and masked tables strictly one-to-one and returns `INCONCLUSIVE` (exit `2`) when duplicate identities or ambiguous multi-workbook renames prevent deterministic correspondence.
* **Supported rename workflows:** Renaming a single flat file (`original.csv` -> `masked_output.csv`) or a single `.xlsx` workbook (`original.xlsx` -> `original_masked.xlsx`, matching unique worksheets one-to-one by `sheet_name`) continues to work automatically. Multi-file and multi-workbook batches require matching unique identities.
* **Structural integrity across all tables (including non-PII tables):** Every matched table/worksheet must preserve its exact row count (`len(source) == len(masked)`), complete column set (no missing sensitive or non-sensitive columns and no unexpected extra columns), exact column order, and unique column names. Missing expected tables/worksheets and unexpected extra masked tables/worksheets also return `FAIL` (exit `1`). Zero-row source and masked tables pass structural checks but still return `INCONCLUSIVE` when zero sensitive values were inspected.
* **Pseudonym-aware span verification (`--vault`):** During `safe-table mask`, in-run verification automatically receives the generated pseudonyms so tokens occurring inside an exact case-sensitive generated pseudonym (for example `Tech` inside `Harborline Tech`) do not trigger false failures while genuine leaks elsewhere in the same cell or overlapping beyond the pseudonym span still return `FAIL`. For standalone `safe-table verify`, pass `--vault <vault.json>` using the matching vault from that mask run; without `--vault`, standalone verification applies strict residual matching without pseudonym suppression. Malformed or inconsistent vaults (wrong schema, mismatched keys, uncovered source values, or wrong-salt masked outputs) are never trusted and produce `INCONCLUSIVE` (exit `2`) without exposing vault raw values.
* **Preserved email domains & explicitly kept columns:** When `preserve_domain` is enabled, only the preserved `@domain` span in eligible email columns is suppressed (raw local parts, complete raw emails, and raw company names outside preserved email domains still return `FAIL`). Columns listed in `--keep` / `keep_columns` are intentionally excluded from residual leak scanning (while remaining subject to full structural integrity checks) so preserved business attributes like `region` do not false-fail against unrelated `company`/`person_name` values; all pseudonymized and scrubbed columns remain strictly verified.
* **Verification scope boundary:** Row-count and ordered-schema parity confirms structural consistency, but does **not** prove record-by-record row identity (for example if two unrelated files share identical headers and row counts) and does **not** guarantee zero PII in unclassified columns, explicitly kept columns, or standalone prose.

---

### `safe-table unmask`

Restores pseudonymized IDs, names, emails, or companies inside a masked or AI-generated output table using a local vault file.

```bash
safe-table unmask <masked_file> --vault <vault.json> --out <restored_file> [--columns COL1,COL2]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--vault FILE` *(required)* |  -  | Path to the local vault JSON written by `safe-table mask --vault` |
| `--out FILE` *(required)* |  -  | Output file path for the restored table |
| `--columns COL1,COL2` | all columns | Restrict unmasking to a specific subset of columns |
| `--sheets TAB1,TAB2` | all sheets | Restrict unmasking to specific worksheets in an `.xlsx` workbook |
| `--header-row N` | first non-empty row | Explicit 1-based physical Excel header row for `.xlsx` files (typically `1` for outputs created by `safe-table mask`, or `N` if headers were shifted) |
| `--delimiter CHAR` | `,` (CSV) / `\t` (TSV) | Explicit single-character delimiter for the masked CSV/TSV file and restored output |
| `--encoding CODEC` | strict UTF-8 (+ BOM) | Explicit text encoding override if the file being unmasked is not UTF-8 (restored output is written in UTF-8) |

---

---

## 4a. Working Safely with Real-World CSV & TSV Files

Business exports from Excel, ERP systems, and European CRMs frequently use legacy encodings (CP1252/Windows-1252, Latin-1, UTF-16), semicolon (`;`) or pipe (`|`) delimiters, quoted multiline notes, or contain subtle export bugs such as ragged rows and duplicate headers. `safe-table` validates CSV and TSV files strictly rather than silently dropping, padding, or shifting data:

* **Encoding defaults and overrides:**
  * Files with a **UTF-8 BOM** or **UTF-16 LE/BE BOM** are decoded automatically and strictly via streaming `io.TextIOWrapper`.
  * Explicit `--encoding utf-8` and `--encoding utf-8-sig` both strip a leading UTF-8 BOM cleanly so the first header is never polluted with a BOM character. Conflicting BOM/encoding pairs (such as a UTF-8 BOM with `--encoding cp1252` or `--encoding latin-1`, or a UTF-16 BOM with `--encoding utf-8`) fail with a clear, actionable error.
  * Files without a recognised BOM are decoded as **strict UTF-8**. `safe-table` never guesses legacy encodings or replaces invalid bytes with `?`.
  * If decoding fails on a Windows or European export, pass `--encoding cp1252` or `--encoding latin-1` explicitly (outputs written by `mask` and `unmask` are standardised to UTF-8):
    ```bash
    safe-table scan export_eu.csv --delimiter ';' --encoding cp1252
    safe-table mask export_eu.csv --delimiter ';' --encoding cp1252 --number-format comma --jitter-amounts 0.05 --out masked/ --vault .safe-table-vault.json
    safe-table verify --source export_eu.csv --masked masked/export_eu.csv --delimiter ';' --encoding cp1252 --vault .safe-table-vault.json
    safe-table unmask masked/export_eu.csv --delimiter ';' --vault .safe-table-vault.json --out restored_eu.csv
    ```
* **Delimiters:** `.csv` defaults to `,` and `.tsv` defaults to tab (`\t`). For `;`, `|`, or another single-character delimiter, pass `--delimiter` (for example `--delimiter ';'`, `--delimiter '|'`, or `--delimiter '\t'` for tab on a `.csv` extension) or set `"delimiter": ";"` in `policy.json`. Use the same delimiter setting across `scan`, `mask`, `verify`, and `unmask`:
  ```bash
  safe-table scan pipe_export.csv --delimiter '|'
  safe-table mask pipe_export.csv --delimiter '|' --out masked/
  ```
* **Why `safe-table` stops on structural errors (and how to fix them):**
  * **Ragged rows (too few or too many columns):** `safe-table` stops and reports the file path, logical record number, physical line span (accounting for quoted multiline cells), expected column count, and actual column count without printing raw cell data. Common causes include using the wrong `--delimiter`, unescaped delimiters, or blank lines inside the CSV.
  * **Duplicate or blank headers:** `safe-table` rejects duplicate column names (reporting exact names and 1-based column positions) and blank/whitespace-only headers rather than silently overwriting a column. Legitimate column names (including surrounding whitespace and original casing) are preserved verbatim in outputs and join keys, while header-based PII detection normalises surrounding whitespace internally so padded headers like `" email "` are still classified accurately.
  * **Malformed quoting:** Unclosed quotes, unescaped quotes inside quoted fields, or stray characters after a closing quote stop processing with a privacy-safe line diagnostic.
* **Unsupported cases:** Multi-character delimiters, quote (`"`)/newline/NUL delimiters, UTF-32 without explicit `--encoding utf-32`, UTF-16 without a BOM unless `--encoding utf-16-le`/`utf-16-be` is passed, and embedded NUL bytes are rejected cleanly. Note that Python's stdlib `csv.reader(..., strict=True)` treats bare double quotes inside unquoted cells (such as `24" Monitor`) literally rather than as quote errors.

---

## 4b. Multi-Sheet Excel (`.xlsx`) Workflows

`safe-table` reads and writes multi-sheet `.xlsx` workbooks natively using Python's standard library (`zipfile` + `xml.etree.ElementTree`). You do not need Microsoft Excel, LibreOffice, `openpyxl`, or `pandas` installed.

* **Every worksheet becomes a linked table:** Passing `examples/crm_export.xlsx` (`Customers`, `Orders`, and `SupportTickets` tabs) automatically maps `customer_id` identically across all three sheets, scrubs free-text references in `SupportTickets` using the same pseudonyms, and writes a clean multi-sheet `crm_export.xlsx` with styled headers, frozen top rows, filters, and auto-sized columns.
* **Excel dates are preserved:** Both 1900 (Windows/standard) and 1904 (Mac) Excel serial dates decode to ISO `YYYY-MM-DD`, so `--shift-dates 14` keeps signup-to-order intervals exact across sheets.
* **Mix Excel and CSV in one run:** Running `safe-table mask crm_export.xlsx extra_orders.csv --keys customer_id --out masked/` guarantees identical pseudonyms across both the workbook tabs and the CSV file.
* **Filter specific tabs:** Use `--sheets Customers,Orders` on `scan`, `mask`, or `unmask` (or add `"sheets": ["Customers", "Orders"]` to `policy.json`).

```bash
# Scan all tabs in an Excel workbook
safe-table scan examples/crm_export.xlsx

# Pseudonymize all tabs while preserving joins and date deltas
safe-table mask examples/crm_export.xlsx --keys customer_id --jitter-amounts 0.05 --shift-dates 14 --out masked_xlsx/ --vault .safe-table-vault.json --report audit_report.html

# Run scoped post-masking verification across all sheets
safe-table verify --source examples/crm_export.xlsx --masked masked_xlsx/crm_export.xlsx --keys customer_id --vault .safe-table-vault.json

# Unmask a multi-sheet Excel output locally
safe-table unmask masked_xlsx/crm_export.xlsx --vault .safe-table-vault.json --out restored_crm_export.xlsx
```

#### Excel Workbooks with Introductory Title Rows (`--header-row` & `--masked-header-row`)

Many business Excel exports include a report title, merged banner, or blank rows above the actual column headers (for example, a merged title in row 1, a blank row 2, and real column headers on row 3):

* **Default behaviour (when `--header-row` is omitted):** `safe-table` treats the first non-empty row of each worksheet as the header row. If later rows contain populated cells wider than that row (for example, a 1-cell title in `A1` followed by a 3-column table in `A3:C5`), `safe-table` stops with a privacy-safe error naming the workbook, worksheet, physical row, and offending column reference(s) rather than silently truncating data.
* **Explicit 1-based row selection:** Pass `--header-row 3` (matching Excel's 1-based physical row numbering, counting blank rows) to read headers from row 3 and exclude pre-header title/metadata rows. `safe-table` does not guess header rows automatically and never silently falls back to another row if row `N` is missing or blank.
* **Verifying workbooks with shifted source headers:** Because `safe-table mask` writes a clean tabular `.xlsx` workbook with headers starting on **row 1** (pre-header title/metadata rows are not preserved in masked output), pass both `--header-row` and `--masked-header-row` to `verify`:
  ```bash
  safe-table scan sales_report.xlsx --header-row 3
  safe-table mask sales_report.xlsx --header-row 3 --keys customer_id --out masked/ --vault .safe-table-vault.json
  safe-table verify --source sales_report.xlsx --masked masked/sales_report.xlsx --header-row 3 --masked-header-row 1 --keys customer_id --vault .safe-table-vault.json
  safe-table unmask masked/sales_report.xlsx --header-row 1 --vault .safe-table-vault.json --out restored_sales_report.xlsx
  ```
* **Current Excel limitations:** One `header_row` applies uniformly to all selected sheets in a workbook (per-sheet header mapping and multi-row header flattening are not supported). The writer reconstructs a simplified tabular `.xlsx` workbook: pre-header title/metadata rows, formulas (only cached values are read), charts, pivot tables, comments, merged cells, conditional formatting, custom number formats, macros, and hidden sheet states are not preserved.

## 5. Reusable Team Policies (`--config policy.json`)

Instead of re-typing long CLI flags every week, store your dataset's masking policy in JSON (see `examples/policy.json`):

```json
{
  "keys": ["customer_id"],
  "mask_columns": ["full_name", "company"],
  "keep_columns": ["tier", "product", "status", "priority", "city"],
  "scrub_columns": ["agent_notes"],
  "jitter": {
    "annual_revenue": 0.05,
    "amount_usd": 0.05
  },
  "shift_dates_days": 14,
  "style": "realistic",
  "preserve_domain": false,
  "header_row": 1,
  "masked_header_row": 1
}
```

Run it anytime:

```bash
safe-table mask examples/ --config examples/policy.json --out masked/ --report audit_report.html
```

Any flag passed directly on the command line (such as `--style token`, `--header-row 3`, `--masked-header-row 1`, or `--salt "$MY_SALT"`) overrides the value in `policy.json`. Existing policy files without `header_row` or `masked_header_row` continue to work using the default first-non-empty-row behaviour.

---

## 6. How Each Transformation Works

| Category | Example Input | `realistic` Output | `token` Output |
| :--- | :--- | :--- | :--- |
| **Prefixed Key** (`customer_id`) | `CUST-1001` | `CUST-BC485A` | `CUST-BC485A` |
| **Numeric Key** | `100482` | `748291` | `748291` |
| **Email** | `ananya.sharma@northwind-demo.example` | `user_02586888@example.invalid` | `user_02586888@example.invalid` |
| **Phone** | `+1-555-010-2001` | `+1-555-0157-5502` *(reserved fictional 555-01xx)* | `+1-555-0157-5502` |
| **IPv4 Address** | `203.0.113.10` | `192.0.2.53` *(RFC 5737 TEST-NET)* | `192.0.2.53` |
| **Person Name** | `Ananya Sharma` | `Arjun Sinclair` | `PERSON_4F91C2A0` |
| **Company** | `Northwind Retail` | `Harborline Labs` | `ORG_9D3E71B2` |
| **Date Shift** (`--shift-dates 14`) | Signup `2025-01-12`, Order `2025-01-20` (+8d) | Signup `2025-01-14`, Order `2025-01-22` (+8d exact!) | Same |
| **Numeric Jitter** (`±5%`, `Decimal` + `ROUND_HALF_EVEN`) | `-$500.00`, `($120.00)`, `€1.234,56`, `₹1,23,456.78`, `2.5E+03` | Preserves currency symbol/position, sign/parentheses, grouping (`dot`/`comma`/`indian`), decimal precision, and scientific notation | Same |

---

#### Free-Text Scrubbing & Single-Pass Entity Matching

In Pass 2, `safe-table` builds a single-pass tokenized prefix-trie matcher once from all structured entities masked in Pass 1 and applies it (followed by standard PII regexes) across free-text columns:

* **Single-pass leftmost-longest replacement:** Scanning advances past every matched span so newly generated pseudonyms are never reprocessed if they happen to contain another raw entity name. When entities overlap (for example `Acme` and `Acme Corp`), the longest match wins deterministically.
* **Case and internal-whitespace normalisation:** Multi-token `person_name` and `company` entities (such as `Ananya Sharma` or `Acme Corp`), declared digit-bearing join keys of length `>= 2` (such as `C01` or `CUST-1001`), and other non-name/company entities of length `>= 4` (emails, phones, addresses, SSNs) match case-insensitively and across flexible internal whitespace (`ANANYA SHARMA`, `ananya sharma`, `Ananya  Sharma`) using the same deterministic pseudonym.
* **Conservative single-token and short-entity policy:**
  * Single-token `person_name` and `company` entities of any length (such as `Mark`, `Bill`, `Bob`, `Li`, `May`) use **case-sensitive** matching by default with strict token and identifier boundaries so ordinary English prose words (like `"mark"` in `"Please mark this ticket as urgent"` or `"bill"` in `"Please pay the bill"`) are not corrupted. Trade-off: case variants of a single-token name or company that differ from the structured casing (for example `MARK` or `mark` when the structured value is `Mark`) remain untouched in free text, while exact structured occurrences (`Mark`, `Bill`) are scrubbed and verified consistently.
  * Short 2-3 character pure-letter values in other categories also require case-sensitive matching with strict token boundaries.
  * Single-character values (`len == 1`) are masked and verified in their structured columns, but excluded from free-text scrubbing (with a warning for single-character declared join keys) to avoid corrupting ordinary text.
* **Strict token and identifier boundaries:** Contiguous Unicode word/underscore tokenization prevents substring corruption (`Mark` never alters `Marketing`, `Bill` never alters `Billing`, `C001` never alters `C001_suffix`, `C01` never alters `AC01`). Directly attached hyphenated extensions are also protected (`C01` never alters `C01-XYZ` or `XYZ-C01`; `CUST-1001` never alters `CUST-1001-EXT`), while ordinary punctuation around standalone entities (`(C01)`, `C01,`, `C01.`, `C01:`, `C01;`, `C01 - VIP`) matches normally.
* **Normalisation collisions:** If two distinct raw structured entities collapse to the same case/whitespace key (for example `"John  Smith"` and `"john smith"`), exact text matches retain their own pseudonym, ambiguous variants resolve deterministically (preferring declared join keys), and a privacy-safe warning is emitted without exposing raw values.
* **Vault unmasking reversibility:** `unmask` also runs single-pass token-bounded replacement. Because the vault stores one canonical `masked -> original` mapping per pseudonym, unmasking restores the canonical structured entity form (for example `"Ananya Sharma"`), not the original free-text uppercase or extra-space styling.
* **Email regex scope & performance:** `EMAIL_RE` matches standard ASCII email addresses (including plus addressing, underscores, and subdomains) with linear-time scanning on long malformed inputs and a cheap `@` pre-filter; it rejects leading/repeated dots and malformed domains, and does not attempt universal RFC 5322 or internationalised Unicode email validation.

#### Numeric Jitter Precision, Rounding & Locale Handling

* **Exact `Decimal` arithmetic (`ROUND_HALF_EVEN`):** Numeric parsing, multiplicative jitter, rounding, formatting, and audit sum calculations run inside an isolated Python `decimal.Decimal` context using banker's rounding (`ROUND_HALF_EVEN`). Rounded negative zero (`-$0.00`, `($0.00)`) is normalized to positive zero (`$0.00`).
* **Global run-level `--number-format`:** Applies uniformly across all jittered columns in a run (`dot`, `comma`, `indian`, or `auto`, also configurable via `"number_format"` in `policy.json`).
* **How `auto` handles ambiguity and mixed locales:** `auto` evaluates strictly per cell and never guesses ambiguous single-separator values (`1,234`, `$1,000`, `1.234`, `12.345`). Ambiguous, locale-mismatched, malformed, or non-finite values (`NaN`, `Infinity`) are left unchanged verbatim and reported via privacy-safe warnings (containing only table name, column name, row number, skip reason, and total skipped count, never raw cell values). If a column contains multiple unambiguous conventions under `auto` (for example `$1,234.56` and `€1.234,56`), each cell preserves its own convention and a mixed-convention warning is logged.
* **Values beyond IEEE-754 float64 range:** Finite `Decimal` values exceeding float64 range (above `~1.797e308`) are never silently converted to `Infinity`. `JitterSummary` sets `source_sum` / `masked_sum` to `null` (`sum_overflow: true`), provides compact `source_sum_decimal` / `masked_sum_decimal` strings, emits a warning, and `render_json_report()` enforces strict RFC 8259 JSON (`allow_nan=False`). In the Python API, `jitter_value()` raises `OverflowError` on float64 overflow; use `jitter_value_decimal()` or `process_tables()` for arbitrary-precision `Decimal` values.
* **Valid jitter fractions:** Jitter fractions must be finite numbers in `[0.0, 1.0]`. Negative values, fractions `> 1.0`, `NaN`, or `Infinity` raise a clear error.

---

## 7. Python Library Usage

See **`examples/walkthrough.ipynb`** for an interactive, pre-executed Jupyter Notebook demonstrating the full Python API (join checks, revenue aggregation drift, free-text scrubbing, and `unmask` roundtrip).

```python
from pathlib import Path
from safe_table import MaskConfig, MaskingEngine, load_table, render_html_report, unmask_rows

tables = [
    load_table(Path("examples/customers.csv")),
    load_table(Path("examples/orders.csv")),
    load_table(Path("examples/support_tickets.csv")),
]

config = MaskConfig(
    keys=["customer_id"],
    jitter={"annual_revenue": 0.05, "amount_usd": 0.05},
    shift_dates_days=14,
)

result = MaskingEngine(config).process_tables(tables)
assert result.leak_check.status == "pass"
assert all(j.preserved for j in result.join_checks)

Path("audit_report.html").write_text(render_html_report(result), encoding="utf-8")
```

---

## 8. CI/CD Integration (GitHub Actions PR PII Gate)

Block pull requests that accidentally commit raw PII CSVs or JSON dumps into your repository:

```yaml
name: PII Check
on: [pull_request]

jobs:
  pii-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: adit-excelsior/safe-table@v0.2.4
        with:
          path: "data/"
          fail-on-pii: "true"
```

---

## 9. Security & Vault Hygiene Checklist

* **Understand the vault vs. the HMAC salt:**
  * The **vault** (`.safe-table-vault.json`) is an **unencrypted plaintext JSON** lookup table that directly reverses every stored pseudonym. On POSIX systems it is written with `0o600` permissions (local OS access control, not encryption at rest; Windows permissions are not changed). Never upload it, sync it to cloud storage, or commit it to Git, and delete it once unmasking is complete. Vault encryption is planned for `0.5.0`.
  * The **HMAC salt** (`SAFE_TABLE_SALT` / `--salt`) cannot algebraically reverse arbitrary pseudonyms because HMAC-SHA256 is one-way, but a leaked salt enables offline dictionary/brute-force guessing against low-entropy values (SSNs, phones, sequential IDs) and cross-dataset linking.
* **Prefer `SAFE_TABLE_SALT` over CLI flags or config files:** Set `export SAFE_TABLE_SALT="..."` (or `$env:SAFE_TABLE_SALT="..."` in PowerShell) instead of passing `--salt` on the command line or putting `"salt"` in `policy.json` (which emits a warning).
* **Keep vault files gitignored:** `safe-table`'s `.gitignore` blocks `*.vault.json`, `.safe-table-vault.json`, and `masked/` by default.
* **Always inspect `scan` output and declare explicit policies:** Automated detection inspects snake_case headers and up to the first 500 rows per table. Declare custom identifiers (`rep_alias`, `internal_code`), join keys, and free-text columns explicitly in `policy.json`, and always pass `--config policy.json` to `safe-table verify` as well.

---

## 10. Troubleshooting & FAQ

**Q: Why did a column named `product_name` stay unmasked?**
`safe-table` intentionally excludes non-person name columns (`product_name`, `tier_name`, `region_name`, `campaign_name`, etc.) so analytical dimensions stay readable. Use `--mask product_name` if you want to pseudonymize it anyway.

**Q: Why are my masked revenue numbers slightly different from the original after `unmask`?**
`unmask` restores pseudonymized entities (IDs, names, emails, companies, phones, IPs). Numeric jitter (`--jitter`) and date shifts (`--shift-dates`) are intentionally one-way privacy perturbations.

**Q: Can I mask two batches on different days and still join them together?**
For small/low-collision batches, set the same `SAFE_TABLE_SALT` environment variable on both runs. Note that in `0.2.4`, collision retries still depend on row encounter order and batch inputs, so cross-run determinism can drift when collisions occur (using `--style token` reduces realistic-pool collisions compared to small word lists, though full order-independent cross-run determinism is planned for `0.4.0`).

**Q: Does `safe-table` make any network requests or send data to an API?**
Never. It uses only Python's standard library (`csv`, `json`, `hmac`, `hashlib`, `re`, `datetime`) and works completely air-gapped.
