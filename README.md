# safe-table

[![CI](https://github.com/adit-excelsior/safe-table/actions/workflows/ci.yml/badge.svg)](https://github.com/adit-excelsior/safe-table/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/safe-table.svg)](https://pypi.org/project/safe-table/)

An **offline, zero-dependency Python CLI & library** that pseudonymizes (masks) relational datasets (`CSV`, `TSV`, `JSON`, `JSONL`, and **multi-sheet Excel `.xlsx`**) for LLM exploration, vendor handoffs, and BI demos while preserving cross-table joins and per-entity date intervals.

<p align="center">
  <img src="https://raw.githubusercontent.com/adit-excelsior/safe-table/main/docs/demo.gif" alt="safe-table CLI demo: scan, join-preserving mask, verify, and unmask" width="840" />
</p>

> **Documentation & Interactive Examples:** Read the **[Detailed Usage Guide (`docs/USAGE.md`)](https://github.com/adit-excelsior/safe-table/blob/main/docs/USAGE.md)** (every CLI flag, ChatGPT/Claude playbook & vault checklist), explore the pre-executed **[Jupyter Walkthrough (`examples/walkthrough.ipynb`)](https://github.com/adit-excelsior/safe-table/blob/main/examples/walkthrough.ipynb)** on 195 sample rows (`55` customers, `85` orders, `55` support tickets, also bundled as multi-sheet **`examples/crm_export.xlsx`**), or copy the reusable **[Team Policy (`examples/policy.json`)](https://github.com/adit-excelsior/safe-table/blob/main/examples/policy.json)**.

## Why safe-table?

Data analysts constantly want to explore CSV or Excel exports in ChatGPT, Claude, or Codex, or share sample extracts with contractors - but naive find-and-replace breaks foreign keys (`orders.csv` no longer joins to `customers.csv`), misses embedded emails inside free-text `notes` columns, and makes it tedious to map AI findings back to real accounts.

`safe-table` addresses all four workflows offline using only the Python standard library:

1. **Join-Preserving Pseudonymization:** Uses salted HMAC-SHA256 across all input files and Excel tabs within a run so identically named, consistently formatted join keys (such as `CUST-1001` in `customer_id`) map to the same pseudonym across `customers.csv`, `orders.csv`, and `support_tickets.csv`.
2. **Inline Free-Text Scrubbing:** Uses a single-pass, token-bounded matcher to replace structured entities already masked in Pass 1 (case-sensitive for single-token names/companies like `Mark` or `Bill`; case- and whitespace-normalised for multi-token names/companies, digit-bearing 2-3 character join keys, and other length >= 4 entities) plus standard PII regex patterns (ASCII emails, IPv4, hyphenated US SSNs, IBANs, separated phone numbers, Luhn card numbers) inside free-text columns using matching cross-table pseudonyms. Does not run NER for standalone prose names.
3. **Bounded Numeric Jitter & Per-Entity Date Shifts:** Applies bounded per-cell multiplicative noise (`--jitter annual_revenue:0.05` or `--jitter-amounts 0.05`) to keep rough magnitudes close, and shifts ISO `YYYY-MM-DD` dates by a consistent per-entity offset (`--shift-dates 14`) so intra-entity intervals remain intact.
4. **Reversible Local Vault (`unmask`) & Post-Masking Leak Check:** Optionally writes a local plaintext `.vault.json` mapping to restore AI output tables locally, plus a self-contained **HTML/Markdown/JSON audit report** documenting applied column actions, join key cardinality, numeric sum drift, and a scoped residual leak check.

---

## Quick Start

```bash
pip install safe-table
```

Or clone the repository to run with the bundled sample files:

```bash
git clone https://github.com/adit-excelsior/safe-table.git
cd safe-table

# 1. Scan linked files for detected PII patterns and shared join keys
python -m safe_table scan examples/

# 2. Pseudonymize all linked files in examples/ together (or use --config examples/policy.json)
python -m safe_table mask examples/ --keys customer_id --jitter-amounts 0.05 --shift-dates 14 --out masked/ --vault .safe-table-vault.json --report audit_report.html

# 3. Run standalone post-masking verification with matching policy/keys
python -m safe_table verify --source examples/ --masked masked/ --keys customer_id --vault .safe-table-vault.json

# 4. After analyzing masked/ in your LLM or notebook, map results back locally
python -m safe_table unmask masked/customers.csv --vault .safe-table-vault.json --out restored_customers.csv

# Multi-sheet Excel (.xlsx) works offline with zero extra packages:
python -m safe_table mask examples/crm_export.xlsx --keys customer_id --jitter-amounts 0.05 --shift-dates 14 --out masked_xlsx/ --vault .safe-table-vault.json --report audit_report.html
python -m safe_table verify --source examples/crm_export.xlsx --masked masked_xlsx/crm_export.xlsx --keys customer_id --vault .safe-table-vault.json
python -m safe_table unmask masked_xlsx/crm_export.xlsx --vault .safe-table-vault.json --out restored_crm_export.xlsx
```

---

## Before & After Example

**Source (`examples/support_tickets.csv`):**
> `TKT-901,CUST-1001,2025-02-01,high,Spoke with Ananya Sharma at ananya.sharma@northwind-demo.example (+1-555-010-2001) regarding CUST-1001 SSO login from 203.0.113.10.`

**Masked output (joins cleanly to masked `customers.csv` and `orders.csv`):**
> `TKT-901,CUST-4E81A2,2025-02-09,high,Spoke with Owen Mehta at user_7c3f9a10@example.invalid (+1-555-0184-3192) regarding CUST-4E81A2 SSO login from 192.0.2.88.`

---

## Visual Audit Report (`--report audit_report.html`)

Every `mask` run can output a self-contained HTML, Markdown, or JSON audit report showing applied column actions, join-key overlap counts, numeric sum drift, and scoped residual leak-check results (verifying that no exact raw values from inspected columns or regex-detected free-text tokens appear verbatim in the masked output):

<p align="center">
  <img src="https://raw.githubusercontent.com/adit-excelsior/safe-table/main/docs/audit-report-preview.png" alt="safe-table HTML audit report preview" width="840" />
</p>

---

## Key Features

| Feature | CLI Flag / Command | Details |
| :--- | :--- | :--- |
| **Dry-run PII & Join Discovery** | `safe-table scan <files>` | Heuristic header + first-500-row regex scan for emails, separated phones, IPv4, US SSNs, Luhn cards, names, companies, addresses, amounts, ISO dates, and free-text PII |
| **Multi-Table Join Integrity** | `--keys customer_id,account_id` | Deterministic salted HMAC-SHA256 mapping across identically named, normalized key columns within a run |
| **Strict CSV/TSV Integrity** | `--delimiter ';' --encoding cp1252` | Strict UTF-8 + UTF-8/UTF-16 BOM decoding, explicit legacy encoding/delimiter overrides across `scan`/`mask`/`verify`/`unmask`, and fail-fast rejection of ragged rows, duplicate/blank headers, and malformed quotes |
| **Zero-Dependency Excel (`.xlsx`)** | `safe-table mask book.xlsx --sheets Tab1,Tab2 --header-row 3` | Native stdlib OOXML multi-sheet tabular read/write (no `openpyxl`/`pandas` needed); supports explicit 1-based `--header-row` (and `--masked-header-row` on `verify`), rejects populated cells beyond header width, preserves joins across tabs, and decodes Excel serial dates |
| **Realistic or Token Style** | `--style realistic \| token` | Outputs fictional names/companies or compact tokens (`PERSON_A1B2C3D4`, `ORG_...`); token mode reduces realistic-pool collisions but is not collision-free or order-independent |
| **Bounded Numeric Jitter** | `--jitter col:0.05` / `--number-format dot\|comma\|indian\|auto` | Exact `Decimal` (`ROUND_HALF_EVEN`) per-cell multiplicative noise supporting signed/parenthesised currencies, EU comma decimals, Indian 3-2-2 grouping, and scientific notation (does not preserve exact variance, correlations, or derived column identities) |
| **Per-Entity Date Shift** | `--shift-dates 14` | Shifts each entity's ISO `YYYY-MM-DD` dates by a consistent offset so intra-entity intervals stay intact |
| **Reversible Local Vault** | `--vault .vault.json` + `unmask` | Writes local **unencrypted plaintext JSON** (`0o600` on POSIX) to reverse-map LLM/vendor outputs locally |
| **Fail-Closed Verification** | `safe-table verify --source ... --masked ...` | One-to-one table/worksheet structural integrity (row counts, ordered columns, duplicate-column/extra-artifact rejection) + residual match check; returns `FAIL` (exit `1`) on leaks or structural failures and `INCONCLUSIVE` (exit `2`) on ambiguous identity or incomplete scope |
| **Audit Reports** | `--report audit.html \| .md \| .json` | Self-contained HTML/Markdown/JSON summary of column actions, join overlap counts, numeric sum drift, and scoped leak-check status |
| **Reusable Policy File** | `--config policy.json` | Store repeatable masking and verification rules in Git (keep secrets in `SAFE_TABLE_SALT`, never in `policy.json`) |

---

## Known Limitations and Security Considerations

`safe-table` is a developing, offline-first open-source utility designed to reduce sensitive data exposure during everyday analytics, BI prototyping, and LLM exploration. It is **not** an enterprise privacy platform or a drop-in legal anonymization tool. Please review these limitations in `0.2.4` before using it on sensitive data:

* **Pseudonymization, not irreversible anonymization:** Masked outputs are deterministically pseudonymized and retain quasi-identifiers (such as city, tier, shifted dates, and approximate amounts). Do not rely on `safe-table` alone to satisfy GDPR, HIPAA, PCI-DSS, or other statutory anonymization requirements.
* **HMAC salt vs. reversible vault:** HMAC-SHA256 is a one-way keyed hash, so the `--salt` / `SAFE_TABLE_SALT` value alone cannot algebraically reverse arbitrary pseudonyms. However, a leaked salt enables offline forward-hashing (dictionary or brute-force guessing against low-entropy values like SSNs, phone numbers, or sequential IDs) and cross-dataset linking. By contrast, the optional `--vault` file stores a direct plaintext lookup table (`masked -> original`) that immediately reverses every stored pseudonym.
* **Vault file is unencrypted plaintext:** On POSIX systems, `--vault` creates the file with `0o600` permissions, which is local OS access control and **not** encryption at rest (and does not apply equivalently on Windows). Never upload `.safe-table-vault.json`, share it, or commit it to Git; delete it once unmasking is finished. Vault encryption is planned for a future release (`0.5.0`).
* **Heuristic detection & 500-row scan window:** Automatic detection inspects snake_case English column headers and up to the first 500 rows per table using match-rate thresholds. Sparse PII, PII appearing only after row 500, or unusual/non-English headers can be missed. Always run `safe-table scan` first and declare sensitive columns explicitly via `--keys`, `--mask`, `--scrub`, or `--config policy.json`.
* **Free-text scrubbing without NER:** Free-text scrubbing uses a single-pass, token-bounded matcher built once per run to replace structured entities (case-sensitive by default with strict token boundaries for single-token `person_name` and `company` values such as `Mark` or `Bill` to avoid altering ordinary prose words like `mark` or `bill`; case-insensitive with flexible internal whitespace for multi-token names/companies, digit-bearing 2-3 character join keys, and other length >= 4 entities; single-character tokens are excluded from free-text scrubbing with a warning to avoid corrupting prose) plus standard regex patterns (ASCII emails, IPv4, hyphenated US SSNs, IBANs, separated phone numbers, Luhn card numbers). Strict word, underscore, and directly attached hyphenated-identifier boundaries prevent corrupting unrelated words or longer IDs (such as `Marketing`, `C001_suffix`, `C01-XYZ`, or `CUST-1001-EXT`), and single-pass replacement prevents cascading edits of generated pseudonyms. Names, companies, or addresses appearing *only* in unstructured prose, case variants of single-token names/companies (for example `mark` or `MARK` when the structured value is `Mark`), partial-name variants, IPv6, Unicode emails, and unseparated mobile numbers are not automatically detected; unmasking restores canonical structured entity forms rather than original free-text case/spacing variants.
* **Scope of verification & masking vs. verification exit codes:** Verification enforces deterministic one-to-one source-to-masked table and worksheet matching (rejecting duplicate input basenames before masking, supporting single flat-file renames and single-workbook renames matched by unique sheet name, and refusing ambiguous multi-workbook renames) and validates structural integrity across every matched table (including non-PII tables): row counts, missing or unexpected columns, ordered column schemas, duplicate column names, and missing or unexpected tables/worksheets. Confirmed residual leaks or structural failures return `FAIL` (exit `1` for both `verify` and `mask`). Ambiguous/duplicate identities, zero inspected sensitive columns or values, or skipped configured sensitive columns return `INCONCLUSIVE` (`safe-table verify` exits `2`; `safe-table mask` completes with a prominent warning and exits `0`, never printing `PASS`). During in-run masking (or standalone `safe-table verify --vault FILE` when given the matching local vault from the mask run), exact case-sensitive generated pseudonym spans suppress false failures from tokens inside legitimate pseudonyms while still flagging genuine leaks elsewhere or extending past a pseudonym; malformed or inconsistent vaults are never trusted and return `INCONCLUSIVE` (exit `2`). When `preserve_domain=True`, only the intentionally preserved `@domain` span in eligible email columns is suppressed (raw email local parts, full raw emails, and company names outside preserved email domains still fail). Explicitly kept columns (`--keep` / `keep_columns`) are excluded from residual leak scanning while remaining subject to full structural integrity checks. A `PASS` confirms structural parity and zero detected verbatim residual matches in inspected scope; it does **not** prove record-by-record row identity or guarantee zero PII in unclassified columns, explicitly kept columns, or standalone prose.
* **Multi-sheet Excel (`.xlsx`) is data-only:** Reading and writing `.xlsx` extracts flat tabular cell values and builds a new workbook starting headers on row 1. Formulas (only cached values are read), charts, pivot tables, comments, merged cells, conditional formatting, custom number formats, macros, and hidden sheet states are not preserved, and decoded dates are written back as ISO text strings. When `--header-row N` is omitted, the first non-empty row is treated as the header; when `--header-row N` (1-based) is specified, pre-header title/metadata rows are excluded from the tabular data and are not preserved in the masked output (so `verify` accepts `--header-row N` for the source workbook and `--masked-header-row 1` for the masked output). A single `header_row` applies to all selected sheets (per-sheet header mapping and multi-row header flattening are not supported), and any populated cell beyond the header column width raises an error rather than being silently truncated.
* **Numeric jitter & date shifting constraints:** Numeric jitter uses exact `decimal.Decimal` arithmetic with `ROUND_HALF_EVEN` rounding and supports `dot` (default), `comma` (European), `indian` (3-2-2 grouping), and strictly unambiguous `auto` via `--number-format`; unparseable or ambiguous values are left unchanged with privacy-safe warnings rather than guessed or corrupted. Finite sums exceeding IEEE-754 float64 range are reported as `null` (`sum_overflow=true`) with exact Decimal strings instead of `Infinity`. Jitter applies independent noise per cell and does not preserve exact variance, correlations, or derived column identities (`quantity * unit_price = total`), and `number_format` applies globally per run. Date shifting supports ISO `YYYY-MM-DD` dates and timestamps only.
* **CSV/TSV strictness & unsupported cases:** CSV defaults to comma (`,`) and TSV defaults to tab (`\t`); files using `;`, `|`, or other single-character delimiters require `--delimiter`, and non-UTF-8 files without a UTF-8/UTF-16 BOM (such as CP1252 or Latin-1) require `--encoding`. `safe-table` does not guess encodings or delimiters and stops with an error on ragged rows (including blank lines), duplicate or blank headers, or malformed quoting rather than silently altering rows. Legitimate header names are preserved verbatim in outputs and join keys (header-based PII detection strips surrounding whitespace internally for matching only). Masked CSV/TSV outputs are written as UTF-8. Standard library `csv.reader(..., strict=True)` catches unclosed quotes and trailing characters after closing quotes, but bare double quotes inside unquoted fields (for example `24" Monitor`) are read literally by Python's `csv` module.
* **Nested JSON/JSONL:** Nested JSON objects and arrays are flattened to strings rather than traversed structurally.
* **Dataset scale:** `0.2.4` loads tables into memory and runs an O(R * S) leak check, making it best suited for small-to-medium analyst extracts (hundreds to low thousands of rows) rather than large warehouse dumps.
* **Join & cross-run consistency boundaries:** Join preservation requires identically named, consistently formatted key columns within a run (`customers.id` and `orders.customer_id` map to separate namespaces). Cross-run determinism with a shared salt can drift if collisions occur because collision retries depend on row encounter order and batch inputs; `--style token` reduces realistic-pool collisions compared to small word lists, but does not guarantee collision-free or order-independent mappings.

---

## Python Library Usage

```python
from pathlib import Path
from safe_table import MaskConfig, MaskingEngine, load_table, render_html_report

tables = [load_table(Path("examples/customers.csv")), load_table(Path("examples/orders.csv"))]
config = MaskConfig(keys=["customer_id"], jitter={"amount_usd": 0.05}, shift_dates_days=14)
result = MaskingEngine(config).process_tables(tables)

assert result.leak_check.status == "pass"
assert all(j.preserved for j in result.join_checks)
Path("audit.html").write_text(render_html_report(result), encoding="utf-8")
```

## Use as a GitHub Action (PR PII Gate)

Prevent accidental commits of datasets with common raw PII patterns in pull requests:

```yaml
- uses: adit-excelsior/safe-table@v0.2.4
  with:
    path: "data/"
    fail-on-pii: "true"
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## Contributing

See [CONTRIBUTING.md](https://github.com/adit-excelsior/safe-table/blob/main/CONTRIBUTING.md). New detectors, file formats, and masking strategies are welcome.

## License

MIT
