# `safe-table` Detailed Usage Guide

This guide walks through every command, flag, policy file option, and real-world analyst workflow in **`safe-table`** - from masking confidential exports for ChatGPT/Claude to verifying zero raw PII leaks for IT/InfoSec review.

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
2. **Pass 1  -  Structured Masking:** Uses salted **HMAC-SHA256** across all files simultaneously so any shared join key (`customer_id`) maps to the exact same pseudonym everywhere. Every `JOIN`, `GROUP BY`, and `COUNT(DISTINCT)` remains 100% identical.
3. **Pass 2  -  Cross-Table Free-Text Scrubbing:** Scans free-text columns (like `agent_notes`) using the complete entity map built in Pass 1 plus PII regexes - replacing `"Ananya Sharma"`, her email, phone, IP, and `"CUST-1001"` with the **exact same pseudonyms** used in `customers.csv`.
4. **Verification & Vault:** Automatically verifies that zero raw pseudonymized values remain anywhere in the output tables, optionally saves a local `.vault.json` for `unmask`, and generates an HTML/Markdown/JSON audit report.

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

### Step 3: Independently verify zero raw PII leaked

```bash
safe-table verify --source examples/ --masked masked/
```

Expected output:

```text
PASS: 0 raw PII values leaked across 3 masked table(s) (275 values checked).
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
| `--format text \| json` | `text` | Print human-readable table or machine-readable JSON |
| `--fail-on-pii` | `false` | Exit with code `1` if any column requires pseudonymization or text scrubbing (useful for CI/CD gates) |

---

### `safe-table mask`

Anonymizes one or more tables simultaneously while preserving cross-table joins.

```bash
safe-table mask <files_or_dirs...> --out <dir> [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--out DIR` *(required)* |  -  | Destination directory for masked output files (filenames and formats are preserved) |
| `--keys COL1,COL2` | auto-inferred | Comma-separated join key columns pseudonymized identically across every table |
| `--sheets TAB1,TAB2` | all sheets | Comma-separated worksheet names to include from `.xlsx` workbooks |
| `--no-auto-keys` | `false` | Disable automatic inference of shared join keys when `--keys` is omitted |
| `--mask COL1,COL2` |  -  | Force-pseudonymize extra columns that were not auto-detected as PII |
| `--keep COL1,COL2` |  -  | Explicitly keep columns untouched (overrides auto-detection) |
| `--scrub COL1,COL2` |  -  | Force inline free-text PII scrubbing on additional text columns |
| `--jitter COL:FRAC` |  -  | Apply bounded deterministic noise to specific numeric columns (e.g., `--jitter annual_revenue:0.05 --jitter amount_usd:0.08`). Can be repeated or comma-separated |
| `--jitter-amounts FRAC` | `0.0` | Auto-jitter all detected financial/metric columns by `±FRAC` (e.g., `0.05` for `±5%`) |
| `--shift-dates DAYS` | `0` | Deterministically shift ISO dates (`YYYY-MM-DD` / timestamps) by `±DAYS` using a consistent per-entity offset so inter-event intervals remain exact |
| `--style realistic \| token` | `realistic` | `realistic` generates fictional names/companies/streets; `token` emits strict tokens (`PERSON_A1B2C3D4`, `ORG_...`, `ADDR_...`) |
| `--preserve-domain` | `false` | Retain original email domains (`user_1a2b3c4d@company.com`) instead of `@example.invalid` |
| `--salt STRING` | random 128-bit | Fixed HMAC salt for reproducible pseudonyms across separate runs (store in an environment variable, never hardcode in public repos) |
| `--vault FILE` | none | Write local reverse-mapping JSON (`masked -> original`) for use with `unmask` |
| `--report FILE` | none | Write audit proof report; extension selects format: `.html`, `.md`, or `.json` |
| `--config FILE` | none | Load default options from a JSON policy file (CLI flags override policy values) |

---

### `safe-table verify`

Independently checks masked outputs against source files to confirm zero raw PII values appear anywhere in any cell.

```bash
safe-table verify --source <file_or_dir> --masked <file_or_dir>
```

Exits with code `0` (`PASS`) if zero leaks are found, or `1` (`FAIL`) with exact table, row, and column locations if any raw value leaked.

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

---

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

# Anonymize all tabs while preserving joins and date deltas
safe-table mask examples/crm_export.xlsx --keys customer_id --jitter-amounts 0.05 --shift-dates 14 --out masked_xlsx/ --vault .safe-table-vault.json --report audit_report.html

# Verify zero raw PII leaked in any sheet
safe-table verify --source examples/crm_export.xlsx --masked masked_xlsx/crm_export.xlsx

# Unmask a multi-sheet Excel output locally
safe-table unmask masked_xlsx/crm_export.xlsx --vault .safe-table-vault.json --out restored_crm_export.xlsx
```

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
  "preserve_domain": false
}
```

Run it anytime:

```bash
safe-table mask examples/ --config examples/policy.json --out masked/ --report audit_report.html
```

Any flag passed directly on the command line (such as `--style token` or `--salt "$MY_SALT"`) overrides the value in `policy.json`.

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
| **Numeric Jitter** (`±5%`) | `$145,000.00` | `$143,364.37` *(preserves symbol, commas, decimals)* | Same |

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
assert result.leak_check.passed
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
      - uses: adit-excelsior/safe-table@v0.1.0
        with:
          path: "data/"
          fail-on-pii: "true"
```

---

## 9. Security & Vault Hygiene Checklist

* **Never upload `.safe-table-vault.json`** to any LLM, email, Slack channel, or external vendor - it contains the exact reverse mapping back to real PII.
* **Keep vault files gitignored:** `safe-table`'s `.gitignore` blocks `*.vault.json`, `.safe-table-vault.json`, and `masked/` by default.
* **Use fresh random salts for one-off shares:** Only pass `--salt` when you intentionally need two separate batches (e.g., January and February exports) to join cleanly against each other. Never commit your `--salt` value to Git.
* **Always inspect `scan` output once per schema:** Automated header/regex detection catches standard PII reliably, but custom internal identifiers (like `rep_alias` or `internal_code`) should be added to `--mask` or `policy.json`.

---

## 10. Troubleshooting & FAQ

**Q: Why did a column named `product_name` stay unmasked?**  
`safe-table` intentionally excludes non-person name columns (`product_name`, `tier_name`, `region_name`, `campaign_name`, etc.) so analytical dimensions stay readable. Use `--mask product_name` if you want to pseudonymize it anyway.

**Q: Why are my masked revenue numbers slightly different from the original after `unmask`?**  
`unmask` restores pseudonymized entities (IDs, names, emails, companies, phones, IPs). Numeric jitter (`--jitter`) and date shifts (`--shift-dates`) are intentionally one-way privacy perturbations.

**Q: Can I mask two batches on different days and still join them together?**  
Yes - pass the same secret `--salt` (for example via an environment variable: `--salt "$SAFE_TABLE_SALT"`) on both runs. Identical input keys will produce identical pseudonyms across both runs.

**Q: Does `safe-table` make any network requests or send data to an API?**  
Never. It uses only Python's standard library (`csv`, `json`, `hmac`, `hashlib`, `re`, `datetime`) and works completely air-gapped.
