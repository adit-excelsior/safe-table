# safe-table

[![CI](https://github.com/adit-excelsior/safe-table/actions/workflows/ci.yml/badge.svg)](https://github.com/adit-excelsior/safe-table/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/safe-table.svg)](https://pypi.org/project/safe-table/)

A **100% offline, zero-dependency Python CLI & library** that anonymizes relational datasets (`CSV`, `TSV`, `JSON`, `JSONL`, and **multi-sheet Excel `.xlsx`**) for LLMs, vendors, and BI demos **without breaking your SQL joins, group-bys, or date intervals**.

<p align="center">
  <img src="https://raw.githubusercontent.com/adit-excelsior/safe-table/main/docs/demo.gif" alt="safe-table CLI demo: scan, join-preserving mask, verify, and unmask" width="840" />
</p>

> **Documentation & Interactive Examples:** Read the **[Detailed Usage Guide (`docs/USAGE.md`)](https://github.com/adit-excelsior/safe-table/blob/main/docs/USAGE.md)** (every CLI flag, ChatGPT/Claude playbook & vault checklist), explore the pre-executed **[Jupyter Walkthrough (`examples/walkthrough.ipynb`)](https://github.com/adit-excelsior/safe-table/blob/main/examples/walkthrough.ipynb)** on 195 sample rows (`55` customers, `85` orders, `55` support tickets, also bundled as multi-sheet **`examples/crm_export.xlsx`**), or copy the reusable **[Team Policy (`examples/policy.json`)](https://github.com/adit-excelsior/safe-table/blob/main/examples/policy.json)**.

## Why safe-table?

Data analysts constantly want to explore real CSV exports in ChatGPT, Claude, Codex, or share sample extracts with contractors - but naive find-and-replace destroys foreign keys (`orders.csv` no longer joins to `customers.csv`), misses embedded emails inside free-text `notes` columns, and makes it impossible to map AI findings back to real accounts.

`safe-table` solves all four problems in one offline command:

1. **Join-Preserving Pseudonymization:** Uses salted HMAC-SHA256 across *all* input files simultaneously so `CUST-1001` maps to the exact same pseudonym in `customers.csv`, `orders.csv`, and `support_tickets.csv`. Every `JOIN`, `GROUP BY`, and `COUNT(DISTINCT)` stays 100% identical.
2. **Inline Free-Text Scrubbing:** Automatically detects and replaces raw customer names, emails, phones, IPs, and IDs embedded inside unstructured `notes` or `comments` columns - using the exact same cross-table pseudonyms.
3. **Distribution-Safe Numeric Jitter & Interval-Preserving Date Shifts:** Perturb sensitive financial columns (`--jitter annual_revenue:0.05` or `--jitter-amounts 0.05`) and shift dates per entity (`--shift-dates 14`) so time-to-purchase intervals remain intact.
4. **Reversible Local Vault (`unmask`) & Leak-Proof Audit Report:** Generates a gitignored local `.vault.json` to map AI output tables right back to real IDs, plus a self-contained **HTML/Markdown/JSON audit report** proving **0 raw PII leaks** and **100% join-key preservation**.

---

## Quick Start

```bash
pip install safe-table
git clone https://github.com/adit-excelsior/safe-table.git
cd safe-table

# 1. Scan linked CSVs for PII and auto-detect shared join keys
python -m safe_table scan examples/

# 2. Anonymize all 3 linked tables together (or use --config examples/policy.json)
python -m safe_table mask examples/customers.csv examples/orders.csv examples/support_tickets.csv   --keys customer_id   --jitter-amounts 0.05   --shift-dates 14   --out masked/   --vault .safe-table-vault.json   --report audit_report.html

# 3. Independently verify zero raw PII values leaked into masked/
python -m safe_table verify --source examples/ --masked masked/

# 4. After analyzing masked/ in your LLM or notebook, map results back locally
python -m safe_table unmask masked/customers.csv --vault .safe-table-vault.json --out restored_customers.csv

# Multi-sheet Excel (.xlsx) works offline with zero extra packages:
python -m safe_table mask examples/crm_export.xlsx --keys customer_id --jitter-amounts 0.05 --shift-dates 14 --out masked_xlsx/ --vault .safe-table-vault.json --report audit_report.html
python -m safe_table unmask masked_xlsx/crm_export.xlsx --vault .safe-table-vault.json --out restored_crm_export.xlsx
```

Or install locally as a CLI (`safe-table`):

```bash
pip install .
safe-table scan examples/
```

---

## Before & After Example

**Source (`examples/support_tickets.csv`):**
> `TKT-901,CUST-1001,2025-02-01,high,Spoke with Ananya Sharma at ananya.sharma@northwind-demo.example (+1-555-010-2001) regarding CUST-1001 SSO login from 203.0.113.10.`

**Masked output (joins cleanly to masked `customers.csv` and `orders.csv`):**
> `TKT-901,CUST-4E81A2,2025-02-09,high,Spoke with Owen Mehta at user_7c3f9a10@example.invalid (+1-555-0184-3192) regarding CUST-4E81A2 SSO login from 192.0.2.88.`

---

## Visual Audit Report (`--report audit_report.html`)

Every `mask` run can output a self-contained HTML audit report to attach to InfoSec/IT tickets - proving **0 raw PII leaks**, **100% cross-table join preservation**, and exact numeric sum drift:

<p align="center">
  <img src="https://raw.githubusercontent.com/adit-excelsior/safe-table/main/docs/audit-report-preview.png" alt="safe-table HTML audit report preview" width="840" />
</p>

---

## Key Features

| Feature | CLI Flag / Command | Details |
| :--- | :--- | :--- |
| **Dry-run PII & Join Discovery** | `safe-table scan <files>` | Auto-detects emails, phones, IPv4, SSNs, Luhn payment cards, names, companies, addresses, financial metrics, and free-text PII |
| **Multi-Table Join Integrity** | `--keys customer_id,account_id` | Deterministic salted HMAC mapping across all files and Excel tabs (or auto-inferred) |
| **Zero-Dependency Excel (`.xlsx`)** | `safe-table mask book.xlsx --sheets Tab1,Tab2` | Native OOXML multi-sheet read/write (no `openpyxl`/`pandas` needed); preserves joins across tabs & Excel dates |
| **Realistic or Token Style** | `--style realistic \| token` | Outputs realistic synthetic names/companies or strict tokens (`PERSON_A1B2C3D4`, `ORG_...`) |
| **Numeric Jitter** | `--jitter col:0.05` / `--jitter-amounts 0.05` | Deterministic bounded noise preserving currency symbols, decimal precision, and aggregate trends |
| **Interval-Safe Date Shift** | `--shift-dates 14` | Shifts each entity's dates by the same deterministic offset so signup-to-order deltas never change |
| **Reversible Local Vault** | `--vault .vault.json` + `unmask` | Reverse-maps LLM/vendor outputs back to original IDs without sending secrets off your machine |
| **Audit Reports** | `--report audit.html \| .md \| .json` | Self-contained HTML/Markdown/JSON proof of 0 leaks, join overlap counts, and numeric sum drift |
| **Reusable Policy File** | `--config policy.json` | Store repeatable masking rules in Git for CI/CD or team workflows |

---

## Python Library Usage

```python
from pathlib import Path
from safe_table import MaskConfig, MaskingEngine, load_table, render_html_report

tables = [load_table(Path("examples/customers.csv")), load_table(Path("examples/orders.csv"))]
config = MaskConfig(keys=["customer_id"], jitter={"amount_usd": 0.05}, shift_dates_days=14)
result = MaskingEngine(config).process_tables(tables)

assert result.leak_check.passed
assert all(j.preserved for j in result.join_checks)
Path("audit.html").write_text(render_html_report(result), encoding="utf-8")
```

## Use as a GitHub Action (PR PII Gate)

Prevent accidental commits of raw PII CSVs in pull requests:

```yaml
- uses: adit-excelsior/safe-table@v0.1.0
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
