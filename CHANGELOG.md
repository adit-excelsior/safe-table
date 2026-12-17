# Changelog

All notable changes to `safe-table` will be documented in this file.

## [0.1.0] - 2026-12-17
### Added
- Multi-table join-preserving pseudonymization across `CSV`, `TSV`, `JSON`, and `JSONL` files using salted HMAC-SHA256.
- Automatic PII column and inline free-text detection (emails, phones, IPv4, SSNs, Luhn payment cards, IBAN, names, companies, addresses).
- Distribution-preserving numeric jitter (`--jitter`, `--jitter-amounts`) and entity-consistent date shifting (`--shift-dates`).
- Reversible local mapping vault (`--vault`) with `unmask` subcommand for round-tripping AI/vendor outputs.
- Standalone `scan` and `verify` subcommands plus self-contained HTML, Markdown, and JSON audit reports.
- Zero-dependency Python package (`pyproject.toml`), unit test suite, reusable PR PII Gate GitHub Action (`action.yml`), and CI matrix (Python 3.10–3.12).
