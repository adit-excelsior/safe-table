# Contributing to safe-table

Contributions are welcome, especially new PII detectors, regional identifier formats, optional Parquet adapters, performance optimizations, and masking strategies.

## Development Setup

`safe-table` has zero third-party runtime dependencies and uses Python's built-in `unittest`:

```bash
python -m unittest discover -s tests -v
```

## Guidelines

1. Keep the core runtime 100% Python standard library (`>=3.9`).
2. Never commit real personal data, live API keys, or real payment card numbers in examples or tests. Use RFC 2606 `.example` domains, `555-01xx` phone numbers, and RFC 5737 `203.0.113.x` / `192.0.2.x` IP ranges.
3. Add unit tests in `tests/test_safe_table.py` for every new detector or masking behavior.
