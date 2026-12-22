"""
Strict, zero-dependency CSV and TSV reader/writer using Python's standard library.

Enforces:
- Streaming strict decoding via io.TextIOWrapper (reads only a 4-byte initial sample
  for BOM detection, seeks to the payload start, and feeds a line-checked stream
  directly to csv.reader without loading full-file bytes and text copies into RAM).
- UTF-8 (default when no recognised BOM is present), UTF-8 with BOM (both automatic
  and under explicit --encoding utf-8 or --encoding utf-8-sig), UTF-16 LE/BE with BOM,
  and explicit legacy encoding overrides (e.g., cp1252, latin-1). Rejects conflicting
  BOM/encoding combinations and invalid bytes without guessing or replacing bytes.
- Explicit single-character delimiter validation (preserving ',' for CSV and '\t' for TSV
  by default; never guesses ambiguous delimiters).
- Exact header preservation (no trimming or case changes) with rejection of duplicate
  headers and blank/whitespace-only headers.
- Strict RFC 4180-style quoting via csv.reader(..., strict=True) and ragged-row detection
  (short or long records) with logical record and physical line diagnostics.
- Privacy-safe diagnostics that never expose raw cell values or PII.
"""

import codecs
import csv
import io
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

BOM_UTF32_LE = b"\xff\xfe\x00\x00"
BOM_UTF32_BE = b"\x00\x00\xfe\xff"
BOM_UTF8 = b"\xef\xbb\xbf"
BOM_UTF16_LE = b"\xff\xfe"
BOM_UTF16_BE = b"\xfe\xff"

DISALLOWED_DELIMITERS = {"\n", "\r", "\x00", '"'}


class CSVIntegrityError(ValueError):
    """Raised when a CSV/TSV file violates encoding, header, quoting, or row-width integrity."""


def validate_encoding(encoding: str) -> str:
    """Validate that an explicit encoding name refers to a supported Python text codec."""
    if not isinstance(encoding, str) or not encoding.strip():
        raise ValueError("Encoding must be a non-empty codec name (e.g., 'utf-8', 'cp1252', 'latin-1').")
    cleaned = encoding.strip()
    try:
        info = codecs.lookup(cleaned)
    except LookupError:
        raise ValueError(
            f"Unsupported or unknown encoding '{cleaned}'. "
            "Use a standard Python text encoding such as 'utf-8', 'utf-8-sig', 'utf-16', 'cp1252', or 'latin-1'."
        ) from None
    if not getattr(info, "_is_text_encoding", True):
        raise ValueError(
            f"Encoding '{cleaned}' is not a text encoding and cannot be used for CSV/TSV files."
        )
    return cleaned


def validate_delimiter(delimiter: str) -> str:
    """Validate that an explicit delimiter is a single safe character."""
    if not isinstance(delimiter, str) or len(delimiter) != 1:
        raise ValueError(
            "Delimiter must be a single character (for example ',', '\t', ';', or '|')."
        )
    if delimiter in DISALLOWED_DELIMITERS:
        raise ValueError(
            f"Delimiter {delimiter!r} is not allowed for CSV/TSV parsing "
            "(newlines, NUL bytes, and double quotes cannot be used as delimiters)."
        )
    return delimiter


def resolve_delimiter(fmt: str, delimiter: Optional[str] = None) -> str:
    """Resolve and validate the active delimiter for a CSV or TSV format."""
    if delimiter is not None:
        return validate_delimiter(delimiter)
    return "\t" if fmt == "tsv" else ","


def _detect_bom(head: bytes) -> Tuple[Optional[str], int]:
    """Inspect only the first 4 bytes for a recognised Unicode BOM."""
    if head.startswith(BOM_UTF32_LE):
        return "utf-32-le", 4
    if head.startswith(BOM_UTF32_BE):
        return "utf-32-be", 4
    if head.startswith(BOM_UTF8):
        return "utf-8", 3
    if head.startswith(BOM_UTF16_LE):
        return "utf-16-le", 2
    if head.startswith(BOM_UTF16_BE):
        return "utf-16-be", 2
    return None, 0


def _bom_conflict_error(path: Path, bom_kind: str, enc: str) -> CSVIntegrityError:
    """Build a consistent, actionable, privacy-safe error for any BOM/encoding conflict."""
    if bom_kind == "utf-8":
        hint = " Omit --encoding or pass --encoding utf-8 / --encoding utf-8-sig instead."
    elif bom_kind in {"utf-16-le", "utf-16-be"}:
        hint = f" Omit --encoding or pass --encoding {bom_kind} / --encoding utf-16 instead."
    else:
        hint = f" Pass --encoding {bom_kind} or --encoding utf-32 instead."
    return CSVIntegrityError(
        f"Conflicting encoding for '{path}': file starts with a {bom_kind.upper()} BOM, "
        f"which conflicts with explicit encoding '{enc}'.{hint}"
    )


def _resolve_stream_encoding(
    head: bytes,
    path: Path,
    encoding: Optional[str] = None,
) -> Tuple[str, int, str]:
    """
    Determine (codec_name, byte_offset, effective_label) from a 4-byte file header
    and optional explicit encoding override, rejecting any conflicting BOM/encoding pair.
    """
    bom_kind, bom_len = _detect_bom(head)

    if encoding is None:
        if bom_kind in {"utf-32-le", "utf-32-be"}:
            raise CSVIntegrityError(
                f"Detected UTF-32 BOM in '{path}'. UTF-32 is not auto-decoded by default; "
                "pass --encoding utf-32 explicitly if this file is intentionally UTF-32."
            )
        if bom_kind == "utf-8":
            return "utf-8", bom_len, "utf-8-sig"
        if bom_kind == "utf-16-le":
            return "utf-16-le", bom_len, "utf-16-le"
        if bom_kind == "utf-16-be":
            return "utf-16-be", bom_len, "utf-16-be"
        return "utf-8", 0, "utf-8"

    enc = validate_encoding(encoding)
    canon = codecs.lookup(enc).name

    if canon in {"utf-8", "utf-8-sig"}:
        if bom_kind is not None and bom_kind != "utf-8":
            raise _bom_conflict_error(path, bom_kind, enc)
        if bom_kind == "utf-8":
            # Strip UTF-8 BOM cleanly for both explicit 'utf-8' and 'utf-8-sig'
            return "utf-8", bom_len, enc
        return "utf-8", 0, enc

    if canon == "utf-16":
        if bom_kind is not None and bom_kind not in {"utf-16-le", "utf-16-be"}:
            raise _bom_conflict_error(path, bom_kind, enc)
        if bom_kind == "utf-16-le":
            return "utf-16-le", bom_len, enc
        if bom_kind == "utf-16-be":
            return "utf-16-be", bom_len, enc
        if head:
            raise CSVIntegrityError(
                f"Failed to decode '{path}' using explicit encoding '{enc}': "
                "UTF-16 stream does not start with a BOM. "
                "Pass --encoding utf-16-le or --encoding utf-16-be explicitly for BOM-less UTF-16."
            )
        return "utf-16", 0, enc

    if canon in {"utf-16-le", "utf-16-be"}:
        if bom_kind is not None and bom_kind != canon:
            raise _bom_conflict_error(path, bom_kind, enc)
        return canon, (bom_len if bom_kind == canon else 0), enc

    if canon == "utf-32":
        if bom_kind is not None and bom_kind not in {"utf-32-le", "utf-32-be"}:
            raise _bom_conflict_error(path, bom_kind, enc)
        if bom_kind == "utf-32-le":
            return "utf-32-le", bom_len, enc
        if bom_kind == "utf-32-be":
            return "utf-32-be", bom_len, enc
        if head:
            raise CSVIntegrityError(
                f"Failed to decode '{path}' using explicit encoding '{enc}': "
                "UTF-32 stream does not start with a BOM. "
                "Pass --encoding utf-32-le or --encoding utf-32-be explicitly for BOM-less UTF-32."
            )
        return "utf-32", 0, enc

    if canon in {"utf-32-le", "utf-32-be"}:
        if bom_kind is not None and bom_kind != canon:
            raise _bom_conflict_error(path, bom_kind, enc)
        return canon, (bom_len if bom_kind == canon else 0), enc

    # Legacy single-byte or other explicit text codecs (e.g., cp1252, latin-1, ascii):
    # reject any recognised Unicode BOM (including UTF-8 BOM) rather than decoding BOM bytes as mojibake.
    if bom_kind is not None:
        raise _bom_conflict_error(path, bom_kind, enc)
    return enc, 0, enc


def _format_decode_error(
    exc: UnicodeError,
    path: Path,
    effective_enc: str,
    explicit_encoding: Optional[str],
    line_no: int,
) -> CSVIntegrityError:
    """Build a privacy-safe decoding error (never echoes raw bytes or cell text)."""
    reason = getattr(exc, "reason", None) or "invalid byte sequence for encoding"
    if explicit_encoding is not None:
        return CSVIntegrityError(
            f"Failed to decode '{path}' using explicit encoding '{effective_enc}' "
            f"near physical line {line_no} ({reason}). "
            "Verify the file encoding or pass a matching --encoding override."
        )
    if effective_enc == "utf-8":
        return CSVIntegrityError(
            f"Failed to decode '{path}' as strict UTF-8 (no recognised UTF-8/UTF-16 BOM found; "
            f"near physical line {line_no}: {reason}). "
            "If this file uses a legacy encoding such as CP1252 or Latin-1, "
            "pass --encoding cp1252 or --encoding latin-1 explicitly."
        )
    return CSVIntegrityError(
        f"Failed to decode '{path}' as strict {effective_enc} near physical line {line_no} ({reason})."
    )


def _iter_checked_lines(
    text_stream: io.TextIOWrapper,
    path: Path,
    effective_enc: str,
    explicit_encoding: Optional[str],
) -> Iterator[str]:
    """
    Stream lines one at a time from a TextIOWrapper with strict decoding and
    cross-version embedded NUL detection (Python 3.11+ csv.reader allows NULs).
    """
    line_no = 0
    while True:
        line_no += 1
        try:
            line = text_stream.readline()
        except UnicodeError as exc:
            raise _format_decode_error(exc, path, effective_enc, explicit_encoding, line_no) from None
        if line == "":
            break
        if "\x00" in line:
            raise CSVIntegrityError(
                f"Embedded NUL byte detected in '{path}' at physical line {line_no} "
                f"(decoded with '{effective_enc}'). "
                "If this file is UTF-16 without a BOM, pass --encoding utf-16-le or --encoding utf-16-be explicitly."
            )
        yield line


def _safe_csv_error_reason(exc: csv.Error) -> str:
    """Map csv.Error messages to privacy-safe diagnostics without echoing raw cell text."""
    msg = str(exc).lower()
    if "unexpected end of data" in msg:
        return "unclosed quoted field (unexpected end of data)"
    if "expected after" in msg:
        return "malformed quoting (expected delimiter or line break after closing quote; check for unescaped quotes)"
    if "newline inside string" in msg:
        return "unexpected newline inside quoted field"
    if "field larger than field limit" in msg:
        return "field exceeds Python csv.field_size_limit"
    if "nul" in msg:
        return "embedded NUL byte found in input"
    return "malformed CSV/TSV quoting or syntax"


def _format_line_span(start_line: int, end_line: int) -> str:
    if end_line <= start_line:
        return f"physical line {start_line}"
    return f"physical lines {start_line}-{end_line}"


def _validate_headers(raw_header: List[str], path: Path) -> List[str]:
    """
    Validate header integrity without trimming or altering legitimate header names.
    Rejects blank/whitespace-only headers and duplicate headers with exact 1-based positions.
    """
    blank_positions = [
        idx for idx, h in enumerate(raw_header, start=1) if h == "" or h.strip() == ""
    ]
    if blank_positions:
        pos_str = ", ".join(str(p) for p in blank_positions)
        raise CSVIntegrityError(
            f"Blank or whitespace-only header(s) in '{path}' at column position(s): {pos_str}. "
            "Blank headers are rejected to avoid ambiguous or misleading column identities."
        )

    positions_by_name: Dict[str, List[int]] = {}
    for idx, h in enumerate(raw_header, start=1):
        positions_by_name.setdefault(h, []).append(idx)

    duplicates = {h: pos for h, pos in positions_by_name.items() if len(pos) > 1}
    if duplicates:
        dup_desc = "; ".join(
            f"'{h}' at columns {', '.join(str(p) for p in pos)}"
            for h, pos in duplicates.items()
        )
        raise CSVIntegrityError(
            f"Duplicate header(s) in '{path}': {dup_desc}. "
            "Duplicate headers are rejected rather than overwritten or silently renamed."
        )

    return list(raw_header)


def read_delimited_table(
    path: Path,
    fmt: str = "csv",
    delimiter: Optional[str] = None,
    encoding: Optional[str] = None,
) -> Tuple[List[str], List[Dict[str, str]], str, str]:
    """
    Read and validate a CSV or TSV file using streaming strict decoding (io.TextIOWrapper)
    and strict stdlib csv.reader parsing.

    Returns (columns, rows, resolved_delimiter, effective_encoding).
    Raises CSVIntegrityError (a subclass of ValueError) on encoding failure, malformed quoting,
    blank or duplicate headers, or ragged rows, without exposing raw cell values.
    """
    delim = resolve_delimiter(fmt, delimiter=delimiter)

    with path.open("rb") as bin_fh:
        head = bin_fh.read(4)
        codec_name, start_offset, effective_enc = _resolve_stream_encoding(
            head, path=path, encoding=encoding
        )
        if not head:
            return [], [], delim, effective_enc

        bin_fh.seek(start_offset)
        with io.TextIOWrapper(
            bin_fh,
            encoding=codec_name,
            errors="strict",
            newline="",
        ) as text_stream:
            line_iter = _iter_checked_lines(
                text_stream,
                path=path,
                effective_enc=effective_enc,
                explicit_encoding=encoding,
            )
            reader = csv.reader(
                line_iter,
                delimiter=delim,
                quotechar='"',
                doublequote=True,
                strict=True,
            )

            try:
                raw_header = next(reader)
            except StopIteration:
                return [], [], delim, effective_enc
            except csv.Error as exc:
                end_line = max(1, reader.line_num)
                reason = _safe_csv_error_reason(exc)
                raise CSVIntegrityError(
                    f"Malformed CSV/TSV header in '{path}' ({_format_line_span(1, end_line)}): {reason}."
                ) from None

            if not raw_header:
                raise CSVIntegrityError(
                    f"Blank header line in '{path}' at physical line 1. "
                    "Blank headers are rejected to avoid ambiguous or misleading column identities."
                )

            columns = _validate_headers(raw_header, path=path)
            expected_count = len(columns)

            rows: List[Dict[str, str]] = []
            record_num = 0
            prev_line_num = reader.line_num

            while True:
                start_line = prev_line_num + 1
                try:
                    raw_row = next(reader)
                except StopIteration:
                    break
                except csv.Error as exc:
                    end_line = max(start_line, reader.line_num)
                    reason = _safe_csv_error_reason(exc)
                    raise CSVIntegrityError(
                        f"Malformed CSV/TSV data in '{path}' at logical record {record_num + 1} "
                        f"({_format_line_span(start_line, end_line)}): {reason}."
                    ) from None

                record_num += 1
                end_line = max(start_line, reader.line_num)
                prev_line_num = reader.line_num

                actual_count = len(raw_row)
                if actual_count != expected_count:
                    kind = "fewer" if actual_count < expected_count else "more"
                    raise CSVIntegrityError(
                        f"Ragged row in '{path}' at logical record {record_num} "
                        f"({_format_line_span(start_line, end_line)}): "
                        f"expected {expected_count} field(s), found {actual_count} ({kind} fields than header). "
                        "Ragged rows are rejected rather than truncated, discarded, or padded."
                    )

                rows.append({col: raw_row[idx] for idx, col in enumerate(columns)})

    return columns, rows, delim, effective_enc


def write_delimited_table(
    dest: Path,
    columns: List[str],
    rows: List[Dict[str, str]],
    delimiter: str = ",",
    encoding: str = "utf-8",
) -> None:
    """Write a CSV or TSV table using stdlib csv.writer with strict encoding and proper quoting."""
    delim = validate_delimiter(delimiter)
    enc = validate_encoding(encoding)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding=enc, errors="strict", newline="") as fh:
        if not columns and not rows:
            return
        writer = csv.writer(
            fh,
            delimiter=delim,
            quotechar='"',
            doublequote=True,
            quoting=csv.QUOTE_MINIMAL,
        )
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row.get(c, "") for c in columns])
