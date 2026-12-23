"""
Zero-dependency OOXML (.xlsx) multi-sheet reader and writer using only the
Python standard library (zipfile + xml.etree.ElementTree).
"""

import datetime
import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL_DOC = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_REL_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"

# Standard Excel built-in date/time numFmtId values
BUILTIN_DATE_FMT_IDS: Set[int] = {
    14, 15, 16, 17, 18, 19, 20, 21, 22,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
    45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58,
}

CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
CLEAN_NUM_RE = re.compile(r"^-?(?:0|[1-9]\d*)(?:\.\d+)?$")
INVALID_XML_CHAR_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F]")
INVALID_SHEET_CHARS_RE = re.compile(r"[\\/?*\[\]:]")


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _index_to_col_letters(idx: int) -> str:
    letters: List[str] = []
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters.append(chr(ord("A") + rem))
    return "".join(reversed(letters))


def _is_date_format_code(fmt_code: str) -> bool:
    """Detect whether a custom Excel number format string represents a date or timestamp."""
    if not fmt_code:
        return False
    # Strip quoted literals and bracketed tags like [Red], [$-409], [$USD]
    cleaned = re.sub(r'"[^"]*"', "", fmt_code)
    cleaned = re.sub(r"\[[^\]]*\]", "", cleaned)
    cleaned = re.sub(r"\\.", "", cleaned)
    # Remove elapsed-only or pure numeric tokens
    low = cleaned.lower()
    if any(tok in low for tok in ("yy", "dd", "mm", "yyyy")):
        # Exclude pure currency/percent/scientific formats without date separators
        if re.search(r"[yd]", low) or ("m" in low and re.search(r"[-/:]", low)):
            return True
    return False


def _excel_serial_to_iso(serial_str: str, date1904: bool = False) -> Optional[str]:
    try:
        serial = float(serial_str)
    except ValueError:
        return None
    if serial < 0 or serial > 2958465:
        return None
    base = datetime.datetime(1904, 1, 1) if date1904 else datetime.datetime(1899, 12, 30)
    days = int(serial)
    frac = serial - days
    dt = base + datetime.timedelta(days=days, seconds=round(frac * 86400))
    if abs(frac) < 1e-6:
        return dt.strftime("%Y-%m-%d")
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _parse_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings: List[str] = []
    for si in root:
        if _local_name(si.tag) != "si":
            continue
        parts: List[str] = []
        for elem in si.iter():
            if _local_name(elem.tag) == "t" and elem.text is not None:
                parts.append(elem.text)
        strings.append("".join(parts))
    return strings


def _parse_date_style_indices(zf: zipfile.ZipFile) -> Set[int]:
    """Return set of cellXfs style indices that represent date/datetime cells."""
    if "xl/styles.xml" not in zf.namelist():
        return set()
    root = ET.fromstring(zf.read("xl/styles.xml"))
    custom_date_fmts: Set[int] = set()

    for elem in root.iter():
        if _local_name(elem.tag) == "numFmt":
            try:
                fid = int(elem.attrib.get("numFmtId", "-1"))
            except ValueError:
                continue
            code = elem.attrib.get("formatCode", "")
            if _is_date_format_code(code):
                custom_date_fmts.add(fid)

    date_xf_indices: Set[int] = set()
    cell_xfs = None
    for child in root:
        if _local_name(child.tag) == "cellXfs":
            cell_xfs = child
            break
    if cell_xfs is not None:
        xf_idx = 0
        for xf in cell_xfs:
            if _local_name(xf.tag) != "xf":
                continue
            try:
                fid = int(xf.attrib.get("numFmtId", "0"))
            except ValueError:
                fid = 0
            if fid in BUILTIN_DATE_FMT_IDS or fid in custom_date_fmts:
                date_xf_indices.add(xf_idx)
            xf_idx += 1

    return date_xf_indices


def _parse_workbook_sheets(zf: zipfile.ZipFile) -> Tuple[List[Tuple[str, str]], bool]:
    """Return ([(sheet_name, zip_member_path), ...], date1904_flag)."""
    wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
    date1904 = False
    for elem in wb_root.iter():
        if _local_name(elem.tag) == "workbookPr":
            val = elem.attrib.get("date1904", "").lower()
            date1904 = val in {"1", "true"}
            break

    rel_map: Dict[str, str] = {}
    rels_path = "xl/_rels/workbook.xml.rels"
    if rels_path in zf.namelist():
        rels_root = ET.fromstring(zf.read(rels_path))
        for rel in rels_root:
            if _local_name(rel.tag) != "Relationship":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "")
            if not rid or not target:
                continue
            if target.startswith("/"):
                norm = target.lstrip("/")
            else:
                norm = posixpath.normpath(posixpath.join("xl", target))
            rel_map[rid] = norm

    sheets: List[Tuple[str, str]] = []
    sheet_num = 0
    for elem in wb_root.iter():
        if _local_name(elem.tag) == "sheet":
            sheet_num += 1
            name = elem.attrib.get("name", f"Sheet{sheet_num}")
            rid = elem.attrib.get(f"{{{NS_REL_DOC}}}id") or elem.attrib.get("r:id", "")
            target = rel_map.get(rid)
            if not target:
                fallback = f"xl/worksheets/sheet{sheet_num}.xml"
                if fallback in zf.namelist():
                    target = fallback
            if target and target in zf.namelist():
                sheets.append((name, target))
    return sheets, date1904


def validate_header_row(header_row: object, label: str = "header_row") -> int:
    """Validate that an explicit Excel header row is a positive 1-based integer (not a bool)."""
    if isinstance(header_row, bool) or not isinstance(header_row, int) or header_row < 1:
        raise ValueError(
            f"Invalid {label} value {header_row!r}: must be a positive 1-based integer (1 or greater)."
        )
    return header_row


def _read_single_sheet(
    zf: zipfile.ZipFile,
    member_path: str,
    shared_strings: List[str],
    date_styles: Set[int],
    date1904: bool,
    header_row: Optional[int] = None,
    workbook_name: str = "<workbook>",
    sheet_name: str = "<sheet>",
) -> Tuple[List[str], List[Dict[str, str]]]:
    """
    Parse a single worksheet XML member while preserving physical 1-based Excel row numbers.

    Uses each OOXML <row> element's `r` attribute when present; when `r` is absent, falls back
    to sequential worksheet row order (previous physical row + 1, starting at 1 per ECMA-376).
    """
    if header_row is not None:
        header_row = validate_header_row(header_row)

    root = ET.fromstring(zf.read(member_path))

    sheet_data = None
    for child in root:
        if _local_name(child.tag) == "sheetData":
            sheet_data = child
            break
    if sheet_data is None:
        if header_row is not None:
            raise ValueError(
                f"Header row {header_row} not found in workbook '{workbook_name}', "
                f"worksheet '{sheet_name}': worksheet is empty."
            )
        return [], []

    # Map physical 1-based worksheet row number -> {0-based col_idx: cell_text}
    rows_by_num: Dict[int, Dict[int, str]] = {}
    fallback_row_num = 1

    for row_el in sheet_data:
        if _local_name(row_el.tag) != "row":
            continue
        row_attr = row_el.attrib.get("r", "").strip()
        if row_attr:
            if not (row_attr.isascii() and row_attr.isdigit()) or int(row_attr) < 1:
                raise ValueError(
                    f"Invalid OOXML row attribute r={row_attr!r} in workbook '{workbook_name}', "
                    f"worksheet '{sheet_name}' (near inferred physical row {fallback_row_num}): "
                    "explicit row numbers must be positive 1-based integers. "
                    "This worksheet contains inconsistent OOXML row metadata and cannot be safely interpreted."
                )
            physical_row = int(row_attr)
            row_origin = "declared"
        else:
            physical_row = fallback_row_num
            row_origin = "inferred"
        fallback_row_num = physical_row + 1

        cells_by_col: Dict[int, str] = {}
        cell_refs_in_row: List[Tuple[str, int]] = []
        fallback_col = 0
        for c_el in row_el:
            if _local_name(c_el.tag) != "c":
                continue
            ref = c_el.attrib.get("r", "").strip()
            m_ref = CELL_REF_RE.match(ref)
            if m_ref:
                col_idx = _col_letters_to_index(m_ref.group(1))
                cell_refs_in_row.append((ref, int(m_ref.group(2))))
            else:
                col_idx = fallback_col
            fallback_col = col_idx + 1

            ctype = c_el.attrib.get("t", "")
            style_attr = c_el.attrib.get("s", "")
            style_idx = int(style_attr) if style_attr.isdigit() else -1

            val_text = ""
            if ctype == "inlineStr":
                parts = []
                for sub in c_el.iter():
                    if _local_name(sub.tag) == "t" and sub.text is not None:
                        parts.append(sub.text)
                val_text = "".join(parts)
            else:
                v_el = None
                for sub in c_el:
                    if _local_name(sub.tag) == "v":
                        v_el = sub
                        break
                raw_v = v_el.text if (v_el is not None and v_el.text is not None) else ""
                if ctype == "s":
                    if raw_v.isdigit():
                        ss_idx = int(raw_v)
                        val_text = shared_strings[ss_idx] if 0 <= ss_idx < len(shared_strings) else ""
                elif ctype == "b":
                    val_text = "true" if raw_v == "1" else "false"
                elif ctype in {"str", "e"}:
                    val_text = raw_v
                else:
                    # Numeric or Excel serial date
                    if raw_v and style_idx in date_styles:
                        iso = _excel_serial_to_iso(raw_v, date1904=date1904)
                        val_text = iso if iso is not None else raw_v
                    else:
                        val_text = raw_v

            cells_by_col[col_idx] = val_text

        if cell_refs_in_row:
            distinct_ref_rows = sorted({rnum for _, rnum in cell_refs_in_row})
            mismatched_refs = [cref for cref, rnum in cell_refs_in_row if rnum != physical_row]
            if len(distinct_ref_rows) > 1:
                all_refs = ", ".join(dict.fromkeys(cref for cref, _ in cell_refs_in_row))
                raise ValueError(
                    f"Inconsistent OOXML cell references in workbook '{workbook_name}', "
                    f"worksheet '{sheet_name}', {row_origin} physical row {physical_row}: "
                    f"conflicting cell references ({all_refs}) disagree on row number. "
                    "This worksheet contains inconsistent OOXML row and cell references and cannot be safely interpreted."
                )
            if mismatched_refs:
                bad_refs = ", ".join(dict.fromkeys(mismatched_refs))
                raise ValueError(
                    f"Inconsistent OOXML row and cell references in workbook '{workbook_name}', "
                    f"worksheet '{sheet_name}', {row_origin} physical row {physical_row}: "
                    f"conflicting cell reference(s) {bad_refs} do not match physical row {physical_row}. "
                    "This worksheet contains inconsistent OOXML row and cell references and cannot be safely interpreted."
                )

        existing = rows_by_num.get(physical_row)
        if existing is None:
            rows_by_num[physical_row] = cells_by_col
        else:
            existing.update(cells_by_col)

    sorted_row_nums = sorted(rows_by_num.keys())
    populated_row_nums = [
        rn for rn in sorted_row_nums if any(v.strip() for v in rows_by_num[rn].values())
    ]

    if header_row is None:
        if not populated_row_nums:
            return [], []
        selected_header_row = populated_row_nums[0]
    else:
        if not populated_row_nums:
            raise ValueError(
                f"Header row {header_row} not found in workbook '{workbook_name}', "
                f"worksheet '{sheet_name}': worksheet is empty or contains no populated rows."
            )
        if header_row not in rows_by_num:
            raise ValueError(
                f"Header row {header_row} not found in workbook '{workbook_name}', "
                f"worksheet '{sheet_name}' (populated row range: {populated_row_nums[0]}-{populated_row_nums[-1]})."
            )
        if not any(v.strip() for v in rows_by_num[header_row].values()):
            raise ValueError(
                f"Header row {header_row} in workbook '{workbook_name}', "
                f"worksheet '{sheet_name}' is blank and contains no usable header values."
            )
        selected_header_row = header_row

    header_cells = rows_by_num[selected_header_row]
    non_empty_header_cols = [c_idx for c_idx, val in header_cells.items() if val.strip()]
    max_header_col = max(non_empty_header_cols)
    header_width = max_header_col + 1
    raw_header = [header_cells.get(i, "") for i in range(header_width)]

    columns: List[str] = []
    seen_cols: Dict[str, int] = {}
    for idx, h in enumerate(raw_header):
        col_name = h.strip() or f"column_{idx + 1}"
        if col_name in seen_cols:
            seen_cols[col_name] += 1
            col_name = f"{col_name}_{seen_cols[col_name]}"
        else:
            seen_cols[col_name] = 1
        columns.append(col_name)

    header_end_col_letter = _index_to_col_letters(header_width - 1)
    dict_rows: List[Dict[str, str]] = []
    for rn in sorted_row_nums:
        if rn <= selected_header_row:
            continue
        cells_by_col = rows_by_num[rn]

        # Guard against silent truncation: reject any populated cell beyond header_width
        # (including sparse cell references like F4). Empty trailing cells are ignored.
        offending_cols = sorted(
            c_idx for c_idx, val in cells_by_col.items() if c_idx >= header_width and val.strip()
        )
        if offending_cols:
            refs = ", ".join(f"{_index_to_col_letters(c_idx)}{rn}" for c_idx in offending_cols)
            raise ValueError(
                f"Populated cell(s) beyond header width in workbook '{workbook_name}', "
                f"worksheet '{sheet_name}', row {rn}, column reference(s) {refs}: "
                f"header row {selected_header_row} defines {header_width} column(s) (A-{header_end_col_letter}). "
                "Refusing to silently truncate populated Excel data. "
                "Verify --header-row points to the table header row or add headers for the extra column(s)."
            )

        row_dict: Dict[str, str] = {
            col: cells_by_col.get(idx, "") for idx, col in enumerate(columns)
        }
        if any(v.strip() for v in row_dict.values()):
            dict_rows.append(row_dict)

    return columns, dict_rows


def read_xlsx_sheets(
    path: Path,
    selected_sheets: Optional[List[str]] = None,
    header_row: Optional[int] = None,
) -> List[Tuple[str, List[str], List[Dict[str, str]]]]:
    """
    Read one or more worksheets from an .xlsx workbook without external packages.
    Returns list of (sheet_name, columns, rows).

    When `header_row` is None (default), the first non-empty worksheet row is used as the header.
    When `header_row` is a positive 1-based integer N, physical Excel row N is required to exist
    and contain at least one non-empty header value in every selected worksheet.
    """
    if header_row is not None:
        header_row = validate_header_row(header_row)

    with zipfile.ZipFile(path, "r") as zf:
        if "xl/workbook.xml" not in zf.namelist():
            raise ValueError(f"'{path}' is not a valid .xlsx workbook (missing xl/workbook.xml).")
        sheet_entries, date1904 = _parse_workbook_sheets(zf)
        shared_strings = _parse_shared_strings(zf)
        date_styles = _parse_date_style_indices(zf)

        if selected_sheets:
            available = {name for name, _ in sheet_entries}
            missing = [s for s in selected_sheets if s not in available]
            if missing:
                raise ValueError(
                    f"Sheet(s) {missing} not found in '{path.name}'. "
                    f"Available sheets: {[name for name, _ in sheet_entries]}"
                )
            wanted = set(selected_sheets)
            sheet_entries = [(n, p) for n, p in sheet_entries if n in wanted]

        results: List[Tuple[str, List[str], List[Dict[str, str]]]] = []
        for sheet_name, member_path in sheet_entries:
            cols, rows = _read_single_sheet(
                zf,
                member_path,
                shared_strings,
                date_styles,
                date1904,
                header_row=header_row,
                workbook_name=path.name,
                sheet_name=sheet_name,
            )
            results.append((sheet_name, cols, rows))
        return results


def _sanitize_xml_text(text: str) -> str:
    return INVALID_XML_CHAR_RE.sub("", text)


def _sanitize_sheet_names(names: List[str]) -> List[str]:
    used: Set[str] = set()
    cleaned: List[str] = []
    for idx, raw in enumerate(names, start=1):
        base = INVALID_SHEET_CHARS_RE.sub("_", raw.strip()) or f"Sheet{idx}"
        base = base[:31]
        cand = base
        suffix = 2
        while cand.lower() in used:
            tag = f"_{suffix}"
            cand = f"{base[: 31 - len(tag)]}{tag}"
            suffix += 1
        used.add(cand.lower())
        cleaned.append(cand)
    return cleaned


def _is_safe_excel_number(val: str) -> bool:
    """
    Return True when a value should be written as a numeric cell in Excel.
    Preserves strings with leading zeros (like ZIP codes or numeric IDs > 11 digits) as text.
    """
    s = val.strip()
    if not s or not CLEAN_NUM_RE.match(s):
        return False
    # Keep long digit strings (>= 12 digits) as text to avoid Excel scientific notation
    digits_only = s.lstrip("-").split(".", 1)[0]
    if len(digits_only) >= 12:
        return False
    return True


def write_xlsx_sheets(
    dest: Path,
    sheets: List[Tuple[str, List[str], List[Dict[str, str]]]],
) -> None:
    """
    Write one or more sheets to a spec-compliant OOXML .xlsx file using stdlib only.
    Compatible with Microsoft Excel, Google Sheets, LibreOffice Calc, and openpyxl.
    """
    if not sheets:
        raise ValueError("Cannot write an .xlsx workbook with zero sheets.")

    dest.parent.mkdir(parents=True, exist_ok=True)
    safe_names = _sanitize_sheet_names([s[0] for s in sheets])

    # Shared string pool for compact XML and full Excel compatibility
    ss_list: List[str] = []
    ss_index: Dict[str, int] = {}

    def intern_str(text: str) -> int:
        clean = _sanitize_xml_text(text)
        idx = ss_index.get(clean)
        if idx is None:
            idx = len(ss_list)
            ss_list.append(clean)
            ss_index[clean] = idx
        return idx

    sheet_xml_blobs: List[Tuple[int, str, str]] = []  # (sheet_id, safe_name, xml_str)

    for sheet_idx, ((_, columns, rows), s_name) in enumerate(zip(sheets, safe_names), start=1):
        col_widths = [max(10, min(48, len(c) + 4)) for c in columns]
        row_xml_parts: List[str] = []

        # Row 1: Header row (style s="1": bold white text on dark slate fill)
        if columns:
            hdr_cells = []
            for c_idx, col_name in enumerate(columns):
                ref = f"{_index_to_col_letters(c_idx)}1"
                s_idx = intern_str(col_name)
                hdr_cells.append(f'<c r="{ref}" t="s" s="1"><v>{s_idx}</v></c>')
            row_xml_parts.append(f'<row r="1" ht="22" customHeight="1">{"".join(hdr_cells)}</row>')

        # Data rows
        for r_offset, row in enumerate(rows, start=2):
            cell_parts = []
            for c_idx, col_name in enumerate(columns):
                val = row.get(col_name, "")
                if val == "":
                    continue
                if len(val) + 3 > col_widths[c_idx]:
                    col_widths[c_idx] = min(48, len(val) + 3)
                ref = f"{_index_to_col_letters(c_idx)}{r_offset}"
                if _is_safe_excel_number(val):
                    cell_parts.append(f'<c r="{ref}" s="2"><v>{val.strip()}</v></c>')
                else:
                    s_idx = intern_str(val)
                    cell_parts.append(f'<c r="{ref}" t="s" s="0"><v>{s_idx}</v></c>')
            row_xml_parts.append(f'<row r="{r_offset}">{"".join(cell_parts)}</row>')

        cols_xml = ""
        if col_widths:
            col_tags = "".join(
                f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
                for i, w in enumerate(col_widths, start=1)
            )
            cols_xml = f"<cols>{col_tags}</cols>"

        last_col = _index_to_col_letters(max(0, len(columns) - 1))
        last_row = max(1, len(rows) + 1)
        dim_ref = f"A1:{last_col}{last_row}"
        autofilter_xml = f'<autoFilter ref="{dim_ref}"/>' if columns else ""
        tab_selected = ' tabSelected="1"' if sheet_idx == 1 else ""

        ws_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{NS_MAIN}" xmlns:r="{NS_REL_DOC}">'
            f'<dimension ref="{dim_ref}"/>'
            "<sheetViews>"
            f'<sheetView{tab_selected} workbookViewId="0">'
            '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
            "</sheetView>"
            "</sheetViews>"
            '<sheetFormatPr defaultRowHeight="18"/>'
            f"{cols_xml}"
            f"<sheetData>{''.join(row_xml_parts)}</sheetData>"
            f"{autofilter_xml}"
            "</worksheet>"
        )
        sheet_xml_blobs.append((sheet_idx, s_name, ws_xml))

    # Build sharedStrings.xml
    si_parts = []
    for s in ss_list:
        preserve = ' xml:space="preserve"' if (s.startswith(" ") or s.endswith(" ") or "\n" in s) else ""
        si_parts.append(f"<si><t{preserve}>{xml_escape(s)}</t></si>")
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="{NS_MAIN}" count="{len(ss_list)}" uniqueCount="{len(ss_list)}">'
        f"{''.join(si_parts)}"
        "</sst>"
    )

    # Build styles.xml (0=body text, 1=header bold white on slate, 2=body numeric)
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<styleSheet xmlns="{NS_MAIN}">'
        '<fonts count="2">'
        '<font><sz val="11"/><color rgb="FF1E293B"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="3">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/><bgColor indexed="64"/></patternFill></fill>'
        "</fills>"
        '<borders count="2">'
        '<border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border>'
        '<left style="thin"><color rgb="FFE2E8F0"/></left>'
        '<right style="thin"><color rgb="FFE2E8F0"/></right>'
        '<top style="thin"><color rgb="FFE2E8F0"/></top>'
        '<bottom style="thin"><color rgb="FFE2E8F0"/></bottom>'
        "<diagonal/>"
        "</border>"
        "</borders>"
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="3">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
        '<alignment vertical="center"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="right"/>'
        "</xf>"
        "</cellXfs>"
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        "</styleSheet>"
    )

    # Build workbook.xml and workbook.xml.rels
    sheets_tags = []
    wb_rels_tags = []
    ct_overrides = [
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
        '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>',
    ]

    for sheet_idx, s_name, _ in sheet_xml_blobs:
        rid = f"rId{sheet_idx}"
        sheets_tags.append(f'<sheet name="{xml_escape(s_name)}" sheetId="{sheet_idx}" r:id="{rid}"/>')
        wb_rels_tags.append(
            f'<Relationship Id="{rid}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{sheet_idx}.xml"/>'
        )
        ct_overrides.append(
            f'<Override PartName="/xl/worksheets/sheet{sheet_idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )

    styles_rid = f"rId{len(sheet_xml_blobs) + 1}"
    ss_rid = f"rId{len(sheet_xml_blobs) + 2}"
    wb_rels_tags.append(
        f'<Relationship Id="{styles_rid}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
    )
    wb_rels_tags.append(
        f'<Relationship Id="{ss_rid}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" '
        'Target="sharedStrings.xml"/>'
    )

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<workbook xmlns="{NS_MAIN}" xmlns:r="{NS_REL_DOC}">'
        '<bookViews><workbookView xWindow="0" yWindow="0" windowWidth="24000" windowHeight="14000"/></bookViews>'
        f"<sheets>{''.join(sheets_tags)}</sheets>"
        "</workbook>"
    )

    workbook_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{NS_REL_PKG}">'
        f"{''.join(wb_rels_tags)}"
        "</Relationships>"
    )

    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{NS_REL_PKG}">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f"{''.join(ct_overrides)}"
        "</Types>"
    )

    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels_xml.encode("utf-8"))
        zf.writestr("xl/workbook.xml", workbook_xml.encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels_xml.encode("utf-8"))
        zf.writestr("xl/styles.xml", styles_xml.encode("utf-8"))
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml.encode("utf-8"))
        for sheet_idx, _, ws_xml in sheet_xml_blobs:
            zf.writestr(f"xl/worksheets/sheet{sheet_idx}.xml", ws_xml.encode("utf-8"))
