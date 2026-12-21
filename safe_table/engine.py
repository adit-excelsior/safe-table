"""
Join-preserving, deterministic pseudonymization, numeric jitter, date shifting,
free-text scrubbing, leak verification, and reversible vault engine.
"""

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .detector import (
    CARD_RE,
    DATE_ISO_RE,
    EMAIL_RE,
    IBAN_RE,
    IPV4_RE,
    PHONE_RE,
    SSN_RE,
    ColumnFinding,
    TableScan,
    detect_pii_in_text,
    luhn_valid,
    scan_table,
)
from .io_utils import TableData, infer_shared_keys

FIRST_NAMES = [
    "Aarav", "Maya", "Liam", "Nora", "Zain", "Elena", "Rohan", "Clara",
    "Mateo", "Priya", "Owen", "Hana", "Soren", "Ananya", "Lucas", "Yara",
    "Devon", "Tessa", "Kiran", "Freya", "Julian", "Mina", "Caleb", "Sana",
    "Theo", "Linnea", "Arjun", "Naomi", "Felix", "Ines", "Miles", "Aisha",
]

LAST_NAMES = [
    "Mehta", "Jensen", "Patel", "Lindqvist", "Alvarez", "Novak", "Sato", "Brooks",
    "Kowalski", "Nair", "Mercer", "Okafor", "Verma", "Haddad", "Keller", "Silva",
    "Thornton", "Bhatia", "Moreau", "Kim", "Richter", "Desai", "Sinclair", "Vargas",
    "Cho", "Diaz", "Bauer", "Menon", "Ferreira", "Walsh", "Nolan", "Takahashi",
]

COMPANY_PREFIX = [
    "Northstar", "Crestline", "Vanguard", "Silverpine", "BluePeak", "Ironwood",
    "Clearwater", "Harborline", "Redwood", "Summit", "Evergreen", "Beacon",
    "Meridian", "Cobalt", "Keystone", "Alder",
]

COMPANY_SUFFIX = ["Analytics", "Logistics", "Systems", "Holdings", "Labs", "Group", "Industries", "Tech"]

STREET_NAMES = [
    "Oak", "Maple", "Cedar", "Pine", "Elm", "Birch", "Willow", "Spruce",
    "Harbor", "Summit", "Meadow", "River", "Lakeview", "Highland", "Park", "Sunset",
]

STREET_TYPES = ["St", "Ave", "Blvd", "Rd", "Ln", "Dr", "Way", "Ct"]

PREFIX_ID_RE = re.compile(r"^([A-Za-z]{2,8})([-_])([A-Za-z0-9]+)$")

PII_CATEGORIES = {
    "key",
    "email",
    "phone",
    "ip_address",
    "ssn",
    "credit_card",
    "person_name",
    "company",
    "address",
}


@dataclass
class MaskConfig:
    salt: Optional[str] = None
    keys: List[str] = field(default_factory=list)
    mask_columns: List[str] = field(default_factory=list)
    keep_columns: List[str] = field(default_factory=list)
    scrub_columns: List[str] = field(default_factory=list)
    jitter: Dict[str, float] = field(default_factory=dict)  # col -> fraction e.g. 0.05
    jitter_amounts: float = 0.0  # if > 0, auto-jitter detected 'amount' columns
    shift_dates_days: int = 0  # if != 0, deterministic shift in [-N, +N] days
    style: str = "realistic"  # "realistic" | "token"
    preserve_domain: bool = False


@dataclass
class JoinIntegrityCheck:
    key_column: str
    tables: List[str]
    source_distinct_union: int
    masked_distinct_union: int
    source_intersection: int
    masked_intersection: int
    preserved: bool


@dataclass
class JitterSummary:
    table: str
    column: str
    count: int
    source_sum: float
    masked_sum: float
    sum_delta_pct: float
    max_row_delta_pct: float


@dataclass
class LeakCheckResult:
    passed: bool
    checked_values: int
    leaks_found: List[Dict[str, str]]
    status: str = "pass"  # "pass" | "fail" | "inconclusive"
    checked_columns: Dict[str, List[str]] = field(default_factory=dict)
    checked_free_text_columns: Dict[str, List[str]] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


@dataclass
class MaskResult:
    masked_tables: List[TableData]
    scans: List[TableScan]
    column_actions: Dict[str, Dict[str, str]]  # table -> {col -> action:category}
    join_checks: List[JoinIntegrityCheck]
    jitter_summaries: List[JitterSummary]
    leak_check: LeakCheckResult
    vault: Dict[str, Any]
    salt_fingerprint: str


def _parse_numeric(val: str) -> Optional[Tuple[float, str, int, bool]]:
    """
    Parse numeric string preserving currency symbol, decimals, and comma formatting.
    Returns (float_value, prefix_symbol, decimals, has_commas) or None.
    """
    s = val.strip()
    if not s:
        return None
    prefix = ""
    if s[0] in "$€£₹":
        prefix = s[0]
        s = s[1:].strip()
    has_commas = "," in s
    clean = s.replace(",", "")
    if clean.startswith("(") and clean.endswith(")"):
        clean = "-" + clean[1:-1]
    try:
        num = float(clean)
    except ValueError:
        return None
    decimals = 0
    if "." in clean:
        decimals = len(clean.split(".", 1)[1])
    return num, prefix, decimals, has_commas


def _format_numeric(val: float, prefix: str, decimals: int, has_commas: bool) -> str:
    if decimals > 0:
        formatted = f"{val:,.{decimals}f}" if has_commas else f"{val:.{decimals}f}"
    else:
        rounded = int(round(val))
        formatted = f"{rounded:,d}" if has_commas else str(rounded)
    if prefix:
        if formatted.startswith("-"):
            return f"-{prefix}{formatted[1:]}"
        return f"{prefix}{formatted}"
    return formatted


def build_column_plans(
    tables: List[TableData],
    config: MaskConfig,
) -> Tuple[
    List[TableScan],
    Dict[str, Dict[str, Tuple[str, str]]],
    Dict[str, Dict[str, str]],
    List[str],
]:
    """
    Classify every column across input tables using identical rules for both
    masking and verification. Also returns warnings when any explicitly
    configured sensitive/free-text column was skipped (missing or overridden).
    """
    keep_set = set(config.keep_columns)
    key_set = set(config.keys)
    force_mask = set(config.mask_columns)
    force_scrub = set(config.scrub_columns)

    scans: List[TableScan] = [scan_table(t, explicit_keys=config.keys) for t in tables]
    plans: Dict[str, Dict[str, Tuple[str, str]]] = {}
    column_actions_summary: Dict[str, Dict[str, str]] = {}

    for table, scan in zip(tables, scans):
        finding_by_col: Dict[str, ColumnFinding] = {f.column: f for f in scan.findings}
        t_plan: Dict[str, Tuple[str, str]] = {}
        t_summary: Dict[str, str] = {}

        for col in table.columns:
            if col in keep_set:
                t_plan[col] = ("keep", "explicit_keep")
                t_summary[col] = "keep"
                continue
            if col in key_set:
                t_plan[col] = ("pseudonymize", "key")
                t_summary[col] = "pseudonymize:key"
                continue
            if col in force_scrub:
                t_plan[col] = ("scrub_text", "free_text")
                t_summary[col] = "scrub_text:free_text"
                continue
            if col in force_mask:
                cat = finding_by_col[col].category if col in finding_by_col else "generic"
                t_plan[col] = ("pseudonymize", cat)
                t_summary[col] = f"pseudonymize:{cat}"
                continue
            if col in config.jitter:
                t_plan[col] = ("jitter", "amount")
                t_summary[col] = f"jitter:{config.jitter[col]:.2%}"
                continue

            f = finding_by_col.get(col)
            if f is None:
                t_plan[col] = ("keep", "safe")
                t_summary[col] = "keep"
            elif f.category in PII_CATEGORIES:
                t_plan[col] = ("pseudonymize", f.category)
                t_summary[col] = f"pseudonymize:{f.category}"
            elif f.category == "free_text":
                t_plan[col] = ("scrub_text", "free_text")
                t_summary[col] = "scrub_text:free_text"
            elif f.category == "amount" and config.jitter_amounts > 0:
                t_plan[col] = ("jitter", "amount")
                t_summary[col] = f"jitter:{config.jitter_amounts:.2%}"
            elif f.category == "date" and config.shift_dates_days != 0:
                t_plan[col] = ("shift_date", "date")
                t_summary[col] = f"shift_date:+/-{abs(config.shift_dates_days)}d"
            else:
                t_plan[col] = ("keep", f.category)
                t_summary[col] = "keep"

        plans[table.name] = t_plan
        column_actions_summary[table.name] = t_summary

    warnings: List[str] = []
    all_source_cols = {c for t in tables for c in t.columns}
    configured_sensitive = sorted(key_set | force_mask | force_scrub)
    for col in configured_sensitive:
        if col not in all_source_cols:
            warnings.append(
                f"Configured sensitive/free-text column '{col}' was not found in any source table and was skipped."
            )
        elif col in keep_set:
            warnings.append(
                f"Configured sensitive/free-text column '{col}' was overridden by keep_columns and was skipped."
            )

    return scans, plans, column_actions_summary, warnings


class MaskingEngine:
    """Deterministic multi-table pseudonymization engine."""

    def __init__(self, config: MaskConfig):
        self.config = config
        self.salt = config.salt or secrets.token_hex(16)
        self.salt_bytes = self.salt.encode("utf-8")
        # Forward map: (namespace, raw_value) -> masked_value
        self._forward: Dict[Tuple[str, str], str] = {}
        # Reverse map: masked_value -> raw_value (for reversible vault / unmask)
        self._reverse: Dict[str, str] = {}
        # Raw -> masked lookup for inline free-text replacement (longest-first)
        self._entity_replacements: Dict[str, str] = {}
        # Raw sensitive values from input tables that must never be emitted as pseudonyms
        self._forbidden_raw: Set[str] = set()

    def _digest(self, namespace: str, value: str) -> bytes:
        msg = f"{namespace}::{value}".encode("utf-8")
        return hmac.new(self.salt_bytes, msg, hashlib.sha256).digest()

    def _digest_int(self, namespace: str, value: str) -> int:
        return int.from_bytes(self._digest(namespace, value)[:8], "big")

    def _digest_unit_float(self, namespace: str, value: str) -> float:
        """Deterministic float in [-1.0, +1.0]."""
        raw_int = self._digest_int(namespace, value)
        return (raw_int / ((1 << 64) - 1)) * 2.0 - 1.0

    def pseudonymize(self, category: str, value: str, key_namespace: Optional[str] = None) -> str:
        raw = value.strip()
        if not raw:
            return value

        # Shared namespace for declared join keys so identical values across tables map identically
        ns = f"key:{key_namespace}" if key_namespace else f"cat:{category}"
        cache_key = (ns, raw)
        if cache_key in self._forward:
            return self._forward[cache_key]

        style = self.config.style
        masked = ""
        for attempt in range(16):
            seed_val = raw if attempt == 0 else f"{raw}#collision#{attempt}"
            h = self._digest(ns, seed_val)
            hex_short = h.hex()[:8].upper()
            n1 = int.from_bytes(h[0:4], "big")
            n2 = int.from_bytes(h[4:8], "big")
            n3 = int.from_bytes(h[8:12], "big")

            if category == "email":
                local = f"user_{h.hex()[:8]}"
                if self.config.preserve_domain and "@" in raw:
                    domain = raw.split("@", 1)[1].lower()
                else:
                    domain = "example.invalid"
                candidate = f"{local}@{domain}"
            elif category == "phone":
                mid = 100 + (n1 % 100)  # 0100..0199
                tail = n2 % 10000
                candidate = f"+1-555-0{mid}-{tail:04d}"
            elif category == "ip_address":
                net = "192.0.2" if (n1 % 2 == 0) else "198.51.100"
                host = 1 + (n2 % 253)
                candidate = f"{net}.{host}"
            elif category == "ssn":
                p1 = 900 + (n1 % 99)
                p2 = 10 + (n2 % 89)
                p3 = 1000 + (n3 % 8999)
                candidate = f"{p1}-{p2}-{p3}"
            elif category == "credit_card":
                candidate = f"CARD-MASKED-{hex_short[:4]}-{hex_short[4:8]}"
            elif category == "person_name":
                if style == "token":
                    candidate = f"PERSON_{hex_short}"
                else:
                    first = FIRST_NAMES[n1 % len(FIRST_NAMES)]
                    last = LAST_NAMES[n2 % len(LAST_NAMES)]
                    candidate = f"{first} {last}"
                    if attempt >= 4:
                        candidate = f"{first} {last} ({hex_short[:4]})"
            elif category == "company":
                if style == "token":
                    candidate = f"ORG_{hex_short}"
                else:
                    p = COMPANY_PREFIX[n1 % len(COMPANY_PREFIX)]
                    s = COMPANY_SUFFIX[n2 % len(COMPANY_SUFFIX)]
                    candidate = f"{p} {s}"
                    if attempt >= 4:
                        candidate = f"{p} {s} {hex_short[:3]}"
            elif category == "address":
                if style == "token":
                    candidate = f"ADDR_{hex_short}"
                else:
                    num = 100 + (n1 % 8900)
                    st = STREET_NAMES[n2 % len(STREET_NAMES)]
                    st_type = STREET_TYPES[n3 % len(STREET_TYPES)]
                    candidate = f"{num} {st} {st_type}"
            elif category == "key":
                m_pref = PREFIX_ID_RE.match(raw)
                if m_pref:
                    candidate = f"{m_pref.group(1).upper()}{m_pref.group(2)}{hex_short[:6]}"
                elif raw.isdigit():
                    width = max(6, len(raw))
                    mod = 10 ** min(width, 12)
                    base_val = 10 ** (min(width, 12) - 1)
                    num_id = base_val + (n1 % (mod - base_val))
                    candidate = str(num_id)
                else:
                    candidate = f"KEY_{hex_short}"
            else:
                candidate = f"MASK_{hex_short}"

            # Reject candidate if it collides with another masked entity OR with any raw input value
            if candidate == raw:
                continue
            if candidate in self._forbidden_raw:
                continue
            if candidate in self._reverse and self._reverse[candidate] != raw:
                continue
            masked = candidate
            break
        if not masked:
            masked = f"{category.upper()}_{self._digest(ns, raw).hex()[:10].upper()}"

        self._forward[cache_key] = masked
        self._reverse[masked] = raw
        if len(raw) >= 4:
            self._entity_replacements[raw] = masked
        return masked

    def jitter_value(self, table_name: str, row_idx: int, col: str, raw: str, pct: float) -> Tuple[str, Optional[Tuple[float, float]]]:
        parsed = _parse_numeric(raw)
        if parsed is None or pct <= 0:
            return raw, None
        orig, prefix, decimals, has_commas = parsed
        unit = self._digest_unit_float(f"jitter:{table_name}:{col}", f"{row_idx}:{raw}")
        factor = 1.0 + (unit * pct)
        new_val = orig * factor
        formatted = _format_numeric(new_val, prefix, decimals, has_commas)
        # Re-parse formatted so audit stats match exact written output
        written_parsed = _parse_numeric(formatted)
        written_val = written_parsed[0] if written_parsed else new_val
        return formatted, (orig, written_val)

    def shift_date(self, value: str, entity_seed: str, max_days: int) -> str:
        s = value.strip()
        if not s or max_days == 0:
            return value
        # Support YYYY-MM-DD and YYYY-MM-DD[T ]HH:MM:SS
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(s[:19], fmt)
                span = 2 * abs(max_days) + 1
                offset = (self._digest_int("date_shift", entity_seed) % span) - abs(max_days)
                if offset == 0:
                    offset = 1
                shifted = dt + timedelta(days=offset)
                suffix = s[19:] if len(s) > 19 and fmt != "%Y-%m-%d" else ""
                return shifted.strftime(fmt) + suffix
            except ValueError:
                continue
        return value

    def scrub_free_text(self, text: str) -> str:
        if not text:
            return text
        out = text

        # 1. Replace any already-known entities (names, keys, emails) first, longest-first
        if self._entity_replacements:
            for raw_ent in sorted(self._entity_replacements.keys(), key=len, reverse=True):
                if raw_ent in out:
                    out = out.replace(raw_ent, self._entity_replacements[raw_ent])

        # 2. Regex-replace remaining embedded PII patterns deterministically,
        #    skipping tokens already pseudonymized in Pass 1 (present in self._reverse).
        def _mask_if_raw(cat: str, m: re.Match) -> str:
            tok = m.group(0)
            if tok in self._reverse:
                return tok
            return self.pseudonymize(cat, tok)

        out = EMAIL_RE.sub(lambda m: _mask_if_raw("email", m), out)
        out = SSN_RE.sub(lambda m: _mask_if_raw("ssn", m), out)
        out = IPV4_RE.sub(lambda m: _mask_if_raw("ip_address", m), out)
        out = IBAN_RE.sub(lambda m: _mask_if_raw("credit_card", m), out)

        def _repl_phone(m: re.Match) -> str:
            tok = m.group(0)
            if DATE_ISO_RE.match(tok.strip()) or tok in self._reverse:
                return tok
            return self.pseudonymize("phone", tok)

        out = PHONE_RE.sub(_repl_phone, out)

        def _repl_card(m: re.Match) -> str:
            tok = m.group(0)
            digits = re.sub(r"\D", "", tok)
            if luhn_valid(digits):
                return self.pseudonymize("credit_card", tok)
            return tok

        out = CARD_RE.sub(_repl_card, out)
        return out

    def process_tables(self, tables: List[TableData]) -> MaskResult:
        scans, plans, column_actions_summary, plan_warnings = build_column_plans(tables, self.config)

        # Pre-collect all raw values slated for pseudonymization so synthetic outputs never collide with raw data
        for table in tables:
            t_plan = plans[table.name]
            pseudo_cols = [c for c, (act, _) in t_plan.items() if act == "pseudonymize"]
            for row in table.rows:
                for col in pseudo_cols:
                    rv = row.get(col, "").strip()
                    if rv:
                        self._forbidden_raw.add(rv)

        # Pass 1: Pseudonymize all structured PII/key columns first so entity map is complete
        # before free-text columns are scrubbed in Pass 2.
        masked_tables: List[TableData] = []
        jitter_stats: Dict[Tuple[str, str], List[Tuple[float, float]]] = {}

        for table in tables:
            t_plan = plans[table.name]
            # Pick a primary key column present in this table for consistent per-entity date shifting
            date_key_col = next((k for k in self.config.keys if k in table.columns), None)
            new_rows: List[Dict[str, str]] = []

            for row_idx, row in enumerate(table.rows):
                new_row: Dict[str, str] = {}
                entity_seed = (
                    f"{date_key_col}:{row.get(date_key_col, '')}"
                    if date_key_col and row.get(date_key_col, "").strip()
                    else "global"
                )
                for col in table.columns:
                    val = row.get(col, "")
                    action, cat = t_plan[col]
                    if action == "pseudonymize":
                        key_ns = col if cat == "key" else None
                        new_row[col] = self.pseudonymize(cat, val, key_namespace=key_ns)
                    elif action == "jitter":
                        pct = self.config.jitter.get(col, self.config.jitter_amounts)
                        j_val, pair = self.jitter_value(table.name, row_idx, col, val, pct)
                        new_row[col] = j_val
                        if pair is not None:
                            jitter_stats.setdefault((table.name, col), []).append(pair)
                    elif action == "shift_date":
                        new_row[col] = self.shift_date(val, entity_seed, self.config.shift_dates_days)
                    else:
                        new_row[col] = val
                new_rows.append(new_row)

            masked_tables.append(
                TableData(
                    name=table.name,
                    path=table.path,
                    fmt=table.fmt,
                    columns=list(table.columns),
                    rows=new_rows,
                    sheet_name=table.sheet_name,
                    workbook_name=table.workbook_name,
                )
            )

        # Pass 2: Scrub free-text columns using complete cross-table entity map + regexes
        for m_table in masked_tables:
            t_plan = plans[m_table.name]
            scrub_cols = [c for c, (act, _) in t_plan.items() if act == "scrub_text"]
            if not scrub_cols:
                continue
            for row in m_table.rows:
                for col in scrub_cols:
                    row[col] = self.scrub_free_text(row.get(col, ""))

        # Compute Join Integrity Checks across all declared keys
        join_checks: List[JoinIntegrityCheck] = []
        for kcol in self.config.keys:
            src_sets: List[Set[str]] = []
            msk_sets: List[Set[str]] = []
            participating: List[str] = []
            for s_t, m_t in zip(tables, masked_tables):
                if kcol in s_t.columns:
                    participating.append(s_t.name)
                    src_sets.append({r.get(kcol, "").strip() for r in s_t.rows if r.get(kcol, "").strip()})
                    msk_sets.append({r.get(kcol, "").strip() for r in m_t.rows if r.get(kcol, "").strip()})
            if participating:
                src_union = set().union(*src_sets)
                msk_union = set().union(*msk_sets)
                src_inter = set.intersection(*src_sets) if len(src_sets) > 1 else src_union
                msk_inter = set.intersection(*msk_sets) if len(msk_sets) > 1 else msk_union
                join_checks.append(
                    JoinIntegrityCheck(
                        key_column=kcol,
                        tables=participating,
                        source_distinct_union=len(src_union),
                        masked_distinct_union=len(msk_union),
                        source_intersection=len(src_inter),
                        masked_intersection=len(msk_inter),
                        preserved=(len(src_union) == len(msk_union) and len(src_inter) == len(msk_inter)),
                    )
                )

        # Compute Jitter Summaries
        jitter_summaries: List[JitterSummary] = []
        for (tname, col), pairs in sorted(jitter_stats.items()):
            src_sum = sum(p[0] for p in pairs)
            msk_sum = sum(p[1] for p in pairs)
            sum_delta = ((msk_sum - src_sum) / src_sum * 100.0) if src_sum != 0 else 0.0
            max_row_delta = max(
                (abs(p[1] - p[0]) / abs(p[0]) * 100.0) if p[0] != 0 else 0.0
                for p in pairs
            )
            jitter_summaries.append(
                JitterSummary(
                    table=tname,
                    column=col,
                    count=len(pairs),
                    source_sum=round(src_sum, 2),
                    masked_sum=round(msk_sum, 2),
                    sum_delta_pct=round(sum_delta, 3),
                    max_row_delta_pct=round(max_row_delta, 3),
                )
            )

        # Verify no verbatim residual matches from inspected columns remain in masked outputs
        leak_check = verify_no_leaks(
            tables,
            masked_tables,
            plans=plans,
            config=self.config,
            auto_infer_keys=False,
            extra_warnings=plan_warnings,
        )

        salt_fp = hashlib.sha256(self.salt_bytes).hexdigest()[:12]
        vault = {
            "version": "1.0",
            "salt_fingerprint": salt_fp,
            "keys": list(self.config.keys),
            "reverse_map": dict(sorted(self._reverse.items())),
        }

        return MaskResult(
            masked_tables=masked_tables,
            scans=scans,
            column_actions=column_actions_summary,
            join_checks=join_checks,
            jitter_summaries=jitter_summaries,
            leak_check=leak_check,
            vault=vault,
            salt_fingerprint=salt_fp,
        )


def _match_source_to_masked_tables(
    source_tables: List[TableData],
    masked_tables: List[TableData],
) -> Tuple[Dict[str, TableData], List[str]]:
    """
    Match each source table/sheet to its corresponding masked table/sheet.
    Supports exact name matching, renamed single-workbook sheet matching, and
    renamed single-file matching. Returns (matched_map, missing_names).
    """
    masked_by_name = {m.name: m for m in masked_tables}
    matched: Dict[str, TableData] = {}
    missing: List[str] = []

    src_workbooks = {t.workbook_name for t in source_tables if t.workbook_name}
    msk_workbooks = {t.workbook_name for t in masked_tables if t.workbook_name}
    single_wb_rename = (
        len(src_workbooks) == 1
        and len(msk_workbooks) == 1
        and all(t.sheet_name is not None for t in source_tables)
        and all(t.sheet_name is not None for t in masked_tables)
    )
    masked_by_sheet = {m.sheet_name: m for m in masked_tables if m.sheet_name is not None}

    single_file_rename = (
        len(source_tables) == 1
        and len(masked_tables) == 1
        and source_tables[0].sheet_name is None
        and masked_tables[0].sheet_name is None
    )

    for s_t in source_tables:
        if s_t.name in masked_by_name:
            matched[s_t.name] = masked_by_name[s_t.name]
        elif single_wb_rename and s_t.sheet_name in masked_by_sheet:
            matched[s_t.name] = masked_by_sheet[s_t.sheet_name]
        elif single_file_rename:
            matched[s_t.name] = masked_tables[0]
        else:
            missing.append(s_t.name)

    return matched, missing


def verify_no_leaks(
    source_tables: List[TableData],
    masked_tables: List[TableData],
    plans: Optional[Dict[str, Dict[str, Tuple[str, str]]]] = None,
    config: Optional[MaskConfig] = None,
    auto_infer_keys: bool = True,
    extra_warnings: Optional[List[str]] = None,
) -> LeakCheckResult:
    """
    Check that exact raw values from inspected structured sensitive columns and
    regex-detected free-text tokens do not appear verbatim in masked outputs.

    Fail-closed design: never returns status="pass" (passed=True) when zero
    sensitive values were checked, when no relevant sensitive/free-text columns
    were evaluated, when a source table/sheet is missing from masked_tables, or
    when a configured sensitive/free-text column was skipped.
    """
    warnings: List[str] = list(extra_warnings or [])

    if plans is None:
        if config is None:
            inferred_keys = infer_shared_keys(source_tables) if auto_infer_keys else []
            effective_cfg = MaskConfig(keys=inferred_keys)
        else:
            keys = list(config.keys)
            if not keys and auto_infer_keys:
                keys = infer_shared_keys(source_tables)
            effective_cfg = MaskConfig(
                keys=keys,
                mask_columns=list(config.mask_columns),
                keep_columns=list(config.keep_columns),
                scrub_columns=list(config.scrub_columns),
                jitter=dict(config.jitter),
                jitter_amounts=config.jitter_amounts,
                shift_dates_days=config.shift_dates_days,
                style=config.style,
                preserve_domain=config.preserve_domain,
            )
        _, plans, _, plan_warnings = build_column_plans(source_tables, effective_cfg)
        warnings.extend(plan_warnings)
    else:
        if config is not None:
            all_source_cols = {c for t in source_tables for c in t.columns}
            configured_sensitive = sorted(
                set(config.keys) | set(config.mask_columns) | set(config.scrub_columns)
            )
            for col in configured_sensitive:
                if col not in all_source_cols:
                    msg = f"Configured sensitive/free-text column '{col}' was not found in any source table and was skipped."
                    if msg not in warnings:
                        warnings.append(msg)
                else:
                    checked_anywhere = any(
                        plans.get(t.name, {}).get(col, ("keep", ""))[0] in {"pseudonymize", "scrub_text"}
                        for t in source_tables
                        if col in t.columns
                    )
                    if not checked_anywhere:
                        msg = f"Configured sensitive/free-text column '{col}' was skipped by the active column plan."
                        if msg not in warnings:
                            warnings.append(msg)

    matched_tables, missing_tables = _match_source_to_masked_tables(source_tables, masked_tables)
    for m_name in missing_tables:
        warnings.append(
            f"Source table/sheet '{m_name}' is missing from masked output and could not be verified."
        )

    sensitive_raw: Set[str] = set()
    short_raw_by_col: Dict[Tuple[str, str], Set[str]] = {}
    checked_columns: Dict[str, List[str]] = {}
    checked_free_text_columns: Dict[str, List[str]] = {}

    for s_t in source_tables:
        t_plan = plans.get(s_t.name, {})
        pseudo_cols = [c for c in s_t.columns if t_plan.get(c, ("keep", ""))[0] == "pseudonymize"]
        scrub_cols = [c for c in s_t.columns if t_plan.get(c, ("keep", ""))[0] == "scrub_text"]

        if pseudo_cols:
            checked_columns[s_t.name] = pseudo_cols
        if scrub_cols:
            checked_free_text_columns[s_t.name] = scrub_cols

        matched_m = matched_tables.get(s_t.name)
        if matched_m is not None:
            masked_col_set = set(matched_m.columns)
            for col in pseudo_cols + scrub_cols:
                if col not in masked_col_set:
                    warnings.append(
                        f"Column '{col}' from source '{s_t.name}' is missing from masked output '{matched_m.name}'."
                    )

        for row in s_t.rows:
            for col in pseudo_cols:
                v = row.get(col, "").strip()
                if not v:
                    continue
                if len(v) >= 4:
                    sensitive_raw.add(v)
                else:
                    short_raw_by_col.setdefault((s_t.name, col), set()).add(v)

            for col in scrub_cols:
                cell = row.get(col, "")
                if not cell:
                    continue
                for _, token in detect_pii_in_text(cell):
                    tok = token.strip()
                    if not tok:
                        continue
                    if len(tok) >= 4:
                        sensitive_raw.add(tok)
                    else:
                        short_raw_by_col.setdefault((s_t.name, col), set()).add(tok)

    short_value_count = sum(len(vs) for vs in short_raw_by_col.values())
    total_checked_values = len(sensitive_raw) + short_value_count

    secret_patterns = [
        (s, re.compile(rf"(?<![A-Za-z0-9]){re.escape(s)}(?![A-Za-z0-9])"))
        for s in sensitive_raw
    ]

    leaks: List[Dict[str, str]] = []

    for m_t in masked_tables:
        for r_idx, row in enumerate(m_t.rows, start=1):
            for col, cell in row.items():
                if not cell:
                    continue
                for secret, pat in secret_patterns:
                    if secret in cell and pat.search(cell):
                        leaks.append(
                            {
                                "table": m_t.name,
                                "row": str(r_idx),
                                "column": col,
                                "detail": f"Masked cell still contains exact raw value of length {len(secret)}",
                            }
                        )
                        if len(leaks) >= 25:
                            break
                if len(leaks) >= 25:
                    break
            if len(leaks) >= 25:
                break
        if len(leaks) >= 25:
            break

    if len(leaks) < 25 and short_raw_by_col:
        for (src_name, col), short_vals in short_raw_by_col.items():
            m_t = matched_tables.get(src_name)
            if m_t is None or col not in m_t.columns:
                continue
            for r_idx, row in enumerate(m_t.rows, start=1):
                cell_val = row.get(col, "").strip()
                if cell_val in short_vals:
                    leaks.append(
                        {
                            "table": m_t.name,
                            "row": str(r_idx),
                            "column": col,
                            "detail": f"Masked cell matches exact short raw value of length {len(cell_val)}",
                        }
                    )
                    if len(leaks) >= 25:
                        break
            if len(leaks) >= 25:
                break

    if not checked_columns and not checked_free_text_columns:
        warnings.append(
            "No sensitive or free-text columns were classified for verification."
        )
    if total_checked_values == 0:
        warnings.append(
            "Zero non-empty raw sensitive values were found to test (note: free-text verification checks structured entities and standard regex patterns, not standalone prose names)."
        )

    if leaks:
        status = "fail"
        passed = False
    elif warnings:
        status = "inconclusive"
        passed = False
    else:
        status = "pass"
        passed = True

    return LeakCheckResult(
        passed=passed,
        checked_values=total_checked_values,
        leaks_found=leaks,
        status=status,
        checked_columns=checked_columns,
        checked_free_text_columns=checked_free_text_columns,
        warnings=warnings,
    )


def unmask_rows(
    table: TableData,
    vault: Dict[str, Any],
    columns: Optional[List[str]] = None,
) -> Tuple[TableData, int]:
    """
    Replace pseudonymized tokens inside a table (including free-text cells) back
    to original values using a local vault file.
    """
    reverse_map: Dict[str, str] = vault.get("reverse_map", {})
    if not reverse_map:
        return table, 0

    target_cols = set(columns) if columns else set(table.columns)
    ordered_tokens = sorted(reverse_map.keys(), key=len, reverse=True)
    replacements_made = 0
    new_rows: List[Dict[str, str]] = []

    for row in table.rows:
        new_row = dict(row)
        for col in table.columns:
            if col not in target_cols:
                continue
            val = new_row.get(col, "")
            if not val:
                continue
            if val in reverse_map:
                new_row[col] = reverse_map[val]
                replacements_made += 1
            else:
                updated = val
                for tok in ordered_tokens:
                    if tok in updated:
                        updated = updated.replace(tok, reverse_map[tok])
                        replacements_made += 1
                new_row[col] = updated
        new_rows.append(new_row)

    return (
        TableData(
            name=table.name,
            path=table.path,
            fmt=table.fmt,
            columns=list(table.columns),
            rows=new_rows,
            sheet_name=table.sheet_name,
            workbook_name=table.workbook_name,
        ),
        replacements_made,
    )
