"""
Join-preserving, deterministic pseudonymization, numeric jitter, date shifting,
free-text scrubbing, leak verification, and reversible vault engine.
"""

import hashlib
import hmac
import json
import math
import re
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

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
from .matcher import (
    EntityEntry,
    EntityMatcher,
    is_eligible_for_free_text,
    is_short_entity_case_sensitive,
)
from .numeric import (
    DEFAULT_ROUNDING,
    ParsedNumeric,
    format_numeric,
    parse_numeric,
    validate_jitter_fraction,
    validate_number_format,
)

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
    number_format: str = "dot"  # "dot" | "comma" | "indian" | "auto"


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
    source_sum: Optional[float]
    masked_sum: Optional[float]
    sum_delta_pct: Optional[float]
    max_row_delta_pct: Optional[float]
    skipped_unparsed: int = 0
    warnings: List[str] = field(default_factory=list)
    sum_overflow: bool = False
    source_sum_decimal: Optional[str] = None
    masked_sum_decimal: Optional[str] = None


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
    warnings: List[str] = field(default_factory=list)


MAX_JITTER_WARNINGS_PER_COL = 5


def _format_overflow_decimal(val: Decimal) -> str:
    """Format a finite Decimal that exceeds IEEE-754 float64 range as a compact string."""
    with localcontext() as ctx:
        ctx.prec = max(60, abs(val.adjusted()) + 20)
        return format(val.normalize(), "E")


def _decimal_to_summary_float(
    val: Decimal,
    places: int = 2,
) -> Tuple[Optional[float], Optional[str]]:
    """
    Round a finite Decimal with ROUND_HALF_EVEN and convert to a finite IEEE-754 float.
    If the finite Decimal exceeds float64 range (where Python's float() would silently
    produce inf/-inf or raise OverflowError), returns (None, compact_decimal_str)
    so Infinity is never emitted in JitterSummary or JSON audit reports.
    """
    if not val.is_finite():
        return None, None
    if val != 0 and val.adjusted() > 308:
        return None, _format_overflow_decimal(val)
    with localcontext() as ctx:
        est = max(0, abs(val.adjusted()) + 1) if val != 0 else 1
        ctx.prec = max(60, est + places + 20)
        rounded = val.quantize(Decimal(1).scaleb(-places), rounding=DEFAULT_ROUNDING)
        if rounded == 0:
            return 0.0, None
    try:
        out = float(rounded)
    except OverflowError:
        return None, _format_overflow_decimal(val)
    if not math.isfinite(out):
        return None, _format_overflow_decimal(val)
    return out, None


def _parse_numeric(
    val: str,
    number_format: str = "dot",
) -> Optional[ParsedNumeric]:
    """Compatibility helper delegating to exact Decimal parse_numeric()."""
    parsed, _ = parse_numeric(val, number_format=number_format)
    return parsed


def _format_numeric(
    val: Union[Decimal, int, float],
    parsed: ParsedNumeric,
) -> str:
    """Compatibility helper delegating to exact Decimal format_numeric()."""
    return format_numeric(val, parsed, rounding=DEFAULT_ROUNDING)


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

    validate_number_format(config.number_format)
    scans: List[TableScan] = [
        scan_table(t, explicit_keys=config.keys, number_format=config.number_format)
        for t in tables
    ]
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
        validate_number_format(config.number_format)
        validate_jitter_fraction(config.jitter_amounts, label="jitter_amounts")
        for col_name, frac in config.jitter.items():
            validate_jitter_fraction(frac, label=col_name)
        self.config = config
        self.salt = config.salt or secrets.token_hex(16)
        self.salt_bytes = self.salt.encode("utf-8")
        # Forward map: (namespace, raw_value) -> masked_value
        self._forward: Dict[Tuple[str, str], str] = {}
        # Reverse map: masked_value -> raw_value (for reversible vault / unmask)
        self._reverse: Dict[str, str] = {}
        # Raw -> masked lookup (kept for backward compatibility) + typed entries for shared single-pass matcher
        self._entity_replacements: Dict[str, str] = {}
        self._entity_entries: List[EntityEntry] = []
        self._entity_matcher: Optional[EntityMatcher] = None
        self._short_key_excluded_count: int = 0
        self.warnings: List[str] = []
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

    def _digest_unit_decimal(self, namespace: str, value: str) -> Decimal:
        """Deterministic exact Decimal ratio in [-1, +1] using existing 64-bit HMAC seed."""
        raw_int = self._digest_int(namespace, value)
        with localcontext() as ctx:
            ctx.prec = 60
            return (Decimal(raw_int) / Decimal((1 << 64) - 1)) * Decimal(2) - Decimal(1)

    def pseudonymize(
        self,
        category: str,
        value: str,
        key_namespace: Optional[str] = None,
        register_for_freetext: bool = True,
    ) -> str:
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
        if register_for_freetext:
            if is_eligible_for_free_text(raw):
                self._entity_replacements[raw] = masked
                self._entity_entries.append(
                    EntityEntry(
                        raw=raw,
                        replacement=masked,
                        category=category,
                        case_sensitive=is_short_entity_case_sensitive(raw, category),
                    )
                )
                self._entity_matcher = None
            elif category == "key":
                self._short_key_excluded_count += 1
        return masked

    def _jitter_cell(
        self,
        table_name: str,
        row_idx: int,
        col: str,
        raw: str,
        pct: Union[int, float, Decimal],
    ) -> Tuple[str, Optional[Tuple[Decimal, Decimal]], Optional[str], str]:
        """
        Apply exact Decimal jitter to a single cell.
        Returns (output_str, (orig_decimal, written_decimal) | None, skip_reason | None, detected_format).
        """
        pct_dec = validate_jitter_fraction(pct, label=col)
        parsed, skip_reason = parse_numeric(raw, number_format=self.config.number_format)
        if parsed is None:
            return raw, None, skip_reason, "neutral"
        if pct_dec == 0:
            return raw, None, None, parsed.detected_format

        unit = self._digest_unit_decimal(f"jitter:{table_name}:{col}", f"{row_idx}:{raw}")
        with localcontext() as ctx:
            est_digits = max(0, abs(parsed.value.adjusted()) + 1) if parsed.value != 0 else 1
            ctx.prec = max(60, est_digits + parsed.decimals + 30)
            factor = Decimal("1") + (unit * pct_dec)
            new_val = parsed.value * factor

        formatted = format_numeric(new_val, parsed, rounding=DEFAULT_ROUNDING)
        if self.config.number_format == "auto":
            reparse_mode = parsed.detected_format if parsed.detected_format != "neutral" else "dot"
        else:
            reparse_mode = self.config.number_format
        written_parsed, _ = parse_numeric(formatted, number_format=reparse_mode)
        written_val = written_parsed.value if written_parsed is not None else new_val
        return formatted, (parsed.value, written_val), None, parsed.detected_format

    def jitter_value_decimal(
        self,
        table_name: str,
        row_idx: int,
        col: str,
        raw: str,
        pct: Union[int, float, Decimal],
    ) -> Tuple[str, Optional[Tuple[Decimal, Decimal]]]:
        """
        Apply deterministic Decimal jitter to a single cell and return exact Decimal values.
        Safe for values beyond IEEE-754 float64 range without precision loss or overflow.
        """
        formatted, pair, _, _ = self._jitter_cell(table_name, row_idx, col, raw, pct)
        return formatted, pair

    def jitter_value(
        self,
        table_name: str,
        row_idx: int,
        col: str,
        raw: str,
        pct: float,
    ) -> Tuple[str, Optional[Tuple[float, float]]]:
        """
        Apply deterministic Decimal jitter to a single cell.
        Preserves backward-compatible return signature (formatted_str, (orig_float, written_float) | None).
        Raises OverflowError rather than silently returning Infinity when a finite Decimal
        cannot be represented as a finite IEEE-754 float64; use jitter_value_decimal() instead.
        """
        formatted, pair, _, _ = self._jitter_cell(table_name, row_idx, col, raw, pct)
        if pair is None:
            return formatted, None
        orig_dec, written_dec = pair
        try:
            orig_f = float(orig_dec)
            written_f = float(written_dec)
        except OverflowError as exc:
            raise OverflowError(
                "Finite Decimal value exceeds IEEE-754 float64 range and cannot be returned as a float "
                "by jitter_value(); use jitter_value_decimal() or process_tables() instead."
            ) from exc
        if not (math.isfinite(orig_f) and math.isfinite(written_f)):
            raise OverflowError(
                "Finite Decimal value exceeds IEEE-754 float64 range and cannot be returned as a float "
                "by jitter_value(); use jitter_value_decimal() or process_tables() instead."
            )
        return formatted, (orig_f, written_f)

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

    def _get_entity_matcher(self) -> EntityMatcher:
        """Build and cache the single-pass EntityMatcher once from collected structured entities."""
        if self._entity_matcher is None:
            self._entity_matcher = EntityMatcher.build(self._entity_entries)
            self.warnings = list(self._entity_matcher.warnings)
            if self._short_key_excluded_count > 0:
                self.warnings.append(
                    f"Excluded {self._short_key_excluded_count} single-character declared join key(s) "
                    "from free-text scrubbing to avoid corrupting ordinary prose (structured key columns remain masked)."
                )
        return self._entity_matcher

    def scrub_free_text(self, text: str) -> str:
        if not text:
            return text
        out = text

        # 1. Single-pass, token-bounded, case/whitespace-aware replacement of structured entities.
        #    Newly inserted pseudonyms are never reprocessed in this pass.
        if self._entity_entries:
            matcher = self._get_entity_matcher()
            out, _ = matcher.replace(out)

        # 2. Regex-replace remaining embedded PII patterns deterministically,
        #    skipping tokens already pseudonymized in Pass 1 (present in self._reverse).
        #    Pass register_for_freetext=False so Pass 2 never invalidates the cached matcher.
        def _mask_if_raw(cat: str, m: re.Match) -> str:
            tok = m.group(0)
            if tok in self._reverse:
                return tok
            return self.pseudonymize(cat, tok, register_for_freetext=False)

        if "@" in out:
            out = EMAIL_RE.sub(lambda m: _mask_if_raw("email", m), out)
        out = SSN_RE.sub(lambda m: _mask_if_raw("ssn", m), out)
        out = IPV4_RE.sub(lambda m: _mask_if_raw("ip_address", m), out)
        out = IBAN_RE.sub(lambda m: _mask_if_raw("credit_card", m), out)

        def _repl_phone(m: re.Match) -> str:
            tok = m.group(0)
            if DATE_ISO_RE.match(tok.strip()) or tok in self._reverse:
                return tok
            return self.pseudonymize("phone", tok, register_for_freetext=False)

        out = PHONE_RE.sub(_repl_phone, out)

        def _repl_card(m: re.Match) -> str:
            tok = m.group(0)
            if tok in self._reverse:
                return tok
            digits = re.sub(r"\D", "", tok)
            if luhn_valid(digits):
                return self.pseudonymize("credit_card", tok, register_for_freetext=False)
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
        jitter_stats: Dict[Tuple[str, str], List[Tuple[Decimal, Decimal]]] = {}
        jitter_skips: Dict[Tuple[str, str], List[Tuple[int, str]]] = {}
        jitter_formats_seen: Dict[Tuple[str, str], Set[str]] = {}
        jitter_cols_active: Set[Tuple[str, str]] = set()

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
                        jitter_cols_active.add((table.name, col))
                        j_val, pair, skip_reason, det_fmt = self._jitter_cell(
                            table.name, row_idx, col, val, pct
                        )
                        new_row[col] = j_val
                        if pair is not None:
                            jitter_stats.setdefault((table.name, col), []).append(pair)
                        if det_fmt != "neutral":
                            jitter_formats_seen.setdefault((table.name, col), set()).add(det_fmt)
                        if skip_reason is not None:
                            jitter_skips.setdefault((table.name, col), []).append((row_idx + 1, skip_reason))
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
                    delimiter=table.delimiter,
                    encoding=table.encoding,
                )
            )

        # Build the shared single-pass entity matcher once after Pass 1 completes
        if self._entity_entries or self._short_key_excluded_count:
            self._get_entity_matcher()

        # Pass 2: Scrub free-text columns using the cached single-pass matcher + regexes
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

        # Compute Jitter Summaries using exact Decimal accumulation and overflow/privacy protection
        jitter_summaries: List[JitterSummary] = []
        all_jitter_keys = sorted(set(jitter_stats.keys()) | set(jitter_skips.keys()))
        for tname, col in all_jitter_keys:
            pairs = jitter_stats.get((tname, col), [])
            skips = jitter_skips.get((tname, col), [])
            seen_fmts = jitter_formats_seen.get((tname, col), set())

            with localcontext() as ctx:
                max_exp = 1
                for p0, p1 in pairs:
                    if p0 != 0:
                        max_exp = max(max_exp, abs(p0.adjusted()))
                    if p1 != 0:
                        max_exp = max(max_exp, abs(p1.adjusted()))
                ctx.prec = max(60, max_exp + 30)
                src_sum = sum((p[0] for p in pairs), Decimal("0"))
                msk_sum = sum((p[1] for p in pairs), Decimal("0"))
                sum_delta = (
                    ((msk_sum - src_sum) / src_sum) * Decimal("100")
                    if src_sum != 0
                    else Decimal("0")
                )
                if pairs:
                    max_row_delta = max(
                        (
                            (abs(p[1] - p[0]) / abs(p[0])) * Decimal("100")
                            if p[0] != 0
                            else Decimal("0")
                        )
                        for p in pairs
                    )
                else:
                    max_row_delta = Decimal("0")

            src_sum_f, src_sum_dec = _decimal_to_summary_float(src_sum, places=2)
            msk_sum_f, msk_sum_dec = _decimal_to_summary_float(msk_sum, places=2)
            sum_delta_f, _ = _decimal_to_summary_float(sum_delta, places=3)
            max_row_delta_f, _ = _decimal_to_summary_float(max_row_delta, places=3)
            sum_overflow = (src_sum_f is None) or (msk_sum_f is None)

            col_warnings: List[str] = []
            if sum_overflow:
                col_warnings.append(
                    f"table '{tname}', column '{col}': aggregate Decimal sum exceeds IEEE-754 float64 range; "
                    f"float summary sum(s) set to null "
                    f"(exact Decimal sum available in source_sum_decimal/masked_sum_decimal)"
                )
            if self.config.number_format == "auto" and len(seen_fmts) > 1:
                col_warnings.append(
                    f"table '{tname}', column '{col}': mixed numeric conventions detected "
                    f"({', '.join(sorted(seen_fmts))}) under number_format='auto'; "
                    f"unambiguous cells were formatted per-cell and ambiguous values were left unchanged"
                )
            if skips:
                total_skips = len(skips)
                col_warnings.append(
                    f"table '{tname}', column '{col}': left {total_skips} non-empty value(s) unchanged "
                    f"under number_format='{self.config.number_format}' (total skipped: {total_skips})"
                )
                for r_num, reason in skips[:MAX_JITTER_WARNINGS_PER_COL]:
                    col_warnings.append(
                        f"table '{tname}', column '{col}', row {r_num}: skipped ({reason})"
                    )
                if total_skips > MAX_JITTER_WARNINGS_PER_COL:
                    omitted = total_skips - MAX_JITTER_WARNINGS_PER_COL
                    col_warnings.append(
                        f"table '{tname}', column '{col}': {omitted} additional skipped row(s) omitted "
                        f"(total skipped: {total_skips})"
                    )

            jitter_summaries.append(
                JitterSummary(
                    table=tname,
                    column=col,
                    count=len(pairs),
                    source_sum=src_sum_f,
                    masked_sum=msk_sum_f,
                    sum_delta_pct=sum_delta_f,
                    max_row_delta_pct=max_row_delta_f,
                    skipped_unparsed=len(skips),
                    warnings=col_warnings,
                    sum_overflow=sum_overflow,
                    source_sum_decimal=src_sum_dec if sum_overflow else None,
                    masked_sum_decimal=msk_sum_dec if sum_overflow else None,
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
            warnings=list(self.warnings),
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
                number_format=config.number_format,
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

    exact_sensitive_set: Set[str] = set()
    verify_entries: List[EntityEntry] = []
    seen_verify_entries: Set[Tuple[str, str, bool]] = set()
    short_exact_by_col: Dict[Tuple[str, str], Set[str]] = {}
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
                _, cat = t_plan.get(col, ("pseudonymize", "generic"))
                if is_eligible_for_free_text(v):
                    exact_sensitive_set.add(v)
                    cs = is_short_entity_case_sensitive(v, cat)
                    ekey = (v, cat, cs)
                    if ekey not in seen_verify_entries:
                        seen_verify_entries.add(ekey)
                        verify_entries.append(
                            EntityEntry(raw=v, replacement="", category=cat, case_sensitive=cs)
                        )
                else:
                    short_exact_by_col.setdefault((s_t.name, col), set()).add(v)

            for col in scrub_cols:
                cell = row.get(col, "")
                if not cell:
                    continue
                for pii_type, token in detect_pii_in_text(cell):
                    tok = token.strip()
                    if not tok:
                        continue
                    if is_eligible_for_free_text(tok):
                        exact_sensitive_set.add(tok)
                        cs = is_short_entity_case_sensitive(tok, pii_type)
                        ekey = (tok, pii_type, cs)
                        if ekey not in seen_verify_entries:
                            seen_verify_entries.add(ekey)
                            verify_entries.append(
                                EntityEntry(raw=tok, replacement="", category=pii_type, case_sensitive=cs)
                            )
                    else:
                        short_exact_by_col.setdefault((s_t.name, col), set()).add(tok)

    short_value_count = sum(len(vs) for vs in short_exact_by_col.values())
    total_checked_values = len(exact_sensitive_set) + short_value_count

    verify_matcher = EntityMatcher.build(verify_entries)
    leaks: List[Dict[str, str]] = []

    for m_t in masked_tables:
        for r_idx, row in enumerate(m_t.rows, start=1):
            for col, cell in row.items():
                if not cell:
                    continue
                stripped = cell.strip()
                # Fast O(1) exact set lookup for full-cell matches first
                if stripped in exact_sensitive_set:
                    leaks.append(
                        {
                            "table": m_t.name,
                            "row": str(r_idx),
                            "column": col,
                            "detail": f"Masked cell still contains exact raw value of length {len(stripped)}",
                        }
                    )
                    if len(leaks) >= 25:
                        break
                    continue
                # Single-pass, token-bounded, case/whitespace-aware scan for embedded or variant matches
                hit = verify_matcher.find_first(cell)
                if hit is not None:
                    leaks.append(
                        {
                            "table": m_t.name,
                            "row": str(r_idx),
                            "column": col,
                            "detail": f"Masked cell still contains raw sensitive value of length {len(hit.matched_text)}",
                        }
                    )
                    if len(leaks) >= 25:
                        break
            if len(leaks) >= 25:
                break
        if len(leaks) >= 25:
            break

    # Check 1-character raw values strictly within their originating structured column via O(1) set lookup
    if len(leaks) < 25 and short_exact_by_col:
        for (src_name, col), short_vals in short_exact_by_col.items():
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
    unmask_matcher = EntityMatcher.build(
        EntityEntry(raw=tok, replacement=orig, category="vault", case_sensitive=True)
        for tok, orig in reverse_map.items()
        if tok
    )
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
                updated, cnt = unmask_matcher.replace(val)
                if cnt > 0:
                    new_row[col] = updated
                    replacements_made += cnt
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
            delimiter=table.delimiter,
            encoding=table.encoding,
        ),
        replacements_made,
    )
