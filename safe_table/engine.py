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
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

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
    EntityMatch,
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
    structural_issues: List[str] = field(default_factory=list)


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


def _describe_table_paths(tables: List[TableData], indices: List[int]) -> str:
    paths = [str(tables[i].path) for i in indices]
    unique_paths = list(dict.fromkeys(paths))
    if len(unique_paths) > 1:
        return f" ({', '.join(unique_paths)})"
    return f" ({len(indices)} occurrences)"


def _find_duplicate_table_identities(
    tables: List[TableData],
    role: str = "input",
) -> Tuple[List[str], Set[int]]:
    """
    Detect duplicate TableData.name entries, duplicate worksheet identities within a workbook,
    or distinct workbook paths sharing the same workbook basename.
    Returns (privacy_safe_messages, ambiguous_indices).
    """
    issues: List[str] = []
    ambiguous_indices: Set[int] = set()

    by_name: Dict[str, List[int]] = {}
    for idx, t in enumerate(tables):
        by_name.setdefault(t.name, []).append(idx)

    for name, idxs in by_name.items():
        if len(idxs) > 1:
            ambiguous_indices.update(idxs)
            detail = _describe_table_paths(tables, idxs)
            issues.append(
                f"Duplicate {role} table/sheet identity '{name}'{detail}; "
                "all input table and worksheet identities must be unique to avoid ambiguous mapping or output overwrites."
            )

    # Check duplicate worksheet names within the same workbook (even if TableData.name was customized)
    by_wb_sheet: Dict[Tuple[str, str], List[int]] = {}
    wb_paths_by_name: Dict[str, Dict[str, List[int]]] = {}
    for idx, t in enumerate(tables):
        if t.sheet_name is not None:
            wb_key = t.workbook_name or t.path.name
            by_wb_sheet.setdefault((wb_key, t.sheet_name), []).append(idx)
            path_key = str(t.path.resolve()) if t.path.exists() else str(t.path)
            wb_paths_by_name.setdefault(wb_key, {}).setdefault(path_key, []).append(idx)

    for (wb_key, s_name), idxs in by_wb_sheet.items():
        if len(idxs) > 1 and not all(i in ambiguous_indices for i in idxs):
            ambiguous_indices.update(idxs)
            issues.append(
                f"Duplicate {role} worksheet identity '{s_name}' in workbook '{wb_key}' ({len(idxs)} occurrences)."
            )

    for wb_key, by_path in wb_paths_by_name.items():
        if len(by_path) > 1:
            all_idxs = [i for idxs in by_path.values() for i in idxs]
            ambiguous_indices.update(all_idxs)
            path_list = ", ".join(sorted(by_path.keys()))
            issues.append(
                f"Duplicate {role} workbook basename '{wb_key}' across multiple paths ({path_list}); "
                "workbook outputs would collide."
            )

    return issues, ambiguous_indices


def _validate_unique_table_identities(tables: List[TableData], role: str = "input") -> None:
    """Fail fast with ValueError when duplicate table or workbook identities are detected."""
    issues, _ = _find_duplicate_table_identities(tables, role=role)
    if issues:
        raise ValueError("; ".join(issues))


def _find_duplicate_columns(columns: List[str]) -> Dict[str, List[int]]:
    """Return mapping of duplicate column name -> 1-based column positions."""
    positions: Dict[str, List[int]] = {}
    for idx, col in enumerate(columns, start=1):
        positions.setdefault(col, []).append(idx)
    return {col: pos for col, pos in positions.items() if len(pos) > 1}


def _build_column_plans_indexed(
    tables: List[TableData],
    config: MaskConfig,
) -> Tuple[
    List[TableScan],
    List[Dict[str, Tuple[str, str]]],
    List[Dict[str, str]],
    List[str],
]:
    """
    Internal per-index column planner so duplicate table names can never silently
    overwrite another table's plan during verification diagnostics.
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
    indexed_plans: List[Dict[str, Tuple[str, str]]] = []
    indexed_summaries: List[Dict[str, str]] = []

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

        indexed_plans.append(t_plan)
        indexed_summaries.append(t_summary)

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

    return scans, indexed_plans, indexed_summaries, warnings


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
    masking and verification. Fails fast with ValueError if duplicate table or
    workbook output identities are provided. Also returns warnings when any
    explicitly configured sensitive/free-text column was skipped.
    """
    _validate_unique_table_identities(tables, role="source")
    scans, indexed_plans, indexed_summaries, warnings = _build_column_plans_indexed(tables, config)
    plans = {t.name: p for t, p in zip(tables, indexed_plans)}
    column_actions_summary = {t.name: s for t, s in zip(tables, indexed_summaries)}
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
        # (tracked with the same EntityMatcher rules used by verify_no_leaks)
        self._forbidden_raw: Set[str] = set()
        self._forbidden_raw_entries: List[EntityEntry] = []
        self._forbidden_raw_keys: Set[Tuple[str, bool]] = set()
        self._forbidden_raw_matcher: Optional[EntityMatcher] = None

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

    def _register_forbidden_raw(self, raw: str, category: str) -> None:
        """Register a raw sensitive value so generated pseudonyms never full-span collide with it."""
        cleaned = raw.strip()
        if not cleaned:
            return
        self._forbidden_raw.add(cleaned)
        if is_eligible_for_free_text(cleaned):
            cs = is_short_entity_case_sensitive(cleaned, category)
            ekey = (cleaned, cs)
            if ekey not in self._forbidden_raw_keys:
                self._forbidden_raw_keys.add(ekey)
                self._forbidden_raw_entries.append(
                    EntityEntry(raw=cleaned, replacement="", category=category, case_sensitive=cs)
                )
                self._forbidden_raw_matcher = None

    def _get_forbidden_raw_matcher(self) -> Optional[EntityMatcher]:
        if self._forbidden_raw_matcher is None and self._forbidden_raw_entries:
            self._forbidden_raw_matcher = EntityMatcher.build(self._forbidden_raw_entries)
        return self._forbidden_raw_matcher

    def _candidate_collides_with_forbidden(self, candidate: str, raw: str) -> bool:
        """
        Return True if `candidate` collides full-span with `raw` or any registered raw
        sensitive value under the exact same EntityMatcher semantics used by verify_no_leaks().
        Legitimate partial overlaps (e.g., raw 'Tech' inside 'Harborline Tech') return False.
        """
        cand_clean = candidate.strip()
        if cand_clean == raw or cand_clean in self._forbidden_raw:
            return True
        forb_matcher = self._get_forbidden_raw_matcher()
        if forb_matcher is not None and forb_matcher.has_full_span_match(cand_clean):
            return True
        return False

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

        # Ensure `raw` is registered even when pseudonymize() is called directly without process_tables()
        self._register_forbidden_raw(raw, category)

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

            # Reject candidate if it collides with another masked entity OR full-span collides
            # with any raw input value under the verifier's exact matching semantics
            if self._candidate_collides_with_forbidden(candidate, raw):
                continue
            if candidate in self._reverse and self._reverse[candidate] != raw:
                continue
            masked = candidate
            break
        if not masked:
            for fb_attempt in range(64):
                fb_seed = raw if fb_attempt == 0 else f"{raw}#fallback#{fb_attempt}"
                fb_candidate = f"{category.upper()}_{self._digest(ns, fb_seed).hex()[:10].upper()}"
                if self._candidate_collides_with_forbidden(fb_candidate, raw):
                    continue
                if fb_candidate in self._reverse and self._reverse[fb_candidate] != raw:
                    continue
                masked = fb_candidate
                break
        if not masked:
            raise RuntimeError(
                f"Failed to generate a non-colliding deterministic pseudonym for category '{category}'."
            )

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

        # Pre-collect all raw values slated for pseudonymization or regex free-text scrubbing
        # using the exact same matching semantics as verify_no_leaks(), and build the matcher once.
        for table in tables:
            t_plan = plans[table.name]
            pseudo_cols = [c for c, (act, _) in t_plan.items() if act == "pseudonymize"]
            scrub_cols = [c for c, (act, _) in t_plan.items() if act == "scrub_text"]
            for row in table.rows:
                for col in pseudo_cols:
                    rv = row.get(col, "").strip()
                    if rv:
                        _, cat = t_plan[col]
                        self._register_forbidden_raw(rv, cat)
                for col in scrub_cols:
                    cell = row.get(col, "")
                    if not cell:
                        continue
                    for pii_type, token in detect_pii_in_text(cell):
                        tok = token.strip()
                        if tok:
                            self._register_forbidden_raw(tok, pii_type)
        self._get_forbidden_raw_matcher()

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
            known_pseudonyms=self._reverse.keys(),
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


@dataclass
class _TableMatchResult:
    matched_pairs: List[Tuple[int, int]]
    missing_sources: List[str]
    extra_masked: List[str]
    ambiguous_issues: List[str]


def _match_source_to_masked_tables(
    source_tables: List[TableData],
    masked_tables: List[TableData],
) -> _TableMatchResult:
    """
    Establish a deterministic one-to-one correspondence between source and masked
    tables/worksheets without silent dictionary overwrites.

    Supports:
    - Exact unique identity matching (multi-file CSV/TSV/JSON/JSONL, multi-workbook XLSX, mixed).
    - Single flat-file rename (1 source flat file -> 1 masked flat file).
    - Single workbook rename (1 source workbook -> 1 masked workbook, unique sheets matched 1-to-1 by sheet_name).

    Refuses duplicate identities, one-to-many / many-to-one ambiguity, and ambiguous
    multi-workbook renames. Tracks missing expected masked tables/sheets and unexpected
    extra masked tables/sheets explicitly.
    """
    src_dup_issues, src_ambig = _find_duplicate_table_identities(source_tables, role="source")
    msk_dup_issues, msk_ambig = _find_duplicate_table_identities(masked_tables, role="masked")
    ambiguous_issues: List[str] = list(src_dup_issues) + list(msk_dup_issues)

    matched_pairs: List[Tuple[int, int]] = []
    missing_sources: List[str] = []
    extra_masked: List[str] = []
    used_masked: Set[int] = set()

    # Check supported single flat-file rename (only when unambiguous)
    if (
        not ambiguous_issues
        and len(source_tables) == 1
        and len(masked_tables) == 1
        and source_tables[0].sheet_name is None
        and masked_tables[0].sheet_name is None
    ):
        matched_pairs.append((0, 0))
        return _TableMatchResult(matched_pairs, missing_sources, extra_masked, ambiguous_issues)

    src_workbooks = {t.workbook_name or t.path.name for t in source_tables if t.sheet_name is not None}
    msk_workbooks = {t.workbook_name or t.path.name for t in masked_tables if t.sheet_name is not None}

    # Check supported single workbook rename (1 source workbook <-> 1 masked workbook, unique sheets)
    single_wb_rename = (
        not ambiguous_issues
        and len(source_tables) >= 1
        and len(masked_tables) >= 1
        and len(src_workbooks) == 1
        and len(msk_workbooks) == 1
        and all(t.sheet_name is not None for t in source_tables)
        and all(t.sheet_name is not None for t in masked_tables)
    )
    if single_wb_rename:
        msk_by_sheet: Dict[str, int] = {
            m.sheet_name: m_idx for m_idx, m in enumerate(masked_tables) if m.sheet_name is not None
        }
        for s_idx, s_t in enumerate(source_tables):
            m_idx = msk_by_sheet.get(s_t.sheet_name or "")
            if m_idx is not None and m_idx not in used_masked:
                matched_pairs.append((s_idx, m_idx))
                used_masked.add(m_idx)
            else:
                missing_sources.append(s_t.name)
        for m_idx, m_t in enumerate(masked_tables):
            if m_idx not in used_masked:
                extra_masked.append(m_t.name)
        return _TableMatchResult(matched_pairs, missing_sources, extra_masked, ambiguous_issues)

    # General exact unique identity matching
    msk_by_name: Dict[str, List[int]] = {}
    for m_idx, m_t in enumerate(masked_tables):
        msk_by_name.setdefault(m_t.name, []).append(m_idx)

    unmatched_src_indices: List[int] = []
    for s_idx, s_t in enumerate(source_tables):
        if s_idx in src_ambig:
            continue
        candidates = msk_by_name.get(s_t.name, [])
        if len(candidates) == 1 and candidates[0] not in msk_ambig and candidates[0] not in used_masked:
            m_idx = candidates[0]
            matched_pairs.append((s_idx, m_idx))
            used_masked.add(m_idx)
        elif len(candidates) > 1 or any(c in msk_ambig for c in candidates):
            # Already captured in msk_dup_issues; do not silently pick a candidate or treat as missing
            continue
        else:
            unmatched_src_indices.append(s_idx)

    src_ambig_names = {source_tables[i].name for i in src_ambig}
    unmatched_msk_indices: List[int] = [
        m_idx
        for m_idx in range(len(masked_tables))
        if m_idx not in used_masked
        and m_idx not in msk_ambig
        and masked_tables[m_idx].name not in src_ambig_names
    ]

    # Detect ambiguous multi-workbook renames (e.g., wb1.xlsx & wb2.xlsx renamed to wb1_masked.xlsx & wb2_masked.xlsx)
    unmatched_src_wb_idxs = [i for i in unmatched_src_indices if source_tables[i].sheet_name is not None]
    unmatched_msk_wb_idxs = [i for i in unmatched_msk_indices if masked_tables[i].sheet_name is not None]

    ambiguous_wb_src_set: Set[int] = set()
    ambiguous_wb_msk_set: Set[int] = set()
    if unmatched_src_wb_idxs and unmatched_msk_wb_idxs and (len(src_workbooks) > 1 or len(msk_workbooks) > 1):
        src_unmatched_wb_names = sorted(
            {source_tables[i].workbook_name or source_tables[i].path.name for i in unmatched_src_wb_idxs}
        )
        msk_unmatched_wb_names = sorted(
            {masked_tables[i].workbook_name or masked_tables[i].path.name for i in unmatched_msk_wb_idxs}
        )
        src_sheet_names = {source_tables[i].sheet_name for i in unmatched_src_wb_idxs}
        msk_sheet_names = {masked_tables[i].sheet_name for i in unmatched_msk_wb_idxs}
        if src_sheet_names & msk_sheet_names or (
            len(src_unmatched_wb_names) >= 2 and len(msk_unmatched_wb_names) >= 2
        ):
            ambiguous_wb_src_set.update(unmatched_src_wb_idxs)
            ambiguous_wb_msk_set.update(unmatched_msk_wb_idxs)
            ambiguous_issues.append(
                f"Ambiguous multi-workbook rename: unmatched source workbook(s) {src_unmatched_wb_names} "
                f"and masked workbook(s) {msk_unmatched_wb_names} cannot be mapped unambiguously one-to-one "
                "without matching workbook filenames."
            )

    for s_idx in unmatched_src_indices:
        if s_idx not in ambiguous_wb_src_set:
            missing_sources.append(source_tables[s_idx].name)

    for m_idx in unmatched_msk_indices:
        if m_idx not in ambiguous_wb_msk_set:
            extra_masked.append(masked_tables[m_idx].name)

    return _TableMatchResult(matched_pairs, missing_sources, extra_masked, ambiguous_issues)


MASKED_EMAIL_LOCAL_RE = re.compile(r"^user_[0-9a-f]{8}$")


def _validate_vault_schema(vault_data: object) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Validate the structure and field types of a local safe-table vault JSON object.
    Returns (validated_vault_dict, None) on success or (None, privacy_safe_error) on failure.
    """
    if not isinstance(vault_data, dict):
        return None, "Provided vault is malformed: top-level JSON value must be an object."

    required_fields = ("version", "salt_fingerprint", "keys", "reverse_map")
    missing_fields = [k for k in required_fields if k not in vault_data]
    if missing_fields:
        return (
            None,
            f"Provided vault is malformed: missing required field(s): {', '.join(missing_fields)}.",
        )

    version = vault_data.get("version")
    if not isinstance(version, str) or version.strip() != "1.0":
        return (
            None,
            "Provided vault is malformed or unsupported: 'version' must be string '1.0'.",
        )

    salt_fp = vault_data.get("salt_fingerprint")
    if not isinstance(salt_fp, str) or not salt_fp.strip():
        return (
            None,
            "Provided vault is malformed: 'salt_fingerprint' must be a non-empty string.",
        )

    keys = vault_data.get("keys")
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        return (
            None,
            "Provided vault is malformed: 'keys' must be a list of strings.",
        )

    reverse_map = vault_data.get("reverse_map")
    if not isinstance(reverse_map, dict):
        return (
            None,
            "Provided vault is malformed: 'reverse_map' must be a JSON object mapping pseudonyms to raw values.",
        )

    for k, v in reverse_map.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k.strip() or not v.strip():
            return (
                None,
                "Provided vault is malformed: all 'reverse_map' keys and values must be non-empty strings.",
            )
        if k.strip() == v.strip():
            return (
                None,
                "Provided vault is invalid: 'reverse_map' contains an identity mapping where a pseudonym equals its raw value.",
            )

    return vault_data, None


def _validate_vault_consistency(
    vault_data: Dict[str, Any],
    source_tables: List[TableData],
    masked_tables: List[TableData],
    indexed_plans: List[Dict[str, Tuple[str, str]]],
    match_res: _TableMatchResult,
    effective_keys: List[str],
    all_source_raws: Set[str],
    verify_matcher: EntityMatcher,
) -> Optional[str]:
    """
    Validate that a structurally valid vault is consistent with the source-derived
    sensitive values and masked outputs being verified (privacy-safe: never exposes
    raw values or vault entries).
    """
    reverse_map: Dict[str, str] = vault_data["reverse_map"]
    vault_keys = {k for k in vault_data["keys"] if k}
    verify_keys = {k for k in effective_keys if k}
    if vault_keys != verify_keys:
        return (
            "Provided vault is inconsistent with verification configuration: "
            "vault 'keys' do not match the effective verification join keys."
        )

    if not all_source_raws:
        return None

    if not reverse_map:
        return (
            "Provided vault is inconsistent with source data: "
            "vault 'reverse_map' is empty while source tables contain sensitive values."
        )

    vault_pseudos = {k.strip() for k in reverse_map.keys()}
    vault_raws = {v.strip() for v in reverse_map.values()}

    # Reject any vault attempting to declare a raw source value (exact or full-span match
    # under active verification matching rules) as a pseudonym
    if any(p in all_source_raws or verify_matcher.has_full_span_match(p) for p in vault_pseudos):
        return (
            "Provided vault is inconsistent with source data: "
            "one or more vault pseudonym keys collide directly with raw source sensitive values."
        )

    missing_source_raws = all_source_raws - vault_raws
    if missing_source_raws:
        return (
            f"Provided vault is inconsistent with source data: "
            f"{len(missing_source_raws)} inspected source sensitive value(s) are not represented in the vault."
        )

    # Check consistency between matched source/masked structured cells and vault reverse_map
    checked_structured_cells = 0
    mismatched_structured_cells = 0
    has_scrub_only_tables = True
    scrub_pseudos_seen = 0

    for s_idx, m_idx in match_res.matched_pairs:
        s_t = source_tables[s_idx]
        m_t = masked_tables[m_idx]
        if len(s_t.rows) != len(m_t.rows):
            continue
        t_plan = indexed_plans[s_idx]
        msk_col_set = set(m_t.columns)
        pseudo_cols = [
            c for c in dict.fromkeys(s_t.columns)
            if t_plan.get(c, ("keep", ""))[0] == "pseudonymize" and c in msk_col_set
        ]
        if pseudo_cols:
            has_scrub_only_tables = False
            for s_row, m_row in zip(s_t.rows, m_t.rows):
                for col in pseudo_cols:
                    s_val = s_row.get(col, "").strip()
                    m_val = m_row.get(col, "").strip()
                    if not s_val or not m_val:
                        continue
                    # Leave exact unmasked cells to leak detection (FAIL) rather than vault mismatch
                    if m_val == s_val:
                        continue
                    checked_structured_cells += 1
                    mapped_raw = reverse_map.get(m_val)
                    if mapped_raw is None or mapped_raw.strip() != s_val:
                        mismatched_structured_cells += 1

    if mismatched_structured_cells > 0:
        return (
            f"Provided vault is inconsistent with masked output: "
            f"{mismatched_structured_cells} of {checked_structured_cells} masked structured cell(s) "
            "do not match vault reverse_map entries (check that the vault came from the matching mask run)."
        )

    # For scrub-only datasets with no structured pseudonymized cells, confirm at least one
    # vault pseudonym for a source value actually appears in masked free-text cells.
    if has_scrub_only_tables and checked_structured_cells == 0:
        relevant_pseudos = [
            EntityEntry(raw=p.strip(), replacement="", category="vault", case_sensitive=True)
            for p, raw in reverse_map.items()
            if raw.strip() in all_source_raws and is_eligible_for_free_text(p.strip())
        ]
        if relevant_pseudos:
            probe_matcher = EntityMatcher.build(relevant_pseudos)
            for s_idx, m_idx in match_res.matched_pairs:
                s_t = source_tables[s_idx]
                m_t = masked_tables[m_idx]
                t_plan = indexed_plans[s_idx]
                scrub_cols = [
                    c for c in dict.fromkeys(s_t.columns)
                    if t_plan.get(c, ("keep", ""))[0] == "scrub_text" and c in m_t.columns
                ]
                for m_row in m_t.rows:
                    for col in scrub_cols:
                        if probe_matcher.find_first(m_row.get(col, "")) is not None:
                            scrub_pseudos_seen += 1
                            break
                    if scrub_pseudos_seen > 0:
                        break
                if scrub_pseudos_seen > 0:
                    break
            if scrub_pseudos_seen == 0:
                return (
                    "Provided vault is inconsistent with masked output: "
                    "none of the vault pseudonyms for source values were found in the masked free-text columns."
                )

    return None


def _email_local_part_leaked(src_email: str, masked_cell: str) -> Optional[int]:
    """
    Return the length of a leaked raw email local part when a masked cell in an
    eligible email column still exposes the source email's local part; otherwise None.
    """
    src_clean = src_email.strip()
    if "@" not in src_clean:
        return None
    src_local = src_clean.split("@", 1)[0].strip()
    if not src_local:
        return None

    msk_clean = masked_cell.strip()
    if not msk_clean:
        return None
    msk_local = msk_clean.split("@", 1)[0].strip() if "@" in msk_clean else msk_clean
    if not msk_local:
        return None

    if msk_local.casefold() == src_local.casefold():
        return len(src_local)

    if len(src_local) >= 4:
        # Never false-flag standard safe-table pseudonym local part 'user_<8hex>' for raw local 'user'
        if src_local.casefold() == "user" and MASKED_EMAIL_LOCAL_RE.fullmatch(msk_local):
            return None
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(src_local)}(?![A-Za-z0-9])", msk_local, re.IGNORECASE):
            return len(src_local)

    return None


def _preserved_email_domain_span(
    cell: str,
    expected_domain: Optional[str],
    allowed_domains: Set[str],
) -> Optional[Tuple[int, int]]:
    """
    Return the character span (start, end) covering '@<domain>' inside `cell` when
    `cell` is a masked email whose domain matches an intentionally preserved source
    email domain; otherwise None.
    """
    if "@" not in cell:
        return None
    stripped = cell.strip()
    if "@" not in stripped:
        return None
    local_part, domain_part = stripped.rsplit("@", 1)
    if not local_part or not domain_part:
        return None
    dom_low = domain_part.lower()
    if expected_domain is not None:
        if dom_low != expected_domain:
            return None
    elif dom_low not in allowed_domains:
        return None

    at_pos = cell.rfind("@")
    end_pos = len(cell.rstrip())
    if at_pos >= 0 and end_pos > at_pos + 1:
        return (at_pos, end_pos)
    return None


def _verify_no_leaks_impl(
    source_tables: List[TableData],
    masked_tables: List[TableData],
    plans: Optional[Dict[str, Dict[str, Tuple[str, str]]]] = None,
    config: Optional[MaskConfig] = None,
    auto_infer_keys: bool = True,
    extra_warnings: Optional[List[str]] = None,
    known_pseudonyms: Optional[Iterable[str]] = None,
    vault_data: Optional[object] = None,
    vault_provided: bool = False,
) -> LeakCheckResult:
    """Internal implementation shared by public verify_no_leaks() and CLI verify --vault."""
    warnings: List[str] = list(extra_warnings or [])
    structural_issues: List[str] = []

    effective_keys: List[str]
    preserve_domain = bool(config.preserve_domain) if config is not None else False

    indexed_plans: List[Dict[str, Tuple[str, str]]]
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
        effective_keys = list(effective_cfg.keys)
        _, indexed_plans, _, plan_warnings = _build_column_plans_indexed(source_tables, effective_cfg)
        warnings.extend(plan_warnings)
    else:
        effective_keys = list(config.keys) if config is not None else []
        indexed_plans = [plans.get(t.name, {}) for t in source_tables]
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
                        indexed_plans[i].get(col, ("keep", ""))[0] in {"pseudonymize", "scrub_text"}
                        for i, t in enumerate(source_tables)
                        if col in t.columns
                    )
                    if not checked_anywhere:
                        msg = f"Configured sensitive/free-text column '{col}' was skipped by the active column plan."
                        if msg not in warnings:
                            warnings.append(msg)

    match_res = _match_source_to_masked_tables(source_tables, masked_tables)
    warnings.extend(match_res.ambiguous_issues)

    for m_name in match_res.missing_sources:
        structural_issues.append(
            f"Source table/sheet '{m_name}' is missing from masked output."
        )
    for e_name in match_res.extra_masked:
        structural_issues.append(
            f"Unexpected masked table/sheet '{e_name}' has no matching source counterpart."
        )

    # Check duplicate column names on source and masked tables
    src_dup_col_flags: Dict[int, bool] = {}
    for s_idx, s_t in enumerate(source_tables):
        dups = _find_duplicate_columns(s_t.columns)
        src_dup_col_flags[s_idx] = bool(dups)
        if dups:
            dup_desc = "; ".join(
                f"'{col}' at columns {', '.join(str(p) for p in pos)}" for col, pos in dups.items()
            )
            structural_issues.append(
                f"Duplicate column name(s) in source table/sheet '{s_t.name}': {dup_desc}."
            )

    msk_dup_col_flags: Dict[int, bool] = {}
    for m_idx, m_t in enumerate(masked_tables):
        dups = _find_duplicate_columns(m_t.columns)
        msk_dup_col_flags[m_idx] = bool(dups)
        if dups:
            dup_desc = "; ".join(
                f"'{col}' at columns {', '.join(str(p) for p in pos)}" for col, pos in dups.items()
            )
            structural_issues.append(
                f"Duplicate column name(s) in masked table/sheet '{m_t.name}': {dup_desc}."
            )

    # Structural integrity checks across EVERY matched pair (including non-PII tables)
    matched_by_src_idx: Dict[int, TableData] = {}
    matched_src_idx_by_msk_idx: Dict[int, int] = {}
    for s_idx, m_idx in match_res.matched_pairs:
        s_t = source_tables[s_idx]
        m_t = masked_tables[m_idx]
        matched_by_src_idx[s_idx] = m_t
        matched_src_idx_by_msk_idx[m_idx] = s_idx
        pair_label = f"'{s_t.name}'" if s_t.name == m_t.name else f"'{s_t.name}' -> '{m_t.name}'"

        # 1. Row-count parity
        if len(s_t.rows) != len(m_t.rows):
            structural_issues.append(
                f"Row count mismatch for {pair_label}: source has {len(s_t.rows)} row(s), "
                f"masked output has {len(m_t.rows)} row(s)."
            )

        # 2. Full ordered column schema parity (all columns, sensitive and non-sensitive)
        src_col_set = set(s_t.columns)
        msk_col_set = set(m_t.columns)
        missing_cols = list(dict.fromkeys(c for c in s_t.columns if c not in msk_col_set))
        extra_cols = list(dict.fromkeys(c for c in m_t.columns if c not in src_col_set))
        if missing_cols:
            cols_disp = ", ".join(f"'{c}'" for c in missing_cols)
            structural_issues.append(
                f"Missing column(s) in masked output for {pair_label}: {cols_disp}."
            )
        if extra_cols:
            cols_disp = ", ".join(f"'{c}'" for c in extra_cols)
            structural_issues.append(
                f"Unexpected additional column(s) in masked output for {pair_label}: {cols_disp}."
            )
        if (
            not missing_cols
            and not extra_cols
            and not src_dup_col_flags.get(s_idx)
            and not msk_dup_col_flags.get(m_idx)
            and m_t.columns != s_t.columns
        ):
            structural_issues.append(
                f"Column order mismatch for {pair_label}: source columns {s_t.columns} "
                f"do not match masked column order {m_t.columns}."
            )

    exact_sensitive_set: Set[str] = set()
    all_source_raws: Set[str] = set()
    verify_entries: List[EntityEntry] = []
    seen_verify_entries: Set[Tuple[str, str, bool]] = set()
    short_exact_by_col: Dict[Tuple[int, str], Set[str]] = {}
    checked_columns: Dict[str, List[str]] = {}
    checked_free_text_columns: Dict[str, List[str]] = {}
    source_email_domains_by_col: Dict[Tuple[int, str], Set[str]] = {}

    for s_idx, s_t in enumerate(source_tables):
        t_plan = indexed_plans[s_idx]
        unique_cols = list(dict.fromkeys(s_t.columns))
        pseudo_cols = [c for c in unique_cols if t_plan.get(c, ("keep", ""))[0] == "pseudonymize"]
        scrub_cols = [c for c in unique_cols if t_plan.get(c, ("keep", ""))[0] == "scrub_text"]

        if pseudo_cols:
            existing_p = checked_columns.get(s_t.name, [])
            checked_columns[s_t.name] = list(dict.fromkeys(existing_p + pseudo_cols))
        if scrub_cols:
            existing_s = checked_free_text_columns.get(s_t.name, [])
            checked_free_text_columns[s_t.name] = list(dict.fromkeys(existing_s + scrub_cols))

        for row in s_t.rows:
            for col in pseudo_cols:
                v = row.get(col, "").strip()
                if not v:
                    continue
                all_source_raws.add(v)
                _, cat = t_plan.get(col, ("pseudonymize", "generic"))
                if cat == "email" and "@" in v:
                    dom = v.rsplit("@", 1)[1].strip().lower()
                    if dom:
                        source_email_domains_by_col.setdefault((s_idx, col), set()).add(dom)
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
                    short_exact_by_col.setdefault((s_idx, col), set()).add(v)

            for col in scrub_cols:
                cell = row.get(col, "")
                if not cell:
                    continue
                for pii_type, token in detect_pii_in_text(cell):
                    tok = token.strip()
                    if not tok:
                        continue
                    all_source_raws.add(tok)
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
                        short_exact_by_col.setdefault((s_idx, col), set()).add(tok)

    short_value_count = sum(len(vs) for vs in short_exact_by_col.values())
    total_checked_values = len(exact_sensitive_set) + short_value_count

    verify_matcher = EntityMatcher.build(verify_entries)

    # Validate optional vault (used by standalone CLI `verify --vault`) without trusting invalid/mismatched vaults
    effective_known_pseudonyms: Optional[Iterable[str]] = known_pseudonyms
    if vault_provided:
        validated_vault, schema_err = _validate_vault_schema(vault_data)
        if schema_err is not None:
            warnings.append(schema_err)
        else:
            assert validated_vault is not None
            cons_err = _validate_vault_consistency(
                validated_vault,
                source_tables,
                masked_tables,
                indexed_plans,
                match_res,
                effective_keys,
                all_source_raws,
                verify_matcher,
            )
            if cons_err is not None:
                warnings.append(cons_err)
            else:
                effective_known_pseudonyms = validated_vault["reverse_map"].keys()

    # Build exact case-sensitive pseudonym matcher once when trusted known_pseudonyms are supplied
    known_pseudonym_set: Set[str] = set()
    pseudonym_matcher: Optional[EntityMatcher] = None
    colliding_known_pseudonyms = 0
    if effective_known_pseudonyms is not None:
        pseudo_entries: List[EntityEntry] = []
        for p_raw in effective_known_pseudonyms:
            if not isinstance(p_raw, str):
                continue
            p_clean = p_raw.strip()
            if not p_clean or not is_eligible_for_free_text(p_clean):
                continue
            # Never allow a raw sensitive value (exact or full-span match under verify_matcher)
            # to be whitelisted as a pseudonym.
            if p_clean in all_source_raws or verify_matcher.has_full_span_match(p_clean):
                colliding_known_pseudonyms += 1
                continue
            if p_clean not in known_pseudonym_set:
                known_pseudonym_set.add(p_clean)
                pseudo_entries.append(
                    EntityEntry(raw=p_clean, replacement="", category="pseudonym", case_sensitive=True)
                )
        if pseudo_entries:
            pseudonym_matcher = EntityMatcher.build(pseudo_entries)
        if colliding_known_pseudonyms > 0:
            warnings.append(
                f"Rejected {colliding_known_pseudonyms} known pseudonym(s) that collide full-span "
                "with raw source sensitive value(s) under active verification matching rules."
            )

    leaks: List[Dict[str, str]] = []

    for m_idx, m_t in enumerate(masked_tables):
        s_idx = matched_src_idx_by_msk_idx.get(m_idx)
        m_plan = indexed_plans[s_idx] if s_idx is not None else {}
        s_t = source_tables[s_idx] if s_idx is not None else None
        aligned_rows = s_t is not None and len(s_t.rows) == len(m_t.rows)

        for r_idx, row in enumerate(m_t.rows, start=1):
            src_row = s_t.rows[r_idx - 1] if (aligned_rows and s_t is not None) else None
            for col, cell in row.items():
                if not cell:
                    continue
                col_action, col_cat = m_plan.get(col, ("", ""))

                # Respect explicit keep_columns from this table's effective column plan:
                # do not apply global person-name/company/address/entity matching to explicitly kept columns.
                if col_action == "keep" and col_cat == "explicit_keep":
                    continue

                stripped = cell.strip()
                is_email_col = col_action == "pseudonymize" and col_cat == "email"

                # 1. Fast O(1) exact set lookup for full-cell raw matches first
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

                # 2. For eligible email columns, ensure the raw email local part was not left intact
                if is_email_col and src_row is not None:
                    src_email_val = src_row.get(col, "")
                    leaked_local_len = _email_local_part_leaked(src_email_val, cell)
                    if leaked_local_len is not None:
                        leaks.append(
                            {
                                "table": m_t.name,
                                "row": str(r_idx),
                                "column": col,
                                "detail": f"Masked email cell still contains raw local part of length {leaked_local_len}",
                            }
                        )
                        if len(leaks) >= 25:
                            break
                        continue

                # 3. Single-pass, token-bounded, case/whitespace-aware scan for embedded or variant matches
                first_hit = verify_matcher.find_first(cell)
                if first_hit is None:
                    continue

                # Determine legitimate suppression spans:
                # 1. Generated pseudonym spans (may suppress only strictly contained partial overlaps,
                #    never a full-span raw match equal to the pseudonym itself).
                # 2. Preserved '@domain' span in eligible email columns when preserve_domain=True.
                pseudo_spans: List[Tuple[int, int]] = []
                if pseudonym_matcher is not None:
                    for pm in pseudonym_matcher.find_matches(cell):
                        if pm.matched_text in known_pseudonym_set:
                            pseudo_spans.append((pm.start, pm.end))

                domain_spans: List[Tuple[int, int]] = []
                if preserve_domain and is_email_col and s_idx is not None:
                    expected_dom: Optional[str] = None
                    if src_row is not None:
                        s_em = src_row.get(col, "").strip()
                        if "@" in s_em:
                            expected_dom = s_em.rsplit("@", 1)[1].strip().lower()
                    dom_span = _preserved_email_domain_span(
                        cell,
                        expected_domain=expected_dom,
                        allowed_domains=source_email_domains_by_col.get((s_idx, col), set()),
                    )
                    if dom_span is not None:
                        domain_spans.append(dom_span)

                if not pseudo_spans and not domain_spans:
                    leaks.append(
                        {
                            "table": m_t.name,
                            "row": str(r_idx),
                            "column": col,
                            "detail": f"Masked cell still contains raw sensitive value of length {len(first_hit.matched_text)}",
                        }
                    )
                    if len(leaks) >= 25:
                        break
                    continue

                # Span-aware check across ALL overlapping candidate raw matches so a suppressed
                # prefix match can never shadow a partially overlapping raw leak extending past it.
                all_raw_matches = verify_matcher.find_all_matches(cell)

                def _match_is_suppressed(rm: EntityMatch) -> bool:
                    for p_start, p_end in pseudo_spans:
                        if p_start <= rm.start and rm.end <= p_end and (rm.start != p_start or rm.end != p_end):
                            return True
                    for d_start, d_end in domain_spans:
                        if d_start <= rm.start and rm.end <= d_end:
                            return True
                    return False

                uncovered = [rm for rm in all_raw_matches if not _match_is_suppressed(rm)]
                if uncovered:
                    leaks.append(
                        {
                            "table": m_t.name,
                            "row": str(r_idx),
                            "column": col,
                            "detail": f"Masked cell still contains raw sensitive value of length {len(uncovered[0].matched_text)}",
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
        for (src_idx, col), short_vals in short_exact_by_col.items():
            m_t = matched_by_src_idx.get(src_idx)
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

    if leaks or structural_issues:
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
        structural_issues=structural_issues,
    )


def verify_no_leaks(
    source_tables: List[TableData],
    masked_tables: List[TableData],
    plans: Optional[Dict[str, Dict[str, Tuple[str, str]]]] = None,
    config: Optional[MaskConfig] = None,
    auto_infer_keys: bool = True,
    extra_warnings: Optional[List[str]] = None,
    known_pseudonyms: Optional[Iterable[str]] = None,
) -> LeakCheckResult:
    """
    Verify structural integrity (1-to-1 table/worksheet matching, row counts, ordered
    column schemas, duplicate column rejection) and check that raw values from inspected
    structured sensitive columns and regex-detected free-text tokens do not appear in
    masked outputs.

    When `known_pseudonyms` is provided, raw matches completely contained inside an exact
    case-sensitive generated pseudonym span are suppressed while any genuine occurrence
    outside or extending beyond that span is still flagged.

    Status rules:
    - FAIL: genuine raw-value leak detected OR confirmed structural failure (missing
      expected table/sheet, unexpected extra table/sheet, row-count mismatch, missing/extra/
      reordered columns, or duplicate column names).
    - INCONCLUSIVE: duplicate/ambiguous table identities, ambiguous multi-workbook renames,
      zero sensitive columns or values inspected, skipped configured sensitive columns,
      or an invalid/inconsistent vault.
    - PASS: unambiguous 1-to-1 matching, all structural checks pass, meaningful inspection
      scope covered, and 0 residual leaks found.
    """
    return _verify_no_leaks_impl(
        source_tables,
        masked_tables,
        plans=plans,
        config=config,
        auto_infer_keys=auto_infer_keys,
        extra_warnings=extra_warnings,
        known_pseudonyms=known_pseudonyms,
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
