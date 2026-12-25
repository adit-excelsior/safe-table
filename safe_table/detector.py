"""Deterministic PII and sensitive-column detection for tabular datasets."""

import re
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

from .io_utils import TableData
from .numeric import parse_numeric

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9_%+-][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
)
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3,4}[\s.-]\d{3,4}(?!\w)"
)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2})?")

HEADER_RULES: List[Tuple[str, re.Pattern, str]] = [
    ("email", re.compile(r"(^|_)(e?mail|email_address|contact_email)($|_)", re.IGNORECASE), "high"),
    ("phone", re.compile(r"(^|_)(phone|mobile|tel|telephone|cell|whatsapp|fax)($|_)", re.IGNORECASE), "high"),
    ("ip_address", re.compile(r"(^|_)(ip|ip_addr|ip_address|client_ip|remote_ip)($|_)", re.IGNORECASE), "high"),
    ("ssn", re.compile(r"(^|_)(ssn|sin|tin|pan|aadhaar|national_id|tax_id|passport)($|_)", re.IGNORECASE), "high"),
    ("credit_card", re.compile(r"(^|_)(card_num|card_number|cc_num|credit_card|iban|bank_account)($|_)", re.IGNORECASE), "high"),
    ("person_name", re.compile(r"(^|_)(full_name|first_name|last_name|customer_name|contact_name|employee_name|user_name|username|owner_name|name)($|_)", re.IGNORECASE), "medium"),
    ("company", re.compile(r"(^|_)(company|company_name|org|organization|account_name|vendor|supplier|merchant|client_name)($|_)", re.IGNORECASE), "medium"),
    ("address", re.compile(r"(^|_)(address|street|street_address|home_address|billing_address|shipping_address|postal_code|zip_code|zipcode)($|_)", re.IGNORECASE), "medium"),
    ("free_text", re.compile(r"(^|_)(notes|note|agent_notes|comment|comments|description|message|body|memo|feedback|transcript)($|_)", re.IGNORECASE), "medium"),
    ("amount", re.compile(r"(^|_)(revenue|amount|price|cost|salary|wage|income|balance|mrr|arr|ltv|spend|profit|margin|total_usd|amount_usd|annual_revenue)($|_)", re.IGNORECASE), "low"),
    ("date", re.compile(r"(^|_)(date|dob|birth_date|created_at|updated_at|signup_date|order_date|billed_at|timestamp)($|_)", re.IGNORECASE), "low"),
]

# Columns whose header contains "name" but are NOT people (product_name, file_name, etc.)
NON_PERSON_NAME_RE = re.compile(
    r"(product|item|sku|plan|tier|category|table|file|metric|campaign|channel|region|country|city|state|status|stage|event|feature)_?name",
    re.IGNORECASE,
)


@dataclass
class ColumnFinding:
    column: str
    category: str  # email | phone | ip_address | ssn | credit_card | person_name | company | address | free_text | key | amount | date
    confidence: str  # high | medium | low
    reason: str
    match_rate: float
    non_empty_count: int
    recommended_action: str  # pseudonymize | scrub_text | jitter | shift_date | keep

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class TableScan:
    table_name: str
    row_count: int
    column_count: int
    findings: List[ColumnFinding]

    def to_dict(self) -> Dict[str, object]:
        return {
            "table_name": self.table_name,
            "row_count": self.row_count,
            "column_count": self.column_count,
            "findings": [f.to_dict() for f in self.findings],
        }


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def looks_like_card(value: str) -> bool:
    m = CARD_RE.search(value)
    if not m:
        return False
    digits = re.sub(r"\D", "", m.group(0))
    return luhn_valid(digits)


def detect_pii_in_text(text: str) -> List[Tuple[str, str]]:
    """Return list of (pii_type, matched_substring) found inside free text."""
    hits: List[Tuple[str, str]] = []
    if "@" in text:
        for m in EMAIL_RE.finditer(text):
            hits.append(("email", m.group(0)))
    for m in SSN_RE.finditer(text):
        hits.append(("ssn", m.group(0)))
    for m in IPV4_RE.finditer(text):
        hits.append(("ip_address", m.group(0)))
    for m in PHONE_RE.finditer(text):
        # Avoid flagging ISO dates like 2026-01-15 as phone numbers
        token = m.group(0).strip()
        if not DATE_ISO_RE.match(token):
            hits.append(("phone", token))
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if luhn_valid(digits):
            hits.append(("credit_card", m.group(0).strip()))
    for m in IBAN_RE.finditer(text):
        hits.append(("iban", m.group(0)))
    return hits


def _normalize_header_for_detection(col: str) -> str:
    """Strip surrounding whitespace solely for header-based PII detection."""
    return col.strip()


def _is_numeric_str(val: str, number_format: str = "dot") -> bool:
    parsed, _ = parse_numeric(val, number_format=number_format)
    return parsed is not None


def scan_table(
    table: TableData,
    explicit_keys: Optional[List[str]] = None,
    sample_limit: int = 500,
    number_format: str = "dot",
) -> TableScan:
    key_set = set(explicit_keys or [])
    findings: List[ColumnFinding] = []
    sample_rows = table.rows[:sample_limit]

    for col in table.columns:
        values = [r.get(col, "").strip() for r in sample_rows]
        non_empty = [v for v in values if v]
        n = len(non_empty)

        if col in key_set:
            findings.append(
                ColumnFinding(
                    column=col,
                    category="key",
                    confidence="high",
                    reason="Declared join key (--keys); will be pseudonymized consistently across all tables.",
                    match_rate=1.0 if n else 0.0,
                    non_empty_count=n,
                    recommended_action="pseudonymize",
                )
            )
            continue

        # 1. Content pattern checks (strongest evidence)
        if n > 0:
            email_hits = sum(1 for v in non_empty if "@" in v and EMAIL_RE.fullmatch(v))
            if email_hits / n >= 0.4:
                findings.append(
                    ColumnFinding(
                        column=col,
                        category="email",
                        confidence="high",
                        reason=f"{email_hits}/{n} sampled values match email addresses.",
                        match_rate=round(email_hits / n, 3),
                        non_empty_count=n,
                        recommended_action="pseudonymize",
                    )
                )
                continue

            ipv4_hits = sum(1 for v in non_empty if IPV4_RE.fullmatch(v))
            if ipv4_hits / n >= 0.4:
                findings.append(
                    ColumnFinding(
                        column=col,
                        category="ip_address",
                        confidence="high",
                        reason=f"{ipv4_hits}/{n} sampled values match IPv4 addresses.",
                        match_rate=round(ipv4_hits / n, 3),
                        non_empty_count=n,
                        recommended_action="pseudonymize",
                    )
                )
                continue

            ssn_hits = sum(1 for v in non_empty if SSN_RE.fullmatch(v))
            if ssn_hits / n >= 0.3:
                findings.append(
                    ColumnFinding(
                        column=col,
                        category="ssn",
                        confidence="high",
                        reason=f"{ssn_hits}/{n} sampled values match national ID / SSN pattern.",
                        match_rate=round(ssn_hits / n, 3),
                        non_empty_count=n,
                        recommended_action="pseudonymize",
                    )
                )
                continue

            card_hits = sum(1 for v in non_empty if looks_like_card(v))
            if card_hits / n >= 0.3:
                findings.append(
                    ColumnFinding(
                        column=col,
                        category="credit_card",
                        confidence="high",
                        reason=f"{card_hits}/{n} sampled values pass payment-card Luhn check.",
                        match_rate=round(card_hits / n, 3),
                        non_empty_count=n,
                        recommended_action="pseudonymize",
                    )
                )
                continue

            phone_hits = sum(
                1 for v in non_empty if PHONE_RE.fullmatch(v) and not DATE_ISO_RE.match(v)
            )
            if phone_hits / n >= 0.4:
                findings.append(
                    ColumnFinding(
                        column=col,
                        category="phone",
                        confidence="high",
                        reason=f"{phone_hits}/{n} sampled values match phone numbers.",
                        match_rate=round(phone_hits / n, 3),
                        non_empty_count=n,
                        recommended_action="pseudonymize",
                    )
                )
                continue

            # Check if column contains free text with embedded PII
            inline_hits = sum(1 for v in non_empty if len(v) > 25 and detect_pii_in_text(v))
            if inline_hits > 0:
                findings.append(
                    ColumnFinding(
                        column=col,
                        category="free_text",
                        confidence="high",
                        reason=f"Embedded PII detected inside free text in {inline_hits}/{n} sampled rows.",
                        match_rate=round(inline_hits / n, 3),
                        non_empty_count=n,
                        recommended_action="scrub_text",
                    )
                )
                continue

        # 2. Header-based detection (normalise surrounding whitespace for matching only;
        #    original column name, dictionary keys, and join-key identities stay untouched)
        norm_col = _normalize_header_for_detection(col)
        if not norm_col or NON_PERSON_NAME_RE.search(norm_col):
            continue

        matched_header = False
        for category, pattern, conf in HEADER_RULES:
            if pattern.search(norm_col):
                if category == "amount":
                    if n > 0 and sum(1 for v in non_empty if _is_numeric_str(v, number_format=number_format)) / n >= 0.7:
                        findings.append(
                            ColumnFinding(
                                column=col,
                                category="amount",
                                confidence=conf,
                                reason=f"Numeric financial/metric column '{col}' (eligible for --jitter).",
                                match_rate=1.0,
                                non_empty_count=n,
                                recommended_action="jitter",
                            )
                        )
                    matched_header = True
                    break
                if category == "date":
                    if n > 0 and sum(1 for v in non_empty if DATE_ISO_RE.match(v)) / n >= 0.5:
                        findings.append(
                            ColumnFinding(
                                column=col,
                                category="date",
                                confidence=conf,
                                reason=f"ISO date column '{col}' (eligible for --shift-dates).",
                                match_rate=1.0,
                                non_empty_count=n,
                                recommended_action="shift_date",
                            )
                        )
                    matched_header = True
                    break
                action = "scrub_text" if category == "free_text" else "pseudonymize"
                findings.append(
                    ColumnFinding(
                        column=col,
                        category=category,
                        confidence=conf,
                        reason=f"Column header '{col}' matches sensitive category '{category}'.",
                        match_rate=1.0 if n else 0.0,
                        non_empty_count=n,
                        recommended_action=action,
                    )
                )
                matched_header = True
                break

        if matched_header:
            continue

    return TableScan(
        table_name=table.name,
        row_count=len(table.rows),
        column_count=len(table.columns),
        findings=findings,
    )
