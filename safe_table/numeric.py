"""
Exact Decimal-based numeric parser and formatter for safe-table jitter.

Supports dot-decimal (1,234.56), European comma-decimal (1.234,56),
Indian 3-2-2 grouping (1,23,456.78), scientific notation (2.5E+03),
signed/parenthesised currencies (-$500.00, ($120.00), 99,50 EUR-symbol),
and strictly unambiguous per-cell 'auto' mode without guessing.
"""

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, localcontext
from typing import Optional, Tuple, Union

DEFAULT_ROUNDING = ROUND_HALF_EVEN
VALID_NUMBER_FORMATS = ("dot", "comma", "indian", "auto")
CURRENCY_SYMBOLS = ("$", "€", "£", "₹", "¥")

SCI_BODY_RE = re.compile(r"^(\d+)(?:([.,])(\d+))?([eE])([+-]?)(\d+)$")
PLAIN_INT_RE = re.compile(r"^\d+$")
NUMERIC_CHARS_RE = re.compile(r"^[0-9.,]+$")
INTL_COMMA_GROUP_RE = re.compile(r"^\d{1,3}(?:,\d{3})+$")
INTL_DOT_GROUP_RE = re.compile(r"^\d{1,3}(?:\.\d{3})+$")
INDIAN_COMMA_GROUP_RE = re.compile(r"^\d{1,2}(?:,\d{2})+,\d{3}$")
INDIAN_ANY_GROUP_RE = re.compile(r"^\d{1,2}(?:,\d{2})*,\d{3}$")
ALPHA_CURRENCY_RE = re.compile(r"[A-Za-z]{2,}")

# Privacy-safe static skip reasons (never interpolate raw cell contents)
REASON_NON_FINITE = "non-finite numeric value (NaN or Infinity)"
REASON_INVALID_CURRENCY = "invalid or unsupported currency format"
REASON_INVALID_SIGN = "invalid or conflicting sign/parentheses syntax"
REASON_INVALID_GROUPING = "invalid thousands grouping"
REASON_MALFORMED = "unsupported or malformed numeric format"
REASON_AMBIGUOUS = (
    "ambiguous separator under number_format='auto'; "
    "specify --number-format dot, comma, or indian"
)
REASON_COMMA_IN_DOT = (
    "incompatible with number_format='dot' "
    "(comma-decimal syntax detected; try --number-format comma)"
)
REASON_INDIAN_IN_DOT = (
    "incompatible with number_format='dot' "
    "(Indian 3-2-2 grouping detected; try --number-format indian)"
)
REASON_DOT_IN_COMMA = (
    "incompatible with number_format='comma' "
    "(dot-decimal or comma-thousands syntax detected; try --number-format dot)"
)
REASON_INCOMPATIBLE_COMMA = (
    "incompatible with number_format='comma'"
)
REASON_INCOMPATIBLE_INDIAN = (
    "incompatible with number_format='indian' "
    "(invalid Indian 3-2-2 grouping or incompatible decimal separator)"
)


@dataclass(frozen=True)
class ParsedNumeric:
    value: Decimal
    currency: str = ""
    currency_pos: str = ""  # "prefix" | "suffix" | ""
    currency_space: str = ""
    sign_style: str = "none"  # none | minus_before_currency | minus_after_currency | plus_before_currency | plus_after_currency | parens_around_all | parens_after_currency
    decimal_sep: str = "."
    thousands_sep: str = ""
    grouping: str = "none"  # "none" | "standard" | "indian"
    decimals: int = 0
    is_scientific: bool = False
    exp_char: str = "e"
    exp_plus: bool = False
    exp_width: int = 1
    detected_format: str = "neutral"  # "neutral" | "dot" | "comma" | "indian"


def validate_number_format(number_format: str) -> str:
    if not isinstance(number_format, str) or number_format not in VALID_NUMBER_FORMATS:
        raise ValueError(
            f"Invalid number_format '{number_format}'. "
            f"Choose one of: {', '.join(VALID_NUMBER_FORMATS)}."
        )
    return number_format


def validate_jitter_fraction(
    pct: Union[int, float, Decimal, str],
    label: str = "jitter",
) -> Decimal:
    if isinstance(pct, bool):
        raise ValueError(
            f"Jitter fraction for '{label}' must be a finite number between 0 and 1 (got {pct!r})."
        )
    try:
        dec = pct if isinstance(pct, Decimal) else Decimal(str(pct).strip())
    except (InvalidOperation, ValueError, AttributeError):
        raise ValueError(
            f"Jitter fraction for '{label}' must be a finite number between 0 and 1 (got {pct!r})."
        ) from None
    if not dec.is_finite() or dec < Decimal("0") or dec > Decimal("1"):
        raise ValueError(
            f"Jitter fraction for '{label}' must be a finite number between 0 and 1 (got {pct!r})."
        )
    return dec


def _is_ambiguous_single_sep(left: str, right: str) -> bool:
    """
    A single separator is ambiguous when 1-3 non-zero-prefixed digits precede it
    and exactly 3 digits follow it (e.g. 1,234 / 12,345 / 1.234 / 12.345).
    """
    return 1 <= len(left) <= 3 and not left.startswith("0") and len(right) == 3


def _safe_decimal(expr: str) -> Optional[Decimal]:
    with localcontext() as ctx:
        ctx.prec = max(60, len(expr) + 20)
        try:
            d = Decimal(expr)
        except InvalidOperation:
            return None
        if not d.is_finite():
            return None
        return d


def _extract_envelope(
    s: str,
) -> Tuple[Optional[Tuple[str, bool, str, str, str, str]], Optional[str]]:
    """
    Extract sign, accounting parentheses, and currency symbol from a stripped string.
    Returns ((unsigned_body, is_negative, currency, currency_pos, currency_space, sign_style), error_reason).
    """
    low_clean = s.strip("()+- ").lower()
    if low_clean in {"nan", "snan", "inf", "infinity"}:
        return None, REASON_NON_FINITE

    currency = ""
    currency_pos = ""
    currency_space = ""
    sign_style = "none"
    is_negative = False
    work = s

    # 1. Check accounting parentheses
    if work.startswith("(") and work.endswith(")"):
        is_negative = True
        sign_style = "parens_around_all"
        work = work[1:-1].strip()
        if not work:
            return None, REASON_INVALID_SIGN
        if work[0] in "+-":
            return None, REASON_INVALID_SIGN
    elif work and work[0] in CURRENCY_SYMBOLS:
        rest_raw = work[1:]
        rest_stripped = rest_raw.lstrip(" ")
        if rest_stripped.startswith("(") and rest_stripped.endswith(")"):
            currency = work[0]
            currency_pos = "prefix"
            currency_space = " " if rest_raw.startswith(" ") else ""
            is_negative = True
            sign_style = "parens_after_currency"
            work = rest_stripped[1:-1].strip()
            if not work or work[0] in "+-":
                return None, REASON_INVALID_SIGN

    # Any remaining parentheses are malformed
    if "(" in work or ")" in work:
        return None, REASON_INVALID_SIGN

    # 2. Extract sign & currency if not already wrapped in parens_after_currency
    if sign_style == "parens_around_all":
        if work[0] in CURRENCY_SYMBOLS:
            currency = work[0]
            currency_pos = "prefix"
            rest_raw = work[1:]
            currency_space = " " if rest_raw.startswith(" ") else ""
            work = rest_raw.lstrip(" ")
        elif work[-1] in CURRENCY_SYMBOLS:
            currency = work[-1]
            currency_pos = "suffix"
            rest_raw = work[:-1]
            currency_space = " " if rest_raw.endswith(" ") else ""
            work = rest_raw.rstrip(" ")
    elif sign_style == "none":
        if work[0] in "+-":
            is_negative = work[0] == "-"
            sign_style = "minus_before_currency" if is_negative else "plus_before_currency"
            work = work[1:]
            if not work or work[0] == " ":
                return None, REASON_INVALID_SIGN
            if work[0] in "+-":
                return None, REASON_INVALID_SIGN
            if work[0] in CURRENCY_SYMBOLS:
                currency = work[0]
                currency_pos = "prefix"
                rest_raw = work[1:]
                currency_space = " " if rest_raw.startswith(" ") else ""
                work = rest_raw.lstrip(" ")
            elif work[-1] in CURRENCY_SYMBOLS:
                currency = work[-1]
                currency_pos = "suffix"
                rest_raw = work[:-1]
                currency_space = " " if rest_raw.endswith(" ") else ""
                work = rest_raw.rstrip(" ")
        elif work[0] in CURRENCY_SYMBOLS:
            currency = work[0]
            currency_pos = "prefix"
            rest_raw = work[1:]
            currency_space = " " if rest_raw.startswith(" ") else ""
            work = rest_raw.lstrip(" ")
            if not work:
                return None, REASON_INVALID_CURRENCY
            if work[0] in "+-":
                is_negative = work[0] == "-"
                sign_style = "minus_after_currency" if is_negative else "plus_after_currency"
                work = work[1:]
                if not work or work[0] in "+- ":
                    return None, REASON_INVALID_SIGN
        elif work[-1] in CURRENCY_SYMBOLS:
            currency = work[-1]
            currency_pos = "suffix"
            rest_raw = work[:-1]
            currency_space = " " if rest_raw.endswith(" ") else ""
            work = rest_raw.rstrip(" ")

    if not work:
        return None, REASON_MALFORMED

    if any(ch in CURRENCY_SYMBOLS for ch in work):
        return None, REASON_INVALID_CURRENCY
    if work[0] in "+-":
        return None, REASON_INVALID_SIGN

    if work.lower() in {"nan", "snan", "inf", "infinity"}:
        return None, REASON_NON_FINITE

    if ALPHA_CURRENCY_RE.search(work):
        return None, REASON_INVALID_CURRENCY

    return (work, is_negative, currency, currency_pos, currency_space, sign_style), None


def parse_numeric(
    raw: str,
    number_format: str = "dot",
) -> Tuple[Optional[ParsedNumeric], Optional[str]]:
    """
    Parse a numeric string into an exact Decimal-backed ParsedNumeric.

    Returns:
      - (ParsedNumeric, None) on a valid, unambiguous parse
      - (None, None) when raw is empty or whitespace-only
      - (None, static_reason) when raw is ambiguous, locale-mismatched,
        non-finite, or malformed (static_reason never contains raw data)
    """
    mode = validate_number_format(number_format)
    s = raw.strip()
    if not s:
        return None, None

    env, err = _extract_envelope(s)
    if err is not None or env is None:
        return None, err

    body, is_negative, currency, currency_pos, currency_space, sign_style = env

    # 1. Scientific notation check (no thousands grouping allowed)
    m_sci = SCI_BODY_RE.match(body)
    if m_sci:
        int_part, sep, frac_part, exp_char, exp_sign, exp_digits = m_sci.groups()
        if sep == "," and mode == "dot":
            return None, REASON_COMMA_IN_DOT
        if sep == "," and mode == "indian":
            return None, REASON_INCOMPATIBLE_INDIAN
        if sep == "." and mode == "comma":
            return None, REASON_DOT_IN_COMMA

        mantissa_norm = f"{int_part}.{frac_part}" if frac_part is not None else int_part
        dec_val = _safe_decimal(f"{mantissa_norm}e{exp_sign}{exp_digits}")
        if dec_val is None:
            return None, REASON_NON_FINITE
        if is_negative and dec_val != 0:
            dec_val = -dec_val

        dec_sep = sep if sep else ("," if mode == "comma" else ".")
        detected = "comma" if sep == "," else ("dot" if sep == "." else "neutral")
        return (
            ParsedNumeric(
                value=dec_val,
                currency=currency,
                currency_pos=currency_pos,
                currency_space=currency_space,
                sign_style=sign_style,
                decimal_sep=dec_sep,
                thousands_sep="",
                grouping="none",
                decimals=len(frac_part) if frac_part is not None else 0,
                is_scientific=True,
                exp_char=exp_char,
                exp_plus=(exp_sign == "+"),
                exp_width=len(exp_digits),
                detected_format=detected,
            ),
            None,
        )

    # 2. Fixed-point / integer body validation
    if not NUMERIC_CHARS_RE.match(body):
        return None, REASON_MALFORMED
    if not body[0].isdigit() or not body[-1].isdigit():
        return None, REASON_MALFORMED

    dot_count = body.count(".")
    comma_count = body.count(",")

    decimal_sep = "," if mode == "comma" else "."
    thousands_sep = ""
    grouping = "none"
    decimals = 0
    detected = "neutral"
    canonical = ""

    if dot_count == 0 and comma_count == 0:
        if not PLAIN_INT_RE.match(body):
            return None, REASON_MALFORMED
        canonical = body
        decimals = 0
        detected = "neutral"

    elif dot_count > 0 and comma_count > 0:
        last_dot = body.rfind(".")
        last_comma = body.rfind(",")
        if last_dot > last_comma:
            if dot_count > 1:
                return None, REASON_INVALID_GROUPING
            int_part, frac_part = body.split(".")
            if mode == "comma":
                return None, REASON_DOT_IN_COMMA
            if INDIAN_COMMA_GROUP_RE.match(int_part):
                if mode == "dot":
                    return None, REASON_INDIAN_IN_DOT
                grouping = "indian"
                thousands_sep = ","
                decimal_sep = "."
                detected = "indian"
            elif INTL_COMMA_GROUP_RE.match(int_part):
                if mode == "indian":
                    if INDIAN_ANY_GROUP_RE.match(int_part):
                        grouping = "indian"
                        detected = "indian"
                    else:
                        return None, REASON_INCOMPATIBLE_INDIAN
                else:
                    grouping = "standard"
                    detected = "dot"
                thousands_sep = ","
                decimal_sep = "."
            else:
                return None, REASON_INVALID_GROUPING
            canonical = f"{int_part.replace(',', '')}.{frac_part}"
            decimals = len(frac_part)
        else:
            if comma_count > 1:
                return None, REASON_INVALID_GROUPING
            int_part, frac_part = body.split(",")
            if not INTL_DOT_GROUP_RE.match(int_part):
                return None, REASON_INVALID_GROUPING
            if mode == "dot":
                return None, REASON_COMMA_IN_DOT
            if mode == "indian":
                return None, REASON_INCOMPATIBLE_INDIAN
            grouping = "standard"
            thousands_sep = "."
            decimal_sep = ","
            detected = "comma"
            canonical = f"{int_part.replace('.', '')}.{frac_part}"
            decimals = len(frac_part)

    elif comma_count > 0:
        if comma_count > 1:
            if INDIAN_COMMA_GROUP_RE.match(body):
                if mode == "dot":
                    return None, REASON_INDIAN_IN_DOT
                if mode == "comma":
                    return None, REASON_INCOMPATIBLE_COMMA
                grouping = "indian"
                thousands_sep = ","
                decimal_sep = "."
                detected = "indian"
                canonical = body.replace(",", "")
                decimals = 0
            elif INTL_COMMA_GROUP_RE.match(body):
                if mode == "comma":
                    return None, REASON_DOT_IN_COMMA
                if mode == "indian":
                    return None, REASON_INCOMPATIBLE_INDIAN
                grouping = "standard"
                thousands_sep = ","
                decimal_sep = "."
                detected = "dot"
                canonical = body.replace(",", "")
                decimals = 0
            else:
                return None, REASON_INVALID_GROUPING
        else:
            left, right = body.split(",")
            if _is_ambiguous_single_sep(left, right):
                if mode == "auto":
                    return None, REASON_AMBIGUOUS
                if mode == "comma":
                    grouping = "none"
                    thousands_sep = ""
                    decimal_sep = ","
                    detected = "comma"
                    canonical = f"{left}.{right}"
                    decimals = len(right)
                elif mode == "indian":
                    if len(left) <= 2:
                        grouping = "indian"
                        thousands_sep = ","
                        decimal_sep = "."
                        detected = "indian"
                        canonical = f"{left}{right}"
                        decimals = 0
                    else:
                        return None, REASON_INCOMPATIBLE_INDIAN
                else:
                    grouping = "standard"
                    thousands_sep = ","
                    decimal_sep = "."
                    detected = "dot"
                    canonical = f"{left}{right}"
                    decimals = 0
            else:
                if mode == "dot":
                    return None, REASON_COMMA_IN_DOT
                if mode == "indian":
                    return None, REASON_INCOMPATIBLE_INDIAN
                grouping = "none"
                thousands_sep = ""
                decimal_sep = ","
                detected = "comma"
                canonical = f"{left}.{right}"
                decimals = len(right)

    else:
        if dot_count > 1:
            if not INTL_DOT_GROUP_RE.match(body):
                return None, REASON_INVALID_GROUPING
            if mode == "dot":
                return None, REASON_COMMA_IN_DOT
            if mode == "indian":
                return None, REASON_INCOMPATIBLE_INDIAN
            grouping = "standard"
            thousands_sep = "."
            decimal_sep = ","
            detected = "comma"
            canonical = body.replace(".", "")
            decimals = 0
        else:
            left, right = body.split(".")
            if _is_ambiguous_single_sep(left, right):
                if mode == "auto":
                    return None, REASON_AMBIGUOUS
                if mode == "comma":
                    grouping = "standard"
                    thousands_sep = "."
                    decimal_sep = ","
                    detected = "comma"
                    canonical = f"{left}{right}"
                    decimals = 0
                else:
                    grouping = "none"
                    thousands_sep = ""
                    decimal_sep = "."
                    detected = "indian" if mode == "indian" else "dot"
                    canonical = f"{left}.{right}"
                    decimals = len(right)
            else:
                if mode == "comma":
                    return None, REASON_DOT_IN_COMMA
                grouping = "none"
                thousands_sep = ""
                decimal_sep = "."
                detected = "indian" if mode == "indian" else "dot"
                canonical = f"{left}.{right}"
                decimals = len(right)

    dec_val = _safe_decimal(canonical)
    if dec_val is None:
        return None, REASON_NON_FINITE
    if is_negative and dec_val != 0:
        dec_val = -dec_val

    return (
        ParsedNumeric(
            value=dec_val,
            currency=currency,
            currency_pos=currency_pos,
            currency_space=currency_space,
            sign_style=sign_style,
            decimal_sep=decimal_sep,
            thousands_sep=thousands_sep,
            grouping=grouping,
            decimals=decimals,
            is_scientific=False,
            detected_format=detected,
        ),
        None,
    )


def _group_standard(int_digits: str, sep: str) -> str:
    if len(int_digits) <= 3:
        return int_digits
    parts = []
    rem = int_digits
    while len(rem) > 3:
        parts.append(rem[-3:])
        rem = rem[:-3]
    if rem:
        parts.append(rem)
    return sep.join(reversed(parts))


def _group_indian(int_digits: str, sep: str = ",") -> str:
    if len(int_digits) <= 3:
        return int_digits
    last3 = int_digits[-3:]
    rest = int_digits[:-3]
    parts = []
    while len(rest) > 2:
        parts.append(rest[-2:])
        rest = rest[:-2]
    if rest:
        parts.append(rest)
    return sep.join(reversed(parts)) + sep + last3


def _apply_envelope(body: str, is_neg: bool, is_zero: bool, parsed: ParsedNumeric) -> str:
    cur = parsed.currency
    sp = parsed.currency_space
    pos = parsed.currency_pos
    style = parsed.sign_style

    if is_zero:
        if style in {"minus_before_currency", "minus_after_currency", "parens_around_all", "parens_after_currency"}:
            style = "none"
        is_neg = False

    if is_neg and style in {"none", "plus_before_currency", "plus_after_currency"}:
        style = "minus_before_currency"

    if style == "parens_around_all":
        if cur and pos == "prefix":
            return f"({cur}{sp}{body})"
        if cur and pos == "suffix":
            return f"({body}{sp}{cur})"
        return f"({body})"

    if style == "parens_after_currency":
        if cur and pos == "prefix":
            return f"{cur}{sp}({body})"
        return f"({body})"

    if style == "minus_after_currency":
        if cur and pos == "prefix":
            return f"{cur}{sp}-{body}"
        return f"-{body}"

    if style == "plus_after_currency":
        if cur and pos == "prefix":
            return f"{cur}{sp}+{body}"
        return f"+{body}"

    sign_prefix = ""
    if style == "minus_before_currency":
        sign_prefix = "-"
    elif style == "plus_before_currency":
        sign_prefix = "+"

    if cur and pos == "prefix":
        return f"{sign_prefix}{cur}{sp}{body}"
    if cur and pos == "suffix":
        return f"{sign_prefix}{body}{sp}{cur}"
    return f"{sign_prefix}{body}"


def format_numeric(
    new_val: Union[Decimal, int, float],
    parsed: ParsedNumeric,
    rounding: str = DEFAULT_ROUNDING,
) -> str:
    """
    Format an exact Decimal value back into the original string conventions
    recorded in `parsed`, using explicit Decimal rounding (default ROUND_HALF_EVEN).
    """
    dec = new_val if isinstance(new_val, Decimal) else Decimal(str(new_val))
    if not dec.is_finite():
        raise ValueError("Cannot format non-finite Decimal value.")

    is_neg = dec.is_signed() and dec != 0
    abs_val = abs(dec)

    if parsed.is_scientific:
        with localcontext() as ctx:
            needed = max(60, abs(abs_val.adjusted()) + parsed.decimals + 25) if abs_val != 0 else 60
            ctx.prec = needed
            if abs_val == 0:
                mantissa_str = f"0{parsed.decimal_sep}{'0' * parsed.decimals}" if parsed.decimals > 0 else "0"
                exp_val = 0
                is_zero = True
            else:
                adj = abs_val.adjusted()
                q = Decimal(1).scaleb(adj - parsed.decimals)
                rounded = abs_val.quantize(q, rounding=rounding)
                is_zero = rounded == 0
                if is_zero:
                    mantissa_str = f"0{parsed.decimal_sep}{'0' * parsed.decimals}" if parsed.decimals > 0 else "0"
                    exp_val = 0
                else:
                    new_adj = rounded.adjusted()
                    if new_adj != adj:
                        q = Decimal(1).scaleb(new_adj - parsed.decimals)
                        rounded = abs_val.quantize(q, rounding=rounding)
                        adj = rounded.adjusted()
                    else:
                        adj = new_adj
                    mantissa = rounded.scaleb(-adj).quantize(
                        Decimal(1).scaleb(-parsed.decimals), rounding=rounding
                    )
                    mantissa_str = format(mantissa, f".{parsed.decimals}f")
                    if parsed.decimal_sep != ".":
                        mantissa_str = mantissa_str.replace(".", parsed.decimal_sep)
                    exp_val = adj

        if exp_val < 0:
            exp_sign = "-"
            exp_digits = str(-exp_val).zfill(parsed.exp_width)
        else:
            exp_sign = "+" if parsed.exp_plus else ""
            exp_digits = str(exp_val).zfill(parsed.exp_width)
        body = f"{mantissa_str}{parsed.exp_char}{exp_sign}{exp_digits}"
        return _apply_envelope(body, is_neg, is_zero, parsed)

    # Fixed-point / integer Decimal formatting
    with localcontext() as ctx:
        est_digits = max(0, abs_val.adjusted() + 1) if abs_val != 0 else 1
        ctx.prec = max(60, est_digits + parsed.decimals + 25)
        quant = Decimal(1).scaleb(-parsed.decimals)
        rounded = abs_val.quantize(quant, rounding=rounding)
        is_zero = rounded == 0
        fixed_str = format(rounded, f".{parsed.decimals}f")

    if "." in fixed_str:
        int_digits, frac_digits = fixed_str.split(".", 1)
    else:
        int_digits, frac_digits = fixed_str, ""

    if parsed.grouping == "indian" and parsed.thousands_sep:
        int_grouped = _group_indian(int_digits, parsed.thousands_sep)
    elif parsed.grouping == "standard" and parsed.thousands_sep:
        int_grouped = _group_standard(int_digits, parsed.thousands_sep)
    else:
        int_grouped = int_digits

    body = f"{int_grouped}{parsed.decimal_sep}{frac_digits}" if parsed.decimals > 0 else int_grouped
    return _apply_envelope(body, is_neg, is_zero, parsed)
