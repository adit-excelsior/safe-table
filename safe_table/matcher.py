r"""
Shared pure-stdlib single-pass entity matcher for free-text scrubbing,
leak verification, and reversible vault unmasking.

Algorithm:
- Tokenizes entities and input text once via a Unicode-aware linear regex
  (`\w+|\s+|[^\w\s]`), collapsing internal whitespace runs to a single canonical
  space token `" "` and case-folding tokens for lookup.
- Strict token boundaries:
  1. Contiguous `\w+` tokenization structurally enforces Unicode word/underscore
     boundaries (`Mark` never matches `Marketing`, `Bill` never matches `Billing`,
     `C001` never matches `C001_suffix`, `C01` never matches `AC01`).
  2. Directly attached hyphenated-identifier guards reject matches immediately
     preceded by `<word>-` or immediately followed by `-<word>` with no intervening
     whitespace (`C01` never matches `C01-XYZ` or `XYZ-C01`; `CUST-1001` never
     matches `CUST-1001-EXT` or `PRE-CUST-1001`), while ordinary punctuation around
     standalone entities (`(C01)`, `C01,`, `C01.`, `C01:`, `C01;`, `C01 - VIP`)
     matches normally.
- Entities are stored in a prefix trie keyed by normalised token tuples.
- Matching scans text left-to-right in a single non-overlapping pass with
  leftmost-longest precedence: once a span is matched, scanning advances past the
  span so newly inserted pseudonyms are never reprocessed (preventing cascading
  double replacement).
- Construction complexity: O(sum of token counts across all entities).
- Lookup/replacement complexity: O(len(text) * L_max) where L_max is the maximum
  matched prefix depth in tokens, independent of the total number of entities E.
"""

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

TOKEN_RE = re.compile(r"\w+|\s+|[^\w\s]", re.UNICODE)
SINGLE_TOKEN_CASE_SENSITIVE_CATEGORIES = frozenset({"person_name", "company"})


@dataclass(frozen=True)
class EntityEntry:
    raw: str
    replacement: str
    category: str = "generic"
    case_sensitive: bool = False


@dataclass(frozen=True)
class EntityMatch:
    start: int
    end: int
    matched_text: str
    replacement: str
    category: str


def is_short_entity_case_sensitive(raw: str, category: str) -> bool:
    """
    Determine whether a structured entity requires case-sensitive matching in free text.

    - Single-token `person_name` and `company` entities (e.g., 'Mark', 'Bill', 'Bob', 'May',
      'Tech') use case-sensitive matching by default with strict token and identifier boundaries
      to avoid replacing ordinary English words (such as 'mark' or 'bill').
    - Multi-token `person_name` and `company` entities (e.g., 'Ananya Sharma', 'Acme Corp')
      of length >= 4 use case-insensitive matching with flexible internal whitespace.
    - Declared join keys of length >= 2 containing a digit (e.g., 'C01', 'A1', 'CUST-1001')
      and other non-name/company entities of length >= 4 (emails, phones, addresses, SSNs, etc.)
      use case-insensitive matching with strict token boundaries.
    - Short 2-3 character pure-letter entities in other categories use case-sensitive matching.
    """
    cleaned = raw.strip()
    if not cleaned:
        return True
    if category in SINGLE_TOKEN_CASE_SENSITIVE_CATEGORIES:
        if len(TOKEN_RE.findall(cleaned)) <= 1:
            return True
    if len(cleaned) >= 4:
        return False
    if category == "key" and any(ch.isdigit() for ch in cleaned):
        return False
    return True


def is_eligible_for_free_text(raw: str) -> bool:
    """
    Return True if a stripped entity can safely participate in free-text token matching.
    Single-character tokens (len < 2) are excluded to avoid destroying ordinary prose.
    """
    return len(raw) >= 2


def normalize_token_sequence(text: str) -> Tuple[str, ...]:
    """Return case-folded, whitespace-collapsed token tuple for `text`."""
    return tuple(
        " " if tok[0].isspace() else tok.casefold()
        for tok in TOKEN_RE.findall(text)
    )


def normalize_whitespace_preserve_case(text: str) -> str:
    """Collapse internal whitespace runs to a single space while preserving exact casing."""
    return "".join(
        " " if tok[0].isspace() else tok
        for tok in TOKEN_RE.findall(text)
    )


def _is_word_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _has_hyphen_identifier_conflict(
    raw_toks: List[str],
    start_idx: int,
    end_idx: int,
    n: int,
) -> bool:
    """
    Return True if the candidate token span [start_idx..end_idx] is directly attached
    to a hyphenated identifier extension on either side (e.g., 'C01-XYZ', 'XYZ-C01',
    'CUST-1001-EXT', 'PRE-CUST-1001'). Hyphens separated by whitespace ('C01 - VIP')
    and ordinary punctuation ('(C01)', 'C01,', 'C01.') are allowed.
    """
    if start_idx >= 2 and raw_toks[start_idx - 1] == "-" and _is_word_char(raw_toks[start_idx - 2][-1]):
        return True
    if end_idx + 2 < n and raw_toks[end_idx + 1] == "-" and _is_word_char(raw_toks[end_idx + 2][0]):
        return True
    return False


class _TrieNode:
    __slots__ = ("children", "exact_map", "case_ws_map", "ci_fallback")

    def __init__(self) -> None:
        self.children: Optional[Dict[str, "_TrieNode"]] = None
        # exact raw text -> (replacement, category)
        self.exact_map: Optional[Dict[str, Tuple[str, str]]] = None
        # exact case + collapsed whitespace -> (replacement, category)
        self.case_ws_map: Optional[Dict[str, Tuple[str, str]]] = None
        # case-insensitive + collapsed whitespace fallback -> (replacement, category) | None
        self.ci_fallback: Optional[Tuple[str, str]] = None


class EntityMatcher:
    """
    Reusable single-pass tokenized prefix-trie matcher.

    Supports:
    - Exact, case-insensitive, and flexible internal whitespace matching.
    - Strict Unicode word/underscore and hyphenated-identifier boundaries.
    - Leftmost-longest non-overlapping single-pass replacement.
    - Deterministic, encounter-order-independent collision resolution with privacy-safe warnings.
    """

    def __init__(self) -> None:
        self._root: Dict[str, _TrieNode] = {}
        self.warnings: List[str] = []
        self.collision_count: int = 0
        self.entity_count: int = 0

    @classmethod
    def build(cls, entries: Iterable[EntityEntry]) -> "EntityMatcher":
        matcher = cls()
        grouped: Dict[Tuple[str, ...], List[EntityEntry]] = {}

        for entry in entries:
            raw_clean = entry.raw.strip()
            if not raw_clean:
                continue
            ntoks = normalize_token_sequence(raw_clean)
            if not ntoks:
                continue
            grouped.setdefault(ntoks, []).append(
                EntityEntry(
                    raw=raw_clean,
                    replacement=entry.replacement,
                    category=entry.category,
                    case_sensitive=entry.case_sensitive,
                )
            )

        exact_collisions = 0
        norm_collisions = 0

        for ntoks, items in grouped.items():
            # Deterministic, encounter-order-independent priority:
            # 1. Declared join keys first (preserves join consistency in free text)
            # 2. Case-insensitive entries before case-sensitive entries
            # 3. Lexicographic raw string, category, and replacement tie-breakers
            ordered = sorted(
                set(items),
                key=lambda e: (
                    0 if e.category == "key" else 1,
                    1 if e.case_sensitive else 0,
                    e.raw,
                    e.category,
                    e.replacement,
                ),
            )

            exact_map: Dict[str, Tuple[str, str]] = {}
            exact_repls_by_raw: Dict[str, set] = {}
            case_ws_map: Dict[str, Tuple[str, str]] = {}

            for e in ordered:
                exact_repls_by_raw.setdefault(e.raw, set()).add(e.replacement)
                if e.raw not in exact_map:
                    exact_map[e.raw] = (e.replacement, e.category)
                cws = normalize_whitespace_preserve_case(e.raw)
                if cws not in case_ws_map:
                    case_ws_map[cws] = (e.replacement, e.category)

            for raw_repls in exact_repls_by_raw.values():
                if len(raw_repls) > 1:
                    exact_collisions += 1

            ci_entries = [e for e in ordered if not e.case_sensitive]
            distinct_ci_repls = {e.replacement for e in ci_entries}
            if len(distinct_ci_repls) > 1:
                norm_collisions += 1
            ci_fallback = (
                (ci_entries[0].replacement, ci_entries[0].category) if ci_entries else None
            )

            first = ntoks[0]
            node = matcher._root.get(first)
            if node is None:
                node = _TrieNode()
                matcher._root[first] = node
            for tok in ntoks[1:]:
                if node.children is None:
                    node.children = {}
                nxt = node.children.get(tok)
                if nxt is None:
                    nxt = _TrieNode()
                    node.children[tok] = nxt
                node = nxt

            node.exact_map = exact_map
            node.case_ws_map = case_ws_map
            node.ci_fallback = ci_fallback
            matcher.entity_count += len(exact_map)

        matcher.collision_count = exact_collisions + norm_collisions
        if norm_collisions > 0:
            matcher.warnings.append(
                f"Entity matcher normalisation collision: {norm_collisions} case/whitespace-normalised "
                "entity group(s) mapped to multiple distinct pseudonyms. Exact matches retain their own "
                "pseudonym; other case/whitespace variants resolve deterministically (preferring join keys)."
            )
        if exact_collisions > 0:
            matcher.warnings.append(
                f"Entity matcher exact-text collision: {exact_collisions} raw value(s) mapped to multiple "
                "distinct pseudonyms across categories/namespaces; free-text matching resolves deterministically "
                "(preferring declared join keys)."
            )
        return matcher

    def __bool__(self) -> bool:
        return bool(self._root)

    @staticmethod
    def _resolve_node(
        node: _TrieNode,
        matched_text: str,
        raw_toks: List[str],
        start_idx: int,
        end_idx_inclusive: int,
    ) -> Optional[Tuple[str, str]]:
        if node.exact_map is None:
            return None
        hit = node.exact_map.get(matched_text)
        if hit is not None:
            return hit
        if node.case_ws_map is not None:
            if start_idx == end_idx_inclusive:
                cws = raw_toks[start_idx]
            else:
                cws = "".join(
                    " " if t[0].isspace() else t
                    for t in raw_toks[start_idx : end_idx_inclusive + 1]
                )
            hit = node.case_ws_map.get(cws)
            if hit is not None:
                return hit
        return node.ci_fallback

    def _scan_tokens(self, text: str, stop_after_first: bool = False) -> List[EntityMatch]:
        if not text or not self._root:
            return []

        root = self._root

        # Fast path for single-word strings (no spaces or punctuation)
        if text.isidentifier() or text.isalnum():
            node = root.get(text.casefold())
            if node is None or node.exact_map is None:
                return []
            hit = node.exact_map.get(text)
            if hit is None:
                hit = node.ci_fallback
            if hit is None:
                return []
            return [EntityMatch(0, len(text), text, hit[0], hit[1])]

        raw_toks = TOKEN_RE.findall(text)
        n = len(raw_toks)
        norm_toks = [" " if t[0].isspace() else t.casefold() for t in raw_toks]

        matches: List[EntityMatch] = []
        pos = 0
        i = 0

        while i < n:
            node = root.get(norm_toks[i])
            if node is None:
                pos += len(raw_toks[i])
                i += 1
                continue

            best_end_tok = -1
            best_hit: Optional[Tuple[str, str]] = None
            best_matched_text = ""
            j = i

            while node is not None:
                if node.exact_map is not None and not _has_hyphen_identifier_conflict(raw_toks, i, j, n):
                    matched_slice = raw_toks[i] if i == j else "".join(raw_toks[i : j + 1])
                    hit = self._resolve_node(node, matched_slice, raw_toks, i, j)
                    if hit is not None:
                        best_end_tok = j
                        best_hit = hit
                        best_matched_text = matched_slice
                j += 1
                if j >= n or node.children is None:
                    break
                node = node.children.get(norm_toks[j])

            if best_hit is not None:
                s_pos = pos
                e_pos = pos + len(best_matched_text)
                matches.append(
                    EntityMatch(
                        start=s_pos,
                        end=e_pos,
                        matched_text=best_matched_text,
                        replacement=best_hit[0],
                        category=best_hit[1],
                    )
                )
                if stop_after_first:
                    return matches
                pos = e_pos
                i = best_end_tok + 1
            else:
                pos += len(raw_toks[i])
                i += 1

        return matches

    def find_matches(self, text: str) -> List[EntityMatch]:
        """Return all non-overlapping leftmost-longest matches in `text`."""
        return self._scan_tokens(text, stop_after_first=False)

    def find_first(self, text: str) -> Optional[EntityMatch]:
        """Return the first match in `text`, or None."""
        found = self._scan_tokens(text, stop_after_first=True)
        return found[0] if found else None

    def has_full_span_match(self, text: str) -> bool:
        """
        Return True if `text` (after stripping surrounding whitespace) matches an entry
        across its entire span under this matcher's exact tokenisation, whitespace, and
        case-sensitivity rules. Partial/embedded overlaps return False.
        """
        if not text or not self._root:
            return False
        cleaned = text.strip()
        if not cleaned:
            return False

        root = self._root
        if cleaned.isidentifier() or cleaned.isalnum():
            node = root.get(cleaned.casefold())
            if node is None or node.exact_map is None:
                return False
            hit = node.exact_map.get(cleaned)
            if hit is None:
                hit = node.ci_fallback
            return hit is not None

        raw_toks = TOKEN_RE.findall(cleaned)
        if not raw_toks:
            return False

        first_tok = raw_toks[0]
        node = root.get(" " if first_tok[0].isspace() else first_tok.casefold())
        for tok in raw_toks[1:]:
            if node is None or node.children is None:
                return False
            key = " " if tok[0].isspace() else tok.casefold()
            node = node.children.get(key)

        if node is None or node.exact_map is None:
            return False
        return self._resolve_node(node, cleaned, raw_toks, 0, len(raw_toks) - 1) is not None

    def find_all_matches(self, text: str) -> List[EntityMatch]:
        """
        Return all candidate matches across every starting token position in `text`,
        including overlapping matches (used by span-aware verification so an earlier
        suppressed match cannot shadow an overlapping raw leak extending past a pseudonym).
        """
        if not text or not self._root:
            return []

        root = self._root

        # Fast path for single-word strings (at most one token -> no overlaps possible)
        if text.isidentifier() or text.isalnum():
            node = root.get(text.casefold())
            if node is None or node.exact_map is None:
                return []
            hit = node.exact_map.get(text)
            if hit is None:
                hit = node.ci_fallback
            if hit is None:
                return []
            return [EntityMatch(0, len(text), text, hit[0], hit[1])]

        raw_toks = TOKEN_RE.findall(text)
        n = len(raw_toks)
        norm_toks = [" " if t[0].isspace() else t.casefold() for t in raw_toks]

        matches: List[EntityMatch] = []
        pos = 0
        for i in range(n):
            node = root.get(norm_toks[i])
            if node is not None:
                j = i
                span_len = 0
                while node is not None:
                    span_len += len(raw_toks[j])
                    if node.exact_map is not None and not _has_hyphen_identifier_conflict(raw_toks, i, j, n):
                        matched_slice = raw_toks[i] if i == j else "".join(raw_toks[i : j + 1])
                        hit = self._resolve_node(node, matched_slice, raw_toks, i, j)
                        if hit is not None:
                            matches.append(
                                EntityMatch(
                                    start=pos,
                                    end=pos + span_len,
                                    matched_text=matched_slice,
                                    replacement=hit[0],
                                    category=hit[1],
                                )
                            )
                    j += 1
                    if j >= n or node.children is None:
                        break
                    node = node.children.get(norm_toks[j])
            pos += len(raw_toks[i])

        return matches

    def replace(self, text: str) -> Tuple[str, int]:
        """
        Perform single-pass non-overlapping replacement across `text`.
        Returns (updated_text, number_of_replacements).
        """
        if not text or not self._root:
            return text, 0

        root = self._root

        # Fast path for single-word strings
        if text.isidentifier() or text.isalnum():
            node = root.get(text.casefold())
            if node is None or node.exact_map is None:
                return text, 0
            hit = node.exact_map.get(text)
            if hit is None:
                hit = node.ci_fallback
            if hit is None:
                return text, 0
            return hit[0], 1

        raw_toks = TOKEN_RE.findall(text)
        n = len(raw_toks)
        norm_toks = [" " if t[0].isspace() else t.casefold() for t in raw_toks]

        out_toks: Optional[List[str]] = None
        count = 0
        i = 0

        while i < n:
            node = root.get(norm_toks[i])
            if node is None:
                if out_toks is not None:
                    out_toks.append(raw_toks[i])
                i += 1
                continue

            best_end_tok = -1
            best_hit: Optional[Tuple[str, str]] = None
            j = i

            while node is not None:
                if node.exact_map is not None and not _has_hyphen_identifier_conflict(raw_toks, i, j, n):
                    matched_slice = raw_toks[i] if i == j else "".join(raw_toks[i : j + 1])
                    hit = self._resolve_node(node, matched_slice, raw_toks, i, j)
                    if hit is not None:
                        best_end_tok = j
                        best_hit = hit
                j += 1
                if j >= n or node.children is None:
                    break
                node = node.children.get(norm_toks[j])

            if best_hit is not None:
                if out_toks is None:
                    out_toks = raw_toks[:i]
                out_toks.append(best_hit[0])
                count += 1
                i = best_end_tok + 1
            else:
                if out_toks is not None:
                    out_toks.append(raw_toks[i])
                i += 1

        if count == 0 or out_toks is None:
            return text, 0
        return "".join(out_toks), count
