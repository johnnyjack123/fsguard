#!/usr/bin/env python3
"""Reference implementation of fsguard's folding (spec Appendix B) and component matching.

``fold(s) = NFC(simple_case_fold(NFC(s)))`` computed only from ``ucd-15.1.0.json``, so it does not
depend on the Unicode version of the running Python. NFC is implemented here as well (UAX #15:
canonical decomposition, canonical ordering, canonical composition with Hangul and composition
exclusions). Unpaired surrogates in a ``str`` act as starters that never decompose or compose, so
they stay unchanged. Standard library only; runs on Python 3.8 and later.

    fold.py TEXT...   print the folding of each argument as code points
"""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple

EXTRACT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ucd-15.1.0.json")

# Unicode 15.1.0, section 3.12 (conjoining jamo behavior).
S_BASE, L_BASE, V_BASE, T_BASE = 0xAC00, 0x1100, 0x1161, 0x11A7
L_COUNT, V_COUNT, T_COUNT = 19, 21, 28
N_COUNT = V_COUNT * T_COUNT
S_COUNT = L_COUNT * N_COUNT


class Data:
    """The folding data of the extract, keyed for direct lookup."""

    def __init__(self, path: str = EXTRACT) -> None:
        with open(path, encoding="utf-8") as fh:  # fsguard: allow(read the pinned extract)
            raw = json.load(fh)
        self.version: str = raw["unicode_version"]
        self.fold: Dict[int, int] = {
            int(k, 16): int(v, 16) for k, v in raw["simple_case_folding"].items()
        }
        self.decomposition: Dict[int, Tuple[int, ...]] = {
            int(k, 16): tuple(int(p, 16) for p in v.split())
            for k, v in raw["canonical_decomposition"].items()
        }
        self.ccc: Dict[int, int] = {
            int(k, 16): int(v) for k, v in raw["canonical_combining_class"].items()
        }
        self.exclusions: Set[int] = {int(cp, 16) for cp in raw["full_composition_exclusion"]}
        self.composition: Dict[Tuple[int, int], int] = {
            (parts[0], parts[1]): cp
            for cp, parts in self.decomposition.items()
            if len(parts) == 2 and cp not in self.exclusions
        }


_DATA: Optional[Data] = None


def data() -> Data:
    """The extract next to this file, loaded once."""
    global _DATA
    if _DATA is None:
        _DATA = Data()
    return _DATA


def _decompose(cp: int, d: Data, out: List[int]) -> None:
    s_index = cp - S_BASE
    if 0 <= s_index < S_COUNT:
        out.append(L_BASE + s_index // N_COUNT)
        out.append(V_BASE + (s_index % N_COUNT) // T_COUNT)
        if s_index % T_COUNT:
            out.append(T_BASE + s_index % T_COUNT)
        return
    parts = d.decomposition.get(cp)
    if parts is None:
        out.append(cp)
        return
    for part in parts:
        _decompose(part, d, out)


def _reorder(cps: List[int], d: Data) -> None:
    # Canonical ordering: a stable sort of every run of non-starters by combining class.
    i = 0
    while i < len(cps):
        if d.ccc.get(cps[i], 0) == 0:
            i += 1
            continue
        j = i
        while j < len(cps) and d.ccc.get(cps[j], 0) != 0:
            j += 1
        cps[i:j] = sorted(cps[i:j], key=lambda cp: d.ccc.get(cp, 0))
        i = j


def _compose_pair(first: int, second: int, d: Data) -> Optional[int]:
    l_index = first - L_BASE
    if 0 <= l_index < L_COUNT:
        v_index = second - V_BASE
        if 0 <= v_index < V_COUNT:
            return S_BASE + (l_index * V_COUNT + v_index) * T_COUNT
        return None
    s_index = first - S_BASE
    if 0 <= s_index < S_COUNT and s_index % T_COUNT == 0:
        # T_BASE itself is not a trailing consonant; valid ones are T_BASE + 1 .. T_BASE + 27.
        t_index = second - T_BASE
        if 0 < t_index < T_COUNT:
            return first + t_index
        return None
    return d.composition.get((first, second))


def _compose(cps: List[int], d: Data) -> List[int]:
    if not cps:
        return []
    out = [cps[0]]
    starter = 0
    # A string that starts with a non-starter has no starter to compose with until the next one;
    # 256 is above every combining class, so nothing counts as unblocked.
    last_class = 256 if d.ccc.get(cps[0], 0) else 0
    for cp in cps[1:]:
        cp_class = d.ccc.get(cp, 0)
        # cp is unblocked from the starter if nothing lies between them (last_class 0 then means
        # the starter is the last character) or everything between has a lower class.
        if last_class < cp_class or last_class == 0:
            composite = _compose_pair(out[starter], cp, d)
            if composite is not None:
                out[starter] = composite
                continue
        if cp_class == 0:
            starter = len(out)
        last_class = cp_class
        out.append(cp)
    return out


def nfd_code_points(cps: Sequence[int], d: Optional[Data] = None) -> List[int]:
    """Canonical decomposition followed by canonical ordering (NFD) of code points."""
    d = d or data()
    out: List[int] = []
    for cp in cps:
        _decompose(cp, d, out)
    _reorder(out, d)
    return out


def nfc_code_points(cps: Sequence[int], d: Optional[Data] = None) -> List[int]:
    """Normalization Form C of code points."""
    d = d or data()
    return _compose(nfd_code_points(cps, d), d)


def nfd(s: str) -> str:
    """Normalization Form D of ``s`` with the pinned Unicode data."""
    return "".join(map(chr, nfd_code_points([ord(c) for c in s])))


def nfc(s: str) -> str:
    """Normalization Form C of ``s`` with the pinned Unicode data."""
    return "".join(map(chr, nfc_code_points([ord(c) for c in s])))


def simple_case_fold(s: str) -> str:
    """Map every code point of ``s`` through the simple case folding (status C and S)."""
    return s.translate(data().fold)


def fold(s: str) -> str:
    """``NFC(simple_case_fold(NFC(s)))``, the folding of spec Appendix B."""
    return nfc(simple_case_fold(nfc(s)))


def fold_code_points(cps: Sequence[int]) -> List[int]:
    """``fold`` on a sequence of code points (which may include unpaired surrogates)."""
    d = data()
    folded = [d.fold.get(cp, cp) for cp in nfc_code_points(cps, d)]
    return nfc_code_points(folded, d)


def _split_pattern(pattern: str) -> List[str]:
    # Literal runs and the wildcards "*" and "?"; "**" inside a component means "*" (spec 5).
    pieces: List[str] = []
    literal = ""
    for c in pattern:
        if c in "*?":
            if literal:
                pieces.append(literal)
                literal = ""
            if not (c == "*" and pieces and pieces[-1] == "*"):
                pieces.append(c)
        else:
            literal += c
    if literal:
        pieces.append(literal)
    return pieces


def match(pattern_component: str, name_component: str) -> bool:
    """Whether one component of a deny pattern matches one component of a path (spec 5).

    ``*`` matches any run of code points, ``?`` exactly one code point, and every literal run of
    the pattern is folded on its own, as is the whole name. A pattern component that is exactly
    ``**`` spans components; that is the business of the path matcher, so here it means ``*``.
    """
    # (False, folded code point) for literals, (True, "*" or "?") for wildcards.
    tokens: List[Tuple[bool, str]] = []
    for piece in _split_pattern(pattern_component):
        if piece in ("*", "?"):
            tokens.append((True, piece))
        else:
            tokens.extend((False, c) for c in fold(piece))
    name = fold(name_component)

    # Iterative glob matching that backtracks to the last "*".
    p = n = 0
    star_p, star_n = -1, 0
    while n < len(name):
        if p < len(tokens) and tokens[p] == (True, "*"):
            star_p, star_n = p, n
            p += 1
        elif p < len(tokens) and (tokens[p] == (True, "?") or tokens[p] == (False, name[n])):
            p += 1
            n += 1
        elif star_p >= 0:
            star_n += 1
            p, n = star_p + 1, star_n
        else:
            return False
    while p < len(tokens) and tokens[p] == (True, "*"):
        p += 1
    return p == len(tokens)


def main(argv: Sequence[str]) -> int:
    for text in argv:
        print(" ".join("%04X" % ord(c) for c in fold(text)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
