"""The folding of spec Appendix B: ``fold(s) = NFC(simple_case_fold(NFC(s)))``.

Computed from the pinned Unicode 15.1.0 tables in ``_unicode_tables`` instead of ``unicodedata``,
whose version depends on the running Python: the same policy must deny the same names everywhere.
Unpaired surrogates (also the ``surrogateescape`` form of undecodable bytes) are starters that
never decompose, compose or fold.
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache

from ._unicode_tables import COMBINING_CLASS, COMPOSITION, DECOMPOSITION, SIMPLE_FOLD

# Unicode 15.1.0, section 3.12 (conjoining jamo behavior).
_S_BASE, _L_BASE, _V_BASE, _T_BASE = 0xAC00, 0x1100, 0x1161, 0x11A7
_L_COUNT, _V_COUNT, _T_COUNT = 19, 21, 28
_N_COUNT = _V_COUNT * _T_COUNT
_S_COUNT = _L_COUNT * _N_COUNT


def _decompose(cp: int, out: list[int]) -> None:
    s_index = cp - _S_BASE
    if 0 <= s_index < _S_COUNT:
        out.append(_L_BASE + s_index // _N_COUNT)
        out.append(_V_BASE + (s_index % _N_COUNT) // _T_COUNT)
        if s_index % _T_COUNT:
            out.append(_T_BASE + s_index % _T_COUNT)
        return
    parts = DECOMPOSITION.get(cp)
    if parts is None:
        out.append(cp)
        return
    for part in parts:
        _decompose(part, out)


def _reorder(cps: list[int]) -> None:
    i = 0
    n = len(cps)
    while i < n:
        if COMBINING_CLASS.get(cps[i], 0) == 0:
            i += 1
            continue
        j = i
        while j < n and COMBINING_CLASS.get(cps[j], 0) != 0:
            j += 1
        # A stable sort keeps the order of marks with equal classes, as canonical ordering wants.
        cps[i:j] = sorted(cps[i:j], key=lambda cp: COMBINING_CLASS.get(cp, 0))
        i = j


def _compose_pair(first: int, second: int) -> int | None:
    l_index = first - _L_BASE
    if 0 <= l_index < _L_COUNT:
        v_index = second - _V_BASE
        if 0 <= v_index < _V_COUNT:
            return _S_BASE + (l_index * _V_COUNT + v_index) * _T_COUNT
        return None
    s_index = first - _S_BASE
    if 0 <= s_index < _S_COUNT and s_index % _T_COUNT == 0:
        t_index = second - _T_BASE
        if 0 < t_index < _T_COUNT:
            return first + t_index
        return None
    return COMPOSITION.get((first, second))


def _compose(cps: list[int]) -> list[int]:
    if not cps:
        return []
    out = [cps[0]]
    starter = 0
    # 256 is above every class: a leading non-starter has nothing to compose with.
    last_class = 256 if COMBINING_CLASS.get(cps[0], 0) else 0
    for cp in cps[1:]:
        cp_class = COMBINING_CLASS.get(cp, 0)
        if last_class < cp_class or last_class == 0:
            composite = _compose_pair(out[starter], cp)
            if composite is not None:
                out[starter] = composite
                continue
        if cp_class == 0:
            starter = len(out)
        last_class = cp_class
        out.append(cp)
    return out


def _nfc_code_points(cps: list[int]) -> list[int]:
    out: list[int] = []
    for cp in cps:
        _decompose(cp, out)
    _reorder(out)
    return _compose(out)


def nfc(s: str) -> str:
    """Normalization Form C with the pinned Unicode data."""
    if s.isascii():
        return s
    return "".join(map(chr, _nfc_code_points([ord(c) for c in s])))


@lru_cache(maxsize=8192)
def fold(s: str) -> str:
    """``NFC(simple_case_fold(NFC(s)))`` (spec Appendix B)."""
    if s.isascii():
        # NFC leaves ASCII alone and its simple case folding is lower-casing.
        return s.lower()
    first = _nfc_code_points([ord(c) for c in s])
    folded = [SIMPLE_FOLD.get(cp, cp) for cp in first]
    return "".join(map(chr, _nfc_code_points(folded)))


def loose_fold(s: str) -> str:
    """Full case folding and decomposition, a coarser match than :func:`fold`.

    ext4 casefold and APFS fold some characters fully (``ß`` and ``SS``). Used only to pick a
    stored name among entries already known to be the same object, so the Unicode version of
    the running Python does not matter.
    """
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", s).casefold())


__all__ = ["fold", "loose_fold", "nfc"]
