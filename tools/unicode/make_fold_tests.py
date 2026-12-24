#!/usr/bin/env python3
"""Write fold-tests.json: input/expected pairs for fold() of spec Appendix B.

The named cases carry expectations written by hand from the UCD; the script stops if the reference
implementation (fold.py) disagrees with one of them. The generated cases cover every entry of the
simple case folding and canonical decomposition tables, a sample of the composition table, Hangul,
canonical reordering and random mixes; their expectations come from fold.py. The output is
deterministic. Standard library only; runs on Python 3.8 and later.

Cases are ``{"in": str, "out": str}``; cases with unpaired surrogates use ``in_cps``/``out_cps``
(lists of code points) instead, because strict JSON parsers reject a lone ``\\ud800`` in a string.
An optional ``note`` says what a named case is about.
"""

from __future__ import annotations

import json
import os
import random
import sys
from typing import Dict, List, Sequence, Tuple, Union

import fold

OUTPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fold-tests.json")
CHUNK = 24

Case = Dict[str, Union[str, List[int]]]

NAMED: List[Tuple[str, str, str]] = [
    ("empty string", "", ""),
    ("ASCII", "Hello World.TXT", "hello world.txt"),
    ("ASCII without letters stays", "0123 -_~!.$", "0123 -_~!.$"),
    ("deny-pattern style names", "Secret.KEY id_RSA .Git", "secret.key id_rsa .git"),
    ("KELVIN SIGN", "\u212a", "k"),
    ("KELVIN SIGN in a word", "\u212aELVIN", "kelvin"),
    ("ANGSTROM SIGN (singleton, then folded)", "\u212b", "\u00e5"),
    ("A + COMBINING RING ABOVE", "A\u030a", "\u00e5"),
    ("a + COMBINING RING ABOVE", "a\u030a", "\u00e5"),
    ("A WITH RING ABOVE", "\u00c5", "\u00e5"),
    ("OHM SIGN (singleton, then folded)", "\u2126", "\u03c9"),
    ("GREEK CAPITAL OMEGA", "\u03a9", "\u03c9"),
    ("GREEK CAPITAL SIGMA", "\u03a3", "\u03c3"),
    ("GREEK SMALL FINAL SIGMA", "\u03c2", "\u03c3"),
    (
        "both sigma forms in a word",
        "\u03a3\u03af\u03c3\u03c5\u03c6\u03bf\u03c2",
        "\u03c3\u03af\u03c3\u03c5\u03c6\u03bf\u03c3",
    ),
    ("SHARP S stays: ss is a full folding (status F)", "stra\u00dfe", "stra\u00dfe"),
    ("STRASSE is not straße", "STRASSE", "strasse"),
    ("CAPITAL SHARP S folds to SHARP S (status S)", "\u1e9e", "\u00df"),
    ("CAPITAL I WITH DOT ABOVE stays (status T and F only)", "\u0130", "\u0130"),
    ("I + COMBINING DOT ABOVE composes to U+0130, which stays", "I\u0307", "\u0130"),
    ("i + COMBINING DOT ABOVE has no composite", "i\u0307", "i\u0307"),
    ("DOTLESS I stays", "\u0131", "\u0131"),
    ("I folds to i (status C; the Turkic T entry is not used)", "I", "i"),
    ("LONG S folds to s", "\u017f", "s"),
    ("MICRO SIGN folds to GREEK SMALL MU", "\u00b5", "\u03bc"),
    ("Cherokee: the small letter folds to the capital", "\uab70", "\u13a0"),
    ("Cherokee capitals stay", "\u13a0\u13f0", "\u13a0\u13f0"),
    ("Cherokee SMALL LETTER YE folds to CAPITAL YE", "\u13f8", "\u13f0"),
    ("Hangul LV syllable stays", "\uac00", "\uac00"),
    ("Hangul L + V composes", "\u1100\u1161", "\uac00"),
    ("Hangul L + V + T composes", "\u1100\u1161\u11a8", "\uac01"),
    ("Hangul LV + T composes", "\uac00\u11a8", "\uac01"),
    ("Hangul LVT + T does not compose", "\uac01\u11a8", "\uac01\u11a8"),
    ("U+11A7 is not a trailing consonant", "\uac00\u11a7", "\uac00\u11a7"),
    ("last Hangul syllable from jamo", "\u1112\u1175\u11c2", "\ud7a3"),
    ("a mark between L and V blocks composition", "\u1100\u0301\u1161", "\u1100\u0301\u1161"),
    ("old jamo outside the composable range", "\u1113\u1161", "\u1113\u1161"),
    ("Hangul word stays", "\ud55c\uad6d\uc5b4", "\ud55c\uad6d\uc5b4"),
    ("Hangul word from jamo", "\u1112\u1161\u11ab\u1100\u116e\u11a8", "\ud55c\uad6d"),
    ("composition exclusion: DEVANAGARI QA", "\u0958", "\u0915\u093c"),
    ("decomposed QA stays decomposed", "\u0915\u093c", "\u0915\u093c"),
    ("composition exclusion with two steps", "\ufb2c", "\u05e9\u05bc\u05c1"),
    ("composition exclusion: FORKING", "\u2adc", "\u2add\u0338"),
    ("composition exclusion outside the BMP", "\U0001d15e", "\U0001d157\U0001d165"),
    ("singleton: COMBINING GRAVE TONE MARK", "\u0340", "\u0300"),
    ("singleton: GREEK QUESTION MARK", "\u037e", ";"),
    ("singleton: GREEK ANO TELEIA", "\u0387", "\u00b7"),
    ("singleton: GREEK KORONIS", "\u1fef", "`"),
    ("singleton: GREEK PROSGEGRAMMENI", "\u1fbe", "\u03b9"),
    ("singleton: EN QUAD", "\u2000", "\u2002"),
    ("singleton: CJK compatibility ideograph", "\uf900", "\u8c48"),
    ("singleton: CJK compatibility ideograph outside the BMP", "\U0002f800", "\u4e3d"),
    ("U+1FD3 is a singleton of U+0390 (and status S since 15.1)", "\u1fd3", "\u0390"),
    ("IOTA WITH DIALYTIKA AND TONOS stays (full folding only)", "\u0390", "\u0390"),
    ("LIGATURE LONG S T folds to LIGATURE ST (status S, new in 15.1)", "\ufb05", "\ufb06"),
    ("marks in either order compose the same", "a\u0323\u0302", "\u1ead"),
    ("marks in either order compose the same (swapped)", "a\u0302\u0323", "\u1ead"),
    ("capital with reordered marks", "A\u0302\u0323", "\u1ead"),
    ("four marks of three classes", "q\u0301\u0328\u0300\u0316", "q\u0328\u0316\u0301\u0300"),
    ("reordering, then composition", "a\u0301\u0328\u0300\u0316", "\u0105\u0316\u0301\u0300"),
    ("marks of equal class keep their order", "e\u0301\u0300", "\u00e9\u0300"),
    ("marks of equal class keep their order (swapped)", "e\u0300\u0301", "\u00e8\u0301"),
    ("stacked composition, then folded", "E\u0302\u0301", "\u1ebf"),
    ("YPOGEGRAMMENI folds to IOTA where it cannot compose", "x\u0345", "x\u03b9"),
    ("alpha + YPOGEGRAMMENI stays composed", "\u03b1\u0345", "\u1fb3"),
    ("CAPITAL ALPHA WITH PROSGEGRAMMENI (status S)", "\u1fbc", "\u1fb3"),
    ("CAPITAL OMEGA WITH PSILI AND PROSGEGRAMMENI (status S)", "\u1fa8", "\u1fa0"),
    ("the inner NFC reorders before folding", "\u0391\u0345\u0301", "\u03ac\u03b9"),
    ("the outer NFC composes what folding made composable", "\u0399\u0308\u0301", "\u0390"),
    ("DESERET CAPITAL LONG I", "\U00010400", "\U00010428"),
    ("DESERET SMALL LONG I stays", "\U00010428", "\U00010428"),
    ("Osage", "\U000104b0", "\U000104d8"),
    ("Vithkuqi (cased since Unicode 14)", "\U00010570", "\U00010597"),
    ("Warang Citi", "\U000118a0", "\U000118c0"),
    ("Medefaidrin", "\U00016e40", "\U00016e60"),
    ("Adlam", "\U0001e900", "\U0001e922"),
    ("MATHEMATICAL BOLD CAPITAL A stays (compatibility only)", "\U0001d400", "\U0001d400"),
    ("Kaithi composition outside the BMP", "\U00011099\U000110ba", "\U0001109a"),
    ("emoji stays", "\U0001f600", "\U0001f600"),
    ("FULLWIDTH CAPITAL A", "\uff21", "\uff41"),
    ("ROMAN NUMERAL ONE", "\u2160", "\u2170"),
    ("CIRCLED CAPITAL A", "\u24b6", "\u24d0"),
    ("Georgian Mtavruli folds to Mkhedruli", "\u1c90", "\u10d0"),
    ("Glagolitic", "\u2c00", "\u2c30"),
    ("Armenian", "\u0531", "\u0561"),
    ("Cyrillic", "\u0416\u0401", "\u0436\u0451"),
    ("GREEK THETA SYMBOL", "\u03d1", "\u03b8"),
    ("unassigned in 15.1: U+1C89 does not fold", "\u1c89", "\u1c89"),
    ("unassigned in 15.1: U+A7CB does not fold", "\ua7cb", "\ua7cb"),
    ("unassigned in 15.1: U+10D50 does not fold", "\U00010d50", "\U00010d50"),
    ("unassigned in 15.1: nothing composes with U+105D2", "\U000105d2\u0307", "\U000105d2\u0307"),
    ("unassigned in 15.1: U+0897 is a starter", "a\u0897\u0316", "a\u0897\u0316"),
]

NAMED_CPS: List[Tuple[str, List[int], List[int]]] = [
    ("lone high surrogate", [0xD800], [0xD800]),
    ("lone surrogate between letters", [0x61, 0xD800, 0x62], [0x61, 0xD800, 0x62]),
    ("lone surrogate blocks composition", [0x41, 0xDC00, 0x301], [0x61, 0xDC00, 0x301]),
    ("lone surrogate before KELVIN SIGN", [0xDFFF, 0x212A], [0xDFFF, 0x6B]),
    ("high surrogate at the end", [0x4B, 0xDBFF], [0x6B, 0xDBFF]),
    ("low surrogate before high surrogate is not a pair", [0xDC00, 0xD800], [0xDC00, 0xD800]),
]


def _case(text: str, expected: str, note: str = "") -> Case:
    case: Case = {"in": text, "out": expected}
    if note:
        case["note"] = note
    return case


def _cps_case(cps: Sequence[int], expected: Sequence[int], note: str = "") -> Case:
    case: Case = {"in_cps": list(cps), "out_cps": list(expected)}
    if note:
        case["note"] = note
    return case


def _spaced(items: Sequence[Sequence[int]]) -> List[Case]:
    # Space separators keep the entries from interacting, so a case fails for one entry only.
    cases = []
    for start in range(0, len(items), CHUNK):
        text = " ".join("".join(map(chr, item)) for item in items[start : start + CHUNK])
        cases.append(_case(text, fold.fold(text)))
    return cases


def named_cases() -> List[Case]:
    cases = []
    for note, text, expected in NAMED:
        actual = fold.fold(text)
        if actual != expected:
            raise SystemExit("fold.py disagrees on %r: %r, expected %r" % (note, actual, expected))
        cases.append(_case(text, expected, note))
    for note, cps, expected_cps in NAMED_CPS:
        actual_cps = fold.fold_code_points(cps)
        if actual_cps != expected_cps:
            raise SystemExit("fold.py disagrees on %r: %r" % (note, actual_cps))
        cases.append(_cps_case(cps, expected_cps, note))
    return cases


def generated_cases() -> List[Case]:
    d = fold.data()
    rng = random.Random(15_1_0)
    cases: List[Case] = []
    cases += _spaced([(cp,) for cp in sorted(d.fold)])
    cases += _spaced([(cp,) for cp in sorted(d.decomposition)])
    pairs = sorted(d.composition)
    cases += _spaced([pairs[i] for i in range(0, len(pairs), 3)])

    s_base, s_count = fold.S_BASE, fold.S_COUNT
    for index in range(0, s_count, 499):
        syllable = s_base + index + rng.randrange(fold.T_COUNT)
        jamo = "".join(map(chr, fold.nfd_code_points([syllable])))
        for text in (chr(syllable), jamo, jamo + "\u0301", jamo[:2] + "\u11c2"):
            cases.append(_case(text, fold.fold(text)))

    marks = sorted(d.ccc)
    bases = sorted({first for first, _ in d.composition if not d.ccc.get(first)})
    for _ in range(60):
        text = chr(rng.choice(bases)) + "".join(
            chr(rng.choice(marks)) for _ in range(rng.randint(2, 4))
        )
        cases.append(_case(text, fold.fold(text)))

    pool = sorted(
        set(d.fold)
        | set(d.fold.values())
        | set(d.ccc)
        | set(d.decomposition)
        | {cp for pair in d.composition for cp in pair}
        | set(range(0x1100, 0x1113))
        | set(range(0x1161, 0x1176))
        | set(range(0x11A8, 0x11C3))
        | {0x20, 0x2E, 0x41, 0x5A, 0x61, 0x7A, 0x49, 0x69, 0x130, 0x131, 0x307, 0x345}
    )
    for _ in range(110):
        text = "".join(chr(rng.choice(pool)) for _ in range(rng.randint(2, 7)))
        cases.append(_case(text, fold.fold(text)))
    return cases


def render(cases: List[Case]) -> str:
    body = ",\n".join(json.dumps(case, ensure_ascii=True) for case in cases)
    return "[\n" + body + "\n]\n"


def main() -> int:
    content = render(named_cases() + generated_cases())
    # fsguard: allow(generator output)
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    print("wrote %s (%d bytes)" % (os.path.basename(OUTPUT), len(content)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
