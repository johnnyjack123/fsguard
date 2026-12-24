"""The pinned Unicode data of tools/unicode: reference folding, test cases and generated tables."""

from __future__ import annotations

import json
import os
import sys
import unittest
from typing import Dict, List, Union

from _support import TOOLS

UNICODE = os.path.join(TOOLS, "unicode")
if UNICODE not in sys.path:
    sys.path.insert(0, UNICODE)

import fold  # noqa: E402
import gen_tables  # noqa: E402

Case = Dict[str, Union[str, List[int]]]


def load_cases() -> List[Case]:
    path = os.path.join(UNICODE, "fold-tests.json")
    with open(path, encoding="utf-8") as fh:  # fsguard: allow(test input)
        cases: List[Case] = json.load(fh)
    return cases


def code_points(case: Case, key: str) -> List[int]:
    value = case[key] if key in case else case[key + "_cps"]
    if isinstance(value, str):
        return [ord(c) for c in value]
    return list(value)


class FoldReferenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = load_cases()
        cls.data = fold.data()

    def test_reproduces_the_test_cases(self) -> None:
        for case in self.cases:
            with self.subTest(case=case.get("note", case.get("in", case.get("in_cps")))):
                self.assertEqual(
                    fold.fold_code_points(code_points(case, "in")), code_points(case, "out")
                )

    def test_string_and_code_point_forms_agree(self) -> None:
        for case in self.cases:
            text = case.get("in")
            if isinstance(text, str):
                self.assertEqual(fold.fold(text), case["out"])

    def test_case_file_shape(self) -> None:
        self.assertGreaterEqual(len(self.cases), 500)
        for case in self.cases:
            self.assertTrue(set(case) <= {"in", "out", "in_cps", "out_cps", "note"}, case)
            self.assertTrue(("in" in case) != ("in_cps" in case), case)
            self.assertTrue(("out" in case) == ("in" in case), case)
            if "in_cps" in case:
                cps = code_points(case, "in")
                # UTF-16 languages cannot tell such a sequence from one supplementary character.
                for a, b in zip(cps, cps[1:]):
                    self.assertFalse(0xD800 <= a <= 0xDBFF and 0xDC00 <= b <= 0xDFFF, case)

    def test_fold_is_idempotent_and_nfc(self) -> None:
        for case in self.cases:
            once = fold.fold_code_points(code_points(case, "in"))
            self.assertEqual(fold.fold_code_points(once), once, case)
            self.assertEqual(fold.nfc_code_points(once), once, case)

    def test_fold_is_idempotent_on_table_code_points(self) -> None:
        d = self.data
        interesting = (
            set(d.fold)
            | set(d.fold.values())
            | set(d.ccc)
            | set(d.decomposition)
            | set(d.composition.values())
        )
        for cp in sorted(interesting):
            once = fold.fold_code_points([cp])
            self.assertEqual(fold.fold_code_points(once), once, hex(cp))

    def test_simple_folding_is_one_to_one_code_point(self) -> None:
        for source, target in self.data.fold.items():
            self.assertTrue(0 <= source <= 0x10FFFF and 0 <= target <= 0x10FFFF)
            self.assertNotEqual(source, target)
            # Folded code points are final, so folding a string twice changes nothing more.
            self.assertNotIn(target, self.data.fold, hex(source))

    def test_appendix_b_examples(self) -> None:
        self.assertEqual(fold.fold("\u212a"), "k")
        self.assertEqual(fold.fold("\u212b"), "\u00e5")
        self.assertEqual(fold.fold("A\u030a"), "\u00e5")
        self.assertEqual(fold.fold("\u03c2"), fold.fold("\u03a3"))
        self.assertEqual(fold.fold("\u00df"), "\u00df")
        self.assertEqual(fold.fold("\u0130"), "\u0130")

    def test_composition_exclusions_are_complete(self) -> None:
        d = self.data
        for cp, parts in d.decomposition.items():
            if len(parts) == 1 or d.ccc.get(cp, 0) or d.ccc.get(parts[0], 0):
                self.assertIn(cp, d.exclusions, hex(cp))

    def test_match(self) -> None:
        self.assertTrue(fold.match("*.KEY", "id.key"))
        self.assertTrue(fold.match("*.key", "ID.\u212aEY"))
        self.assertTrue(fold.match(".git", ".GIT"))
        self.assertTrue(fold.match("\u00c5*", "A\u030angstr\u00f6m"))
        self.assertTrue(fold.match("?", "\U00010400"))
        self.assertTrue(fold.match("a**b", "aXYb"))
        self.assertTrue(fold.match("*", ""))
        self.assertFalse(fold.match("?", ""))
        self.assertFalse(fold.match("??", "\u00e5"))
        self.assertTrue(fold.match("??", "a\u0316"))
        self.assertFalse(fold.match("stra\u00dfe", "STRASSE"))
        self.assertFalse(fold.match("*.key", "id.keys"))
        self.assertTrue(fold.match("a*b*c", "abxbc"))
        self.assertFalse(fold.match("a*b*c", "abxbd"))
        self.assertTrue(fold.match("x?", "x\ud800"))


class GeneratedTablesTest(unittest.TestCase):
    def test_tables_are_up_to_date(self) -> None:
        self.assertEqual(gen_tables.stale_files(), [])

    def test_extract_matches_pinned_sources(self) -> None:
        ucd = gen_tables.load_extract()
        self.assertEqual(ucd.sources, gen_tables.SOURCES)

    def test_extract_is_rendered_canonically(self) -> None:
        with open(gen_tables.EXTRACT, encoding="utf-8") as fh:  # fsguard: allow(test input)
            on_disk = fh.read()
        self.assertEqual(gen_tables.render_extract(gen_tables.load_extract()), on_disk)

    def test_tables_match_the_reference_data(self) -> None:
        tables = gen_tables.Tables(gen_tables.load_extract())
        d = fold.data()
        self.assertEqual(dict(tables.fold), d.fold)
        self.assertEqual(dict(tables.ccc), d.ccc)
        self.assertEqual({(a, b): c for a, b, c in tables.composition}, d.composition)
        for cp, first, second in tables.decomposition:
            self.assertEqual(d.decomposition[cp], (first,) if second == 0 else (first, second))
        for rows in (tables.fold, tables.ccc, tables.decomposition):
            keys = [row[0] for row in rows]
            self.assertEqual(keys, sorted(set(keys)))
        pairs = [(first, second) for first, second, _ in tables.composition]
        self.assertEqual(pairs, sorted(set(pairs)))


if __name__ == "__main__":
    unittest.main()
