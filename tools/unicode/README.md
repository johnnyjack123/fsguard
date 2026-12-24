# Pinned Unicode data

Deny patterns and the lenient root comparison fold both sides with
`fold(s) = NFC(simple_case_fold(NFC(s)))` and the data of Unicode 15.1.0 (spec Appendix B and
section 12). Every implementation uses tables generated from the same pinned data instead of its
runtime's Unicode support (Python `unicodedata`, ICU, .NET globalization), because runtimes ship
different Unicode versions and the same policy has to deny the same names everywhere.

| File | What it is |
| --- | --- |
| `gen_tables.py` | `fetch`: downloads `CaseFolding.txt`, `UnicodeData.txt`, `CompositionExclusions.txt` and `DerivedNormalizationProps.txt` from unicode.org, checks their pinned SHA-256 sums and writes the extract. `generate`: writes the language tables from the extract. `check`: exits 1 if a language table is out of date (CI). |
| `ucd-15.1.0.json` | The extract: simple case folding (status C and S), canonical decompositions (one step, as in `UnicodeData.txt`), non-zero canonical combining classes and the full composition exclusion set. |
| `fold.py` | Reference implementation of `fold`, NFC/NFD and the component glob of spec section 5 (`match`), from the extract only. `python fold.py TEXT` prints the folding. |
| `make_fold_tests.py` | Writes `fold-tests.json`; the named cases have hand-written expectations that `fold.py` must reproduce. |
| `fold-tests.json` | Test cases for every implementation (see below). |

Generated tables: `rust/src/unicode_tables.rs`, `cpp/src/unicode_tables.inc`,
`python/src/fsguard/_unicode_tables.py`, `node/src/unicodeTables.ts`,
`dart/lib/src/unicode_tables.dart`, `csharp/src/Fsguard/UnicodeTables.cs`. Each holds parallel
arrays sorted for binary search (Python: dicts): simple folding, combining classes, one-step
decompositions (second part 0 for a singleton; only the first part decomposes further) and
primary composites sorted by (first, second). Hangul syllables are absent: their decomposition
and composition are algorithmic (Unicode 15.1.0, section 3.12).

## Regenerating

```sh
python tools/unicode/gen_tables.py fetch      # network; --from DIR reads already downloaded files
python tools/unicode/gen_tables.py generate
python tools/unicode/make_fold_tests.py
python -m unittest discover -s tools/tests
```

Moving to another Unicode version is a spec change: update `UNICODE_VERSION` and the pinned sums
in `gen_tables.py`, rename the extract, regenerate, review the diff of `fold-tests.json` and record
the change in the spec and the changelog.

## Test cases

`fold-tests.json` is an array of `{"in": "...", "out": "..."}` with an optional `note`. Cases with
unpaired surrogates use `in_cps`/`out_cps` (arrays of code points) instead, because strict JSON
parsers (serde_json, System.Text.Json) reject a lone `\ud800` in a string; they never contain a
high surrogate followed by a low one, which UTF-16 languages could not tell from one character.
An unpaired surrogate (and, in byte-oriented implementations, an invalid UTF-8 byte) is a starter
that never decomposes, composes or folds.
