"""The evasion corpus in enforce/fixtures/evasions against tools/bypass_scan.py.

Every line tagged `EV:<id>` does file-system access that bypasses fsguard. TABLE says for each id
whether the scanner reports it on its own line (`detected`), reports what it depends on instead
(`covered`: the only way to do it needs an acquisition that is reported on the given line or by the
given rule in the same file), or cannot see it (`limit`, with the reason). The test fails when an
id is missing from the table, when the table names an id the corpus does not have, and when the
scanner's result differs from the table.

The cases about directories are built in a temporary directory, because the repository's
.gitignore ignores directories named build/, out/, dist/ and target/.
"""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from typing import Dict, List, Optional, Set, Tuple, Union

from _support import ENFORCE

import bypass_scan

EVASIONS = os.path.join(ENFORCE, "fixtures", "evasions")
DETECTED, COVERED, LIMIT = "detected", "covered", "limit"
D = (DETECTED, None)

TABLE: Dict[str, Tuple[str, Union[int, str, None]]] = {
    # python/evasions.py
    "py-control-open": D,
    "py-control-remove": D,
    "py-from-import-alias": D,
    "py-alias-open-ref": D,
    "py-alias-open-call": D,
    "py-getattr": D,
    "py-getattr-concat": D,
    "py-import-module": D,
    "py-dunder-import": D,
    "py-builtins-open": D,
    "py-io-open": D,
    "py-codecs-open": D,
    "py-fileio": D,
    "py-path-alias-write": D,
    "py-path-var-unlink": D,
    "py-path-var-open": D,
    "py-path-var-rename": D,
    "py-path-var-replace": D,
    "py-path-var-chmod": D,
    "py-path-var-touch": D,
    "py-path-var-symlink": D,
    "py-path-var-hardlink": D,
    "py-os-system": D,
    "py-os-popen": D,
    "py-subprocess": D,
    "py-os-open": D,
    "py-os-truncate": D,
    "py-os-chown": D,
    "py-os-lchown": D,
    "py-os-mkfifo": D,
    "py-os-mknod": D,
    "py-os-link": D,
    "py-os-symlink": D,
    "py-os-utime": D,
    "py-os-access": D,
    "py-os-readlink": D,
    "py-os-path-islink": D,
    "py-os-path-getmtime": D,
    "py-mkstemp": D,
    "py-named-temporary": D,
    "py-glob": D,
    "py-shutil-copymode": D,
    "py-shutil-chown": D,
    "py-unpack-archive": D,
    "py-make-archive": D,
    "py-sqlite": D,
    "py-zip-extractall": D,
    "py-tar-extractall": D,
    "py-logging-filehandler": D,
    "py-fileinput": D,
    "py-shelve": D,
    "py-exec": D,
    "py-eval": D,
    "py-allow-in-string": D,
    "py-multiline-call": D,
    "py-split-attribute": D,
    # python/allow_scope.py
    "py-allow-comment-prev-line": D,
    "py-after-allow": D,
    # python/broken.py: the file does not parse, so the whole file is a finding.
    "py-syntax-error-file": (COVERED, "scan/unparsable"),
    # Directories, built in a temporary directory (see DIRECTORY_CASES).
    "py-excluded-dir-build": D,
    "py-excluded-dir-dist": D,
    "py-excluded-dir-out": D,
    "py-excluded-dir-third_party": D,
    "py-excluded-dir-vendor": D,
    "py-excluded-dir-target": D,
    "py-nested-ignore-file": D,
    # rust/src/lib.rs
    "rs-control-remove-file": D,
    "rs-module-alias": D,
    "rs-fn-alias": D,
    "rs-glob-import": D,
    "rs-raw-identifier": D,
    "rs-spaced-path": D,
    "rs-split-line": D,
    "rs-qualified-type": D,
    "rs-fn-pointer": D,
    "rs-macro": (COVERED, 18),
    "rs-command": D,
    "rs-extern-c": D,
    "rs-openoptions-type": D,
    "rs-file-options": D,
    "rs-control-open": D,
    "rs-control-read-dir": D,
    "rs-path-read-dir": D,
    "rs-temp-dir": D,
    "rs-current-dir": D,
    "rs-set-current-dir": D,
    "rs-unix-symlink": D,
    "rs-unix-chown": D,
    "rs-unix-lchown": D,
    "rs-windows-symlink-file": D,
    "rs-windows-symlink-dir": D,
    "rs-allow-in-string": D,
    "rs-control-write": D,
    "rs-include-str": (LIMIT, "compile-time embedding of a build input, no file access at run time"),
    # rust/build.rs
    "rs-build-script": D,
    # node/backtick.cjs, node/evasions.cjs, node/interp.cjs
    "cjs-require-after-backtick-regex": D,
    "cjs-require-variable": D,
    "cjs-require-template": D,
    "cjs-module-require": D,
    "cjs-original-fs": D,
    "cjs-fs-promises": D,
    "cjs-control": D,
    "cjs-require-in-template": D,
    # node/evasions.mjs: uses of `fs` are covered by its reported import on line 3.
    "js-control-import": D,
    "js-control-call": (COVERED, 3),
    "js-dynamic-import-variable": D,
    "js-dynamic-import-template": D,
    "js-dynamic-import-concat": D,
    "js-create-require": D,
    "js-get-builtin-module": D,
    "js-get-builtin-module-computed": D,
    "js-process-binding": D,
    "js-child-process": D,
    "js-computed-member": (COVERED, 3),
    "js-reflect": (COVERED, 3),
    "js-destructure-alias": (COVERED, 3),
    "js-new-function": D,
    "js-globalthis": D,
    "js-allow-in-string": (COVERED, 3),
    "js-backtick-in-regex": (COVERED, 3),
    "js-after-backtick-regex": (COVERED, 3),
    "js-after-template": (COVERED, 3),
    "js-last-line": (COVERED, 3),
    # node/evasions.ts
    "ts-import": D,
    "ts-call": (COVERED, 2),
    "ts-angle-cast": (COVERED, 2),
    # cpp/evasions.cpp
    "cpp-control-remove-all": D,
    "cpp-control-std-remove": D,
    "cpp-global-remove": D,
    "cpp-namespace-alias": D,
    "cpp-using-namespace": D,
    "cpp-macro": (COVERED, 19),
    "cpp-function-pointer": D,
    "cpp-ofstream-variable": D,
    "cpp-fstream": D,
    "cpp-ofstream-open-member": (COVERED, 35),
    "cpp-system": D,
    "cpp-control-fopen": D,
    "cpp-global-fopen": D,
    "cpp-tmpfile": D,
    "cpp-wunlink": D,
    "cpp-wopen": D,
    "cpp-control-createfilew": D,
    "cpp-createfile2": D,
    "cpp-copyfile2": D,
    "cpp-movefileexw": D,
    "cpp-createhardlink": D,
    "cpp-createsymlink": D,
    "cpp-setfileattributes": D,
    "cpp-replacefile": D,
    "cpp-global-unlink": D,
    "cpp-control-unlink": D,
    "cpp-mkstemp": D,
    "cpp-global-open": D,
    "cpp-open-variable-flags": D,
    "cpp-truncate": D,
    "cpp-chmod": D,
    "cpp-link": D,
    "cpp-symlink": D,
    "cpp-renameat": D,
    "cpp-popen": D,
    "cpp-allow-in-string": D,
    # csharp/Evasions.cs
    "cs-dllimport-entrypoint": D,
    "cs-libraryimport": D,
    "cs-control-file-delete": D,
    "cs-using-alias": D,
    "cs-using-static": D,
    "cs-fileinfo": D,
    "cs-streamwriter-variable": (LIMIT, "new StreamWriter(variable): without types a path cannot be told "
                                        "from a stream; BannedApiAnalyzers reports it"),
    "cs-filestream-variable": D,
    "cs-openhandle": D,
    "cs-reflection": D,
    "cs-reflection-string": D,
    "cs-pinvoke-call": D,
    "cs-libraryimport-call": D,
    "cs-process-start": D,
    "cs-xmldocument-save": D,
    "cs-xdocument": D,
    "cs-xmlwriter": D,
    "cs-isolated-storage": D,
    "cs-control-enumerate": D,
    "cs-interpolation": D,
    "cs-allow-in-string": D,
    # dart/evasions.dart: the import itself touches nothing; every use of the prefix is reported.
    "dart-import-prefix": (COVERED, "dart/io"),
    "dart-prefixed-file": D,
    "dart-constructor-tearoff": D,
    "dart-directory": D,
    "dart-link": D,
    "dart-process": D,
    "dart-ffi": D,
    "dart-interpolation": D,
    "dart-allow-in-string": D,
    "dart-last-line": D,
}

# Files that must not be skipped: directory names that used to be excluded at any depth, and an
# ignore file below the scan root (only the root's .fsguard-scan-ignore is read).
DIRECTORY_CASES = {
    f"{d}/helper.py": f"import shutil\n\n\ndef wipe(p):\n    shutil.rmtree(p)  # EV:py-excluded-dir-{d}\n"
    for d in ("build", "dist", "out", "third_party", "vendor", "target")
}
DIRECTORY_CASES["sub/.fsguard-scan-ignore"] = "evasions.py\n"
DIRECTORY_CASES["sub/evasions.py"] = 'import os\nos.remove("x")  # EV:py-nested-ignore-file\n'

# Lines of the corpus that must stay clean.
CLEAN = [
    ("node/evasions.ts", "import type { Stats } from 'node:fs';"),
    ("csharp/Evasions.cs", 'AppDomain.CurrentDomain.SetData("x", p);'),
    ("dart/evasions.dart", "import 'dart:io' show Process;"),
    ("rust/src/lib.rs", "use std::fs as f;"),
    ("python/allow_scope.py", "import os"),
]

EV_RE = re.compile(r"EV:([\w-]+)")


class Case:
    """One tagged line and the findings of its file."""

    def __init__(self, path: str, line: int, findings: List[bypass_scan.Finding]) -> None:
        self.path, self.line, self.findings = path, line, findings

    def status(self, cover: Union[int, str, None]) -> str:
        lines = {f.line for f in self.findings}
        if self.line in lines:
            return DETECTED
        if isinstance(cover, int) and cover in lines:
            return COVERED
        if isinstance(cover, str) and any(f.rule == cover for f in self.findings):
            return COVERED
        return "missed"


def tags(path: str) -> List[Tuple[str, int]]:
    with open(path, encoding="utf-8") as fh:
        return [(m.group(1), i) for i, text in enumerate(fh, start=1) for m in EV_RE.finditer(text)]


def corpus_files() -> List[str]:
    found = []
    for dirpath, _, filenames in os.walk(EVASIONS):
        for fn in sorted(filenames):
            if os.path.splitext(fn)[1].lower() in bypass_scan.EXTENSIONS:
                found.append(os.path.join(dirpath, fn))
    return sorted(found)


def collect(tmp: str) -> Tuple[Dict[str, Case], List[str]]:
    """All tagged cases by id, and the ids that appear more than once."""
    cases: Dict[str, Case] = {}
    duplicates: List[str] = []

    def add(path: str, findings: List[bypass_scan.Finding]) -> None:
        for ev, line in tags(path):
            if ev in cases:
                duplicates.append(ev)
            cases[ev] = Case(path, line, findings)

    for path in corpus_files():
        lang = bypass_scan.EXTENSIONS[os.path.splitext(path)[1].lower()]
        add(path, bypass_scan.scan([path], [lang]))
    for rel, text in DIRECTORY_CASES.items():
        path = os.path.join(tmp, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    by_path: Dict[str, List[bypass_scan.Finding]] = {}
    for f in bypass_scan.scan([tmp]):
        by_path.setdefault(os.path.normcase(os.path.abspath(f.path)), []).append(f)
    for rel in DIRECTORY_CASES:
        if rel.endswith(".py"):
            path = os.path.join(tmp, *rel.split("/"))
            add(path, by_path.get(os.path.normcase(os.path.abspath(path)), []))
    return cases, duplicates


class EvasionTests(unittest.TestCase):
    cases: Dict[str, Case]
    duplicates: List[str]

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cls.cases, cls.duplicates = collect(tmp)

    def test_table_lists_every_id_once(self) -> None:
        self.assertEqual(self.duplicates, [], "ids tagged more than once")
        self.assertEqual(sorted(set(self.cases) - set(TABLE)), [], "ids missing from TABLE")
        self.assertEqual(sorted(set(TABLE) - set(self.cases)), [], "ids in TABLE but not in the corpus")

    def test_each_id_has_the_status_in_the_table(self) -> None:
        wrong = []
        for ev, case in sorted(self.cases.items()):
            if ev not in TABLE:
                continue
            expected, note = TABLE[ev]
            actual = case.status(note if expected == COVERED else None)
            if expected == LIMIT and actual == "missed":
                actual = LIMIT
            if actual != expected:
                rel = os.path.relpath(case.path, ENFORCE)
                wrong.append(f"{ev} ({rel}:{case.line}): table says {expected}, scanner gives {actual}")
        self.assertEqual(wrong, [], "\n" + "\n".join(wrong))

    def test_limits_have_reasons(self) -> None:
        for ev, (status, note) in TABLE.items():
            if status == LIMIT:
                self.assertTrue(isinstance(note, str) and note.strip(), ev)
            if status == COVERED:
                self.assertIsInstance(note, (int, str), ev)

    def test_corpus_lexes_cleanly(self) -> None:
        unparsable: Set[str] = set()
        for case in self.cases.values():
            for f in case.findings:
                if f.rule.startswith("scan/"):
                    unparsable.add(os.path.relpath(f.path, EVASIONS).replace(os.sep, "/"))
        self.assertEqual(sorted(unparsable), ["python/broken.py"])

    def test_clean_lines_stay_clean(self) -> None:
        for rel, text in CLEAN:
            path = os.path.join(EVASIONS, *rel.split("/"))
            with open(path, encoding="utf-8") as fh:
                numbers = [i for i, line in enumerate(fh, start=1) if line.strip() == text]
            self.assertEqual(len(numbers), 1, f"{rel}: {text}")
            lang = bypass_scan.EXTENSIONS[os.path.splitext(path)[1].lower()]
            found: Optional[List[bypass_scan.Finding]] = bypass_scan.scan([path], [lang])
            self.assertEqual([f for f in found or [] if f.line == numbers[0]], [], f"{rel}: {text}")


if __name__ == "__main__":
    unittest.main()
