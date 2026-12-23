"""Tests for tools/bypass_scan.py: the fixtures in enforce/fixtures mark what must be flagged."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import List, Set

from _support import FIXTURES, marked

import bypass_scan


def lines(src: str, lang: str, writes_only: bool = False) -> List[int]:
    return [f.line for f in bypass_scan.scan_source("x", src, lang)
            if not (writes_only and f.kind == "read")]


class FixtureTests(unittest.TestCase):
    def check(self, lang: str, writes_only: bool) -> None:
        path = FIXTURES[lang]
        expected: Set[int] = marked(path, "BYPASS", "SCAN", "READ")
        if writes_only:
            expected -= marked(path, "READ")
        found = {f.line for f in bypass_scan.scan([path], [lang], writes_only=writes_only)}
        self.assertEqual(found, expected, f"{lang} fixture, writes_only={writes_only}")

    def test_fixtures(self) -> None:
        for lang in FIXTURES:
            for writes_only in (False, True):
                with self.subTest(lang=lang, writes_only=writes_only):
                    self.check(lang, writes_only)


class PythonTests(unittest.TestCase):
    def test_aliases_are_resolved(self) -> None:
        src = "import os as o\nfrom os import path as p\nimport os.path\no.remove('x')\np.exists('x')\nos.path.isdir('x')\n"
        self.assertEqual(lines(src, "python"), [4, 5, 6])

    def test_open_modes(self) -> None:
        src = "open('a')\nopen('a', 'rb')\nopen('a', mode='a')\nopen('a', m)\nopen('a', 'r+')\n"
        found = [(f.line, f.kind) for f in bypass_scan.scan_source("x", src, "python")]
        self.assertEqual(found, [(1, "read"), (2, "read"), (3, "write"), (4, "write"), (5, "write")])

    def test_unrelated_methods_are_ignored(self) -> None:
        src = "s = 'a'.replace('a', 'b')\nd = {}\nd.update(x=1)\nimport os\nos.path.join('a', 'b')\n"
        self.assertEqual(lines(src, "python"), [])

    def test_syntax_error_is_skipped(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(lines("def (:\n", "python"), [])
        self.assertIn("cannot parse", err.getvalue())


class NodeTests(unittest.TestCase):
    def test_import_forms(self) -> None:
        src = (
            "import fs from 'fs-extra'\n"
            "import 'node:fs'\n"
            "const a = require(`fs`)\n"
            "export { x } from \"fs/promises\"\n"
            "import y from 'fsx'\n"
            "// require('fs') in a comment\n"
            "const s = \"require('fs')\"\n"
            "process.binding('fs')\n"
        )
        self.assertEqual(lines(src, "node"), [1, 2, 3, 4, 8])


class RustTests(unittest.TestCase):
    def test_raw_strings_and_lifetimes(self) -> None:
        src = (
            'const DOC: &str = r#"std::fs::write("x", "y")"#;\n'
            "fn f<'a>(x: &'a str) -> char { std::fs::remove_file(x).ok(); 'x' }\n"
            "let p = Path::new(\"a\"); p.join(\"b\");\n"
        )
        self.assertEqual(lines(src, "rust"), [2])


class CppTests(unittest.TestCase):
    def test_member_calls_and_raw_strings(self) -> None:
        src = (
            'const char* s = R"(remove("x"))";\n'
            "list.remove(x);\n"
            "ptr->rename(a, b);\n"
            "v.erase(std::remove(v.begin(), v.end(), 1), v.end());\n"
            "int fd = open(path, O_RDONLY);\n"
            "file.open(path);\n"
            "std::filesystem::remove(p); // fsguard: allow(test)\n"
            "// fsguard: allow(next line)\n"
            "fs::remove_all(p);\n"
            "std::__fs::filesystem::remove_all(p);\n"
        )
        self.assertEqual(lines(src, "cpp"), [5, 10])


class CSharpTests(unittest.TestCase):
    def test_strings_comments_and_member_calls(self) -> None:
        src = (
            'var a = @"C:\\dir\\" + "File.Delete(x)";\n'
            'var b = @"say ""File.Delete(p)"" here";\n'
            'var c = """\n'
            '    Directory.Delete(p, true);\n'
            '    """;\n'
            'var d = $"{Path.Join(p, "a")}" + Path.GetFileName(p);\n'
            '// File.WriteAllText(p, x);\n'
            'using var r = new StreamReader(stream);\n'
            'stream.CopyTo(other); list.Remove(x); Directory.GetParent(p);\n'
            'File.Delete(p); // fsguard: allow(test)\n'
            'File.Exists(p);\n'
            '[DllImport("kernel32")] static extern bool DeleteFileW(string p);\n'
        )
        found = [(f.line, f.kind) for f in bypass_scan.scan_source("x.cs", src, "csharp")]
        self.assertEqual(found, [(11, "read"), (12, "write")])

    def test_cli_knows_csharp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "A.cs")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("System.IO.File.Move(a, b);\n")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                status = bypass_scan.main([tmp, "--lang", "csharp", "--format", "json"])
            self.assertEqual(status, 1)
            self.assertEqual([f["rule"] for f in json.loads(out.getvalue())], ["csharp/system-io"])


class DartTests(unittest.TestCase):
    def test_strings_comments_and_prefixes(self) -> None:
        src = (
            "import 'dart:io' as io;\n"
            "final a = io.File(p);\n"
            "// File(p).deleteSync();\n"
            "final s = 'File(p).deleteSync()';\n"
            "final t = \"\"\"\nDirectory(p)\n\"\"\";\n"
            "final r = r'C:\\'; Link(p);\n"
            "XFile(p); myFile(p); List<File>.empty(); FileSystemEntityType.file;\n"
            "File(p).deleteSync(); // fsguard: allow(test)\n"
        )
        self.assertEqual(lines(src, "dart"), [2, 8])

    def test_kinds(self) -> None:
        src = "f.readAsStringSync();\nf.writeAsBytesSync(b);\nDirectory.current;\nDirectory(p);\n"
        found = [(f.line, f.kind) for f in bypass_scan.scan_source("x", src, "dart")]
        self.assertEqual(found, [(1, "read"), (2, "write"), (3, "read"), (4, "write")])

    def test_process_runs_file_commands(self) -> None:
        src = (
            "Process.run('rm', ['-rf', p]);\n"
            "Process.runSync('cmd', ['/c', 'del', p]);\n"
            "Process.start('powershell', ['Remove-Item', p]);\n"
            "Process.run(r'C:\\Windows\\System32\\robocopy.exe', [a, b]);\n"
            "Process.run('git', ['status']);\n"
            "Process.run('ls', [\n  'rm.txt',\n]);\n"
        )
        self.assertEqual(lines(src, "dart"), [1, 2, 3, 4])


class CliTests(unittest.TestCase):
    def test_excludes_and_ignore_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def put(rel: str, text: str) -> None:
                path = os.path.join(tmp, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)

            put("src/a.py", "import os\nos.remove('x')\n")
            put("node_modules/dep/b.js", "require('fs')\n")
            put("generated/c.rs", "std::fs::write(p, b)\n")
            put("vendor2/d.cpp", "remove(\"x\");\n")
            put(".fsguard-scan-ignore", "# generated code\ngenerated\n")
            out = io.StringIO()
            with redirect_stdout(out):
                status = bypass_scan.main([tmp, "--format", "json", "--exclude", "vendor2"])
            self.assertEqual(status, 1)
            found = json.loads(out.getvalue())
            self.assertEqual([os.path.relpath(f["path"], tmp).replace(os.sep, "/") for f in found], ["src/a.py"])

    def test_clean_tree_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "ok.py"), "w", encoding="utf-8") as fh:
                fh.write("print('hello')\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(bypass_scan.main([tmp]), 0)

    def test_github_format(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            bypass_scan.main([FIXTURES["node"], "--format", "github"])
        self.assertTrue(out.getvalue().startswith("::error file="))


if __name__ == "__main__":
    unittest.main()
