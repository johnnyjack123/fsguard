"""Tests for tools/bypass_scan.py: the fixtures in enforce/fixtures mark what must be flagged."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Dict, List, Set, Tuple
from unittest import mock

from _support import FIXTURES, marked

import bypass_scan


def lines(src: str, lang: str, writes_only: bool = False) -> List[int]:
    return [f.line for f in bypass_scan.scan_source("x", src, lang)
            if not (writes_only and f.kind == "read")]


def rules(src: str, lang: str) -> List[Tuple[int, str]]:
    return [(f.line, f.rule) for f in bypass_scan.scan_source("x", src, lang)]


def make_tree(root: str, files: Dict[str, str]) -> None:
    for rel, text in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


def run_main(args: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = bypass_scan.main(args)
    return status, out.getvalue(), err.getvalue()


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

    def test_syntax_error_is_a_finding(self) -> None:
        found = bypass_scan.scan_source("x", "import os\n\ndef (:\n", "python")
        self.assertEqual([(f.line, f.rule, f.kind) for f in found], [(3, "scan/unparsable", "write")])
        # An allow comment cannot hide a file the scanner could not read.
        found = bypass_scan.scan_source("x", "# fsguard: allow(x)\nprint 'py2'\n", "python")
        self.assertEqual([f.rule for f in found], ["scan/unparsable"])

    def test_aliases_and_references(self) -> None:
        src = (
            "import os\n"
            "o = open\n"                          # 2: reference to open
            "o('a', 'w')\n"                       # 3
            "m = os\n"
            "m.remove('x')\n"                     # 5
            "f = os.remove\n"                     # 6: reference
            "f = print\n"
            "f('x')\n"                            # rebinding ends the alias
            "list(map(os.path.exists, ps))\n"     # 9: reference, read
            "import posix\n"
            "posix.unlink('x')\n"                 # 11
        )
        self.assertEqual(lines(src, "python"), [2, 3, 5, 6, 9, 11])

    def test_dynamic_access(self) -> None:
        src = (
            "import os, importlib\n"
            "getattr(os, 'remove')(p)\n"          # 2
            "getattr(os, name)(p)\n"              # 3
            "flag = getattr(os, 'O_BINARY', 0)\n"  # a constant, not access
            "importlib.import_module('json')\n"
            "importlib.import_module(name)\n"     # 6
            "__import__('os.path')\n"             # 7
            "exec(code)\n"                        # 8
            "def compile(x): pass\n"
            "compile('x')\n"                      # shadowed builtin
        )
        self.assertEqual(lines(src, "python"), [2, 3, 6, 7, 8])

    def test_path_variables(self) -> None:
        src = (
            "from pathlib import Path\n"
            "def f(p: Path, s: str, q):\n"
            "    s.replace('a', 'b')\n"
            "    q.replace('a', 'b')\n"
            "    p.replace('b')\n"                # 5
            "    x = p / 'a'\n"
            "    x.rename('y')\n"                 # 7
            "    for c in p.iterdir():\n"         # 8
            "        c.chmod(0)\n"                # 9
            "    t = Path.home().joinpath('x')\n"
            "    with t.open('w') as fh:\n"       # 11
            "        fh.write('x')\n"
            "def g(p):\n"
            "    p.replace('a', 'b')\n"           # another scope: p is not a Path here
        )
        found = [(f.line, f.kind) for f in bypass_scan.scan_source("x", src, "python")]
        self.assertEqual(found, [(5, "write"), (7, "write"), (8, "read"), (9, "write"), (11, "write")])

    def test_processes(self) -> None:
        src = (
            "import os, subprocess\n"
            "subprocess.run(['git', 'status'])\n"
            "subprocess.run('rm -rf ' + p, shell=True)\n"           # 3
            "subprocess.check_call(['sh', '-c', 'cd x && rm y'])\n"  # 4
            "subprocess.Popen(cmd)\n"
            "subprocess.run(['powershell', '-NoProfile', '-Command', 'Remove-Item', p])\n"  # 6
            "os.execvp('git', ['git', 'rm', p])\n"
            "os.execv('/bin/sh', ['sh', '-c', f'rm {p}'])\n"        # 8
            "os.system('echo hi')\n"                                 # 9: a shell, always
        )
        self.assertEqual(lines(src, "python"), [3, 4, 6, 8, 9])

    def test_other_stdlib_files(self) -> None:
        src = (
            "import sqlite3, zipfile, tarfile, logging, shelve\n"
            "sqlite3.connect(':memory:')\n"
            "sqlite3.connect(db)\n"                   # 3
            "zipfile.ZipFile(p)\n"                    # 4 read
            "zipfile.ZipFile(p, 'w')\n"               # 5 write
            "tarfile.open(p).extractall(d)\n"         # 6 write (extractall)
            "logging.basicConfig(level=1)\n"
            "logging.FileHandler(p)\n"                # 8
            "shelve.open(p)\n"                        # 9
        )
        found = [(f.line, f.kind) for f in bypass_scan.scan_source("x", src, "python")]
        self.assertEqual(found, [(3, "write"), (4, "read"), (5, "write"), (6, "read"), (6, "write"),
                                 (8, "write"), (9, "write")])

    def test_allow_only_in_comments(self) -> None:
        src = (
            "s = 'fsguard: allow(x)'; open('a')\n"    # 1: text in a string does not count
            "open('b')  # fsguard: allow(test)\n"
            "# fsguard: allow(next line)\n"
            "open('c')\n"
            "open('d')\n"                             # 5
            'doc = """\n# fsguard: allow(in a string)\n"""\n'
            "open('e')\n"                             # 9
        )
        self.assertEqual(lines(src, "python"), [1, 5, 9])

    def test_split_attribute_is_reported_on_the_name(self) -> None:
        self.assertEqual(lines("import os\n(os\n .remove)(p)\nos.remove(\n    p)\n", "python"), [3, 4])


class FileCommandTests(unittest.TestCase):
    def test_commands(self) -> None:
        fc = bypass_scan.file_command
        self.assertEqual(fc(["rm", None]), "rm")
        self.assertEqual(fc(["C:\\Windows\\System32\\robocopy.exe", "a", "b"]), "robocopy")
        self.assertEqual(fc(["cmd", "/c", "del", None]), "del")
        self.assertEqual(fc(["bash", "-lc", "cd", "x", "&&", "rm", "-rf", "y"]), "rm")
        self.assertEqual(fc(["env", "A=1", "mv", "a", "b"]), "mv")
        self.assertEqual(fc(["pwsh", "-ExecutionPolicy", "Bypass", "-Command", "Remove-Item", "x"]),
                         "remove-item")
        self.assertIsNone(fc(["git", "rm", "x"]))
        self.assertIsNone(fc(["ls", "rm.txt"]))
        self.assertIsNone(fc(["sh", "-c", None]))
        self.assertIsNone(fc([None, "rm"]))
        self.assertIsNone(fc([]))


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

    def test_regex_and_template_literals(self) -> None:
        src = (
            "const re = /[/`'\"]/g;\n"
            "require('fs');\n"                                     # 2: not hidden by the regex
            "const half = total / 2, slash = '/'; require('fs');\n"  # 3: a division, not a regex
            "if (a) { return /`/.test(s) } require('fs');\n"       # 4
            "const t = `a ${ `b ${require('fs')}` } c`;\n"         # 5: substitutions are code
            "const u = `require('fs') ${x}`;\n"                    # text of a template is not
            "<b>{x}</b><i>{require('fs')}</i>;\n"                  # 7: JSX closing tags
        )
        self.assertEqual(lines(src, "node"), [2, 3, 4, 5, 7])

    def test_unterminated_template_is_a_finding(self) -> None:
        self.assertEqual(rules("const a = 1;\nconst t = `never ends ${x}\nrequire('fs')\n", "node"),
                         [(2, "scan/unparsable")])

    def test_dynamic_and_indirect_loading(self) -> None:
        src = (
            "import type { Stats } from 'node:fs';\n"
            "export type * from 'fs';\n"
            "import type from 'fs';\n"                             # 3: a default import named type
            "await import(name);\n"                                # 4
            "await import(`node:${x}`);\n"                         # 5
            "await import('./local.js'); require.resolve('fs'); require('./x');\n"
            "createRequire(import.meta.url)('fs');\n"              # 7
            "process.getBuiltinModule('fs');\n"                    # 8
            "process['binding']('fs');\n"                          # 9
            "import { spawn } from 'node:child_process';\n"        # 10
            "require('original-fs');\n"                            # 11
            "type T = typeof import('node:path');\n"
        )
        self.assertEqual(lines(src, "node"), [3, 4, 5, 7, 8, 9, 9, 10, 11])

    def test_allow_only_in_comments(self) -> None:
        src = (
            "const s = 'fsguard: allow(x)'; require('fs');\n"
            "require('fs'); // fsguard: allow(test)\n"
            "/* fsguard: allow(next line) */\n"
            "require('fs');\n"
            "const t = `/* fsguard: allow(x) */`; require('fs');\n"
        )
        self.assertEqual(lines(src, "node"), [1, 5])


class RustTests(unittest.TestCase):
    def test_raw_strings_and_lifetimes(self) -> None:
        src = (
            'const DOC: &str = r#"std::fs::write("x", "y")"#;\n'
            "fn f<'a>(x: &'a str) -> char { std::fs::remove_file(x).ok(); 'x' }\n"
            "let p = Path::new(\"a\"); p.join(\"b\");\n"
        )
        self.assertEqual(lines(src, "rust"), [2])

    def test_use_aliases(self) -> None:
        src = (
            "use std::fs as f;\n"
            "use std::fs::{self as g, read_to_string};\n"      # 2: importing a read function
            "use std::fs::remove_file as rf;\n"                # 3: importing a write function
            "use crate::fs as own;\n"
            "fn a() { f::write(p, b)?; }\n"                    # 5
            "fn b() { let s = read_to_string(p)?; }\n"         # 6
            "fn c() { rf(p)?; let ptr = g::remove_dir; }\n"    # 7: call and function pointer
            "fn d() { own::write(p, b); }\n"                   # the project's own module
            "fn e(w: &mut W) { w.write(b); write!(w, \"x\"); }\n"
        )
        found = [(f.line, f.kind) for f in bypass_scan.scan_source("x", src, "rust")]
        self.assertEqual(found, [(2, "read"), (3, "write"), (5, "write"), (6, "read"), (7, "write")])

    def test_path_forms(self) -> None:
        src = (
            "use std::fs::*;\n"                                # 1: glob import of std::fs
            "fn a() { remove_dir(p)?; }\n"                     # 2
            "fn b() { std::fs::r#remove_file(p)?; }\n"         # 3
            "fn c() { std :: fs ::\n"
            "    remove_file(p)?; }\n"                         # 5: reported where the name is
            "fn d() { <std::fs::File>::create(p)?; }\n"        # 6
            "fn e() { let c = std::fs::File::create::<&Path>; }\n"  # 7
            "fn f() { std::env::temp_dir(); std::env::set_current_dir(p)?; }\n"  # 8
        )
        self.assertEqual(lines(src, "rust"), [1, 2, 3, 5, 6, 7, 8, 8])

    def test_commands_and_ffi(self) -> None:
        src = (
            "use std::process::Command as Cmd;\n"
            "Cmd::new(\"git\").arg(\"status\");\n"
            "Cmd::new(\"sh\").arg(\"-c\").arg(\"rm -rf x\");\n"  # 3
            "Cmd::new(\"sh\").args([\"-c\", cmd]);\n"
            "extern \"C\" {\n"
            "    #[link_name = \"unlink\"] fn ul(p: *const c_char) -> i32;\n"  # 6
            "    fn getpid() -> i32;\n"
            "}\n"
            "unsafe { ul(p); getpid(); }\n"                    # 9
            "unsafe { libc::rename(a, b); }\n"                 # 10
        )
        self.assertEqual(lines(src, "rust"), [3, 6, 9, 10])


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

    def test_namespaces_and_c_functions(self) -> None:
        src = (
            "namespace a = std::filesystem; namespace b = a;\n"
            "b::remove_all(p);\n"                               # 2
            "void f() { using namespace std::filesystem; remove_all(p); }\n"  # 3
            "std::remove(v.begin(), v.end(), 0);\n"             # <algorithm>
            "std::remove(\"x\"); \n"                             # 5
            "::remove(p.c_str());\n"                            # 6
            "auto fp = &std::filesystem::remove;\n"             # 7
            "std::filesystem::copy_options o; fs::path q;\n"
            "int fd = open(path);\n"                            # one argument: not POSIX open
            "::open(p, O_RDONLY);\n"                            # 10
            "std::system(cmd);\n"                               # 11
            "auto n = 1'000'000; mkstemp(t);\n"                 # 12: digit separators lex fine
            "void* s = dlsym(h, \"unlink\");\n"                 # 13
            "const char* t = \"fsguard: allow\"; unlink(t);\n"  # 14
        )
        self.assertEqual(lines(src, "cpp"), [2, 3, 5, 6, 7, 10, 11, 12, 13, 14])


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

    def test_interpolation_holes_are_code(self) -> None:
        src = (
            'var a = $"{File.ReadAllText(p)}";\n'               # 1
            'var b = $@"{File.Delete(p)} ""q""";\n'             # 2
            'var c = $"{{File.Delete(p)}}";\n'                  # escaped braces are text
            'var d = $$"""{{File.Delete(p)}} {File.Delete(p)}""";\n'  # 4: two braces open a hole
            'var e = $"{(x ? "File.Delete(p)" : y)}";\n'        # a string inside a hole
        )
        self.assertEqual(lines(src, "csharp"), [1, 2, 4])

    def test_aliases_reflection_and_native_calls(self) -> None:
        src = (
            "using F = System.IO.File;\n"
            "using static System.IO.Directory;\n"
            "F.Delete(p);\n"                                    # 3
            "public void Delete(string p) { }\n"                # a declaration, not a call
            "return Exists(p);\n"                               # 5
            "obj.Delete(x);\n"
            "typeof(File).GetMethod(\"Delete\");\n"             # 7
            "Type.GetType(\"System.IO.File, System.Runtime\");\n"  # 8
            "[DllImport(\"kernel32\", EntryPoint = \"DeleteFileW\")] static extern bool Rm(string p);\n"  # 9
            "[LibraryImport(\"libc\", EntryPoint = \"getpid\")] private static partial int Pid();\n"
            "Rm(p); Pid();\n"                                   # 11
            "FileStream fs = new(p, FileMode.Create);\n"        # 12
        )
        self.assertEqual(lines(src, "csharp"), [3, 5, 7, 8, 9, 11, 12])

    def test_processes_and_xml(self) -> None:
        src = (
            'Process.Start("notepad.exe", p); Process.Start("git", "status");\n'
            'Process.Start("cmd.exe", "/c del " + p);\n'        # 2
            'Process.Start(new ProcessStartInfo("pwsh", "-Command Remove-Item x"));\n'  # 3
            "using var w = XmlWriter.Create(stream); var d = XDocument.Load(reader);\n"
            "var x = XDocument.Load(path);\n"                   # 5
            "var doc = new XmlDocument(); doc.Save(outStream);\n"
            "doc.Load(path);\n"                                 # 7
            "new XmlDocument().Save(p);\n"                      # 8
            "IsolatedStorageFile.GetUserStoreForApplication();\n"  # 9
            "var text = new StringWriter(); XmlWriter.Create(text);\n"  # declared as a writer
            "void F(string target) { XmlWriter.Create(target); }\n"     # 11: declared as a string
        )
        self.assertEqual(lines(src, "csharp"), [2, 3, 5, 7, 8, 9, 11])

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

    def test_interpolation_tear_offs_and_ffi(self) -> None:
        src = (
            "final a = '${File(p).path}';\n"                    # 1
            "final b = '$name.txt'; final r = r'${File(p)}';\n"  # raw strings have no holes
            "final c = '''\n${Directory(p).path}\n''';\n"       # 4
            "final d = io.File.new;\n"                          # 6
            "final u = lib.lookup<NativeFunction<Int32 Function(Pointer<Utf8>)>>('unlink');\n"  # 7
            "final g = lib.lookup<NativeFunction<Int32 Function()>>('getpid');\n"
            "final s = 'fsguard: allow'; File(p).deleteSync();\n"  # 9
            "/* nested /* comment */ File(p) */ final z = 1;\n"
        )
        self.assertEqual(rules(src, "dart"), [
            (1, "dart/io"), (4, "dart/io"), (6, "dart/io"), (7, "dart/ffi"), (9, "dart/io"),
            (9, "dart/io-method")])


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

    def test_default_exclusions_are_narrow_and_named(self) -> None:
        bad = "import shutil\nshutil.rmtree(p)\n"
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {
                ".git/hooks/x.py": bad,
                "node_modules/dep/index.js": "require('fs')\n",
                "pkg/__pycache__/x.py": bad,
                "crate/Cargo.toml": "[package]\n",
                "crate/target/debug/gen.rs": "fn f() { std::fs::write(p, b); }\n",
                ".venv/pyvenv.cfg": "home = x\n",
                ".venv/lib/x.py": bad,
                # Not skipped: no marker that they are tool output, or a project's own package.
                "target/gen.py": bad,
                "venv/x.py": bad,
                "src/app/build/x.py": bad,
                "src/app/vendor/x.py": bad,
            })
            status, out, err = run_main([tmp, "--format", "json"])
            self.assertEqual(status, 1)
            self.assertEqual(err, "")
            found = sorted(os.path.relpath(f["path"], tmp).replace(os.sep, "/") for f in json.loads(out))
            self.assertEqual(found, ["src/app/build/x.py", "src/app/vendor/x.py", "target/gen.py", "venv/x.py"])
            _, _, err = run_main([tmp])
            summary = [ln for ln in err.splitlines() if "not scanned" in ln]
            self.assertEqual(len(summary), 1, err)
            for name in (".git", "node_modules", "pkg/__pycache__", "crate/target", ".venv"):
                self.assertIn(name, summary[0])

    def test_unparsable_python_fails_unless_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"broken.py": "import os\nos.remove(p)\nprint 'py2'\n", "ok.py": "x = 1\n"})
            status, out, _ = run_main([tmp, "--format", "json", "--writes-only"])
            self.assertEqual(status, 1)
            self.assertEqual([(f["line"], f["rule"]) for f in json.loads(out)], [(3, "scan/unparsable")])
            status, out, err = run_main([tmp, "--format", "json", "--allow-unparsable"])
            self.assertEqual((status, json.loads(out)), (0, []))
            self.assertIn("warning", err)
            self.assertIn("broken.py", err)

    def test_unreadable_file_and_missing_path_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"a.rs": "fn main() {}\n"})
            with mock.patch.object(bypass_scan, "_read_source", side_effect=PermissionError(13, "denied")):
                status, out, _ = run_main([tmp, "--format", "json"])
                self.assertEqual(status, 1)
                self.assertEqual([f["rule"] for f in json.loads(out)], ["scan/unreadable"])
                status, _, err = run_main([tmp, "--allow-unparsable"])
                self.assertEqual(status, 0)
                self.assertIn("scan/unreadable", err)
            status, out, _ = run_main([os.path.join(tmp, "missing"), "--format", "json"])
            self.assertEqual(status, 1)
            self.assertEqual([f["rule"] for f in json.loads(out)], ["scan/unreadable"])


if __name__ == "__main__":
    unittest.main()
