#!/usr/bin/env python3
"""Find file-system access that bypasses fsguard.

A single, dependency-free file (Python 3.8+) that CI can run on any repository:

    python bypass_scan.py [PATH ...] [--lang rust,python,node,cpp,csharp,dart] [--writes-only]
                          [--exclude GLOB ...] [--format text|github|json]

It understands Rust, Python, JavaScript/TypeScript, C/C++, C# and Dart. Python is analysed with
the `ast` module (imports and aliases are resolved); the other languages are scanned with patterns
after comments and string literals have been blanked out. It is a heuristic safety net next to the
linter configs in `enforce/`, not a proof: it can miss calls hidden behind other names and it can
flag a function of your own that happens to be called `remove`.

Suppress a finding with a comment containing `fsguard: allow(<reason>)` on the same line or on a
comment-only line directly above. Patterns in a `.fsguard-scan-ignore` file (one glob per line,
`#` comments) in a scanned directory, and `--exclude`, skip files and directories.

Exit status: 0 nothing found, 1 findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

VERSION = "0.1.0"

DEFAULT_EXCLUDES = [
    ".git", ".hg", ".svn", "node_modules", "target", ".venv", "venv", "__pycache__", "build",
    "dist", "out", "vendor", "third_party", ".worktrees", ".mypy_cache", ".ruff_cache",
    ".pytest_cache", ".tox", ".dart_tool",
]

EXTENSIONS = {
    ".rs": "rust",
    ".py": "python", ".pyi": "python",
    ".js": "node", ".mjs": "node", ".cjs": "node", ".jsx": "node",
    ".ts": "node", ".mts": "node", ".cts": "node", ".tsx": "node",
    ".c": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".h": "cpp", ".hh": "cpp",
    ".hpp": "cpp", ".hxx": "cpp", ".ipp": "cpp", ".inl": "cpp",
    ".cs": "csharp",
    ".dart": "dart",
}

ALLOW_RE = re.compile(r"fsguard:\s*allow")


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    col: int
    rule: str
    kind: str  # "write" or "read"
    message: str


@dataclass(frozen=True)
class Rule:
    rule: str
    kind: str
    pattern: "re.Pattern[str]"
    message: str


def _rule(rule: str, kind: str, pattern: str, message: str) -> Rule:
    return Rule(rule, kind, re.compile(pattern), message)


# ---------------------------------------------------------------------------------------------
# Source preparation for C-like languages


def blank_c_like(src: str, lang: str) -> Tuple[str, Dict[int, str]]:
    """Replace comments and string contents with spaces, keeping offsets and newlines.

    Returns the blanked code and the string literals by the offset of their opening quote, so
    that rules can still look at module names in `require("fs")` without matching text that
    merely mentions a call.
    """
    out = list(src)
    strings: Dict[int, str] = {}
    i, n = 0, len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif lang == "rust" and c == "r" and re.match(r'r#*"', src[i:i + 8]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = len(re.match(r"r(#*)", src[i:]).group(1))  # type: ignore[union-attr]
            start = i + 1 + hashes
            end_tok = '"' + "#" * hashes
            j = src.find(end_tok, start + 1)
            j = n if j < 0 else j + len(end_tok)
            strings[start] = src[start + 1:j - len(end_tok)]
            blank(start + 1, j - len(end_tok))
            i = j
        elif lang == "dart" and src.startswith(("'''", '"""'), i):
            # Dart multi-line strings, raw or not, end at the next triple quote.
            end_tok = src[i:i + 3]
            j = src.find(end_tok, i + 3)
            j = n if j < 0 else j + 3
            strings[i] = src[i + 3:j - 3]
            blank(i + 3, j - 3)
            i = j
        elif lang == "cpp" and c == "R" and nxt == '"':
            m = re.match(r'R"([^(\s]{0,16})\(', src[i:])
            if m:
                delim = ")" + m.group(1) + '"'
                j = src.find(delim, i + m.end())
                j = n if j < 0 else j + len(delim)
                blank(i + 2, j - 1)
                i = j
            else:
                i += 1
        elif lang == "csharp" and c == '"' and src.startswith('"""', i):
            # Raw string literal: closed by a run of as many quotes as opened it.
            q = i
            while q < n and src[q] == '"':
                q += 1
            run = q - i
            j = src.find('"' * run, q)
            j = n if j < 0 else j
            strings[i] = src[q:j]
            blank(q, j)
            i = j + run
        elif lang == "csharp" and c == "@" and re.match(r'@\$*"', src[i:i + 12]):
            # Verbatim string (@"…", also @$"…"): backslashes are literal, "" is a quote.
            start = src.index('"', i)
            j = start + 1
            while j < n:
                if src[j] == '"':
                    if src.startswith('""', j):
                        j += 2
                        continue
                    break
                j += 1
            strings[start] = src[start + 1:j]
            blank(start + 1, min(j, n))
            i = j + 1
        elif c in "\"'`" and not (c == "`" and lang != "node"):
            if c == "'" and lang == "rust":
                # Distinguish char literals from lifetimes ('a).
                m = re.match(r"'(\\.|[^\\'])'", src[i:])
                if not m:
                    i += 1
                    continue
                blank(i + 1, i + m.end() - 1)
                i += m.end()
                continue
            # A Dart raw string (r'C:\') has no escapes.
            raw = lang == "dart" and i > 0 and src[i - 1] == "r" and (
                i < 2 or not (src[i - 2].isalnum() or src[i - 2] in "_$"))
            j = i + 1
            while j < n and src[j] != c:
                if src[j] == "\\" and not raw:
                    j += 1
                elif src[j] == "\n" and c != "`":
                    break
                j += 1
            strings[i] = src[i + 1:j]
            blank(i + 1, min(j, n))
            i = j + 1
        else:
            i += 1
    return "".join(out), strings


RUST_RULES = [
    _rule("rust/std-fs", "write",
          r"\b(?:std::)?fs::(write|copy|rename|create_dir|create_dir_all|remove_file|remove_dir|"
          r"remove_dir_all|hard_link|soft_link|set_permissions)\s*\(",
          "std::fs::{0} bypasses fsguard"),
    _rule("rust/std-fs", "read",
          r"\b(?:std::)?fs::(read|read_to_string|read_dir|read_link|metadata|symlink_metadata|"
          r"canonicalize|exists)\s*\(",
          "std::fs::{0} bypasses fsguard"),
    _rule("rust/std-fs-import", "write",
          r"\buse\s+std::fs::(?:\{[^}]*\b(?:write|copy|rename|create_dir|create_dir_all|remove_file|"
          r"remove_dir|remove_dir_all|hard_link|soft_link|set_permissions)\b[^}]*\}|(?:write|copy|"
          r"rename|create_dir|create_dir_all|remove_file|remove_dir|remove_dir_all)\b)",
          "importing std::fs functions bypasses fsguard"),
    _rule("rust/file-ctor", "write", r"\bFile::(create|create_new|options)\s*\(",
          "File::{0} bypasses fsguard"),
    _rule("rust/file-ctor", "read", r"\bFile::(open)\s*\(", "File::{0} bypasses fsguard"),
    _rule("rust/open-options", "write", r"\b(OpenOptions|DirBuilder)\b", "{0} bypasses fsguard"),
    _rule("rust/path-query", "read",
          r"\.(exists|try_exists|is_file|is_dir|is_symlink|read_dir|symlink_metadata|canonicalize)"
          r"\s*\(\s*\)",
          "Path::{0} bypasses fsguard"),
    _rule("rust/fs-crate", "write",
          r"\b(tokio::fs|async_std::fs|smol::fs|fs_err|fs_extra|remove_dir_all|tempfile|trash)::",
          "{0} bypasses fsguard"),
]

CPP_FS_PREFIX = r"\b(?:std::(?:\w+::)*filesystem|fs)::"
CPP_RULES = [
    _rule("cpp/std-filesystem", "write",
          CPP_FS_PREFIX + r"(remove|remove_all|rename|create_directory|create_directories|copy|"
          r"copy_file|copy_symlink|create_symlink|create_directory_symlink|create_hard_link|"
          r"resize_file|permissions)\s*\(",
          "std::filesystem::{0} bypasses fsguard"),
    _rule("cpp/std-filesystem", "read",
          CPP_FS_PREFIX + r"(exists|status|symlink_status|file_size|is_regular_file|is_directory|"
          r"is_symlink|is_empty|directory_iterator|recursive_directory_iterator|canonical|"
          r"weakly_canonical|read_symlink|equivalent|hard_link_count|last_write_time)\b",
          "std::filesystem::{0} bypasses fsguard"),
    _rule("cpp/stream", "write",
          r"\bstd::(ofstream|fstream|wofstream|wfstream|basic_ofstream|basic_fstream)\b",
          "std::{0} bypasses fsguard"),
    _rule("cpp/stream", "read", r"\bstd::(ifstream|wifstream|basic_ifstream)\b",
          "std::{0} bypasses fsguard"),
    _rule("cpp/stdio", "write",
          r"(?<![\w.>:])(?:std::)?(fopen|_wfopen|fopen_s|_wfopen_s|freopen|_wfreopen)\s*\(",
          "{0} bypasses fsguard"),
    _rule("cpp/posix", "write",
          r"(?<![\w.>:])(remove|rename|unlink|unlinkat|rmdir|mkdir|mkdirat|creat|renameat|"
          r"renameat2|_unlink|_wunlink|_rmdir|_wrmdir|_mkdir|_wmkdir|_wremove|_wrename|nftw)\s*\(",
          "{0}() bypasses fsguard"),
    _rule("cpp/posix", "write", r"(?<![\w.>:])(open|openat)\s*\([^;]*\bO_[A-Z]",
          "{0}() bypasses fsguard"),
    _rule("cpp/win32", "write",
          r"\b(DeleteFile[AW]?|RemoveDirectory[AW]?|MoveFile(?:Ex|WithProgress)?[AW]?|"
          r"CopyFile(?:Ex)?[AW]?|CopyFile2|CreateDirectory(?:Ex)?[AW]?|CreateFile[AW]?|"
          r"CreateFile2|ReplaceFile[AW]?|CreateHardLink[AW]?|CreateSymbolicLink[AW]?|"
          r"SetFileAttributes[AW]?|SHFileOperation[AW]?|SetFileInformationByHandle)\s*\(",
          "{0} bypasses fsguard"),
    _rule("cpp/qt", "write", r"\b(QFile::(?:remove|rename|copy|link)|QSaveFile)\b|\.(removeRecursively)\s*\(",
          "Qt file API bypasses fsguard"),
]

NODE_BANNED_MODULES = {
    "fs", "fs/promises", "node:fs", "node:fs/promises", "fs-extra", "graceful-fs", "rimraf",
    "del", "mkdirp", "make-dir", "move-file", "cpy", "trash", "write-file-atomic",
}
NODE_IMPORT_RE = re.compile(
    r"\bfrom\s*(?P<q1>[\"'])|\bimport\s*(?P<q2>[\"'])|\bimport\s*\(\s*(?P<q3>[\"'`])|"
    r"\brequire\s*\(\s*(?P<q4>[\"'`])"
)
NODE_RULES = [
    _rule("node/process-binding", "write", r"\bprocess\.binding\s*\(", "process.binding bypasses fsguard"),
    _rule("node/runtime-fs", "write",
          r"\b(Deno\.(?:writeFile|writeTextFile|remove|rename|mkdir|copyFile|truncate|create|"
          r"makeTempDir|makeTempFile)\w*|Bun\.write)\s*\(",
          "{0} bypasses fsguard"),
]


# ---------------------------------------------------------------------------------------------
# C# rules (System.IO and friends); enforce/csharp/BannedSymbols.txt is the precise counterpart

_CS_IO = r"\b(?:System\.IO\.)?"
CSHARP_RULES = [
    _rule("csharp/system-io", "write",
          _CS_IO + r"((?:File|Directory)\.(?:Write\w*|Append\w*|Create\w*|Delete|Move|Copy|Replace|"
          r"Encrypt|Decrypt|Set(?!CurrentDirectory\b)\w+|Open|OpenWrite|OpenHandle))\s*\(",
          "System.IO.{0} bypasses fsguard"),
    _rule("csharp/system-io", "read",
          _CS_IO + r"((?:File|Directory)\.(?:Read\w*|OpenRead|OpenText|Exists|ResolveLinkTarget|"
          r"Enumerate\w+|Get(?!Parent\b|CurrentDirectory\b|DirectoryRoot\b|LogicalDrives\b)\w+))\s*\(",
          "System.IO.{0} bypasses fsguard"),
    _rule("csharp/stream-ctor", "write", r"\bnew\s+" + _CS_IO + r"(FileStream)\s*\(",
          "new {0}(path) bypasses fsguard; use Guard.Open"),
    # Only literal paths: new StreamWriter(stream) around a guard stream is the intended use.
    _rule("csharp/stream-ctor", "write", r"\bnew\s+" + _CS_IO + r"(StreamWriter)\s*\(\s*[@$]*\"",
          "new {0}(path) bypasses fsguard; use Guard.Open"),
    _rule("csharp/stream-ctor", "read", r"\bnew\s+" + _CS_IO + r"(StreamReader)\s*\(\s*[@$]*\"",
          "new {0}(path) bypasses fsguard; use Guard.Open"),
    _rule("csharp/file-info", "read", r"\bnew\s+" + _CS_IO + r"(FileInfo|DirectoryInfo)\s*\(",
          "{0} bypasses fsguard"),
    _rule("csharp/file-info", "write",
          r"\.(MoveTo|CreateSubdirectory|CreateAsSymbolicLink|Encrypt|Decrypt)\s*\(|"
          r"\.(OpenWrite|AppendText|CreateText)\s*\(\s*\)|"
          r"\.(Delete)\s*\(\s*(?:(?:recursive\s*:\s*)?(?:true|false))?\s*\)",
          "FileSystemInfo.{0} bypasses fsguard"),
    _rule("csharp/temp-path", "write", r"\bPath\.(GetTempFileName)\s*\(",
          "Path.{0} bypasses fsguard; use Guard.TempFile"),
    _rule("csharp/temp-path", "read", r"\bPath\.(GetTempPath)\s*\(",
          "Path.{0} bypasses fsguard; use Guard.EnableTemp"),
    _rule("csharp/archive", "write",
          r"\b((?:ZipFile|TarFile)\.(?:ExtractToDirectory|CreateFromDirectory)(?:Async)?|ZipFile\.Open)\s*\(|"
          r"\.((?:ExtractToFile|ExtractToDirectory|CreateEntryFromFile)(?:Async)?)\s*\(",
          "{0} bypasses fsguard; extract through the guard"),
    _rule("csharp/archive", "read", r"\b(ZipFile\.OpenRead)\s*\(", "{0} bypasses fsguard"),
    _rule("csharp/memory-mapped", "write", r"\b(MemoryMappedFile\.CreateFromFile)\s*\(",
          "{0} bypasses fsguard"),
    _rule("csharp/visual-basic", "write",
          r"\b(FileSystem\.(?:Delete\w*|Copy\w*|Move\w*|CreateDirectory|Rename\w*|WriteAll\w*))\s*\(",
          "Microsoft.VisualBasic.FileIO.{0} bypasses fsguard"),
    _rule("csharp/pinvoke", "write",
          r"(?<![\w.])(DeleteFile[AW]?|RemoveDirectory[AW]?|MoveFile(?:Ex|WithProgress)?[AW]?|"
          r"CopyFile(?:Ex)?[AW]?|CopyFile2|CreateDirectory(?:Ex)?[AW]?|CreateFile[AW]?|CreateFile2|"
          r"ReplaceFile[AW]?|CreateHardLink[AW]?|CreateSymbolicLink[AW]?|SetFileAttributes[AW]?|"
          r"SHFileOperation[AW]?|SetFileInformationByHandle|unlink|unlinkat|rmdir|mkdir|mkdirat|"
          r"rename|renameat2?|renameatx_np|link|linkat|symlink|symlinkat|truncate|ftruncate)\s*\(",
          "P/Invoke {0} bypasses fsguard"),
]

# End of the C# rules.


# ---------------------------------------------------------------------------------------------
# Dart: dart:io entities, their I/O methods, and file commands run through Process

# Every dart:io file object starts at one of these constructors, so they count as writes, like
# importing node:fs. Methods on objects of unknown origin are matched by their distinctive names;
# generic ones such as `.delete()` are left out because Firestore and others use them too.
DART_RULES = [
    _rule("dart/io", "write",
          r"(?<![\w$])(File|Directory|Link)\s*(?:\.\s*(?:fromUri|fromRawPath)\s*)?\(",
          "dart:io {0} bypasses fsguard"),
    _rule("dart/io", "read",
          r"(?<![\w$])(Directory\s*\.\s*(?:systemTemp|current)|FileSystemEntity\s*\.\s*\w+)\b",
          "dart:io {0} bypasses fsguard"),
    _rule("dart/io-method", "write",
          r"\.(writeAsStringSync|writeAsBytesSync|writeAsString|writeAsBytes|openWrite|openSync|"
          r"createSync|createTempSync|createTemp|deleteSync|renameSync|copySync|"
          r"setLastModifiedSync|setLastAccessedSync|truncateSync)\s*\(",
          ".{0}() bypasses fsguard"),
    _rule("dart/io-method", "read",
          r"\.(readAsStringSync|readAsBytesSync|readAsLinesSync|readAsString|readAsBytes|"
          r"readAsLines|openRead|listSync|existsSync|statSync|lengthSync|lastModifiedSync|"
          r"resolveSymbolicLinksSync|targetSync)\s*\(",
          ".{0}() bypasses fsguard"),
    _rule("dart/package", "write",
          r"(?<![\w$])(LocalFileSystem|extractFileToDisk|extractArchiveToDisk)\s*\(",
          "{0} bypasses fsguard"),
]
DART_PROCESS_RE = re.compile(r"(?<![\w$])Process\s*\.\s*(run|runSync|start)\s*\(")
DART_FILE_COMMANDS = {
    "rm", "rmdir", "del", "erase", "rd", "mv", "move", "cp", "copy", "xcopy", "robocopy",
    "mkdir", "md", "ln", "mklink", "touch", "truncate", "chmod", "chown", "shred",
    "remove-item", "move-item", "copy-item", "new-item", "rename-item",
}


def _dart_process_findings(path: str, code: str, strings: Dict[int, str],
                           line_starts: List[int]) -> Iterator[Finding]:
    """Process.run and friends whose string arguments start with a file command, also behind
    `cmd /c`, `sh -c` or PowerShell."""
    for m in DART_PROCESS_RE.finditer(code):
        depth, end = 1, m.end()
        while end < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[end], 0)
            end += 1
        for offset, text in strings.items():
            if not m.end() <= offset < end:
                continue
            words = text.split()
            command = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower() if words else ""
            if command.endswith(".exe"):
                command = command[:-4]
            if command in DART_FILE_COMMANDS:
                line, col = _pos(line_starts, m.start())
                yield Finding(path, line, col, "dart/process", "write",
                              f"Process.{m.group(1)} of '{command}' bypasses fsguard")
                break


def scan_c_like(path: str, src: str, lang: str) -> Iterator[Finding]:
    code, strings = blank_c_like(src, lang)
    line_starts = _line_starts(code)
    rules = {"rust": RUST_RULES, "cpp": CPP_RULES, "node": NODE_RULES, "csharp": CSHARP_RULES,
             "dart": DART_RULES}[lang]
    for r in rules:
        for m in r.pattern.finditer(code):
            name = next((g for g in m.groups() if g), m.group(0)) if m.groups() else m.group(0)
            line, col = _pos(line_starts, m.start())
            yield Finding(path, line, col, r.rule, r.kind, r.message.format(name.strip()))
    if lang == "node":
        for m in NODE_IMPORT_RE.finditer(code):
            quote_at = next(m.start(g) for g in ("q1", "q2", "q3", "q4") if m.group(g))
            module = strings.get(quote_at)
            if module in NODE_BANNED_MODULES:
                line, col = _pos(line_starts, m.start())
                yield Finding(path, line, col, "node/fs-module", "write",
                              f"importing '{module}' bypasses fsguard")
    if lang == "dart":
        yield from _dart_process_findings(path, code, strings, line_starts)


# ---------------------------------------------------------------------------------------------
# Python, analysed with ast

PY_WRITE = {
    "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.rename", "os.renames",
    "os.replace", "os.mkdir", "os.makedirs", "os.truncate", "os.link", "os.symlink", "os.chmod",
    "os.chown", "os.lchown", "os.utime", "os.mkfifo", "os.mknod", "os.open", "os.fdopen",
    "shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile",
    "shutil.copytree", "shutil.copymode", "shutil.copystat", "shutil.chown",
    "shutil.make_archive", "shutil.unpack_archive", "tempfile.mkstemp", "tempfile.mkdtemp",
    "tempfile.NamedTemporaryFile", "tempfile.TemporaryFile", "tempfile.SpooledTemporaryFile",
    "tempfile.TemporaryDirectory", "send2trash.send2trash",
}
PY_READ = {
    "os.listdir", "os.scandir", "os.walk", "os.stat", "os.lstat", "os.readlink", "os.access",
    "os.path.exists", "os.path.lexists", "os.path.isfile", "os.path.isdir", "os.path.islink",
    "os.path.getsize", "os.path.getmtime", "os.path.getatime", "os.path.getctime",
    "os.path.samefile", "glob.glob", "glob.iglob",
}
PY_OPEN_LIKE = {"builtins.open", "io.open", "codecs.open"}
# Method names that, on any object, almost always mean pathlib file access.
PY_PATH_WRITE_METHODS = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch",
                         "symlink_to", "hardlink_to"}
PY_PATH_READ_METHODS = {"read_text", "read_bytes", "iterdir", "rglob", "exists", "is_file",
                        "is_dir", "is_symlink"}


class _PyVisitor(ast.NodeVisitor):
    def __init__(self, path: str) -> None:
        self.path = path
        self.aliases: Dict[str, str] = {}
        self.findings: List[Finding] = []

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                self.aliases[top] = top

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def _qualify(self, func: ast.expr) -> Optional[str]:
        parts: List[str] = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return None
        base = self.aliases.get(func.id)
        if base is None:
            return "builtins.open" if func.id == "open" and not parts else None
        return ".".join([base] + list(reversed(parts)))

    def _add(self, node: ast.AST, rule: str, kind: str, message: str) -> None:
        self.findings.append(Finding(self.path, getattr(node, "lineno", 1),
                                     getattr(node, "col_offset", 0) + 1, rule, kind, message))

    def visit_Call(self, node: ast.Call) -> None:
        qn = self._qualify(node.func)
        if qn in PY_OPEN_LIKE:
            self._add(node, "python/open", _open_kind(node), f"{qn.split('.')[-1]}() bypasses fsguard")
        elif qn in PY_WRITE:
            self._add(node, "python/stdlib", "write", f"{qn} bypasses fsguard")
        elif qn in PY_READ:
            self._add(node, "python/stdlib", "read", f"{qn} bypasses fsguard")
        elif qn is None and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr in PY_PATH_WRITE_METHODS:
                self._add(node, "python/path-method", "write", f".{attr}() bypasses fsguard")
            elif attr in PY_PATH_READ_METHODS:
                self._add(node, "python/path-method", "read", f".{attr}() bypasses fsguard")
        self.generic_visit(node)


def _open_kind(node: ast.Call) -> str:
    mode: Optional[ast.expr] = node.args[1] if len(node.args) > 1 else None
    for kw in node.keywords:
        if kw.arg == "mode":
            mode = kw.value
    if mode is None:
        return "read"
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return "write" if set(mode.value) & set("wax+") else "read"
    return "write"


def scan_python(path: str, src: str) -> Iterator[Finding]:
    try:
        tree = ast.parse(src, filename=path)
    except SyntaxError as e:
        sys.stderr.write(f"bypass_scan: cannot parse {path}: {e.msg} (line {e.lineno}); skipped\n")
        return iter(())
    v = _PyVisitor(path)
    v.visit(tree)
    return iter(v.findings)


# ---------------------------------------------------------------------------------------------
# Driver


def _line_starts(code: str) -> List[int]:
    starts = [0]
    for m in re.finditer("\n", code):
        starts.append(m.end())
    return starts


def _pos(line_starts: List[int], offset: int) -> Tuple[int, int]:
    lo, hi = 0, len(line_starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if line_starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1, offset - line_starts[lo] + 1


def allowed_lines(src: str) -> Set[int]:
    allowed: Set[int] = set()
    lines = src.splitlines()
    for i, text in enumerate(lines, start=1):
        if ALLOW_RE.search(text):
            allowed.add(i)
            stripped = text.strip()
            if stripped.startswith(("//", "#", "/*", "*")):
                allowed.add(i + 1)
    return allowed


def scan_source(path: str, src: str, lang: str) -> List[Finding]:
    found = scan_python(path, src) if lang == "python" else scan_c_like(path, src, lang)
    allowed = allowed_lines(src)
    unique = {(f.line, f.col, f.rule, f.kind): f for f in found if f.line not in allowed}
    return sorted(unique.values(), key=lambda f: (f.line, f.col, f.rule))


def _read_ignore_file(directory: str) -> List[str]:
    path = os.path.join(directory, ".fsguard-scan-ignore")
    try:
        with open(path, encoding="utf-8") as fh:  # fsguard: allow(the scanner reads its own config)
            return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def _excluded(rel: str, patterns: Sequence[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    name = rel.rsplit("/", 1)[-1]
    for p in patterns:
        p = p.strip().rstrip("/")
        if "/" in p:
            p = p.lstrip("/")
            if fnmatch.fnmatchcase(rel, p) or rel.startswith(p + "/"):
                return True
        elif fnmatch.fnmatchcase(name, p):
            return True
    return False


def iter_files(roots: Sequence[str], excludes: Sequence[str], langs: Set[str]) -> Iterator[Tuple[str, str]]:
    for root in roots:
        if os.path.isfile(root):  # fsguard: allow(the scanner walks the repository it checks)
            lang = EXTENSIONS.get(os.path.splitext(root)[1].lower())
            if lang in langs:
                yield root, lang
            continue
        patterns = list(DEFAULT_EXCLUDES) + list(excludes) + _read_ignore_file(root)
        for dirpath, dirnames, filenames in os.walk(root):  # fsguard: allow(read-only walk)
            rel_dir = os.path.relpath(dirpath, root)
            rel_dir = "" if rel_dir == "." else rel_dir
            dirnames[:] = sorted(d for d in dirnames
                                 if not _excluded(os.path.join(rel_dir, d), patterns))
            for fn in sorted(filenames):
                lang = EXTENSIONS.get(os.path.splitext(fn)[1].lower())
                if lang in langs and not _excluded(os.path.join(rel_dir, fn), patterns):
                    yield os.path.join(dirpath, fn), lang


def scan(roots: Sequence[str], langs: Iterable[str] = ("rust", "python", "node", "cpp", "csharp", "dart"),
         excludes: Sequence[str] = (), writes_only: bool = False) -> List[Finding]:
    results: List[Finding] = []
    for path, lang in iter_files(roots, excludes, set(langs)):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:  # fsguard: allow(read-only scan)
                src = fh.read()
        except OSError as e:
            sys.stderr.write(f"bypass_scan: cannot read {path}: {e}\n")
            continue
        results.extend(f for f in scan_source(path, src, lang)
                       if not (writes_only and f.kind == "read"))
    return results


def _format(findings: List[Finding], fmt: str) -> str:
    if fmt == "json":
        return json.dumps([asdict(f) for f in findings], indent=2)
    lines = []
    for f in findings:
        if fmt == "github":
            lines.append(f"::error file={f.path},line={f.line},col={f.col},"
                         f"title=fsguard bypass ({f.rule})::{f.message}")
        else:
            lines.append(f"{f.path}:{f.line}:{f.col}: [{f.rule}] {f.kind}: {f.message}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="bypass_scan",
                                 description="Find file-system access that bypasses fsguard.")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    ap.add_argument("--lang", default="rust,python,node,cpp,csharp,dart",
                    help="comma-separated languages to scan (default: all)")
    ap.add_argument("--writes-only", action="store_true",
                    help="report only access that can change the file system")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip matching files or directories (repeatable)")
    ap.add_argument("--format", choices=("text", "github", "json"), default="text")
    ap.add_argument("--version", action="version", version=f"bypass_scan {VERSION}")
    args = ap.parse_args(argv)
    langs = {s.strip() for s in args.lang.split(",") if s.strip()}
    unknown = langs - set(EXTENSIONS.values())
    if unknown:
        ap.error(f"unknown language(s): {', '.join(sorted(unknown))}")
    findings = scan(args.paths, langs, args.exclude, args.writes_only)
    if findings:
        print(_format(findings, args.format))
        if args.format == "text":
            print(f"\n{len(findings)} file-system access(es) bypass fsguard.", file=sys.stderr)
        return 1
    if args.format == "json":
        print("[]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
