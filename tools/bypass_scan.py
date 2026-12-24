#!/usr/bin/env python3
"""Find file-system access that bypasses fsguard.

A single, dependency-free file (Python 3.8+) that CI can run on any repository:

    python bypass_scan.py [PATH ...] [--lang rust,python,node,cpp,csharp,dart] [--writes-only]
                          [--exclude GLOB ...] [--format text|github|json] [--allow-unparsable]

It understands Rust, Python, JavaScript/TypeScript, C/C++, C# and Dart. Python is analysed with
the `ast` module: imports, simple aliases (`o = open`) and variables holding a `pathlib.Path` are
resolved. The other languages are lexed (comments, strings, JavaScript regex and template
literals, interpolation holes, which are code) and matched with patterns; `use`, `using` and
namespace aliases are resolved per file. It is a heuristic safety net next to the linter configs
in `enforce/`, not a proof; see "Known limits" below.

The scan fails closed. A Python file that does not parse, a file or directory that cannot be read,
a path that does not exist, and a comment, string or template that never ends (so the rest of the
file could not be checked) are findings of the rules `scan/unparsable` and `scan/unreadable`.
`--allow-unparsable` reports them as warnings on stderr instead.

Suppress a finding with a comment containing `fsguard: allow(<reason>)`. It allows its own line
and, when the comment is alone on its line, the next line. Text inside string literals does not
count.

Directories are skipped by default only when they never hold project source: VCS metadata (`.git`,
`.hg`, `.svn`), tool caches (`__pycache__`, `.mypy_cache`, `.ruff_cache`, `.pytest_cache`, `.tox`,
`.dart_tool`), `node_modules`, `target` next to a `Cargo.toml`, and `venv`/`.venv` containing
`pyvenv.cfg`; symlinked directories are not followed. The text format names them on stderr.
Anything else is skipped only by `--exclude GLOB` or by a `.fsguard-scan-ignore` file (one glob per
line, `#` comments) in a directory given on the command line; ignore files in subdirectories are
not read.

Exit status: 0 nothing found, 1 findings, 2 usage error.

Known limits
------------
The scanner sees one file at a time and has no type information. It does not follow:

- values computed at run time: a command, module or entry-point name built from variables, a
  `ProcessStartInfo` filled in field by field, `subprocess.run(cmd)` with `cmd` from elsewhere;
- aliases and wrappers defined in another file (a re-exported `fs`, a helper that calls `open`),
  and Python aliases other than plain assignments, imports and `pathlib.Path` variables;
- type-dependent overloads: `new StreamWriter(x)` / `new StreamReader(x)` with a variable is not
  reported, because a stream (the intended use with `Guard.Open`) cannot be told from a path; XML
  `Load`/`Save`/`Create` with a variable are reported unless its declaration in the file or its
  name says stream, reader or writer, and `.Save(x)`/`.Load(x)` only on XML objects created in the
  same file;
- C++ calls found only through argument-dependent lookup (`remove_all(p)` without a `using`);
- compile-time inclusion (`include_str!`, `include_bytes!`, `#include`, `#embed`), which reads
  build inputs, not files at run time;
- uses of an object that was reported where it was acquired: `fs.rmSync` after a reported
  `import fs`, `.open()` on a reported `std::ofstream`, a macro whose body is reported.

tools/tests/test_evasions.py lists, for every case in enforce/fixtures/evasions, whether it is
reported on its line, covered by such an acquisition, or one of these limits.
"""

from __future__ import annotations

import argparse
import ast
import bisect
import fnmatch
import io
import json
import os
import re
import sys
import tokenize
from dataclasses import asdict, dataclass
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

VERSION = "1.0.0"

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
ALL_LANGS = ("rust", "python", "node", "cpp", "csharp", "dart")

# Directories that never hold project source. Anything else (build/, out/, vendor/ …) can be a
# package of the project and is only skipped when the project says so.
SKIP_DIRS = {
    ".git": "VCS metadata", ".hg": "VCS metadata", ".svn": "VCS metadata",
    "__pycache__": "tool cache", ".mypy_cache": "tool cache", ".ruff_cache": "tool cache",
    ".pytest_cache": "tool cache", ".tox": "tool cache", ".dart_tool": "tool cache",
    "node_modules": "installed packages",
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
# Shared tables: file commands started through a process API, and native file functions

FILE_COMMANDS = {
    "rm", "rmdir", "del", "erase", "rd", "mv", "move", "cp", "copy", "xcopy", "robocopy", "mkdir",
    "md", "ln", "mklink", "touch", "truncate", "chmod", "chown", "chgrp", "shred", "dd", "tee",
    "unlink", "install", "rsync", "ren", "rename", "attrib", "icacls", "takeown",
    "remove-item", "move-item", "copy-item", "new-item", "rename-item", "set-content",
    "add-content", "clear-content", "out-file", "ri", "mi", "cpi", "ni", "rni",
}
# Programs that run the rest of their arguments as a command.
_SHELLS = {
    "sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh", "busybox", "env",
    "sudo", "doas", "nohup", "xargs", "nice", "exec", "wsl",
}
_FLAG = re.compile(r"(?:-{1,2}[A-Za-z][\w-]*|/[A-Za-z?]{1,2}|[A-Za-z_]\w*=.*)\Z")
_FLAG_WITH_VALUE = {"-executionpolicy", "-ep", "-ex"}
_SEPARATORS = ("&&", "||", ";", "|", "&")


def _command_name(word: str) -> str:
    name = word.strip("\"'`()&;").replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if name.endswith(ext):
            return name[:-len(ext)]
    return name


def file_command(words: Sequence[Optional[str]]) -> Optional[str]:
    """The file command (rm, del, Remove-Item …) that a literal command line runs, if any.

    `words` are the leading literal words of the command line; None marks the first part that is
    not a literal, after which nothing is known. Shells and wrappers (`sh -c`, `cmd /c`,
    `powershell -Command`, `sudo` …) are looked through, and in a shell command line every
    command after `&&`, `;` or `|` counts too. `git rm` and other subcommands do not count.
    """
    i, n, in_shell = 0, len(words), False
    while i < n:
        word = words[i]
        if word is None:
            return None
        name = _command_name(word)
        if name in FILE_COMMANDS:
            return name
        if name in _SHELLS:
            in_shell = True
            i += 1
            while i < n and words[i] is not None and _FLAG.match(words[i] or ""):
                i += 2 if (words[i] or "").lower() in _FLAG_WITH_VALUE else 1
            continue
        if not in_shell:
            return None
        while i < n and words[i] is not None and not (words[i] or "").endswith(_SEPARATORS):
            i += 1
        if i < n and words[i] is None:
            return None
        i += 1
    return None


_FFI_C = (
    "unlink|unlinkat|remove|rename|renameat|renameat2|renameatx_np|open|open64|openat|openat2|"
    "creat|creat64|fopen|fopen64|freopen|mkdir|mkdirat|rmdir|link|linkat|symlink|symlinkat|"
    "truncate|truncate64|chmod|fchmodat|lchmod|chown|lchown|fchownat|utime|utimes|utimensat|"
    "mknod|mknodat|mkfifo|mkfifoat|mkstemp|mkstemps|mkostemp|mkdtemp|tmpfile|opendir|nftw|"
    "system|popen|_unlink|_wunlink|_remove|_wremove|_rename|_wrename|_open|_wopen|_sopen|"
    "_wsopen|_sopen_s|_wsopen_s|_creat|_wcreat|_wfopen|_wfopen_s|_mkdir|_wmkdir|_rmdir|_wrmdir|"
    "_chmod|_wchmod|_popen|_wpopen|_wsystem"
)
_FFI_WIN = (
    r"DeleteFile[AW]?|RemoveDirectory[AW]?|MoveFile(?:Ex|WithProgress)?[AW]?|CopyFile(?:Ex)?[AW]?|"
    r"CopyFile2|CreateDirectory(?:Ex)?[AW]?|CreateFile[AW]?|CreateFile2|ReplaceFile[AW]?|"
    r"CreateHardLink[AW]?|CreateSymbolicLink[AW]?|SetFileAttributes[AW]?|SHFileOperation[AW]?|"
    r"SetFileInformationByHandle|(?:CreateFile|DeleteFile|CopyFile|MoveFile|CreateDirectory|"
    r"RemoveDirectory|CreateHardLink|CreateSymbolicLink|SetFileAttributes)Transacted[AW]?|"
    r"(?:Nt|Zw)(?:CreateFile|OpenFile|DeleteFile|SetInformationFile)|"
    r"SHCreateDirectory(?:Ex)?[AW]?|MakeSureDirectoryPathExists"
)
# Native functions that touch files, for FFI declarations and symbol lookups.
FFI_FS_RE = re.compile(r"(?:%s|%s)\Z" % (_FFI_C, _FFI_WIN))


# ---------------------------------------------------------------------------------------------
# Lexing the C-like languages


@dataclass
class Lexed:
    """Source with comments and string contents blanked; offsets and newlines are kept."""

    code: str
    strings: Dict[int, str]  # constant string literals by the offset of their opening quote
    ends: Dict[int, int]  # offset just after each literal, by the offset of its opening quote
    dynamic: Set[int]  # opening quotes of strings with interpolation holes
    comments: List[Tuple[int, int]]
    problems: List[Tuple[int, str]]  # constructs that never end: the rest of the file is unchecked


_IDENT = re.compile(r"[^\W\d][\w$]*|\$[\w$]*")
_NUMBER = re.compile(r"\d(?:[eEpP][+-]|[\w.]|'(?=\w))*")
_JS_REGEX_AFTER = frozenset((
    "return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw",
    "yield", "await", "instanceof",
))
_RUST_RAW_START = re.compile(r'[bc]?r(#*)"')
_RUST_CHAR = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]{1,8}\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
_CPP_RAW_START = re.compile(r'(?:u8|[uUL])?R"([^()\\\s]{0,16})\(')
_DART_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class _Lexer:
    """Blank comments and string contents and remember the literals.

    Interpolation holes (`${…}` in JavaScript and Dart, `{…}` in C#) stay visible: they run.
    A JavaScript `/` starts a regex literal or is a division depending on the token before it.
    """

    def __init__(self, src: str, lang: str) -> None:
        self.src, self.n, self.lang = src, len(src), lang
        self.out = list(src)
        self.strings: Dict[int, str] = {}
        self.ends: Dict[int, int] = {}
        self.dynamic: Set[int] = set()
        self.comments: List[Tuple[int, int]] = []
        self.problems: List[Tuple[int, str]] = []

    def run(self) -> Lexed:
        start = 0
        if self.lang == "node" and self.src.startswith("#!"):
            start = self._line_comment(0)
        self._code(start, None)
        return Lexed("".join(self.out), self.strings, self.ends, self.dynamic, self.comments,
                     self.problems)

    def _blank(self, a: int, b: int) -> None:
        out = self.out
        for k in range(a, min(b, self.n)):
            if out[k] != "\n":
                out[k] = " "

    def _line_comment(self, i: int) -> int:
        j = self.src.find("\n", i)
        j = self.n if j < 0 else j
        self.comments.append((i, j))
        self._blank(i, j)
        return j

    def _block_comment(self, i: int) -> int:
        src, n = self.src, self.n
        nested = self.lang in ("rust", "dart")
        depth, j = 1, i + 2
        while j < n:
            if src.startswith("*/", j):
                depth -= 1
                j += 2
                if depth == 0:
                    break
            elif nested and src.startswith("/*", j):
                depth += 1
                j += 2
            else:
                j += 1
        if depth:
            self.problems.append((i, "unterminated block comment"))
            j = n
        self.comments.append((i, j))
        self._blank(i, j)
        return j

    def _code(self, i: int, hole: Optional[int]) -> int:
        """Lex code from `i`. Inside an interpolation hole (`hole` is where it opens), stop at
        the `}` that closes it and return its offset."""
        src, n, lang = self.src, self.n, self.lang
        depth = 0
        prev = ""  # the last token, for telling a JavaScript regex literal from a division
        while i < n:
            c = src[i]
            if c.isspace():
                i += 1
                continue
            nxt = src[i + 1] if i + 1 < n else ""
            if c == "/" and nxt == "/":
                i = self._line_comment(i)
                continue
            if c == "/" and nxt == "*":
                i = self._block_comment(i)
                continue
            end = self._literal(i)
            if end >= 0:
                i, prev = end, "operand"
                continue
            if c == "{":
                depth += 1
                i, prev = i + 1, "{"
                continue
            if c == "}":
                if hole is not None and depth == 0:
                    return i
                depth = max(depth - 1, 0)
                i, prev = i + 1, "}"
                continue
            m = _IDENT.match(src, i)
            if m:
                i = m.end()
                prev = "keyword" if m.group() in _JS_REGEX_AFTER else "operand"
                continue
            if c in "0123456789":
                m = _NUMBER.match(src, i)
                i, prev = (m.end() if m else i + 1), "operand"
                continue
            if c in ")]":
                i, prev = i + 1, "operand"
                continue
            if (lang == "node" and c == "/" and prev in ("", "op", "{", "}", "keyword")
                    and not (i and src[i - 1] == "<")):
                end = self._regex(i)
                if end >= 0:
                    i, prev = end, "operand"
                    continue
            if c in "+-" and nxt == c:
                i, prev = i + 2, "operand"
                continue
            i, prev = i + 1, "op"
        if hole is not None:
            self.problems.append((hole, "unterminated interpolation"))
        return n

    def _literal(self, i: int) -> int:
        """Lex the string or char literal starting at `i`; -1 when none starts there."""
        src, lang, c = self.src, self.lang, self.src[i]
        if lang == "node":
            if c in "'\"":
                return self._plain(i, c, multiline=False)
            if c == "`":
                return self._interp(i, i + 1, "`", True, True, "js")
            return -1
        if lang == "rust":
            if c in "bcr":
                m = _RUST_RAW_START.match(src, i)
                if m:
                    q = m.end() - 1
                    return self._raw(q, q + 1, '"' + m.group(1))
                if c in "bc" and src.startswith('"', i + 1):
                    return self._plain(i + 1, '"', multiline=True)
                return -1
            if c == '"':
                return self._plain(i, '"', multiline=True)
            if c == "'":
                m = _RUST_CHAR.match(src, i)
                if m:
                    self._blank(i + 1, m.end() - 1)
                    return m.end()
            return -1
        if lang == "cpp":
            if c in "uULR":
                m = _CPP_RAW_START.match(src, i)
                if m:
                    return self._raw(src.index('"', i), m.end(), ")" + m.group(1) + '"')
                return -1
            if c in "'\"":
                return self._plain(i, c, multiline=False)
            return -1
        if lang == "csharp":
            return self._csharp_literal(i)
        if lang == "dart":
            return self._dart_literal(i)
        return -1

    def _plain(self, qi: int, q: str, multiline: bool) -> int:
        src, n = self.src, self.n
        j = qi + 1
        while j < n:
            ch = src[j]
            if ch == "\\":
                j += 2
                continue
            if ch == q or (ch == "\n" and not multiline):
                break
            j += 1
        j = min(j, n)
        self.strings[qi] = src[qi + 1:j]
        self._blank(qi + 1, j)
        end = j + 1 if j < n and src[j] == q else j
        if end == n and j == n and multiline:
            self.problems.append((qi, "unterminated string"))
        self.ends[qi] = end
        return end

    def _raw(self, qi: int, start: int, close: str) -> int:
        j = self.src.find(close, start)
        if j < 0:
            self.problems.append((qi, "unterminated raw string"))
            j = end = self.n
        else:
            end = j + len(close)
        self.strings[qi] = self.src[start:j]
        self._blank(start, j)
        self.ends[qi] = end
        return end

    def _interp(self, qi: int, start: int, close: str, multiline: bool, escapes: bool,
                kind: str, dollars: int = 1, doubling: bool = False) -> int:
        """Lex a string that may contain interpolation holes; `kind` is "js", "dart", "cs",
        "csraw" (holes open with `dollars` braces) or "" (none)."""
        src, n = self.src, self.n
        j = seg = start
        holes = False
        while j < n:
            ch = src[j]
            if escapes and ch == "\\":
                j += 2
                continue
            if doubling and src.startswith(close + close, j):
                j += 2
                continue
            if src.startswith(close, j) or (ch == "\n" and not multiline):
                break
            if kind in ("js", "dart") and src.startswith("${", j):
                self._blank(seg, j)
                holes = True
                j = seg = self._code(j + 2, j) + 1
                continue
            if kind == "dart" and ch == "$":
                m = _DART_NAME.match(src, j + 1)
                if m:
                    self._blank(seg, j)
                    holes = True
                    j = seg = m.end()
                    continue
            if kind == "cs" and ch in "{}":
                if src.startswith(ch * 2, j):
                    j += 2
                    continue
                if ch == "{":
                    self._blank(seg, j)
                    holes = True
                    j = seg = self._code(j + 1, j) + 1
                    continue
            if kind == "csraw" and ch == "{":
                k = j
                while k < n and src[k] == "{":
                    k += 1
                if k - j >= dollars:
                    self._blank(seg, k)
                    holes = True
                    j = seg = self._code(k, j) + dollars
                    continue
                j = k
                continue
            j += 1
        j = min(j, n)
        self._blank(seg, j)
        if holes:
            self.dynamic.add(qi)
        else:
            self.strings[qi] = src[start:j]
        if j < n and src.startswith(close, j):
            end = j + len(close)
        else:
            end = j
            if j == n and multiline:
                self.problems.append((qi, "unterminated string"))
        self.ends[qi] = end
        return end

    def _csharp_literal(self, i: int) -> int:
        src, n = self.src, self.n
        c = src[i]
        if c == "'":
            return self._plain(i, "'", multiline=False)
        if c not in "@$\"":
            return -1
        j, dollars, verbatim = i, 0, False
        while j < n and src[j] in "@$":
            dollars += src[j] == "$"
            verbatim = verbatim or src[j] == "@"
            j += 1
        if j >= n or src[j] != '"':
            return -1
        q = j
        while j < n and src[j] == '"':
            j += 1
        run = j - q
        if run >= 3 and not verbatim:
            if dollars:
                return self._interp(q, j, '"' * run, True, False, "csraw", dollars=dollars)
            return self._raw(q, j, '"' * run)
        if verbatim:
            return self._interp(q, q + 1, '"', True, False, "cs" if dollars else "", doubling=True)
        if dollars:
            return self._interp(q, q + 1, '"', False, True, "cs")
        return self._plain(q, '"', multiline=False)

    def _dart_literal(self, i: int) -> int:
        src = self.src
        raw = src[i] == "r" and src[i + 1:i + 2] in ("'", '"')
        qi = i + 1 if raw else i
        if src[qi] not in "'\"":
            return -1
        q = src[qi]
        if src.startswith(q * 3, qi):
            return self._interp(qi, qi + 3, q * 3, True, not raw, "" if raw else "dart")
        return self._interp(qi, qi + 1, q, False, not raw, "" if raw else "dart")

    def _regex(self, i: int) -> int:
        src, n = self.src, self.n
        j, in_class = i + 1, False
        while j < n:
            ch = src[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "\n":
                return -1
            if in_class:
                in_class = ch != "]"
            elif ch == "[":
                in_class = True
            elif ch == "/":
                break
            j += 1
        if j >= n:
            return -1
        self._blank(i + 1, j)
        j += 1
        while j < n and (src[j].isalnum() or src[j] == "_"):
            j += 1
        return j


def blank_c_like(src: str, lang: str) -> Tuple[str, Dict[int, str]]:
    """Replace comments and string contents with spaces, keeping offsets and newlines.

    Returns the blanked code and the constant string literals by the offset of their opening
    quote. Code in interpolation holes is kept.
    """
    lx = _Lexer(src, lang).run()
    return lx.code, lx.strings


# ---------------------------------------------------------------------------------------------
# Helpers on lexed code


def _line_starts(code: str) -> List[int]:
    starts = [0]
    for m in re.finditer("\n", code):
        starts.append(m.end())
    return starts


def _pos(line_starts: List[int], offset: int) -> Tuple[int, int]:
    k = max(bisect.bisect_right(line_starts, offset) - 1, 0)
    return k + 1, offset - line_starts[k] + 1


def _skip_ws(code: str, i: int) -> int:
    n = len(code)
    while i < n and code[i].isspace():
        i += 1
    return i


def _back_ws(code: str, i: int) -> int:
    """Offset of the last non-space character before `i`, or -1."""
    i -= 1
    while i >= 0 and code[i].isspace():
        i -= 1
    return i


def _word_before(code: str, i: int) -> str:
    j = _back_ws(code, i)
    k = j
    while k >= 0 and (code[k].isalnum() or code[k] in "_$"):
        k -= 1
    return code[k + 1:j + 1]


def _group(code: str, open_at: int) -> Tuple[List[Tuple[int, int]], int]:
    """Split the bracketed group opening at `open_at` at its top-level commas.

    Returns the spans of the parts and the offset after the closing bracket.
    """
    n, depth = len(code), 0
    spans: List[Tuple[int, int]] = []
    start = j = open_at + 1
    while j < n:
        ch = code[j]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            spans.append((start, j))
            start = j + 1
        j += 1
    spans.append((start, min(j, n)))
    while spans and not code[spans[-1][0]:spans[-1][1]].strip():
        spans.pop()
    return spans, min(j + 1, n)


def _in_spans(starts: List[int], ends: List[int], pos: int) -> bool:
    k = bisect.bisect_right(starts, pos) - 1
    return k >= 0 and pos < ends[k]


_LIT_HEAD = re.compile(r"\s*(?:[@$]+|u8R?|[uUL]R?|R|[bc]?r#*|[bc])?([\"'`])")
_LIST_HEAD = re.compile(
    r"\s*(?:&\s*(?:mut\s+)?|vec!\s*|new\s*(?:[\w.]+\s*)?\[\s*\]\s*|<[\w?]+>\s*|const\s+)?([\[{])")


def _literal_head(lx: Lexed, a: int, b: int) -> Tuple[Optional[str], bool]:
    """(text, complete) when the expression in code[a:b] starts with a constant string literal;
    `complete` when the literal is the whole expression."""
    m = _LIT_HEAD.match(lx.code, a, b)
    if not m:
        return None, False
    q = m.start(1)
    text = lx.strings.get(q)
    if text is None:
        return None, False
    return text, not lx.code[lx.ends.get(q, b):b].strip()


def _command_words(lx: Lexed, spans: Sequence[Tuple[int, int]]) -> List[Optional[str]]:
    """The leading literal words of call arguments (list literals are flattened); None marks the
    first part that is not a literal."""
    words: List[Optional[str]] = []
    for a, b in spans:
        m = _LIST_HEAD.match(lx.code, a, b)
        if m:
            sub = _command_words(lx, _group(lx.code, m.start(1))[0])
            words.extend(sub)
            if None in sub:
                return words
            continue
        text, complete = _literal_head(lx, a, b)
        if text is None:
            return words + [None]
        words.extend(text.split())
        if not complete:
            return words + [None]
    return words


_CHAIN = re.compile(r"\s*\.\s*([^\W\d]\w*)\s*(?:::\s*<[^()]*>\s*)?\(")


def _chain_calls(code: str, at: int) -> Iterator[Tuple[str, int]]:
    """Method calls chained after offset `at`: (name, offset of its opening parenthesis)."""
    while True:
        m = _CHAIN.match(code, at)
        if not m:
            return
        yield m.group(1), m.end() - 1
        at = _group(code, m.end() - 1)[1]


def _first_group(m: "re.Match[str]") -> Tuple[str, int]:
    for k in range(1, m.re.groups + 1):
        g = m.group(k)
        if g:
            return g, m.start(k)
    return m.group(0), m.start()


class _Out:
    """Findings of one lexed file."""

    def __init__(self, path: str, lx: Lexed) -> None:
        self.path, self.lx = path, lx
        self.line_starts = _line_starts(lx.code)
        self.findings: List[Finding] = []

    @property
    def code(self) -> str:
        return self.lx.code

    def add(self, start: int, rule: str, kind: str, message: str,
            name_at: Optional[int] = None) -> None:
        """Report at `start`, or at `name_at` when the name is on a later line."""
        line, col = _pos(self.line_starts, start)
        if name_at is not None:
            name_line, name_col = _pos(self.line_starts, name_at)
            if name_line > line:
                line, col = name_line, name_col
        self.findings.append(Finding(self.path, line, col, rule, kind, message))

    def rules(self, rules: Iterable[Rule], rename: Optional[Callable[[str], str]] = None) -> None:
        for r in rules:
            for m in r.pattern.finditer(self.code):
                name, at = _first_group(m)
                name = re.sub(r"\s+", "", name)
                self.add(m.start(), r.rule, r.kind, r.message.format(rename(name) if rename else name), at)

    def ffi_lookups(self, pattern: "re.Pattern[str]", index: int, rule: str) -> None:
        """Calls such as dlsym(h, "unlink") whose argument `index` names a native file function."""
        for m in pattern.finditer(self.code):
            spans = _group(self.code, m.end() - 1)[0]
            if len(spans) > index:
                text, _ = _literal_head(self.lx, *spans[index])
                if text and FFI_FS_RE.match(text.strip()):
                    self.add(m.start(), rule, "write", f"{m.group(1)} of {text.strip()} bypasses fsguard")


# ---------------------------------------------------------------------------------------------
# Rust: paths are resolved through `use` declarations (aliases, groups, globs)

_RUST_FS_WRITE = ("write", "copy", "rename", "create_dir", "create_dir_all", "remove_file",
                  "remove_dir", "remove_dir_all", "hard_link", "soft_link", "set_permissions")
_RUST_FS_READ = ("read", "read_to_string", "read_dir", "read_link", "metadata",
                 "symlink_metadata", "canonicalize", "exists")
# std::os::{unix,windows,wasi}::fs
_RUST_OS_FS = ("symlink", "chown", "lchown", "fchown", "chroot", "symlink_file", "symlink_dir",
               "symlink_path")
# (module or type, item) -> (rule, kind)
RUST_ITEMS: Dict[Tuple[str, str], Tuple[str, str]] = dict(
    [(("fs", n), ("rust/std-fs", "write")) for n in _RUST_FS_WRITE]
    + [(("fs", n), ("rust/std-fs", "read")) for n in _RUST_FS_READ]
    + [(("fs", n), ("rust/os-fs", "write")) for n in _RUST_OS_FS]
    + [(("File", n), ("rust/file-ctor", "write")) for n in ("create", "create_new", "options")]
    + [(("File", "open"), ("rust/file-ctor", "read"))]
    + [(("env", n), ("rust/env", "read")) for n in ("temp_dir", "current_dir")]
    + [(("env", "set_current_dir"), ("rust/env", "write"))]
)
RUST_RULES = [
    _rule("rust/open-options", "write", r"\b(OpenOptions|DirBuilder)\b", "{0} bypasses fsguard"),
    _rule("rust/path-query", "read",
          r"\.\s*(exists|try_exists|is_file|is_dir|is_symlink|read_dir|symlink_metadata|"
          r"canonicalize)\s*\(\s*\)",
          "Path::{0} bypasses fsguard"),
    _rule("rust/fs-crate", "write",
          r"\b(tokio\s*::\s*fs|async_std\s*::\s*fs|smol\s*::\s*fs|fs_err|fs_extra|remove_dir_all|"
          r"tempfile|trash)\s*::",
          "{0} bypasses fsguard"),
    _rule("rust/ffi", "write", r"\blibc\s*::\s*(%s)\s*\(" % _FFI_C, "libc::{0} bypasses fsguard"),
    _rule("rust/ffi", "write", r"(?<![\w.])(%s)\s*\(" % _FFI_WIN, "{0} bypasses fsguard"),
]
_RUST_LOCAL_ROOTS = ("crate", "self", "super")
_RUST_RAW_IDENT = re.compile(r"\br#(?=[^\W\d])")
_RUST_QUALIFIED_TYPE = re.compile(r"(?<![\w:])<\s*((?:[^\W\d]\w*\s*::\s*)*[^\W\d]\w*)\s*>(?=\s*::)")
_RUST_PATH = re.compile(r"(?<![\w$])[^\W\d]\w*(?:\s*::\s*[^\W\d]\w*)*")
_RUST_SEG = re.compile(r"[^\W\d]\w*")
_RUST_CALLED = re.compile(r"\s*(?:\(|::\s*<)")
_RUST_USE = re.compile(r"\buse\b")
_RUST_USE_TOKEN = re.compile(r"\s*(::|[{}(),;*]|[^\W\d]\w*)")
_RUST_EXTERN = re.compile(r'\bextern\s*(?:"[^"\n]*"\s*)?\{')
_RUST_EXTERN_FN = re.compile(r"\bfn\s+([^\W\d]\w*)")
_RUST_LINK_NAME = re.compile(r'\blink_name\s*=\s*(")')
_RUST_DECL_WORDS = {"fn", "struct", "enum", "mod", "trait", "union", "type", "macro_rules"}


def _rust_normalize(code: str) -> str:
    """Drop `r#` from raw identifiers and the brackets of `<path>::item`, keeping offsets."""
    code = _RUST_RAW_IDENT.sub("  ", code)
    return _RUST_QUALIFIED_TYPE.sub(lambda m: " " + m.group(0)[1:-1] + " ", code)


def _rust_item(path: Sequence[str]) -> Optional[Tuple[int, str, str]]:
    for k in range(len(path) - 1):
        hit = RUST_ITEMS.get((path[k], path[k + 1]))
        if hit:
            return k + 1, hit[0], hit[1]
    return None


def _rust_display(path: Sequence[str], k: int, rule: str) -> str:
    prefix = {"rust/std-fs": "std::fs::", "rust/file-ctor": "File::", "rust/env": "std::env::"}
    if rule in prefix:
        return prefix[rule] + path[k]
    return "::".join(path[:k + 1])


Leaf = Tuple[Tuple[str, ...], str, int]  # full path, local name ("*" for a glob), offset


def _rust_use_tree(prefix: List[str], toks: List[Tuple[str, int]], k: int, leaves: List[Leaf]) -> int:
    segs = list(prefix)
    while k < len(toks):
        tok, at = toks[k]
        if tok == "::":
            k += 1
        elif tok == "{":
            k += 1
            while k < len(toks) and toks[k][0] not in ("}", ";"):
                nk = _rust_use_tree(segs, toks, k, leaves)
                k = nk if nk > k else k + 1
                if k < len(toks) and toks[k][0] == ",":
                    k += 1
            return k + 1
        elif tok == "*":
            leaves.append((tuple(segs), "*", at))
            return k + 1
        elif tok in ("}", ")", ",", ";", "("):
            return k
        else:
            k += 1
            if k < len(toks) and toks[k][0] == "::":
                segs.append(tok)
                continue
            full, local = segs + [tok], tok
            if tok == "self":
                full, local = list(segs), (segs[-1] if segs else tok)
            if k + 1 < len(toks) and toks[k][0] == "as":
                local = toks[k + 1][0]
                k += 2
            leaves.append((tuple(full), local, at))
            return k
    return k


def _rust_uses(code: str) -> List[Tuple[int, int, List[Leaf]]]:
    uses = []
    for m in _RUST_USE.finditer(code):
        toks: List[Tuple[str, int]] = []
        j = m.end()
        while True:
            t = _RUST_USE_TOKEN.match(code, j)
            if not t:
                break
            toks.append((t.group(1), t.start(1)))
            j = t.end()
            if t.group(1) == ";":
                break
        leaves: List[Leaf] = []
        _rust_use_tree([], toks, 0, leaves)
        uses.append((m.start(), j, leaves))
    return uses


def _rust_externs(o: _Out) -> Tuple[Set[str], List[Tuple[int, int]]]:
    """Report `extern` block declarations of native file functions; return their local names and
    the block spans."""
    code, names, spans = o.code, set(), []
    for m in _RUST_EXTERN.finditer(code):
        open_at = m.end() - 1
        end = _group(code, open_at)[1]
        spans.append((open_at, end))
        for f in _RUST_EXTERN_FN.finditer(code, open_at, end):
            item_start = max(code.rfind(";", open_at, f.start()), code.rfind("}", open_at, f.start()),
                             open_at)
            link = _RUST_LINK_NAME.search(code, item_start, f.start())
            symbol = o.lx.strings.get(link.start(1), f.group(1)) if link else f.group(1)
            if FFI_FS_RE.match(symbol):
                names.add(f.group(1))
                o.add(f.start(1), "rust/ffi", "write", f"extern declaration of {symbol} bypasses fsguard")
    return names, spans


def _rust_command(o: _Out, open_at: int) -> Optional[str]:
    spans, end = _group(o.code, open_at)
    words = _command_words(o.lx, spans)
    if None not in words:
        for name, at in _chain_calls(o.code, end):
            if name in ("arg", "args"):
                sub = _command_words(o.lx, _group(o.code, at)[0])
                words.extend(sub)
                if None in sub:
                    break
    return file_command(words)


def _scan_rust(o: _Out) -> None:
    o.lx.code = code = _rust_normalize(o.code)
    uses = _rust_uses(code)
    aliases: Dict[str, Tuple[str, ...]] = {}
    globs: List[Tuple[str, ...]] = []
    for _, _, leaves in uses:
        for full, local, at in leaves:
            if not full:
                continue
            if local == "*":
                globs.append(full)
            elif local != "_":
                aliases[local] = full
            if full[0] in _RUST_LOCAL_ROOTS:
                continue
            if local == "*":
                if full[-1] == "fs":
                    o.add(at, "rust/std-fs-import", "write",
                          "importing all of " + "::".join(full) + " bypasses fsguard")
                continue
            hit = _rust_item(full)
            if hit:
                o.add(at, "rust/std-fs-import", hit[2], "importing " + "::".join(full) + " bypasses fsguard")
    use_starts, use_ends = [u[0] for u in uses], [u[1] for u in uses]
    extern_fns, extern_spans = _rust_externs(o)
    ext_starts, ext_ends = [s for s, _ in extern_spans], [e for _, e in extern_spans]
    for m in _RUST_PATH.finditer(code):
        if _in_spans(use_starts, use_ends, m.start()):
            continue
        segs = [(s.group(), m.start() + s.start()) for s in _RUST_SEG.finditer(m.group())]
        names = [s for s, _ in segs]
        target = aliases.get(names[0])
        if len(names) == 1:
            prev = _back_ws(code, m.start())
            if (_RUST_CALLED.match(code, m.end()) is None or (prev >= 0 and code[prev] == ".")
                    or _word_before(code, m.start()) in _RUST_DECL_WORDS):
                continue
            if names[0] in extern_fns and not _in_spans(ext_starts, ext_ends, m.start()):
                o.add(m.start(), "rust/ffi", "write", f"call of extern {names[0]} bypasses fsguard")
                continue
            candidates = [target] if target else [g + (names[0],) for g in globs]
        else:
            candidates = [target + tuple(names[1:]) if target else tuple(names)]
        for cand in candidates:
            if cand[0] in _RUST_LOCAL_ROOTS:
                continue
            hit = _rust_item(cand)
            if hit:
                k, rule, kind = hit
                shift = len(cand) - len(names)
                name_at = segs[k - shift][1] if k - shift >= 0 else m.start()
                o.add(m.start(), rule, kind, _rust_display(cand, k, rule) + " bypasses fsguard", name_at)
                break
            after = _skip_ws(code, m.end())
            if cand[-2:] == ("Command", "new") and code.startswith("(", after):
                command = _rust_command(o, after)
                if command:
                    o.add(m.start(), "rust/command", "write",
                          f"Command::new of '{command}' bypasses fsguard")
                break
    o.rules(RUST_RULES)


# ---------------------------------------------------------------------------------------------
# C and C++

_CPP_FS_WRITE = (
    "remove|remove_all|rename|create_directory|create_directories|copy|copy_file|copy_symlink|"
    "create_symlink|create_directory_symlink|create_hard_link|resize_file|permissions"
)
_CPP_FS_READ = (
    "exists|status|symlink_status|file_size|is_regular_file|is_directory|is_symlink|is_empty|"
    "directory_iterator|recursive_directory_iterator|canonical|weakly_canonical|read_symlink|"
    "equivalent|hard_link_count|last_write_time|space|current_path|temp_directory_path"
)
_CPP_FS_WRITE_SET = set(_CPP_FS_WRITE.split("|"))
CPP_RULES = [
    _rule("cpp/stream", "write",
          r"\bstd\s*::\s*(ofstream|fstream|wofstream|wfstream|basic_ofstream|basic_fstream)\b",
          "std::{0} bypasses fsguard"),
    _rule("cpp/stream", "read", r"\bstd\s*::\s*(ifstream|wifstream|basic_ifstream)\b",
          "std::{0} bypasses fsguard"),
    _rule("cpp/win32", "write", r"\b(%s)\s*\(" % _FFI_WIN, "{0} bypasses fsguard"),
    _rule("cpp/win32", "read",
          r"\b(FindFirstFile(?:Ex|Transacted)?[AW]?|GetFileAttributes(?:Ex|Transacted)?[AW]?)\s*\(",
          "{0} bypasses fsguard"),
    _rule("cpp/win32", "write", r"\b(IFileOperation)\b", "{0} bypasses fsguard"),
    _rule("cpp/qt", "write", r"\b(QFile\s*::\s*(?:remove|rename|copy|link)|QSaveFile)\b|\.(removeRecursively)\s*\(",
          "Qt file API bypasses fsguard"),
]
# name -> (rule, kind, minimum and maximum number of arguments)
CPP_C_FUNCS: Dict[str, Tuple[str, str, int, Optional[int]]] = {}


def _cpp_funcs(rule: str, kind: str, names: str, lo: int = 0, hi: Optional[int] = None) -> None:
    for name in names.split():
        CPP_C_FUNCS[name] = (rule, kind, lo, hi)


_cpp_funcs("cpp/stdio", "write", "fopen _wfopen fopen_s _wfopen_s freopen _wfreopen freopen_s "
                                 "_wfreopen_s _fsopen _wfsopen tmpfile tmpfile_s")
_cpp_funcs("cpp/posix", "write",
           "rename unlink unlinkat rmdir mkdir mkdirat creat renameat renameat2 _unlink _wunlink "
           "_rmdir _wrmdir _mkdir _wmkdir _wremove _wrename nftw truncate truncate64 chmod fchmodat "
           "lchmod _chmod _wchmod chown lchown fchownat link linkat symlink symlinkat mkstemp "
           "mkstemps mkostemp mkostemps mkdtemp mknod mknodat mkfifo mkfifoat utime utimes "
           "utimensat lutimes _utime _wutime _open _wopen _sopen _wsopen _sopen_s _wsopen_s _creat "
           "_wcreat")
# std::remove(first, last, value) from <algorithm> has three or four arguments.
_cpp_funcs("cpp/posix", "write", "remove", hi=2)
# A one-argument open() is not POSIX open(path, flags[, mode]).
_cpp_funcs("cpp/posix", "write", "open openat open64", lo=2)
_cpp_funcs("cpp/process", "write", "system _wsystem popen _popen _wpopen")
_cpp_funcs("cpp/posix", "read", "access faccessat _access _waccess _access_s _waccess_s stat lstat "
                                "_stat _wstat _stat64 _wstat64 readlink readlinkat", lo=2)
_cpp_funcs("cpp/posix", "read", "opendir _wopendir scandir realpath _findfirst _wfindfirst "
                                "_findfirst64 _wfindfirst64")
_CPP_C_CALL = re.compile(r"(?<![\w.>:])(?:(?:std\s*)?::\s*)?\b(%s)\s*\("
                         % "|".join(sorted(CPP_C_FUNCS, key=len, reverse=True)))
_CPP_FS_BARE = re.compile(r"(?<![\w.>:])(%s|%s)\s*\(" % (_CPP_FS_WRITE, _CPP_FS_READ))
_CPP_NS_PATH = r"(?:::\s*)?(?:[^\W\d]\w*\s*::\s*)*[^\W\d]\w*"
_CPP_NS_ALIAS = re.compile(r"\bnamespace\s+([^\W\d]\w*)\s*=\s*(" + _CPP_NS_PATH + r")\s*;")
_CPP_USING_NS = re.compile(r"\busing\s+namespace\s+(" + _CPP_NS_PATH + r")\s*;")
_CPP_USING_DECL = re.compile(r"\busing\s+((?:::\s*)?(?:[^\W\d]\w*\s*::\s*)+)([^\W\d]\w*)\s*;")
_CPP_FS_NS = re.compile(r"(?:std::(?:\w+::)*|boost::|ghc::)?filesystem\Z")
_CPP_FFI_LOOKUP = re.compile(r"\b(GetProcAddress|dlsym|dlvsym)\s*\(")


def _cpp_fs_namespace(text: str, aliases: Sequence[str]) -> bool:
    name = re.sub(r"\s+", "", text).strip(":")
    return name == "fs" or name in aliases or _CPP_FS_NS.match(name) is not None


def _scan_cpp(o: _Out) -> None:
    code = o.code
    aliases: List[str] = []
    for m in _CPP_NS_ALIAS.finditer(code):
        if _cpp_fs_namespace(m.group(2), aliases):
            aliases.append(m.group(1))
    bare_all = any(_cpp_fs_namespace(m.group(1), aliases) for m in _CPP_USING_NS.finditer(code))
    bare = {m.group(2) for m in _CPP_USING_DECL.finditer(code) if _cpp_fs_namespace(m.group(1), aliases)}
    prefix = (r"\b(?:std\s*::\s*(?:\w+\s*::\s*)*filesystem|(?:boost|ghc)\s*::\s*filesystem|fs%s)\s*::\s*"
              % "".join("|" + re.escape(a) for a in aliases))
    # No call required: &std::filesystem::remove takes the function's address.
    o.rules([
        Rule("cpp/std-filesystem", "write", re.compile(prefix + r"(" + _CPP_FS_WRITE + r")\b"),
             "std::filesystem::{0} bypasses fsguard"),
        Rule("cpp/std-filesystem", "read", re.compile(prefix + r"(" + _CPP_FS_READ + r")\b"),
             "std::filesystem::{0} bypasses fsguard"),
    ] + CPP_RULES)
    for m in _CPP_C_CALL.finditer(code):
        name = m.group(1)
        rule, kind, lo, hi = CPP_C_FUNCS[name]
        if lo or hi is not None:
            count = len(_group(code, m.end() - 1)[0])
            if count < lo or (hi is not None and count > hi):
                continue
        o.add(m.start(), rule, kind, f"{name}() bypasses fsguard", m.start(1))
    if bare_all or bare:
        for m in _CPP_FS_BARE.finditer(code):
            name = m.group(1)
            if name in CPP_C_FUNCS or not (bare_all or name in bare):
                continue
            kind = "write" if name in _CPP_FS_WRITE_SET else "read"
            o.add(m.start(), "cpp/std-filesystem", kind, f"std::filesystem::{name} bypasses fsguard")
    o.ffi_lookups(_CPP_FFI_LOOKUP, 1, "cpp/ffi")


# ---------------------------------------------------------------------------------------------
# JavaScript and TypeScript

NODE_BANNED_MODULES = {
    "fs", "fs/promises", "node:fs", "node:fs/promises", "original-fs", "fs-extra", "graceful-fs",
    "rimraf", "del", "mkdirp", "make-dir", "move-file", "cpy", "trash", "write-file-atomic",
    "node:sqlite",
}
NODE_PROCESS_MODULES = {"child_process", "node:child_process"}
NODE_IMPORT_RE = re.compile(
    r"\bfrom\s*(?P<q1>[\"'])|\bimport\s*(?P<q2>[\"'])|\bimport\s*\(\s*(?P<q3>[\"'`])|"
    r"\brequire\s*\(\s*(?P<q4>[\"'`])"
)
_NODE_DYNAMIC = re.compile(r"(?<![\w$])(import|require)\s*\(")
_NODE_STATEMENT = re.compile(r"(?<![\w$.])(?:import|export)\b")
_NODE_TYPE_ONLY = re.compile(r"(?:import|export)\s+type\b(?!\s*(?:,|from\b|=))")
_NODE_PROCESS_INDEX = re.compile(r"\bprocess\s*(?:\?\.)?\s*\[\s*$")
NODE_RULES = [
    _rule("node/process-binding", "write", r"\bprocess\s*(?:\?\.|\.)\s*(binding|_linkedBinding)\b",
          "process.{0} bypasses fsguard"),
    _rule("node/builtin-module", "write", r"(?<![\w$])(getBuiltinModule)\b",
          "process.{0} can load fs; bypasses fsguard"),
    _rule("node/runtime-fs", "write",
          r"\b(Deno\s*\.\s*(?:writeFile|writeTextFile|remove|rename|mkdir|copyFile|truncate|create|"
          r"makeTempDir|makeTempFile|open|chmod|chown|link|symlink|utime)\w*|Bun\s*\.\s*write)\s*\(",
          "{0} bypasses fsguard"),
]


def _node_module_rule(module: Optional[str]) -> Optional[Tuple[str, str]]:
    if module in NODE_BANNED_MODULES:
        return "node/fs-module", f"importing '{module}' bypasses fsguard"
    if module in NODE_PROCESS_MODULES:
        return "node/child-process", f"importing '{module}' can run file commands; bypasses fsguard"
    return None


def _node_type_only(code: str, at: int) -> bool:
    """Whether the `from` at `at` belongs to `import type …` or `export type …`."""
    start = max(0, at - 4000)
    last = None
    for last in _NODE_STATEMENT.finditer(code, start, at):
        pass
    return last is not None and _NODE_TYPE_ONLY.match(code, last.start()) is not None


def _scan_node(o: _Out) -> None:
    code, lx = o.code, o.lx
    o.rules(NODE_RULES)
    reported: Set[int] = set()
    for m in NODE_IMPORT_RE.finditer(code):
        quote = next(m.start(g) for g in ("q1", "q2", "q3", "q4") if m.group(g))
        hit = _node_module_rule(lx.strings.get(quote))
        reported.add(quote)
        if hit and not (m.group("q1") and _node_type_only(code, m.start())):
            o.add(m.start(), hit[0], "write", hit[1])
    for m in _NODE_DYNAMIC.finditer(code):
        prev = _back_ws(code, m.start())
        if (m.group(1) == "import" and prev >= 0 and code[prev] == ".") or \
                _word_before(code, m.start()) == "function":
            continue
        spans = _group(code, m.end() - 1)[0]
        if spans and not _literal_head(lx, *spans[0])[1]:
            o.add(m.start(), "node/dynamic-import", "write",
                  f"{m.group(1)}() of a computed module name bypasses fsguard")
    for quote, text in lx.strings.items():
        if text == "getBuiltinModule" or (text in ("binding", "_linkedBinding")
                                          and _NODE_PROCESS_INDEX.search(code, max(0, quote - 40), quote)):
            rule = "node/builtin-module" if text == "getBuiltinModule" else "node/process-binding"
            o.add(quote, rule, "write", f"process['{text}'] bypasses fsguard")
        hit = _node_module_rule(text)
        if hit is None or quote in reported:
            continue
        # A call whose sole argument names the module: module.require('fs'),
        # createRequire(url)('fs'), process.getBuiltinModule('fs') …
        paren = _back_ws(code, quote)
        callee = _back_ws(code, paren)
        if (paren < 0 or code[paren] != "(" or callee < 0
                or not (code[callee].isalnum() or code[callee] in "_$)]")
                or not code.startswith(")", _skip_ws(code, lx.ends.get(quote, quote + 1)))
                or _word_before(code, paren) in ("binding", "_linkedBinding", "getBuiltinModule", "resolve")):
            continue
        o.add(quote, hit[0], "write", hit[1].replace("importing", "loading", 1))


# ---------------------------------------------------------------------------------------------
# C# (System.IO and friends); enforce/csharp/BannedSymbols.txt is the precise counterpart

_CS_NAMESPACES = {
    "File": "System.IO", "Directory": "System.IO", "FileInfo": "System.IO",
    "DirectoryInfo": "System.IO", "FileStream": "System.IO", "StreamWriter": "System.IO",
    "StreamReader": "System.IO", "Path": "System.IO", "FileSystemInfo": "System.IO",
    "ZipFile": "System.IO.Compression", "TarFile": "System.Formats.Tar",
    "MemoryMappedFile": "System.IO.MemoryMappedFiles", "Process": "System.Diagnostics",
}
_CS_USING = re.compile(r"\busing\s+(static\s+)?(?:([^\W\d]\w*)\s*=\s*)?(?:global\s*::\s*)?"
                       r"((?:[^\W\d]\w*\s*\.\s*)*[^\W\d]\w*)\s*;")
_CS_IO = r"\b(?:System\s*\.\s*IO\s*\.\s*)?"
# Methods of File and Directory reachable without the class name after `using static`.
_CS_STATIC_WRITE = re.compile(
    r"(?<![\w.])(Write(?:All\w*)?|Append(?:All\w*|Text)|Create(?:Text|Directory|SymbolicLink)?|"
    r"Delete|Move|Copy|Replace|Encrypt|Decrypt|Set(?:Attributes|CreationTime\w*|LastAccessTime\w*|"
    r"LastWriteTime\w*|UnixFileMode|AccessControl)|Open|OpenWrite|OpenHandle)\s*\(")
_CS_STATIC_READ = re.compile(
    r"(?<![\w.])(Read(?:All\w*|Lines\w*)|OpenRead|OpenText|Exists|ResolveLinkTarget|"
    r"Enumerate(?:Files|Directories|FileSystemEntries)|Get(?:Attributes|CreationTime(?:Utc)?|"
    r"LastAccessTime(?:Utc)?|LastWriteTime(?:Utc)?|UnixFileMode|Files|Directories|"
    r"FileSystemEntries))\s*\(")
_CS_CALL_AFTER = {"return", "await", "yield", "throw", "else", "case", "in", "is", "not", "and", "or",
                  "when", ""}
_CS_REFLECTION_STRING = re.compile(
    r"\s*(?:global::)?System\.IO\.(File|Directory|FileInfo|DirectoryInfo|FileStream|FileSystemInfo)\b")
_CS_IMPORT_ATTR = re.compile(r"\[\s*(?:[^\W\d]\w*\s*:\s*)?(?:System\s*\.\s*Runtime\s*\.\s*"
                             r"InteropServices\s*\.\s*)?(DllImport|LibraryImport)(?:Attribute)?\s*\(")
_CS_ENTRY_POINT = re.compile(r"\s*EntryPoint\s*=\s*")
_CS_METHOD_NAME = re.compile(r"([^\W\d]\w*)\s*(?:<[^()]*>\s*)?\(")
_CS_PROCESS = re.compile(r"(?<![\w.])((?:System\s*\.\s*Diagnostics\s*\.\s*)?Process\s*\.\s*Start|"
                         r"new\s+(?:System\s*\.\s*Diagnostics\s*\.\s*)?ProcessStartInfo)\s*\(")
_CS_XML_CALLS = [
    (re.compile(r"\b((?:XDocument|XElement)\s*\.\s*Load(?:Async)?|XmlReader\s*\.\s*Create|"
                r"new\s+XmlTextReader)\s*\("), "read"),
    (re.compile(r"\b(XmlWriter\s*\.\s*Create|new\s+XmlTextWriter)\s*\("), "write"),
]
_CS_XML_NEW = re.compile(r"\bnew\s+(?:System\s*\.\s*Xml\s*\.\s*(?:Linq\s*\.\s*)?)?(XmlDocument|XDocument|XElement)\s*\(")
_CS_XML_VAR = re.compile(
    r"\b(?:var|XmlDocument|XDocument|XElement)\s+([^\W\d]\w*)\s*=\s*(?:new\s+(?:XmlDocument|XDocument|"
    r"XElement)\b|(?:XDocument|XElement)\s*\.\s*(?:Load|Parse))|\bXmlDocument\s+([^\W\d]\w*)\s*[;=]")
# Arguments that look like a stream, reader or writer (the intended use with Guard.Open).
_CS_STREAM_LIKE = re.compile(r"(?i)stream|reader|writer|builder|\bsb\b|console|open\w*\s*\(")


def _cs_is_call(code: str, at: int) -> bool:
    """False when the name at `at` is declared (`void Delete(`) or a member (`x . Delete(`)."""
    prev = _back_ws(code, at)
    if prev < 0:
        return True
    ch = code[prev]
    if ch == ".":
        return False
    if ch.isalnum() or ch == "_":
        return _word_before(code, at) in _CS_CALL_AFTER
    return ch not in ">]?"


_CS_NOT_A_TYPE = {"return", "var", "new", "ref", "out", "in", "using", "await", "case", "is", "as", "else",
                  "throw", "yield", "params", "this", "readonly", "const", "static", "public", "private"}


def _cs_declared_type(code: str, name: str) -> Optional[str]:
    """The type that a local or parameter `name` is declared with in this file, when that is plain."""
    n = re.escape(name)
    m = re.search(r"\bvar\s+" + n + r"\s*=\s*(?:new\s+([\w.]+)|(\$?@?\"|Path\s*\.))", code)
    if m:
        return m.group(1) or "string"
    for m in re.finditer(r"\b([A-Za-z_][\w.]*)\??\s+" + n + r"\s*[=,);]", code):
        if m.group(1) not in _CS_NOT_A_TYPE:
            return m.group(1)
    return None


def _cs_first_arg_is_path(code: str, open_at: int) -> bool:
    spans = _group(code, open_at)[0]
    if not spans:
        return False
    arg = code[spans[0][0]:spans[0][1]].strip()
    if re.fullmatch(r"[^\W\d]\w*", arg):
        declared = _cs_declared_type(code, arg)
        if declared is not None:
            return declared in ("string", "String", "System.String")
    return not _CS_STREAM_LIKE.search(code, spans[0][0], spans[0][1])


def _scan_csharp(o: _Out) -> None:
    code, lx = o.code, o.lx
    aliases: Dict[str, str] = {}
    statics: Set[str] = set()
    for m in _CS_USING.finditer(code):
        target = re.sub(r"\s+", "", m.group(3))
        ns, _, cls = target.rpartition(".")
        if _CS_NAMESPACES.get(cls) != ns:
            continue
        if m.group(1):
            statics.add(cls)
        elif m.group(2):
            aliases[m.group(2)] = cls

    def names(*classes: str) -> str:
        return "|".join(list(classes) + [a for a, c in aliases.items() if c in classes])

    o.rules([
        _rule("csharp/system-io", "write",
              _CS_IO + r"((?:" + names("File", "Directory") + r")\s*\.\s*(?:Write\w*|Append\w*|Create\w*|"
              r"Delete|Move|Copy|Replace|Encrypt|Decrypt|Set(?!CurrentDirectory\b)\w+|Open|OpenWrite|"
              r"OpenHandle))\s*\(",
              "System.IO.{0} bypasses fsguard"),
        _rule("csharp/system-io", "read",
              _CS_IO + r"((?:" + names("File", "Directory") + r")\s*\.\s*(?:Read\w*|OpenRead|OpenText|"
              r"Exists|ResolveLinkTarget|Enumerate\w+|"
              r"Get(?!Parent\b|CurrentDirectory\b|DirectoryRoot\b|LogicalDrives\b)\w+))\s*\(",
              "System.IO.{0} bypasses fsguard"),
        _rule("csharp/stream-ctor", "write", r"\bnew\s+" + _CS_IO + r"(" + names("FileStream") + r")\s*\(",
              "new {0}(path) bypasses fsguard; use Guard.Open"),
        _rule("csharp/stream-ctor", "write", r"\b(" + names("FileStream") + r")\s+[^\W\d]\w*\s*=\s*new\s*\(",
              "new {0}(path) bypasses fsguard; use Guard.Open"),
        # Only literal paths: new StreamWriter(stream) around a guard stream is the intended use.
        _rule("csharp/stream-ctor", "write",
              r"\bnew\s+" + _CS_IO + r"(" + names("StreamWriter") + r")\s*\(\s*[@$]*\"",
              "new {0}(path) bypasses fsguard; use Guard.Open"),
        _rule("csharp/stream-ctor", "read",
              r"\bnew\s+" + _CS_IO + r"(" + names("StreamReader") + r")\s*\(\s*[@$]*\"",
              "new {0}(path) bypasses fsguard; use Guard.Open"),
        _rule("csharp/file-info", "read",
              r"\bnew\s+" + _CS_IO + r"(" + names("FileInfo", "DirectoryInfo") + r")\s*\(",
              "{0} bypasses fsguard"),
        _rule("csharp/file-info", "read",
              r"\b(" + names("FileInfo", "DirectoryInfo") + r")\s+[^\W\d]\w*\s*=\s*new\s*\(",
              "{0} bypasses fsguard"),
        _rule("csharp/file-info", "write",
              r"\.(MoveTo|CreateSubdirectory|CreateAsSymbolicLink|Encrypt|Decrypt)\s*\(|"
              r"\.(OpenWrite|AppendText|CreateText)\s*\(\s*\)|"
              r"\.(Delete)\s*\(\s*(?:(?:recursive\s*:\s*)?(?:true|false))?\s*\)",
              "FileSystemInfo.{0} bypasses fsguard"),
        _rule("csharp/temp-path", "write", r"\b(?:" + names("Path") + r")\s*\.\s*(GetTempFileName)\s*\(",
              "Path.{0} bypasses fsguard; use Guard.TempFile"),
        _rule("csharp/temp-path", "read", r"\b(?:" + names("Path") + r")\s*\.\s*(GetTempPath)\s*\(",
              "Path.{0} bypasses fsguard; use Guard.EnableTemp"),
        _rule("csharp/archive", "write",
              r"\b((?:" + names("ZipFile", "TarFile") + r")\s*\.\s*(?:ExtractToDirectory|CreateFromDirectory)"
              r"(?:Async)?|(?:" + names("ZipFile") + r")\s*\.\s*Open)\s*\(|"
              r"\.((?:ExtractToFile|ExtractToDirectory|CreateEntryFromFile)(?:Async)?)\s*\(",
              "{0} bypasses fsguard; extract through the guard"),
        _rule("csharp/archive", "read", r"\b((?:" + names("ZipFile") + r")\s*\.\s*OpenRead)\s*\(",
              "{0} bypasses fsguard"),
        _rule("csharp/memory-mapped", "write",
              r"\b((?:" + names("MemoryMappedFile") + r")\s*\.\s*CreateFromFile)\s*\(",
              "{0} bypasses fsguard"),
        _rule("csharp/visual-basic", "write",
              r"\b(FileSystem\s*\.\s*(?:Delete\w*|Copy\w*|Move\w*|CreateDirectory|Rename\w*|WriteAll\w*))\s*\(",
              "Microsoft.VisualBasic.FileIO.{0} bypasses fsguard"),
        _rule("csharp/pinvoke", "write", r"(?<![\w.])(%s|%s)\s*\(" % (
            _FFI_WIN, "unlink|unlinkat|rmdir|mkdir|mkdirat|rename|renameat2?|renameatx_np|link|linkat|"
                      "symlink|symlinkat|truncate|ftruncate"),
              "P/Invoke {0} bypasses fsguard"),
        _rule("csharp/reflection", "write",
              r"\btypeof\s*\(\s*(?:global\s*::\s*)?" + _CS_IO.replace(r"\b", "") + r"("
              + names("File", "Directory", "FileInfo", "DirectoryInfo", "FileStream", "FileSystemInfo")
              + r")\s*\)",
              "reflection on System.IO.{0} bypasses fsguard"),
        _rule("csharp/isolated-storage", "write", r"\b(IsolatedStorageFile\w*)\b", "{0} bypasses fsguard"),
    ], rename=lambda s: re.sub(r"^\w+", lambda m: aliases.get(m.group(), m.group()), s))
    if statics & {"File", "Directory"}:
        cls = "/".join(sorted(statics & {"File", "Directory"}))
        for pattern, kind in ((_CS_STATIC_WRITE, "write"), (_CS_STATIC_READ, "read")):
            for m in pattern.finditer(code):
                if _cs_is_call(code, m.start()):
                    o.add(m.start(), "csharp/system-io", kind, f"System.IO.{cls}.{m.group(1)} bypasses fsguard")
    for quote, text in lx.strings.items():
        m = _CS_REFLECTION_STRING.match(text)
        if m:
            o.add(quote, "csharp/reflection", "write", f"reflection on System.IO.{m.group(1)} bypasses fsguard")
    # [DllImport(…, EntryPoint = "DeleteFileW")] static extern bool Remove(string p);
    native: Set[str] = set()
    for m in _CS_IMPORT_ATTR.finditer(code):
        spans, after = _group(code, m.end() - 1)
        entry = None
        for a, b in spans:
            e = _CS_ENTRY_POINT.match(code, a, b)
            if e:
                entry = _literal_head(lx, e.end(), b)[0]
        j = code.find("]", after - 1)
        j = _skip_ws(code, j + 1) if j >= 0 else len(code)
        while code.startswith("[", j):
            j = _skip_ws(code, _group(code, j)[1])
        decl = _CS_METHOD_NAME.search(code, j, min(len(code), j + 400))
        if not decl:
            continue
        symbol = (entry or decl.group(1)).strip()
        if FFI_FS_RE.match(symbol):
            native.add(decl.group(1))
            o.add(decl.start(1), "csharp/pinvoke", "write", f"P/Invoke {symbol} bypasses fsguard")
    if native:
        call = re.compile(r"(?<![\w.])(%s)\s*\(" % "|".join(map(re.escape, sorted(native))))
        for m in call.finditer(code):
            o.add(m.start(), "csharp/pinvoke", "write", f"P/Invoke {m.group(1)} bypasses fsguard")
    o.ffi_lookups(re.compile(r"\b(GetProcAddress|GetExport|TryGetExport)\s*\("), 1, "csharp/pinvoke")
    for m in _CS_PROCESS.finditer(code):
        command = file_command(_command_words(lx, _group(code, m.end() - 1)[0]))
        if command:
            what = " ".join(m.group(1).split())
            o.add(m.start(), "csharp/process", "write", f"{what} of '{command}' bypasses fsguard")
    for pattern, kind in _CS_XML_CALLS:
        for m in pattern.finditer(code):
            if _cs_first_arg_is_path(code, m.end() - 1):
                what = re.sub(r"\s*\.\s*", ".", " ".join(m.group(1).split()))
                o.add(m.start(), "csharp/xml", kind, f"{what}(path) bypasses fsguard")
    xml_vars = {v for m in _CS_XML_VAR.finditer(code) for v in m.groups() if v}
    save_load = []
    for m in _CS_XML_NEW.finditer(code):
        for name, at in _chain_calls(code, _group(code, m.end() - 1)[1]):
            if name in ("Save", "Load"):
                save_load.append((m.start(), name, at))
            break
    if xml_vars:
        var_call = re.compile(r"\b(?:%s)\s*\.\s*(Save|Load)\s*\(" % "|".join(map(re.escape, sorted(xml_vars))))
        save_load.extend((m.start(), m.group(1), m.end() - 1) for m in var_call.finditer(code))
    for start, name, at in save_load:
        if _cs_first_arg_is_path(code, at):
            o.add(start, "csharp/xml", "write" if name == "Save" else "read",
                  f"XML {name}(path) bypasses fsguard")


# ---------------------------------------------------------------------------------------------
# Dart: dart:io entities, their I/O methods, file commands run through Process, dart:ffi

# Every dart:io file object starts at one of these constructors, so they count as writes, like
# importing node:fs. Methods on objects of unknown origin are matched by their distinctive names;
# generic ones such as `.delete()` are left out because Firestore and others use them too.
DART_RULES = [
    _rule("dart/io", "write",
          r"(?<![\w$])(File|Directory|Link)\s*(?:\(|\.\s*(?:fromUri|fromRawPath|new)\b)",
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
DART_FILE_COMMANDS = FILE_COMMANDS
_DART_LOOKUP = re.compile(r"\b(lookupFunction|lookup)\s*(?=[<(])")
_DART_SYMBOL = re.compile(r"\bsymbol\s*:\s*(['\"])")
_DART_EXTERNAL = re.compile(r"\bexternal\b[^;{}()=]*?\b([^\W\d]\w*)\s*\(")


def _skip_angle(code: str, i: int) -> int:
    """Offset after the type arguments `<…>` starting at `i` (nested, may contain parentheses)."""
    depth, n = 0, len(code)
    while i < n:
        if code[i] == "<":
            depth += 1
        elif code[i] == ">":
            depth -= 1
            if depth == 0:
                return i + 1
        elif code[i] in ";{}":
            break
        i += 1
    return i


def _scan_dart(o: _Out) -> None:
    code, lx = o.code, o.lx
    o.rules(DART_RULES)
    for m in DART_PROCESS_RE.finditer(code):
        command = file_command(_command_words(lx, _group(code, m.end() - 1)[0]))
        if command:
            o.add(m.start(), "dart/process", "write", f"Process.{m.group(1)} of '{command}' bypasses fsguard")
    for m in _DART_LOOKUP.finditer(code):
        j = _skip_ws(code, m.end())
        if code.startswith("<", j):
            j = _skip_ws(code, _skip_angle(code, j))
        if not code.startswith("(", j):
            continue
        spans = _group(code, j)[0]
        text = _literal_head(lx, *spans[0])[0] if spans else None
        if text and FFI_FS_RE.match(text.strip()):
            o.add(m.start(), "dart/ffi", "write", f"{m.group(1)} of {text.strip()} bypasses fsguard")
    if "dart:ffi" in lx.strings.values():
        for m in _DART_SYMBOL.finditer(code):
            text = lx.strings.get(m.start(1), "")
            if FFI_FS_RE.match(text.strip()):
                o.add(m.start(), "dart/ffi", "write", f"native symbol {text.strip()} bypasses fsguard")
        for m in _DART_EXTERNAL.finditer(code):
            if FFI_FS_RE.match(m.group(1)):
                o.add(m.start(1), "dart/ffi", "write", f"external {m.group(1)} bypasses fsguard")


_C_LIKE_SCANNERS: Dict[str, Callable[[_Out], None]] = {
    "rust": _scan_rust, "cpp": _scan_cpp, "node": _scan_node, "csharp": _scan_csharp, "dart": _scan_dart,
}


def _comment_allows(src: str, lx: Lexed, line_starts: List[int]) -> Set[int]:
    allowed: Set[int] = set()
    code = lx.code
    for a, b in lx.comments:
        m = ALLOW_RE.search(src, a, b)
        if not m:
            continue
        allowed.add(_pos(line_starts, m.start())[0])
        first = _pos(line_starts, a)[0]
        last = _pos(line_starts, max(a, b - 1))[0]
        line_end = line_starts[last] - 1 if last < len(line_starts) else len(code)
        if not code[line_starts[first - 1]:a].strip() and not code[b:line_end].strip():
            allowed.add(last + 1)
    return allowed


def _scan_c_like(path: str, src: str, lang: str) -> Tuple[List[Finding], Set[int]]:
    lx = _Lexer(src, lang).run()
    o = _Out(path, lx)
    allowed = _comment_allows(src, lx, o.line_starts)
    _C_LIKE_SCANNERS[lang](o)
    for offset, what in lx.problems:
        o.add(offset, "scan/unparsable", "write", f"{what}; the rest of the file was not checked")
    return o.findings, allowed


def scan_c_like(path: str, src: str, lang: str) -> Iterator[Finding]:
    return iter(_scan_c_like(path, src, lang)[0])


# ---------------------------------------------------------------------------------------------
# Python, analysed with ast

PY_WRITE = {
    "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.rename", "os.renames",
    "os.replace", "os.mkdir", "os.makedirs", "os.truncate", "os.link", "os.symlink", "os.chmod",
    "os.lchmod", "os.chown", "os.lchown", "os.chflags", "os.lchflags", "os.utime", "os.mkfifo",
    "os.mknod", "os.open", "os.fdopen", "os.setxattr", "os.removexattr", "os.chdir",
    "shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile",
    "shutil.copytree", "shutil.copymode", "shutil.copystat", "shutil.chown",
    "shutil.make_archive", "shutil.unpack_archive", "tempfile.mkstemp", "tempfile.mkdtemp",
    "tempfile.NamedTemporaryFile", "tempfile.TemporaryFile", "tempfile.SpooledTemporaryFile",
    "tempfile.TemporaryDirectory", "send2trash.send2trash",
    "logging.FileHandler", "logging.handlers.RotatingFileHandler",
    "logging.handlers.TimedRotatingFileHandler", "logging.handlers.WatchedFileHandler",
    "shelve.open", "shelve.DbfilenameShelf", "dbm.open", "dbm.gnu.open", "dbm.ndbm.open",
    "dbm.dumb.open",
}
PY_READ = {
    "os.listdir", "os.scandir", "os.walk", "os.fwalk", "os.stat", "os.lstat", "os.statvfs",
    "os.readlink", "os.access", "os.getxattr", "os.listxattr", "os.path.exists", "os.path.lexists",
    "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.ismount", "os.path.getsize",
    "os.path.getmtime", "os.path.getatime", "os.path.getctime", "os.path.samefile", "glob.glob",
    "glob.iglob", "shutil.disk_usage",
}
PY_OPEN_LIKE = {"builtins.open", "io.open", "codecs.open", "io.FileIO", "gzip.open", "bz2.open",
                "lzma.open", "gzip.GzipFile", "bz2.BZ2File", "lzma.LZMAFile"}
PY_ARCHIVES = {"zipfile.ZipFile", "zipfile.PyZipFile", "tarfile.open", "tarfile.TarFile",
               "tarfile.TarFile.open"}
PY_SHELL = {"os.system", "os.popen"}
PY_SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.check_call",
                 "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput",
                 "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"}
PY_DYNAMIC_CODE = {"builtins.exec", "builtins.eval", "builtins.compile"}
PY_DYNAMIC_IMPORT = {"builtins.__import__", "importlib.import_module", "importlib.__import__"}
# Callables that are reported when passed around as values, too (`o = open`, `map(os.remove, …)`).
PY_REFERENCED = PY_WRITE | PY_READ | PY_OPEN_LIKE | PY_ARCHIVES | PY_SHELL | {
    "builtins.exec", "builtins.eval", "sqlite3.connect", "fileinput.input", "fileinput.FileInput"}
PY_ALIASABLE = PY_REFERENCED | PY_SUBPROCESS | PY_DYNAMIC_CODE | PY_DYNAMIC_IMPORT | {
    "builtins.getattr", "builtins.vars"}
PY_FILE_MODULES = {"os", "os.path", "shutil", "pathlib", "tempfile", "io", "builtins", "glob",
                   "codecs", "send2trash", "fileinput", "shelve", "dbm", "sqlite3", "zipfile",
                   "tarfile", "subprocess", "gzip", "bz2", "lzma"}
_PY_MODULE_ALIASES = {"posix": "os", "nt": "os", "posixpath": "os.path", "ntpath": "os.path",
                      "genericpath": "os.path", "_io": "io", "_pyio": "io"}
PY_BUILTINS = {"open", "exec", "eval", "compile", "__import__", "getattr", "vars"}
PY_PATH_CLASSES = {"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"}
_PY_PATH_RETURNING = {"joinpath", "with_name", "with_suffix", "with_stem", "resolve", "absolute",
                      "expanduser", "relative_to", "home", "cwd"}
# Method names that, on any object, almost always mean pathlib file access.
PY_PATH_WRITE_METHODS = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch",
                         "symlink_to", "hardlink_to", "extractall"}
PY_PATH_READ_METHODS = {"read_text", "read_bytes", "iterdir", "rglob", "exists", "is_file",
                        "is_dir", "is_symlink"}
# On a value known to be a pathlib.Path, more names are file access (but not str.replace …).
PY_PATH_TYPED_WRITE = PY_PATH_WRITE_METHODS - {"extractall"} | {
    "open", "rename", "replace", "chmod", "lchmod", "link_to"}
PY_PATH_TYPED_READ = PY_PATH_READ_METHODS | {
    "glob", "walk", "stat", "lstat", "owner", "group", "readlink", "samefile", "is_mount",
    "is_socket", "is_fifo", "is_block_device", "is_char_device", "is_junction"}
_AST_INDEX = getattr(ast, "Index", None)


def _py_is_file_module(name: str) -> bool:
    head, _, rest = name.partition(".")
    head = _PY_MODULE_ALIASES.get(head, head)
    return head in {m.split(".")[0] for m in PY_FILE_MODULES} or f"{head}.{rest}" in PY_FILE_MODULES


def _open_kind(node: ast.Call, index: int = 1) -> str:
    mode: Optional[ast.expr] = node.args[index] if len(node.args) > index else None
    for kw in node.keywords:
        if kw.arg == "mode":
            mode = kw.value
    if mode is None:
        return "read"
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return "write" if set(mode.value) & set("wax+") else "read"
    return "write"


def _keyword(node: ast.Call, name: str) -> Optional[ast.expr]:
    return next((kw.value for kw in node.keywords if kw.arg == name), None)


def _py_literal_head(e: ast.expr) -> Tuple[Optional[str], bool]:
    """(text, complete) for an expression that starts with a constant string."""
    if isinstance(e, ast.Constant) and isinstance(e.value, str):
        return e.value, True
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Mod)):
        text, complete = _py_literal_head(e.left)
        if text is None:
            return None, False
        if isinstance(e.op, ast.Mod):
            return text.split("%")[0], False
        right, right_complete = _py_literal_head(e.right)
        if complete and right is not None:
            return text + right, right_complete
        return text, False
    if isinstance(e, ast.JoinedStr):
        parts = []
        for v in e.values:
            if not (isinstance(v, ast.Constant) and isinstance(v.value, str)):
                return "".join(parts), False
            parts.append(v.value)
        return "".join(parts), True
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "format":
        text, _ = _py_literal_head(e.func.value)
        return (None, False) if text is None else (text.split("{")[0], False)
    return None, False


def _py_words(nodes: Sequence[ast.expr]) -> List[Optional[str]]:
    words: List[Optional[str]] = []
    for e in nodes:
        if isinstance(e, (ast.List, ast.Tuple)):
            sub = _py_words(e.elts)
            words.extend(sub)
            if None in sub:
                return words
            continue
        text, complete = _py_literal_head(e)
        if text is None:
            return words + [None]
        words.extend(text.split())
        if not complete:
            return words + [None]
    return words


def _py_shadowed(tree: ast.Module) -> Set[str]:
    """Builtins such as `open` or `compile` that the module rebinds (outside class bodies)."""
    names: Set[str] = set()

    def bind(target: ast.AST) -> None:
        for n in ast.walk(target):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in PY_BUILTINS:
                names.add(n.id)

    def walk(body: Sequence[ast.stmt], in_class: bool) -> None:
        for s in body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not in_class and s.name in PY_BUILTINS:
                    names.add(s.name)
                if isinstance(s, ast.ClassDef):
                    walk(s.body, True)
                    continue
                a = s.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                    if arg.arg in PY_BUILTINS:
                        names.add(arg.arg)
                walk(s.body, False)
                continue
            if not in_class:
                for t in getattr(s, "targets", []) + [getattr(s, "target", None)]:
                    if t is not None:
                        bind(t)
                for item in getattr(s, "items", []):
                    if item.optional_vars is not None:
                        bind(item.optional_vars)
            for field in ("body", "orelse", "finalbody"):
                walk(getattr(s, field, []), in_class)
            for handler in getattr(s, "handlers", []):
                walk(handler.body, in_class)

    walk(tree.body, False)
    return names


class _PyVisitor(ast.NodeVisitor):
    def __init__(self, path: str, shadowed: Set[str]) -> None:
        self.path = path
        self.aliases: Dict[str, str] = {}
        self.assigned: Set[str] = set()  # aliases that come from assignments, not imports
        self.shadowed = shadowed
        self.scopes: List[Set[str]] = [set()]  # names holding a pathlib.Path, per scope
        self.findings: List[Finding] = []

    # -- names ---------------------------------------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                self.aliases[top] = top
            self.assigned.discard(a.asname or a.name.split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
                self.assigned.discard(a.asname or a.name)

    def _qualify(self, e: Optional[ast.AST]) -> Optional[str]:
        parts: List[str] = []
        while isinstance(e, ast.Attribute):
            parts.append(e.attr)
            e = e.value
        if not isinstance(e, ast.Name):
            return None
        base = self.aliases.get(e.id)
        if base is None:
            if e.id not in PY_BUILTINS or e.id in self.shadowed:
                return None
            base = "builtins." + e.id
        head, dot, rest = ".".join([base] + list(reversed(parts))).partition(".")
        return _PY_MODULE_ALIASES.get(head, head) + dot + rest

    def _is_path_annotation(self, ann: Optional[ast.expr]) -> bool:
        if ann is None:
            return False
        if isinstance(ann, ast.Subscript):
            inner = ann.slice
            if _AST_INDEX is not None and isinstance(inner, _AST_INDEX):
                inner = inner.value  # type: ignore[attr-defined]
            return self._is_path_annotation(inner)
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            return self._is_path_annotation(ann.left) or self._is_path_annotation(ann.right)
        return self._qualify(ann) in PY_PATH_CLASSES

    def _is_path(self, e: Optional[ast.AST]) -> bool:
        if isinstance(e, ast.Name):
            return any(e.id in s for s in self.scopes)
        if isinstance(e, ast.Call):
            qn = self._qualify(e.func)
            if qn in PY_PATH_CLASSES or (qn and qn.rsplit(".", 1)[0] in PY_PATH_CLASSES
                                         and qn.rsplit(".", 1)[1] in ("home", "cwd")):
                return True
            return (isinstance(e.func, ast.Attribute) and e.func.attr in _PY_PATH_RETURNING
                    and self._is_path(e.func.value))
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Div):
            return self._is_path(e.left)
        if isinstance(e, ast.Attribute) and e.attr == "parent":
            return self._is_path(e.value)
        return False

    def _bind(self, target: ast.AST, value: Optional[ast.AST]) -> None:
        if isinstance(target, ast.Name):
            qn = self._qualify(value) if isinstance(value, (ast.Name, ast.Attribute)) else None
            if qn and (qn in PY_ALIASABLE or qn in PY_FILE_MODULES or qn in PY_PATH_CLASSES):
                self.aliases[target.id] = qn
                self.assigned.add(target.id)
            elif target.id in self.assigned:
                del self.aliases[target.id]
                self.assigned.discard(target.id)
            if self._is_path(value):
                self.scopes[-1].add(target.id)
            else:
                self.scopes[-1].discard(target.id)
        elif (isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List))
              and len(target.elts) == len(value.elts)):
            for t, v in zip(target.elts, value.elts):
                self._bind(t, v)

    # -- scopes and bindings -------------------------------------------------------------------

    def _visit_function(self, node: ast.AST, args: ast.arguments, body: Sequence[ast.AST]) -> None:
        for d in args.defaults + [d for d in args.kw_defaults if d is not None]:
            self.visit(d)
        scope = set()
        for arg in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]:
            if self._is_path_annotation(arg.annotation):
                scope.add(arg.arg)
        self.scopes.append(scope)
        for stmt in body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for d in node.decorator_list:
            self.visit(d)
        self._visit_function(node, node.args, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_function(node, node.args, [node.body])

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for e in node.decorator_list + node.bases + [k.value for k in node.keywords]:
            self.visit(e)
        self.scopes.append(set())
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for t in node.targets:
            self._bind(t, node.value)
            self.visit(t)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._bind(node.target, node.value)
        if self._is_path_annotation(node.annotation) and isinstance(node.target, ast.Name):
            self.scopes[-1].add(node.target.id)
        self.visit(node.target)

    def visit_NamedExpr(self, node: ast.AST) -> None:
        value, target = getattr(node, "value"), getattr(node, "target")
        self.visit(value)
        self._bind(target, value)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        it = node.iter
        if (isinstance(node.target, ast.Name) and isinstance(it, ast.Call)
                and isinstance(it.func, ast.Attribute) and it.func.attr in ("iterdir", "glob", "rglob")
                and self._is_path(it.func.value)):
            self.scopes[-1].add(node.target.id)
        for stmt in node.body + node.orelse:
            self.visit(stmt)

    visit_AsyncFor = visit_For  # type: ignore[assignment]

    # -- findings ------------------------------------------------------------------------------

    def _add(self, node: ast.AST, rule: str, kind: str, message: str) -> None:
        line, col = getattr(node, "lineno", 1), getattr(node, "col_offset", 0) + 1
        func = getattr(node, "func", None)
        if isinstance(func, ast.Attribute) and getattr(func, "end_lineno", line) > line:
            # Report where the attribute name is: (os\n .remove)(p) is reported on `.remove`.
            line, col = func.end_lineno, func.end_col_offset - len(func.attr) + 1  # type: ignore[operator]
        self.findings.append(Finding(self.path, line, col, rule, kind, message))

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            qn = self._qualify(node)
            if qn in PY_REFERENCED:
                self._reference(node, qn)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Load):
            qn = self._qualify(node)
            if qn in PY_REFERENCED:
                self._reference(node, qn)
                return
            if node.attr in PY_PATH_TYPED_WRITE | PY_PATH_TYPED_READ and self._is_path(node.value):
                kind = "write" if node.attr in PY_PATH_TYPED_WRITE else "read"
                self._add(node, "python/path-method", kind, f"Path.{node.attr} passed as a value bypasses fsguard")
        self.generic_visit(node)

    def _reference(self, node: ast.AST, qn: str) -> None:
        kind = "read" if qn in PY_READ else "write"
        rule = "python/open" if qn in PY_OPEN_LIKE else "python/stdlib"
        self._add(node, rule, kind, f"{qn} passed as a value bypasses fsguard")

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        self._check_call(node, self._qualify(func))
        if isinstance(func, ast.Attribute):
            self.visit(func.value)
        elif not isinstance(func, ast.Name):
            self.visit(func)
        for a in node.args:
            self.visit(a)
        for kw in node.keywords:
            self.visit(kw.value)

    def _check_call(self, node: ast.Call, qn: Optional[str]) -> None:
        if qn is not None and self._check_qualified(node, qn):
            return
        func = node.func
        if not isinstance(func, ast.Attribute):
            return
        attr = func.attr
        if self._is_path(func.value):
            if attr == "open":
                self._add(node, "python/path-method", _open_kind(node, 0), ".open() bypasses fsguard")
            elif attr in PY_PATH_TYPED_WRITE:
                self._add(node, "python/path-method", "write", f".{attr}() bypasses fsguard")
            elif attr in PY_PATH_TYPED_READ:
                self._add(node, "python/path-method", "read", f".{attr}() bypasses fsguard")
            return
        if qn is None:
            if attr in PY_PATH_WRITE_METHODS:
                self._add(node, "python/path-method", "write", f".{attr}() bypasses fsguard")
            elif attr in PY_PATH_READ_METHODS:
                self._add(node, "python/path-method", "read", f".{attr}() bypasses fsguard")

    def _check_qualified(self, node: ast.Call, qn: str) -> bool:
        """Report a call of a known callable; False when `qn` is not one."""
        short = qn.split(".")[-1]
        if qn in PY_OPEN_LIKE:
            self._add(node, "python/open", _open_kind(node), f"{short if qn == 'builtins.open' else qn}() bypasses fsguard")
        elif qn in PY_WRITE:
            self._add(node, "python/stdlib", "write", f"{qn} bypasses fsguard")
        elif qn in PY_READ:
            self._add(node, "python/stdlib", "read", f"{qn} bypasses fsguard")
        elif qn in PY_ARCHIVES:
            self._add(node, "python/archive", _open_kind(node), f"{qn} bypasses fsguard")
        elif qn == "sqlite3.connect":
            db = node.args[0] if node.args else _keyword(node, "database")
            if not (isinstance(db, ast.Constant) and db.value in (":memory:", "")):
                self._add(node, "python/stdlib", "write", f"{qn} bypasses fsguard")
        elif qn == "logging.basicConfig":
            if _keyword(node, "filename") is not None:
                self._add(node, "python/stdlib", "write", "logging.basicConfig(filename=...) bypasses fsguard")
        elif qn in ("fileinput.input", "fileinput.FileInput"):
            inplace = _keyword(node, "inplace")
            off = inplace is None or (isinstance(inplace, ast.Constant) and not inplace.value)
            self._add(node, "python/stdlib", "read" if off else "write", f"{qn} bypasses fsguard")
        elif qn in PY_DYNAMIC_CODE:
            self._add(node, "python/dynamic-code", "write", f"{short}() runs code the scanner cannot check")
        elif qn in PY_DYNAMIC_IMPORT:
            arg = node.args[0] if node.args else _keyword(node, "name")
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if arg.value.startswith(".") or not _py_is_file_module(arg.value):
                    return True
                message = f"importing {arg.value} dynamically bypasses fsguard"
            else:
                message = f"{short}() of a computed module name bypasses fsguard"
            self._add(node, "python/dynamic-import", "write", message)
        elif qn in ("builtins.getattr", "builtins.vars"):
            target = node.args[0] if node.args else None
            tq = self._qualify(target)
            is_path = self._is_path(target)
            if not ((tq and _py_is_file_module(tq)) or is_path):
                return True
            attr = node.args[1] if qn == "builtins.getattr" and len(node.args) > 1 else None
            if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
                # getattr(os, "O_BINARY", 0) reads a constant; only callables that touch files count.
                name = attr.value
                if not (f"{tq}.{name}" in PY_ALIASABLE
                        or (is_path and name in PY_PATH_TYPED_WRITE | PY_PATH_TYPED_READ)):
                    return True
                self._add(node, "python/dynamic", "write", f"getattr() of {tq or 'Path'}.{name} bypasses fsguard")
            else:
                self._add(node, "python/dynamic", "write", f"{short}() on {tq or 'a path'} bypasses fsguard")
        elif qn in PY_SHELL:
            self._add(node, "python/process", "write", f"{qn} runs a shell command; bypasses fsguard")
        elif qn in PY_SUBPROCESS or qn.startswith(("os.exec", "os.spawn", "os.posix_spawn")) \
                or qn == "asyncio.create_subprocess_exec":
            command = file_command(_py_words(self._command_args(node, qn)))
            if command:
                self._add(node, "python/process", "write", f"{qn} of '{command}' bypasses fsguard")
        else:
            return False
        return True

    @staticmethod
    def _command_args(node: ast.Call, qn: str) -> List[ast.expr]:
        args = list(node.args)
        if qn == "asyncio.create_subprocess_exec":
            return args
        if qn in PY_SUBPROCESS:
            first = args[0] if args else (_keyword(node, "args") or _keyword(node, "cmd"))
            return [first] if first is not None else []
        if qn.startswith("os.spawn"):
            args = args[1:]
        if not args:
            return []
        rest = args[1:]
        # The first argv entry repeats the program name.
        if rest and isinstance(rest[0], (ast.List, ast.Tuple)):
            return [args[0]] + list(rest[0].elts[1:])
        return [args[0]] + rest[1:]


def _python_allows(src: str) -> Set[int]:
    allowed: Set[int] = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT and ALLOW_RE.search(tok.string):
                row, col = tok.start
                allowed.add(row)
                if not tok.line[:col].strip():
                    allowed.add(row + 1)
    except (tokenize.TokenError, SyntaxError):
        pass
    return allowed


def _scan_python(path: str, src: str) -> Tuple[List[Finding], Set[int]]:
    try:
        tree = ast.parse(src, filename=path)
    except (SyntaxError, ValueError) as e:
        line = getattr(e, "lineno", None) or 1
        col = getattr(e, "offset", None) or 1
        what = getattr(e, "msg", None) or str(e)
        return [Finding(path, line, max(col, 1), "scan/unparsable", "write",
                        f"cannot parse ({what}), so the file was not checked; run the scanner with "
                        f"a Python that knows this syntax")], set()
    v = _PyVisitor(path, _py_shadowed(tree))
    v.visit(tree)
    return v.findings, _python_allows(src)


def scan_python(path: str, src: str) -> Iterator[Finding]:
    return iter(_scan_python(path, src)[0])


# ---------------------------------------------------------------------------------------------
# Driver


def allowed_lines(src: str, lang: str = "python") -> Set[int]:
    """Lines that an `fsguard: allow(…)` comment allows."""
    if lang == "python":
        return _python_allows(src)
    lx = _Lexer(src, lang).run()
    return _comment_allows(src, lx, _line_starts(lx.code))


def scan_source(path: str, src: str, lang: str) -> List[Finding]:
    try:
        found, allowed = _scan_python(path, src) if lang == "python" else _scan_c_like(path, src, lang)
    except RecursionError:
        found, allowed = [Finding(path, 1, 1, "scan/unparsable", "write",
                                  "nested too deeply to analyse, so the file was not checked")], set()
    unique: Dict[Tuple[int, str, str], Finding] = {}
    for f in sorted(found, key=lambda f: (f.line, f.col, f.rule)):
        if f.line in allowed and not f.rule.startswith("scan/"):
            continue
        unique.setdefault((f.line, f.rule, f.kind), f)
    return list(unique.values())


def _read_ignore_file(directory: str) -> List[str]:
    path = os.path.join(directory, ".fsguard-scan-ignore")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:  # fsguard: allow(the scanner reads its own config)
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


def _default_skip(parent: str, name: str) -> Optional[str]:
    """Why the directory `name` in `parent` holds no project source, or None."""
    if name in SKIP_DIRS:
        return SKIP_DIRS[name]
    path = os.path.join(parent, name)
    if name == "target" and os.path.isfile(os.path.join(parent, "Cargo.toml")):  # fsguard: allow(read-only walk)
        return "Cargo build output"
    if name in ("venv", ".venv") and os.path.isfile(os.path.join(path, "pyvenv.cfg")):  # fsguard: allow(read-only walk)
        return "virtual environment"
    if os.path.islink(path):  # fsguard: allow(read-only walk)
        return "symlink, not followed"
    return None


def iter_files(roots: Sequence[str], excludes: Sequence[str], langs: Set[str],
               skipped: Optional[List[str]] = None,
               errors: Optional[List[Finding]] = None) -> Iterator[Tuple[str, str]]:
    """Files to scan with their language. Directories skipped by default rules are appended to
    `skipped`, paths that cannot be listed to `errors`."""

    def fail(path: str, message: str) -> None:
        if errors is not None:
            errors.append(Finding(path, 1, 1, "scan/unreadable", "write", message))

    for root in roots:
        if os.path.isfile(root):  # fsguard: allow(the scanner walks the repository it checks)
            lang = EXTENSIONS.get(os.path.splitext(root)[1].lower())
            if lang in langs:
                yield root, lang
            continue
        if not os.path.isdir(root):  # fsguard: allow(the scanner walks the repository it checks)
            fail(root, "path not found, so nothing was checked")
            continue
        patterns = list(excludes) + _read_ignore_file(root)

        def onerror(err: OSError) -> None:
            fail(err.filename or root, f"cannot list directory ({err.strerror or err}), so it was not checked")

        for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):  # fsguard: allow(read-only walk)
            rel_dir = os.path.relpath(dirpath, root)
            rel_dir = "" if rel_dir == "." else rel_dir
            keep = []
            for d in sorted(dirnames):
                if _excluded(os.path.join(rel_dir, d), patterns):
                    continue
                reason = _default_skip(dirpath, d)
                if reason:
                    if skipped is not None:
                        skipped.append(os.path.join(dirpath, d))
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in sorted(filenames):
                lang = EXTENSIONS.get(os.path.splitext(fn)[1].lower())
                if lang in langs and not _excluded(os.path.join(rel_dir, fn), patterns):
                    yield os.path.join(dirpath, fn), lang


def _read_source(path: str) -> str:
    with open(path, encoding="utf-8-sig", errors="replace") as fh:  # fsguard: allow(read-only scan)
        return fh.read()


def scan(roots: Sequence[str], langs: Iterable[str] = ALL_LANGS, excludes: Sequence[str] = (),
         writes_only: bool = False, allow_unparsable: bool = False,
         skipped: Optional[List[str]] = None) -> List[Finding]:
    """Scan files and directories. Files that cannot be parsed or read are findings unless
    `allow_unparsable`, which reports them on stderr instead."""
    results: List[Finding] = []
    errors: List[Finding] = []
    for path, lang in iter_files(roots, excludes, set(langs), skipped, errors):
        try:
            src = _read_source(path)
        except OSError as e:
            errors.append(Finding(path, 1, 1, "scan/unreadable", "write",
                                  f"cannot read ({e.strerror or e}), so the file was not checked"))
            continue
        results.extend(f for f in scan_source(path, src, lang) if not (writes_only and f.kind == "read"))
    results.extend(errors)
    if allow_unparsable:
        for f in results:
            if f.rule.startswith("scan/"):
                sys.stderr.write(f"bypass_scan: warning: {f.path}:{f.line}: [{f.rule}] {f.message}\n")
        results = [f for f in results if not f.rule.startswith("scan/")]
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


def _skipped_summary(skipped: Sequence[str], limit: int = 10) -> str:
    shown = ", ".join(p.replace(os.sep, "/") for p in skipped[:limit])
    more = f" and {len(skipped) - limit} more" if len(skipped) > limit else ""
    return (f"bypass_scan: not scanned (VCS metadata, caches, installed packages, Cargo target, "
            f"virtualenvs, symlinks): {shown}{more}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="bypass_scan",
                                 description="Find file-system access that bypasses fsguard.")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    ap.add_argument("--lang", default=",".join(ALL_LANGS),
                    help="comma-separated languages to scan (default: all)")
    ap.add_argument("--writes-only", action="store_true",
                    help="report only access that can change the file system")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip matching files or directories (repeatable)")
    ap.add_argument("--format", choices=("text", "github", "json"), default="text")
    ap.add_argument("--allow-unparsable", action="store_true",
                    help="warn on stderr about files that cannot be parsed or read instead of "
                         "failing")
    ap.add_argument("--version", action="version", version=f"bypass_scan {VERSION}")
    args = ap.parse_args(argv)
    langs = {s.strip() for s in args.lang.split(",") if s.strip()}
    unknown = langs - set(EXTENSIONS.values())
    if unknown:
        ap.error(f"unknown language(s): {', '.join(sorted(unknown))}")
    skipped: List[str] = []
    findings = scan(args.paths, langs, args.exclude, args.writes_only,
                    allow_unparsable=args.allow_unparsable, skipped=skipped)
    if skipped and args.format == "text":
        print(_skipped_summary(skipped), file=sys.stderr)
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
