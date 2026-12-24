"""Path shape validation, lexical normalization, safe joining and deny-pattern matching.

Nothing in this module touches the file system except ``os.getcwd``.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Sequence

from ._errors import _Rejected
from ._fold import fold

IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
IS_MACOS = sys.platform == "darwin"
SEP = "\\" if IS_WINDOWS else "/"

_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{c}" for c in "0123456789\u00b9\u00b2\u00b3"}
    | {f"LPT{c}" for c in "0123456789\u00b9\u00b2\u00b3"}
)
_FORBIDDEN = frozenset('<>"|?*')
_DRIVE = re.compile(r"[A-Za-z]:")
_SEPS = "\\/"

MARKER_NAME = ".fsguard-owned"
MARKER_FOLDED = fold(MARKER_NAME)

MAX_COMPONENT = 255
MAX_WINDOWS_PATH = 32767
MAX_POSIX_PATH = 4095


def utf16_len(s: str) -> int:
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def utf8_len(s: str) -> int:
    return len(s.encode("utf-8", "surrogatepass"))


def _posix_bytes(s: str) -> bytes:
    """The bytes the OS gets for ``s``; a str that no byte string decodes to is invalid-path."""
    try:
        return os.fsencode(s)
    except UnicodeError:
        raise _Rejected("invalid-path", "not representable as a file name") from None


def component_code(comp: str, *, utf8_limit: bool = False) -> str | None:
    """Check one name against the Windows rules (spec 4.1, rule 2.6); return the code or None.

    ``utf8_limit`` adds the 255-byte UTF-8 limit that ``safe_join`` applies on every platform.
    """
    for ch in comp:
        if ord(ch) < 0x20 or ch in _FORBIDDEN:
            return "invalid-path"
    if utf16_len(comp) > MAX_COMPONENT or (utf8_limit and utf8_len(comp) > MAX_COMPONENT):
        return "invalid-path"
    if ":" in comp:
        return "alternate-data-stream"
    if comp.endswith((".", " ")):
        return "trailing-dot-or-space"
    if comp.split(".", 1)[0].rstrip(" ").upper() in _DEVICE_NAMES:
        return "device-name"
    return None


_MAX_TRASH_EXTENSION = 16


def _name_units(ch: str, windows: bool) -> int:
    """Length of one character in the platform's name units (UTF-16 or UTF-8 bytes)."""
    code = ord(ch)
    if windows:
        return 2 if code > 0xFFFF else 1
    if 0xDC80 <= code <= 0xDCFF:
        # surrogateescape: a byte that is not valid UTF-8 stands for itself.
        return 1
    return len(ch.encode("utf-8", "surrogatepass"))


def trash_name(prefix: str, name: str, *, windows: bool = IS_WINDOWS) -> str:
    """``prefix + name``, with ``name`` shortened to fit one component (spec 10.5).

    The extension (from the last dot that is not the first character, at most 16 units) is
    kept and the rest is cut at a character boundary.
    """
    units = [_name_units(ch, windows) for ch in name]
    budget = MAX_COMPONENT - sum(_name_units(ch, windows) for ch in prefix)
    if sum(units) <= budget:
        return prefix + name
    dot = name.rfind(".")
    ext = ""
    if dot > 0 and sum(units[dot:]) <= _MAX_TRASH_EXTENSION:
        ext = name[dot:]
    head_len = len(name) - len(ext)
    budget -= sum(units[head_len:])
    used = 0
    cut = 0
    while cut < head_len and used + units[cut] <= budget:
        used += units[cut]
        cut += 1
    return prefix + name[:cut] + ext


def is_marker_name(name: str) -> bool:
    """Whether ``name`` is the reserved ownership-marker name under the folding (spec 10.2)."""
    return fold(name) == MARKER_FOLDED


# ---------------------------------------------------------------------------------------------
# Normalization


def _has_device_prefix(p: str) -> bool:
    if p.startswith("\\??\\"):
        return True
    if len(p) >= 3 and p[0] in _SEPS and p[1] in _SEPS and p[2] in ".?":
        return len(p) == 3 or p[3] in _SEPS
    return False


def _split_windows(p: str) -> tuple[str, list[str]] | None:
    """Split an absolute Windows path (backslashes only) into prefix and components."""
    if _DRIVE.match(p) and len(p) >= 3 and p[2] == "\\":
        return p[0].upper() + ":\\", p[3:].split("\\")
    if p.startswith("\\\\"):
        segs = p[2:].split("\\")
        if len(segs) < 2 or not segs[0] or not segs[1]:
            return None
        return "\\\\" + segs[0] + "\\" + segs[1], segs[2:]
    return None


def _cwd() -> str:
    try:
        return os.getcwd()
    except OSError as exc:
        raise _Rejected("invalid-path", f"no current directory: {exc}") from None


def _normalize_windows(path: str) -> str:
    p = path
    if _has_device_prefix(p):
        rest = p[4:]
        if not p.startswith("\\\\?\\"):
            raise _Rejected("device-namespace")
        if _DRIVE.match(rest) and len(rest) >= 3 and rest[2] == "\\":
            p = rest
        elif rest[:4].upper() == "UNC\\":
            p = "\\\\" + rest[4:]
        else:
            raise _Rejected("device-namespace")
        # Unwrapped once: what comes out must not be a device path again (spec 4.1 rule 2.2).
        if _has_device_prefix(p):
            raise _Rejected("device-namespace")
        if p.startswith("\\\\"):
            server = re.split(r"[\\/]", p[2:], maxsplit=1)[0]
            if server in (".", "?"):
                raise _Rejected("device-namespace")
    p = p.replace("/", "\\")
    base: list[str]
    if _DRIVE.match(p):
        if len(p) == 2 or p[2] != "\\":
            raise _Rejected("ambiguous-path")
        split = _split_windows(p)
        assert split is not None
        prefix, user = split
        base = []
    elif p.startswith("\\\\"):
        split = _split_windows(p)
        if split is None:
            raise _Rejected("invalid-path", "a UNC path needs a server and a share")
        prefix, user = split
        base = []
    elif p.startswith("\\"):
        raise _Rejected("ambiguous-path")
    else:
        cwd = strip_verbatim(_cwd()).replace("/", "\\")
        split = _split_windows(cwd)
        if split is None:
            raise _Rejected("invalid-path", "the current directory has an unexpected form")
        prefix, base = split
        user = p.split("\\")
    for comp in user:
        if comp in ("", ".", ".."):
            continue
        code = component_code(comp)
        if code is not None:
            raise _Rejected(code, f"component {comp[:80]!r}")
    parts: list[str] = []
    for comp in [*base, *user]:
        if comp in ("", "."):
            continue
        if comp == "..":
            if parts:
                parts.pop()
            continue
        parts.append(comp)
    result = join_parts(prefix, parts)
    if utf16_len(ext(result)) > MAX_WINDOWS_PATH:
        raise _Rejected("invalid-path", "the path is longer than 32767 UTF-16 code units")
    return result


def _normalize_posix(path: str) -> str:
    given = path.split("/")
    for comp in given:
        if len(_posix_bytes(comp)) > MAX_COMPONENT:
            raise _Rejected("invalid-path", f"component {comp[:80]!r} is longer than 255 bytes")
    if not path.startswith("/"):
        path = _cwd() + "/" + path
    parts: list[str] = []
    for comp in path.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if parts:
                parts.pop()
            continue
        parts.append(comp)
    result = "/" + "/".join(parts)
    if len(_posix_bytes(result)) > MAX_POSIX_PATH:
        raise _Rejected("invalid-path", "the path is longer than 4095 bytes")
    return result


def normalize(path: str) -> str:
    """Validate the shape of ``path`` and return its lexically normalized absolute form ``N``."""
    if not isinstance(path, str):
        raise _Rejected("invalid-path", "paths must be strings")
    if not path or "\0" in path:
        raise _Rejected("invalid-path")
    try:
        if IS_WINDOWS:
            return _normalize_windows(path)
        return _normalize_posix(path)
    except _Rejected:
        raise
    except Exception as exc:
        # Spec 7: nothing else may escape from path handling.
        raise _Rejected("invalid-path", f"{type(exc).__name__}: {exc}") from None


def check_length(path: str) -> None:
    """Apply the length limit of spec 4.2 to a path the guard computed (a resolved path)."""
    if IS_WINDOWS:
        if utf16_len(ext(path)) > MAX_WINDOWS_PATH:
            raise _Rejected("invalid-path", "the resolved path is too long")
    elif len(_posix_bytes(path)) > MAX_POSIX_PATH:
        raise _Rejected("invalid-path", "the resolved path is too long")


def join_parts(prefix: str, parts: Sequence[str]) -> str:
    """Join a prefix (``C:\\``, ``\\\\server\\share`` or ``/``) with components."""
    if not parts:
        return prefix
    if prefix.endswith(SEP):
        return prefix + SEP.join(parts)
    return prefix + SEP + SEP.join(parts)


def join(base: str, *names: str) -> str:
    """Join a normalized directory path with plain names."""
    if not names:
        return base
    if base.endswith(SEP):
        return base + SEP.join(names)
    return base + SEP + SEP.join(names)


def split(path: str) -> tuple[str, tuple[str, ...]]:
    """Split a normalized absolute path into its prefix and components."""
    if IS_WINDOWS:
        parts = _split_windows(path)
        if parts is None:
            raise _Rejected("invalid-path", f"unexpected path form {path!r}")
        prefix, comps = parts
        return prefix, tuple(c for c in comps if c)
    return "/", tuple(c for c in path.split("/") if c)


def split_parent(path: str) -> tuple[str, str | None]:
    """Split a normalized absolute path into parent and last component (None for a root)."""
    prefix, comps = split(path)
    if not comps:
        return path, None
    return join_parts(prefix, comps[:-1]), comps[-1]


def is_fs_root(path: str) -> bool:
    """Whether a normalized path is a file-system root (``/``, ``X:\\`` or a UNC share)."""
    return not split(path)[1]


def lenient_prefix_equal(a: str, b: str) -> bool:
    return fold(a) == fold(b) if IS_WINDOWS else a == b


def lenient_within(path: str, root: str) -> tuple[str, ...] | None:
    """The components of ``path`` below ``root`` when the first components agree leniently."""
    pp, pc = split(path)
    rp, rc = split(root)
    if not lenient_prefix_equal(pp, rp) or len(pc) < len(rc):
        return None
    for a, b in zip(pc, rc, strict=False):
        if a != b and fold(a) != fold(b):
            return None
    return pc[len(rc) :]


def is_proc(path: str) -> bool:
    """Whether a normalized Linux path lies in /proc."""
    return path == "/proc" or path.startswith("/proc/")


def strip_verbatim(p: str) -> str:
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


def ext(path: str) -> str:
    """The form handed to the OS: on Windows the verbatim form, which lifts the 260-char limit."""
    if not IS_WINDOWS:
        return path
    if path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def caller_join(given: str, name: str) -> str:
    """``given`` exactly as the caller wrote it, joined with ``name`` (spec 6.1, list_dir)."""
    if given.endswith(("\\", "/") if IS_WINDOWS else "/"):
        return given + name
    return given + SEP + name


# ---------------------------------------------------------------------------------------------
# Safe join


def safe_join(base: str | os.PathLike[str], *parts: str) -> str:
    """Join untrusted relative names below ``base`` (spec 6.6).

    Both ``/`` and ``\\`` separate components and the Windows naming rules apply on every
    platform, so a name accepted here is safe everywhere. Raises ``InvalidPath``.
    """
    from ._errors import make_error

    base_s = os.fspath(base)
    try:
        comps = safe_components(parts)
    except _Rejected as rej:
        raise make_error(rej.code, "safe_join", base_s, None, rej.detail) from None
    return os.path.join(base_s, *comps)


def safe_components(parts: Sequence[str]) -> list[str]:
    comps: list[str] = []
    if not parts:
        raise _Rejected("invalid-path", "nothing to join")
    for part in parts:
        if not isinstance(part, str):
            raise _Rejected("invalid-path", "safe_join parts must be str")
        if part == "":
            raise _Rejected("invalid-path", "empty name")
        p = part.replace("\\", "/")
        if p.startswith("/") or _DRIVE.match(p):
            raise _Rejected("absolute-path", f"{part[:80]!r}")
        for comp in p.split("/"):
            if comp in ("", "."):
                continue
            if comp == "..":
                raise _Rejected("parent-reference", f"{part[:80]!r}")
            code = component_code(comp, utf8_limit=True)
            if code is not None:
                raise _Rejected(code, f"{part[:80]!r}")
            comps.append(comp)
    if not comps:
        raise _Rejected("invalid-path", "no name left after removing '.'")
    return comps


# ---------------------------------------------------------------------------------------------
# Deny patterns


class _Globstar:
    pass


_GLOBSTAR = _Globstar()
# A token is a folded literal code point, or one of the wildcards "*" and "?" marked by True.
_Token = tuple[bool, str]


def _compile_component(comp: str) -> list[_Token]:
    tokens: list[_Token] = []
    literal = ""

    def flush() -> None:
        nonlocal literal
        if literal:
            tokens.extend((False, c) for c in fold(literal))
            literal = ""

    for ch in comp:
        if ch in "*?":
            flush()
            if not (ch == "*" and tokens and tokens[-1] == (True, "*")):
                tokens.append((True, ch))
        else:
            literal += ch
    flush()
    return tokens


def _match_component(tokens: Sequence[_Token], name: str) -> bool:
    """Glob match of one folded name; backtracks to the last ``*``."""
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


def check_deny_syntax(pattern: object) -> str:
    """Return why ``pattern`` is not a valid deny pattern (spec 5), or an empty string."""
    if not isinstance(pattern, str) or not pattern:
        return "deny patterns must be non-empty strings"
    if "\0" in pattern:
        return f"deny pattern {pattern!r} contains NUL"
    if pattern.startswith("!"):
        return f"deny pattern {pattern!r}: negation is not supported"
    if any(c in pattern for c in "[]{}"):
        return f"deny pattern {pattern!r}: character classes and braces are not supported"
    comps = [c for c in pattern.replace("\\", "/").split("/") if c]
    if not comps:
        return f"deny pattern {pattern!r} has no component"
    if any(c in (".", "..") for c in comps):
        return f"deny pattern {pattern!r}: '.' and '..' components are not allowed"
    return ""


class DenyPattern:
    """A compiled deny pattern (spec section 5)."""

    def __init__(self, pattern: str) -> None:
        problem = check_deny_syntax(pattern)
        if problem:
            raise ValueError(problem)
        self.source = pattern
        p = pattern.replace("\\", "/")
        comps = [c for c in p.split("/") if c]
        self.anchored = p.startswith("/") or len(comps) > 1
        self.segments: list[list[_Token] | _Globstar] = [
            _GLOBSTAR if c == "**" else _compile_component(c) for c in comps
        ]

    def matches(self, folded: Sequence[str]) -> bool:
        """Whether a relative path, given as folded components, is denied by this pattern."""
        if not folded:
            return False
        if not self.anchored:
            seg = self.segments[0]
            if isinstance(seg, _Globstar):
                return True
            return any(_match_component(seg, c) for c in folded)
        segs = self.segments
        n = len(folded)
        memo: dict[tuple[int, int], bool] = {}

        def m(i: int, j: int) -> bool:
            key = (i, j)
            hit = memo.get(key)
            if hit is not None:
                return hit
            if i == len(segs):
                # Some prefix c1..cj with j >= 1 matched the whole pattern.
                res = j >= 1
            else:
                seg = segs[i]
                if isinstance(seg, _Globstar):
                    res = any(m(i + 1, k) for k in range(j, n + 1))
                else:
                    res = j < n and _match_component(seg, folded[j]) and m(i + 1, j + 1)
            memo[key] = res
            return res

        return m(0, 0)

    def __repr__(self) -> str:
        return f"DenyPattern({self.source!r})"
