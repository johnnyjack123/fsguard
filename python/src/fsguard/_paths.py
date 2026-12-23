"""Path shape validation, lexical normalization, safe joining and deny-pattern matching.

Nothing in this module touches the file system except ``os.getcwd``.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Sequence

from ._errors import _Rejected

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

MARKER_NAME = ".fsguard-owned"


def component_code(comp: str) -> str | None:
    """Check one name against the Windows rules (spec 4.1, rule 2.6); return the code or None."""
    for ch in comp:
        if ord(ch) < 0x20 or ch in _FORBIDDEN:
            return "invalid-path"
    if ":" in comp:
        return "alternate-data-stream"
    if comp.endswith((".", " ")):
        return "trailing-dot-or-space"
    if comp.split(".", 1)[0].rstrip(" ").upper() in _DEVICE_NAMES:
        return "device-name"
    return None


def fold(s: str) -> str:
    """Case-fold for Windows comparisons without changing the string's length."""
    low = s.lower()
    if len(low) == len(s):
        return low
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in s)


# ---------------------------------------------------------------------------------------------
# Normalization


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


def _normalize_windows(path: str) -> str:
    p = path.replace("/", "\\")
    upper = p.upper()
    if (
        p == "\\\\."
        or p.startswith("\\\\.\\")
        or p.startswith("\\??\\")
        or upper.startswith("\\\\?\\GLOBALROOT")
    ):
        raise _Rejected("device-namespace")
    if p == "\\\\?" or p.startswith("\\\\?\\"):
        rest = p[4:]
        if _DRIVE.match(rest) and (len(rest) == 2 or rest[2] == "\\"):
            p = rest if len(rest) > 2 else rest + "\\"
        elif rest.upper().startswith("UNC\\"):
            p = "\\\\" + rest[4:]
        else:
            raise _Rejected("device-namespace")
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
        cwd = _strip_verbatim(os.getcwd()).replace("/", "\\")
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
            raise _Rejected(code, f"component {comp!r}")
    parts: list[str] = []
    for comp in [*base, *user]:
        if comp in ("", "."):
            continue
        if comp == "..":
            if parts:
                parts.pop()
            continue
        parts.append(comp)
    return join_parts(prefix, parts)


def _normalize_posix(path: str) -> str:
    if not path.startswith("/"):
        path = os.getcwd() + "/" + path
    parts: list[str] = []
    for comp in path.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if parts:
                parts.pop()
            continue
        parts.append(comp)
    return "/" + "/".join(parts)


def normalize(path: str) -> str:
    """Validate the shape of ``path`` and return its lexically normalized absolute form."""
    if not path or "\0" in path:
        raise _Rejected("invalid-path")
    if IS_WINDOWS:
        return _normalize_windows(path)
    return _normalize_posix(path)


def join_parts(prefix: str, parts: Sequence[str]) -> str:
    """Join a prefix (``C:\\``, ``\\\\server\\share`` or ``/``) with components."""
    if not parts:
        return prefix
    if prefix.endswith(SEP):
        return prefix + SEP.join(parts)
    return prefix + SEP + SEP.join(parts)


def join(base: str, *names: str) -> str:
    """Join a canonical directory path with plain names."""
    if not names:
        return base
    if base.endswith(SEP):
        return base + SEP.join(names)
    return base + SEP + SEP.join(names)


def split_parent(path: str) -> tuple[str, str | None]:
    """Split a normalized absolute path into parent and last component (None for a root)."""
    if IS_WINDOWS:
        if len(path) == 3 and path.endswith(":\\"):
            return path, None
        if path.startswith("\\\\") and path.count("\\") == 3:
            return path, None
        parent, _, name = path.rpartition("\\")
        if len(parent) == 2 and parent.endswith(":"):
            parent += "\\"
        return parent, name
    if path == "/":
        return path, None
    parent, _, name = path.rpartition("/")
    return parent or "/", name


def within(path: str, root: str) -> tuple[str, ...] | None:
    """Return the components of ``path`` below ``root``, or None if it is not inside it."""
    p, r = (fold(path), fold(root)) if IS_WINDOWS else (path, root)
    if p == r:
        return ()
    prefix = r if r.endswith(SEP) else r + SEP
    if p.startswith(prefix):
        rest = path[len(prefix) :]
        return tuple(rest.split(SEP)) if rest else ()
    return None


def same_path(a: str, b: str) -> bool:
    """Compare two canonical paths with the platform's case rules."""
    return fold(a) == fold(b) if IS_WINDOWS else a == b


def is_proc(path: str) -> bool:
    """Whether a normalized Linux path lies in /proc."""
    return path == "/proc" or path.startswith("/proc/")


def _strip_verbatim(p: str) -> str:
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


strip_verbatim = _strip_verbatim


def ext(path: str) -> str:
    """The form handed to the OS: on Windows the verbatim form, which lifts the 260-char limit."""
    if not IS_WINDOWS:
        return path
    if path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


# ---------------------------------------------------------------------------------------------
# Safe join


def safe_join(base: str | os.PathLike[str], *parts: str) -> str:
    """Join untrusted relative names below ``base`` (spec 6.6).

    Both ``/`` and ``\\`` separate components and the Windows naming rules apply on every
    platform, so a name accepted here is safe everywhere. Raises ``InvalidPath``.
    """
    from ._errors import make_error

    base_s = os.fspath(base)
    comps: list[str] = []
    try:
        if not parts:
            raise _Rejected("invalid-path", "nothing to join")
        for part in parts:
            if not isinstance(part, str):
                raise TypeError("safe_join parts must be str")
            if part == "":
                raise _Rejected("invalid-path", "empty name")
            p = part.replace("\\", "/")
            if p.startswith("/") or _DRIVE.match(p):
                raise _Rejected("absolute-path", f"{part!r}")
            for comp in p.split("/"):
                if comp in ("", "."):
                    continue
                if comp == "..":
                    raise _Rejected("parent-reference", f"{part!r}")
                code = component_code(comp)
                if code is not None:
                    raise _Rejected(code, f"{part!r}")
                comps.append(comp)
        if not comps:
            raise _Rejected("invalid-path", "no name left after removing '.'")
    except _Rejected as rej:
        raise make_error(rej.code, "safe_join", base_s, None, rej.detail) from None
    return os.path.join(base_s, *comps)


# ---------------------------------------------------------------------------------------------
# Deny patterns


class _Globstar:
    pass


_GLOBSTAR = _Globstar()


def _segment_regex(seg: str) -> re.Pattern[str]:
    out = []
    for ch in seg:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


class DenyPattern:
    """A compiled deny pattern (spec section 5)."""

    def __init__(self, pattern: str) -> None:
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("deny patterns must be non-empty strings")
        self.source = pattern
        p = pattern.replace("\\", "/")
        anchored = p.startswith("/")
        p = p.strip("/")
        if "/" in p:
            anchored = True
        raw = [s for s in p.split("/") if s]
        if not raw:
            raise ValueError(f"deny pattern {pattern!r} matches nothing")
        self.anchored = anchored
        self.segments: list[re.Pattern[str] | _Globstar] = [
            _GLOBSTAR if s == "**" else _segment_regex(s) for s in raw
        ]

    def matches(self, rel: Sequence[str]) -> bool:
        if not rel:
            return False
        if not self.anchored:
            seg = self.segments[0]
            if isinstance(seg, _Globstar):
                return True
            return any(seg.fullmatch(c) for c in rel)
        return any(self._full(rel[:k]) for k in range(1, len(rel) + 1))

    def _full(self, comps: Sequence[str]) -> bool:
        segs = self.segments
        memo: dict[tuple[int, int], bool] = {}

        def m(i: int, j: int) -> bool:
            key = (i, j)
            if key in memo:
                return memo[key]
            if i == len(segs):
                res = j == len(comps)
            else:
                seg = segs[i]
                if isinstance(seg, _Globstar):
                    res = any(m(i + 1, k) for k in range(j, len(comps) + 1))
                else:
                    res = j < len(comps) and seg.fullmatch(comps[j]) is not None and m(i + 1, j + 1)
            memo[key] = res
            return res

        return m(0, 0)
