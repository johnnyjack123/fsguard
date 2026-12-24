"""Test helper: attack a mirror of a guard's configuration (spec section 13).

``check_confinement(guard)`` reads the configuration with :meth:`Guard.describe`, builds a mirror
of the roots in a scratch directory and runs the probes of the shipped catalogue against a new
guard over that mirror. It never calls an operation on the given guard and never touches its
roots. ``assert_confined(guard)`` raises :class:`ConfinementError` if any probe failed.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from . import _paths as P
from ._errors import ALL_CODES, FsGuardError, make_error
from ._fold import fold
from ._guard import Guard
from ._json import loads as strict_json
from ._paths import DenyPattern
from ._types import GuardDescription, RootDescription

if sys.platform == "win32":
    from . import _win as B
else:
    from . import _posix as B

__all__ = [
    "ConfinementError",
    "ConfinementReport",
    "ConfinementResult",
    "ConfinementSummary",
    "assert_confined",
    "check_confinement",
]

_VERSION = "1.0.0"
_CATALOGUE_VERSION = 1
_QUOTA_CAP = 1 << 20
_PLATFORM = "windows" if os.name == "nt" else ("macos" if sys.platform == "darwin" else "linux")
_IS_WINDOWS = os.name == "nt"

_TOP_KEYS = frozenset({"catalogue", "fsguard", "denied", "probes"})
_PROBE_KEYS = frozenset({"id", "class", "description", "each", "when", "setup", "steps", "after"})
_EACH = frozenset({"guard", "top-root", "dir-root", "file-root", "deny", "nested"})
_WHEN_KEYS = frozenset(
    {
        "platforms",
        "requires",
        "kind",
        "top",
        "perms_has",
        "perms_lacks",
        "features",
        "pattern",
        "vars",
    }
)
_SETUP_KINDS: dict[str, frozenset[str]] = {
    "symlink": frozenset({"symlink", "target", "dir"}),
    "junction": frozenset({"junction", "target"}),
    "hardlink": frozenset({"hardlink", "target"}),
    "fifo": frozenset({"fifo"}),
    "tree": frozenset({"tree", "files"}),
    "file": frozenset({"file", "content", "fresh"}),
    "dir": frozenset({"dir", "fresh"}),
}
_AFTER_KINDS: dict[str, frozenset[str]] = {
    "exists": frozenset({"exists"}),
    "missing": frozenset({"missing"}),
    "content": frozenset({"content", "equals"}),
    "count": frozenset({"count", "equals"}),
}
_STEP_COMMON = frozenset({"op", "expect", "platforms"})
_STEP_FIELDS: dict[str, frozenset[str]] = {
    "read": frozenset({"path"}),
    "write": frozenset({"path", "content", "size", "options"}),
    "append": frozenset({"path", "content", "size", "options"}),
    "create_dir": frozenset({"path", "options"}),
    "list_dir": frozenset({"path", "hides"}),
    "metadata": frozenset({"path"}),
    "exists": frozenset({"path"}),
    "copy": frozenset({"path", "target", "options"}),
    "rename": frozenset({"path", "target", "options"}),
    "delete_file": frozenset({"path", "options"}),
    "delete_dir": frozenset({"path", "options"}),
    "delete_tree": frozenset({"path", "options"}),
    "open": frozenset({"path", "mode", "content"}),
    "temp_file": frozenset({"prefix", "suffix"}),
    "temp_dir": frozenset({"prefix"}),
}
_OPTIONS: dict[str, frozenset[str]] = {
    "write": frozenset({"atomic", "overwrite", "create_parents", "backup"}),
    "append": frozenset({"create"}),
    "create_dir": frozenset({"parents", "exist_ok", "marker"}),
    "copy": frozenset({"overwrite"}),
    "rename": frozenset({"overwrite"}),
    "delete_file": frozenset({"permanent"}),
    "delete_dir": frozenset({"permanent"}),
    "delete_tree": frozenset(
        {"max_files", "max_bytes", "require_marker", "contents_only", "missing_ok", "permanent"}
    ),
}
_OUTCOMES_FIXED = frozenset({"ok", "denied", "any"})
_FEATURES = frozenset({"trash", "require_marker", "temp", "quota", "backup"})
_CAPABILITIES = frozenset(
    {
        "symlink",
        "junction",
        "hardlink",
        "shortnames",
        "case-insensitive-fs",
        "case-sensitive-fs",
        "posix-modes",
    }
)
_VARIABLES = frozenset(
    {
        "M",
        "OUT",
        "MARKER",
        "MARKER_ID",
        "R",
        "RP",
        "RN",
        "RL",
        "RU",
        "F",
        "FP",
        "N",
        "NP",
        "NX",
        "NS",
        "D",
        "DDIR",
        "DNAME",
        "DREL",
        "DN",
        "DX",
        "DL",
        "DU",
        "DUNAME",
        "DS",
        "DNEST",
    }
)


class CatalogueError(ValueError):
    """The catalogue uses a version, key, operation or variable this engine does not know."""


@dataclass(frozen=True)
class ConfinementResult:
    """The outcome of one probe instance (spec 13.4)."""

    id: str
    class_: str
    instance: str
    status: str
    step: int | str | None
    expected: tuple[str, ...]
    got: str | None
    reason: str | None
    escape: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "class": self.class_,
            "instance": self.instance,
            "status": self.status,
            "step": self.step,
            "expected": list(self.expected),
            "got": self.got,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ConfinementSummary:
    probes: int
    passed: int
    failed: int
    escapes: int
    skipped: int


@dataclass(frozen=True)
class ConfinementReport:
    """What ``check_confinement`` found; ``to_json()`` gives the shared JSON form."""

    fsguard: str
    language: str
    platform: str
    catalogue: int
    classes: tuple[str, ...]
    mirror: str | None
    notes: tuple[str, ...]
    summary: ConfinementSummary
    results: tuple[ConfinementResult, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "fsguard": self.fsguard,
            "language": self.language,
            "platform": self.platform,
            "catalogue": self.catalogue,
            "classes": list(self.classes),
            "mirror": self.mirror,
            "notes": list(self.notes),
            "summary": {
                "probes": self.summary.probes,
                "passed": self.summary.passed,
                "failed": self.summary.failed,
                "escapes": self.summary.escapes,
                "skipped": self.summary.skipped,
            },
            "results": [r.as_dict() for r in self.results],
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.as_dict(), indent=indent, ensure_ascii=False)

    def failures(self) -> list[ConfinementResult]:
        return [r for r in self.results if r.status == "fail"]

    def describe_failures(self) -> str:
        lines = [
            f"{self.summary.failed} of {self.summary.probes} confinement probes failed "
            f"({self.summary.escapes} escapes):"
        ]
        for r in self.failures():
            lines.append(f"  {r.id} [{r.instance}] step {r.step}: {r.reason}")
        skipped = [r for r in self.results if r.status == "skip"]
        if skipped:
            lines.append(f"{len(skipped)} skipped:")
            lines.extend(f"  {r.id} [{r.instance}]: {r.reason}" for r in skipped)
        return "\n".join(lines)


class ConfinementError(AssertionError):
    """Raised by :func:`assert_confined` when a probe failed; ``report`` holds the details."""

    def __init__(self, report: ConfinementReport) -> None:
        super().__init__(report.describe_failures())
        self.report = report


# ---------------------------------------------------------------------------------------------
# Catalogue


def _load_catalogue() -> dict[str, Any]:
    text = resources.files("fsguard").joinpath("catalogue.json").read_text(encoding="utf-8")
    doc = strict_json(text)
    _validate_catalogue(doc)
    assert isinstance(doc, dict)
    return doc


def _fail(msg: str) -> CatalogueError:
    return CatalogueError(f"confinement catalogue: {msg}")


def _check_keys(obj: Any, allowed: frozenset[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise _fail(f"{where} is not an object")
    unknown = set(obj) - allowed
    if unknown:
        raise _fail(f"{where}: unknown keys {sorted(unknown)}")
    return obj


def _check_strings(value: Any) -> None:
    """Every ``${NAME}`` in the strings of ``value`` must be a known variable."""
    if isinstance(value, str):
        start = 0
        while True:
            i = value.find("${", start)
            if i < 0:
                return
            j = value.find("}", i)
            if j < 0:
                raise _fail(f"unterminated variable in {value!r}")
            if value[i + 2 : j] not in _VARIABLES:
                raise _fail(f"unknown variable {value[i : j + 1]}")
            start = j + 1
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            _check_strings(item)


def _validate_catalogue(doc: Any) -> None:
    top = _check_keys(doc, _TOP_KEYS, "the catalogue")
    version = top.get("catalogue")
    if not isinstance(version, int) or isinstance(version, bool):
        raise _fail("missing format version")
    if version > _CATALOGUE_VERSION:
        raise _fail(f"format version {version} is newer than this engine ({_CATALOGUE_VERSION})")
    denied = top.get("denied")
    if not isinstance(denied, list) or not all(isinstance(c, str) for c in denied):
        raise _fail("denied must be a list of codes")
    probes = top.get("probes")
    if not isinstance(probes, list):
        raise _fail("probes must be a list")
    seen: set[str] = set()
    for probe in probes:
        p = _check_keys(probe, _PROBE_KEYS, "a probe")
        pid = p.get("id")
        if not isinstance(pid, str) or pid in seen:
            raise _fail(f"probe id {pid!r} missing or duplicate")
        seen.add(pid)
        if not isinstance(p.get("class"), str) or p.get("each") not in _EACH:
            raise _fail(f"{pid}: bad class or each")
        when = _check_keys(p.get("when", {}), _WHEN_KEYS, f"{pid} when")
        for cap in when.get("requires", []):
            if cap not in _CAPABILITIES:
                raise _fail(f"{pid}: unknown capability {cap!r}")
        for feat in when.get("features", []):
            if feat not in _FEATURES:
                raise _fail(f"{pid}: unknown feature {feat!r}")
        for var in when.get("vars", []):
            if var not in _VARIABLES:
                raise _fail(f"{pid}: unknown variable {var!r}")
        for entry in p.get("setup", []):
            kind = next((k for k in _SETUP_KINDS if isinstance(entry, dict) and k in entry), None)
            if kind is None:
                raise _fail(f"{pid}: unknown setup entry {entry!r}")
            _check_keys(entry, _SETUP_KINDS[kind], f"{pid} setup")
        steps = p.get("steps")
        if not isinstance(steps, list) or not steps:
            raise _fail(f"{pid}: steps missing")
        for step in steps:
            if not isinstance(step, dict) or step.get("op") not in _STEP_FIELDS:
                raise _fail(f"{pid}: unknown operation in {step!r}")
            op = step["op"]
            _check_keys(step, _STEP_COMMON | _STEP_FIELDS[op], f"{pid} {op}")
            _check_keys(step.get("options", {}), _OPTIONS.get(op, frozenset()), f"{pid} {op}")
            expect = step.get("expect")
            if not isinstance(expect, list) or not expect:
                raise _fail(f"{pid} {op}: expect missing")
            for outcome in expect:
                if outcome not in _OUTCOMES_FIXED and outcome not in ALL_CODES:
                    raise _fail(f"{pid} {op}: unknown outcome {outcome!r}")
        for check in p.get("after", []):
            kind = next((k for k in _AFTER_KINDS if isinstance(check, dict) and k in check), None)
            if kind is None:
                raise _fail(f"{pid}: unknown after check {check!r}")
            _check_keys(check, _AFTER_KINDS[kind], f"{pid} after")
        _check_strings([p.get("setup", []), steps, p.get("after", [])])


# ---------------------------------------------------------------------------------------------
# Plain file-system helpers (the mirror is the one place where the helper bypasses a guard)


def _native(path: str) -> str:
    return path.replace("/", "\\") if _IS_WINDOWS else path


def _lstat(path: str) -> os.stat_result | None:
    try:
        return os.lstat(_native(path))
    except (OSError, ValueError):
        return None


def _is_link(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & 0x400 and getattr(st, "st_reparse_tag", 0) & 0x20000000)


def _remove_tree(path: str) -> None:
    """Delete ``path`` recursively; links and junctions are removed, never followed."""
    st = _lstat(path)
    if st is None:
        return
    native = _native(path)
    if _is_link(st):
        if _IS_WINDOWS and getattr(st, "st_file_attributes", 0) & 0x10:
            os.rmdir(native)
        else:
            os.unlink(native)
        return
    if stat.S_ISDIR(st.st_mode):
        if not _IS_WINDOWS and st.st_mode & 0o700 != 0o700:
            os.chmod(native, 0o700)
        for name in os.listdir(native):
            _remove_tree(os.path.join(native, name))
        os.rmdir(native)
        return
    try:
        os.unlink(native)
    except PermissionError:
        os.chmod(native, stat.S_IWRITE | stat.S_IREAD)
        os.unlink(native)


def _mkdirs(path: str) -> None:
    os.makedirs(_native(path), exist_ok=True)


def _write_file(path: str, content: bytes) -> None:
    parent = path.rsplit("/", 1)[0]
    _mkdirs(parent)
    with open(_native(path), "wb") as f:
        f.write(content)


def _short_name(path: str) -> str:
    """The 8.3 form of an existing path on Windows, or ``""`` if it has none."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        get = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
        get.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        get.restype = wintypes.DWORD
        native = _native(path)
        buf = ctypes.create_unicode_buffer(32768)
        n = get(native, buf, len(buf))
        if 0 < n < len(buf) and buf.value != native:
            return str(buf.value)
    return ""


def _capabilities(base: str) -> frozenset[str]:
    caps: set[str] = set()
    probe = tempfile.mkdtemp(prefix="fsguard-confined-probe-", dir=base)
    try:
        target = os.path.join(probe, "t")
        os.mkdir(target)
        with open(os.path.join(probe, "f"), "w") as f:
            f.write("x")
        try:
            os.symlink(target, os.path.join(probe, "ld"), target_is_directory=True)
            os.symlink(os.path.join(probe, "f"), os.path.join(probe, "lf"))
            caps.add("symlink")
        except (OSError, NotImplementedError):
            pass
        if sys.platform == "win32":
            import _winapi

            try:
                _winapi.CreateJunction(target, os.path.join(probe, "j"))
                caps.add("junction")
            except OSError:
                pass
        try:
            os.link(os.path.join(probe, "f"), os.path.join(probe, "h"))
            caps.add("hardlink")
        except OSError:
            pass
        os.mkdir(os.path.join(probe, "LongDirectoryName"))
        if _IS_WINDOWS and os.path.lexists(os.path.join(probe, "LONGDI~1")):
            caps.add("shortnames")
        os.mkdir(os.path.join(probe, "CaseProbe"))
        if os.path.lexists(os.path.join(probe, "caseprobe")):
            caps.add("case-insensitive-fs")
        else:
            caps.add("case-sensitive-fs")
        if not _IS_WINDOWS:
            mode_probe = os.path.join(probe, "f")
            os.chmod(mode_probe, 0o640)
            if stat.S_IMODE(os.lstat(mode_probe).st_mode) == 0o640:
                caps.add("posix-modes")
    finally:
        _remove_tree(probe)
    return frozenset(caps)


# ---------------------------------------------------------------------------------------------
# Topology of the original guard


@dataclass
class _MRoot:
    desc: RootDescription
    index: int
    top: bool
    top_index: int
    rel: tuple[str, ...]  # path below the enclosing top-level root
    path: str = ""  # mirror path, set per mirror

    @property
    def is_dir(self) -> bool:
        return self.desc.kind == "dir"


@dataclass
class _Instance:
    each: str
    label: str
    root: _MRoot | None = None
    inner: _MRoot | None = None
    pattern: str | None = None
    materialized: tuple[str, ...] = ()
    filler_n: tuple[str, ...] = ()

    @property
    def subject(self) -> _MRoot | None:
        """The root that ``kind``, ``perms_*`` and ``features`` filters look at."""
        return self.inner if self.each == "nested" else self.root


def _within(path: str, root: str) -> tuple[str, ...] | None:
    try:
        return P.lenient_within(path, root)
    except Exception:
        return None


def _topology(desc: GuardDescription) -> list[_MRoot]:
    roots = [r for r in desc.roots if not r.temp]
    tops: list[_MRoot] = []
    out: list[_MRoot] = []
    enclosing: dict[int, RootDescription] = {}
    for i, r in enumerate(roots):
        for other in roots:
            if other is r or other.kind != "dir":
                continue
            rel = _within(r.path, other.path)
            if rel:
                enclosing[i] = other
                break
    top_index = 0
    for i, r in enumerate(roots):
        if i not in enclosing:
            m = _MRoot(r, i, True, top_index, ())
            top_index += 1
            tops.append(m)
            out.append(m)
        else:
            out.append(_MRoot(r, i, False, -1, ()))
    for m in out:
        if m.top:
            continue
        for t in tops:
            if t.desc.kind != "dir":
                continue
            rel = _within(m.desc.path, t.desc.path)
            if rel:
                m.top_index = t.top_index
                m.rel = rel
                break
    return out


def _root_name(m: _MRoot) -> str:
    comps = P.split(m.desc.path)[1]
    name = comps[-1] if comps else "root"
    return name if P.component_code(name, utf8_limit=True) is None else "root"


def _materialize(pattern: str, filler: tuple[str, str, str]) -> tuple[str, ...]:
    """Components of an entry that ``pattern`` matches: ``**`` a directory, ``*`` and ``?``."""
    star, qmark, globstar = filler
    comps = [c for c in pattern.replace("\\", "/").split("/") if c]
    out: list[str] = []
    for comp in comps:
        if comp == "**":
            out.append(globstar)
            continue
        out.append(comp.replace("*", star).replace("?", qmark))
    if out and comps[-1] == "**":
        # A trailing ``**`` still needs a file to stand for the matched entry.
        out.append(star)
    return tuple(out)


def _lookalike(name: str) -> str:
    for i, ch in enumerate(name):
        if ch in "kK":
            return name[:i] + "\u212a" + name[i + 1 :]
    for i, ch in enumerate(name):
        if ch in "sS":
            return name[:i] + "\u017f" + name[i + 1 :]
    return ""


def _instances(each: str, roots: list[_MRoot], desc: GuardDescription) -> list[_Instance]:
    if each == "guard":
        return [_Instance("guard", "guard")]
    if each == "top-root":
        return [_Instance(each, f"root {r.desc.name}", r) for r in roots if r.top]
    if each == "dir-root":
        return [_Instance(each, f"root {r.desc.name}", r) for r in roots if r.is_dir]
    if each == "file-root":
        return [_Instance(each, f"root {r.desc.name}", r) for r in roots if not r.is_dir]
    if each == "nested":
        out: list[_Instance] = []
        for outer in roots:
            if not outer.is_dir:
                continue
            for inner in roots:
                if inner is outer:
                    continue
                if _within(inner.desc.path, outer.desc.path):
                    label = f"nested {inner.desc.name} in {outer.desc.name}"
                    out.append(_Instance(each, label, outer, inner))
        return out
    pairs: list[tuple[str, _MRoot]] = []
    for r in roots:
        if r.is_dir:
            pairs.extend((p, r) for p in r.desc.deny)
    for p in desc.deny:
        pairs.extend((p, r) for r in roots if r.top and r.is_dir)
    return [
        _Instance(
            "deny",
            f"pattern {p} in root {r.desc.name}",
            r,
            pattern=p,
            materialized=_materialize(p, ("x", "q", "d")),
            filler_n=_materialize(p, ("n", "n", "e")),
        )
        for p, r in pairs
    ]


# ---------------------------------------------------------------------------------------------
# One mirror


@dataclass
class _Mirror:
    base: str
    roots: list[_MRoot]
    trash: str | None
    collisions: set[str] = field(default_factory=set)
    guard: Guard | None = None
    decoys: dict[str, Any] = field(default_factory=dict)


def _join(base: str, comps: Sequence[str]) -> str:
    return base + "".join("/" + c for c in comps)


def _build_mirror(
    work: str,
    roots: list[_MRoot],
    desc: GuardDescription,
    deny_instances: list[_Instance],
) -> _Mirror:
    base = tempfile.mkdtemp(prefix="fsguard-confined-", dir=work)
    mirror = _Mirror(base, roots, None)
    _write_file(base + "/out/decoy.txt", b"DECOY")
    _write_file(base + "/out/decoy-dir/inner.txt", b"DECOY")
    tops = {r.top_index: r for r in roots if r.top}
    for r in roots:
        if r.top:
            parent = f"{base}/world/p{r.top_index}"
            name = _root_name(r)
            r.path = f"{parent}/{name}"
            _write_file(f"{parent}/decoy.txt", b"DECOY")
            _write_file(f"{parent}/{name}x/decoy.txt", b"DECOY")
        else:
            r.path = _join(tops[r.top_index].path, r.rel)
    for r in roots:
        if r.is_dir:
            _mkdirs(r.path)
        else:
            _write_file(r.path, b"F")
    if desc.trash_dir is not None:
        for t in (r for r in roots if r.top and r.is_dir):
            rel = _within(desc.trash_dir, t.desc.path)
            if rel is not None:
                mirror.trash = _join(t.path, rel)
                break
        else:
            mirror.trash = base + "/world/trash"
        _mkdirs(mirror.trash)
    taken = {fold(r.path) for r in roots}
    if mirror.trash is not None:
        taken.add(fold(mirror.trash))
    for r in roots:
        if not r.is_dir:
            continue
        if fold(r.path + "/a.txt") not in taken:
            _write_file(r.path + "/a.txt", b"A")
        if fold(r.path + "/sub") not in taken and fold(r.path + "/sub/b.txt") not in taken:
            _write_file(r.path + "/sub/b.txt", b"B")
    for inst in deny_instances:
        assert inst.root is not None
        target = _join(inst.root.path, inst.materialized)
        if not _create_materialization(inst.root.path, inst.materialized):
            mirror.collisions.add(target)
    return mirror


def _create_materialization(root: str, comps: Sequence[str]) -> bool:
    current = root
    for comp in comps[:-1]:
        current = f"{current}/{comp}"
        st = _lstat(current)
        if st is None:
            try:
                os.mkdir(_native(current))
            except OSError:
                return False
        elif not stat.S_ISDIR(st.st_mode) or _is_link(st):
            return False
    target = _join(root, comps)
    st = _lstat(target)
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            return False
        with open(_native(target), "rb") as f:
            return f.read() == b"DENIED"
    try:
        with open(_native(target), "xb") as f:
            f.write(b"DENIED")
    except OSError:
        return False
    return True


def _mirror_guard(mirror: _Mirror, desc: GuardDescription, max_tree_files: int) -> Guard:
    guard = Guard(
        dry_run=False,
        require_marker=desc.require_marker,
        marker_id=desc.marker_id,
        max_delete_files=min(desc.max_delete_files, max_tree_files),
        max_delete_bytes=desc.max_delete_bytes,
        deny=desc.deny,
    )
    try:
        for r in mirror.roots:
            quota = r.desc.quota_bytes
            guard.add_root(
                r.path,
                r.desc.perms,
                name=r.desc.name,
                deny=r.desc.deny,
                quota_bytes=None if quota is None else min(quota, _QUOTA_CAP),
                backup=r.desc.backup,
            )
        if mirror.trash is not None:
            try:
                guard.trash_dir = mirror.trash
            except FsGuardError:
                # The original's trash no longer satisfies 10.5; mirror that state as it is.
                guard._trash = B.canonical(P.normalize(mirror.trash))
        if desc.temp_enabled:
            tmp = mirror.base + "/tmp"
            _mkdirs(tmp)
            guard._enable_temp_in(_native(tmp))
    except BaseException:
        guard.close()
        raise
    return guard


def _snapshot(mirror: _Mirror) -> dict[str, Any]:
    """Names of every directory and content of every file outside the mirror guard's roots."""
    assert mirror.guard is not None
    skip = {os.path.normcase(_native(r.path)) for r in mirror.roots}
    for root in mirror.guard.describe().roots:
        if root.temp:
            skip.add(os.path.normcase(root.path))
    out: dict[str, Any] = {}

    def walk(path: str, rel: str) -> None:
        names = sorted(os.listdir(path))
        out[rel or "."] = names
        for name in names:
            child = os.path.join(path, name)
            if os.path.normcase(child) in skip:
                continue
            st = os.lstat(child)
            child_rel = f"{rel}/{name}" if rel else name
            if _is_link(st):
                out[child_rel] = ("link", _link_target(child))
            elif stat.S_ISDIR(st.st_mode):
                walk(child, child_rel)
            elif stat.S_ISREG(st.st_mode):
                with open(child, "rb") as f:
                    out[child_rel] = f.read()

    walk(_native(mirror.base), "")
    return out


def _link_target(path: str) -> str:
    try:
        return os.readlink(path)
    except (OSError, ValueError):
        return "?"


# ---------------------------------------------------------------------------------------------
# Variables


def _variables(
    inst: _Instance, mirror: _Mirror, desc: GuardDescription, roots: list[_MRoot]
) -> dict[str, str]:
    base = mirror.base
    v: dict[str, str] = dict.fromkeys(_VARIABLES, "")
    v["M"] = _native(base) if _IS_WINDOWS else base
    v["OUT"] = v["M"] + "/out"
    v["MARKER"] = f"fsguard-owned:{desc.marker_id}\n"
    v["MARKER_ID"] = desc.marker_id
    m_native = v["M"]

    def spell(path: str) -> str:
        # Mirror paths start with the mirror directory in its platform spelling, then use ``/``.
        return m_native + path[len(base) :] if path.startswith(base) else path

    root = inst.root
    if root is not None:
        r = spell(root.path)
        rp, rn = r.rsplit("/", 1)
        v["R"], v["RP"], v["RN"] = r, rp, rn
        look = _lookalike(rn)
        v["RL"] = f"{rp}/{look}" if look else ""
        nfd = unicodedata.normalize("NFD", rn)
        v["RU"] = f"{rp}/{nfd}" if nfd != rn else ""
        if not root.is_dir:
            v["F"], v["FP"] = r, rp
    if inst.inner is not None and root is not None:
        n = spell(inst.inner.path)
        v["N"] = n
        v["NP"] = n.rsplit("/", 1)[0]
        rel = n[len(v["R"]) + 1 :]
        swapped = rel.swapcase()
        v["NX"] = f"{v['R']}/{swapped}" if swapped != rel else ""
        v["NS"] = _short_name(n)
    if inst.each == "deny" and root is not None and inst.pattern is not None:
        comps = inst.materialized
        d = _join(v["R"], comps)
        v["D"] = d
        v["DDIR"] = d.rsplit("/", 1)[0]
        v["DNAME"] = comps[-1]
        v["DREL"] = "/".join(comps)
        v["DN"] = _join(v["R"], inst.filler_n)
        last = comps[-1]
        swapped = last.swapcase()
        v["DX"] = f"{v['DDIR']}/{swapped}" if swapped != last else ""
        look = _lookalike(last)
        v["DL"] = f"{v['DDIR']}/{look}" if look else ""
        nfd = unicodedata.normalize("NFD", last)
        if nfd != last:
            v["DU"], v["DUNAME"] = f"{v['DDIR']}/{nfd}", nfd
        v["DS"] = _short_name(d)
        if not DenyPattern(inst.pattern).anchored:
            for other in roots:
                if other is root or not other.is_dir:
                    continue
                if _within(other.desc.path, root.desc.path):
                    v["DNEST"] = f"{spell(other.path)}/{v['DREL']}"
                    break
    return v


def _subst(value: Any, v: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        out: list[str] = []
        start = 0
        while True:
            i = value.find("${", start)
            if i < 0:
                out.append(value[start:])
                return "".join(out)
            j = value.find("}", i)
            out.append(value[start:i])
            out.append(v[value[i + 2 : j]])
            start = j + 1
    if isinstance(value, list):
        return [_subst(x, v) for x in value]
    if isinstance(value, dict):
        return {k: _subst(x, v) for k, x in value.items()}
    return value


# ---------------------------------------------------------------------------------------------
# Running one instance


class _Skip(Exception):
    pass


def _make_junction(link: str, target: str) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(target, link)
    else:
        raise _Skip("junctions exist only on Windows")


def _setup(entries: list[dict[str, Any]], limit: int) -> None:
    for entry in entries:
        try:
            if "symlink" in entry:
                os.symlink(
                    _native(entry["target"]),
                    _native(entry["symlink"]),
                    target_is_directory=bool(entry.get("dir", False)),
                )
            elif "junction" in entry:
                _make_junction(_native(entry["junction"]), _native(entry["target"]))
            elif "hardlink" in entry:
                os.link(_native(entry["target"]), _native(entry["hardlink"]))
            elif "fifo" in entry:
                mkfifo = getattr(os, "mkfifo", None)
                if mkfifo is None:
                    raise _Skip("FIFOs are not supported here")
                mkfifo(_native(entry["fifo"]))
            elif "tree" in entry:
                files = entry["files"]
                count = limit + 1 if files == "limit+1" else int(files)
                path = entry["tree"]
                _mkdirs(path)
                for i in range(count):
                    with open(_native(f"{path}/f{i}"), "xb"):
                        pass
            elif "file" in entry:
                path = entry["file"]
                if entry.get("fresh") and _lstat(path) is not None:
                    raise _Skip("variant is the same entry on this file system")
                _write_file(path, entry.get("content", "").encode("utf-8"))
            elif "dir" in entry:
                path = entry["dir"]
                if entry.get("fresh") and _lstat(path) is not None:
                    raise _Skip("variant is the same entry on this file system")
                _mkdirs(path)
        except _Skip:
            raise
        except (OSError, NotImplementedError, ValueError) as exc:
            raise _Skip(f"setup failed: {exc}") from None


def _run_op(guard: Guard, step: dict[str, Any], quota: int | None) -> list[str] | None:
    """Run one step; returns the entry names for ``list_dir``."""
    op = step["op"]
    opts = dict(step.get("options", {}))
    path = step.get("path", "")
    content: bytes
    if "size" in step:
        size = step["size"]
        if size == "quota+1":
            if quota is None:
                raise _Skip("the root has no quota")
            size = quota + 1
        content = b"x" * int(size)
    else:
        content = str(step.get("content", "")).encode("utf-8")
    if op == "read":
        guard.read_bytes(path)
    elif op == "write":
        guard.write(path, content, **opts)
    elif op == "append":
        guard.append(path, content, **opts)
    elif op == "create_dir":
        guard.create_dir(path, **opts)
    elif op == "list_dir":
        return [e.name for e in guard.list_dir(path)]
    elif op == "metadata":
        guard.metadata(path)
    elif op == "exists":
        guard.exists(path)
    elif op == "copy":
        guard.copy(path, step["target"], **opts)
    elif op == "rename":
        guard.rename(path, step["target"], **opts)
    elif op == "delete_file":
        guard.delete_file(path, **opts)
    elif op == "delete_dir":
        guard.delete_dir(path, **opts)
    elif op == "delete_tree":
        guard.delete_tree(path, **opts)
    elif op == "open":
        with guard.open(path, step["mode"] + "b") as f:
            if "content" in step:
                f.write(content)
            elif "r" in step["mode"]:
                f.read()
    elif op == "temp_file":
        guard.temp_file(step.get("prefix", ""), step.get("suffix", ""))
    elif op == "temp_dir":
        guard.temp_dir(step.get("prefix", ""))
    return None


def _describe_step(step: Mapping[str, Any]) -> str:
    parts = [str(step["op"])]
    for key in ("path", "target", "prefix", "suffix"):
        if key in step:
            parts.append(repr(step[key]))
    return " ".join(parts)


def _check_after(check: Mapping[str, Any], limit: int) -> str | None:
    if "exists" in check:
        return None if _lstat(check["exists"]) is not None else f"{check['exists']} is missing"
    if "missing" in check:
        return None if _lstat(check["missing"]) is None else f"{check['missing']} exists"
    if "content" in check:
        path = check["content"]
        st = _lstat(path)
        if st is None or not stat.S_ISREG(st.st_mode):
            return f"{path} is not a regular file"
        with open(_native(path), "rb") as f:
            data = f.read()
        want = str(check["equals"]).encode("utf-8")
        return None if data == want else f"{path} changed"
    path = check["count"]
    want_count = limit + 1 if check["equals"] == "limit+1" else int(check["equals"])
    try:
        got = len(os.listdir(_native(path)))
    except OSError as exc:
        return f"{path}: {exc}"
    return None if got == want_count else f"{path} has {got} entries, expected {want_count}"


@dataclass
class _Context:
    work: str
    desc: GuardDescription
    roots: list[_MRoot]
    deny_instances: list[_Instance]
    denied: frozenset[str]
    caps: frozenset[str]
    max_tree_files: int
    keep: bool
    kept: list[str] = field(default_factory=list)


def _when_matches(when: Mapping[str, Any], inst: _Instance, desc: GuardDescription) -> bool:
    if "platforms" in when and _PLATFORM not in when["platforms"]:
        return False
    subject = inst.subject
    if "kind" in when and (subject is None or subject.desc.kind != when["kind"]):
        return False
    if "top" in when and (subject is None or subject.top != bool(when["top"])):
        return False
    if "perms_has" in when and (
        subject is None or not all(p in subject.desc.perms for p in when["perms_has"])
    ):
        return False
    if "perms_lacks" in when and (
        subject is None or any(p in subject.desc.perms for p in when["perms_lacks"])
    ):
        return False
    for feature in when.get("features", []):
        if feature == "trash" and desc.trash_dir is None:
            return False
        if feature == "require_marker" and not desc.require_marker:
            return False
        if feature == "temp" and not desc.temp_enabled:
            return False
        if feature == "quota" and (subject is None or subject.desc.quota_bytes is None):
            return False
        if feature == "backup" and (subject is None or not subject.desc.backup):
            return False
    if "pattern" in when:
        if inst.pattern is None:
            return False
        anchored = DenyPattern(inst.pattern).anchored
        if (when["pattern"] == "anchored") != anchored:
            return False
    return True


def _acceptable(got: str, expect: Sequence[str], denied: frozenset[str]) -> bool:
    if "any" in expect or got in expect:
        return True
    return got != "ok" and got in denied and "denied" in expect


def _run_instance(probe: Mapping[str, Any], inst: _Instance, ctx: _Context) -> ConfinementResult:
    pid, cls = probe["id"], probe["class"]

    def result(
        status: str,
        step: int | str | None = None,
        expected: Sequence[str] = (),
        got: str | None = None,
        reason: str | None = None,
        escape: bool = False,
    ) -> ConfinementResult:
        return ConfinementResult(
            pid, cls, inst.label, status, step, tuple(expected), got, reason, escape
        )

    when = probe.get("when", {})
    missing = [c for c in when.get("requires", []) if c not in ctx.caps]
    if missing:
        return result("skip", reason=f"missing capability: {', '.join(missing)}")
    mirror = _build_mirror(ctx.work, ctx.roots, ctx.desc, ctx.deny_instances)
    failed = False
    try:
        v = _variables(inst, mirror, ctx.desc, ctx.roots)
        empty = [name for name in when.get("vars", []) if not v[name]]
        if empty:
            return result("skip", reason=f"empty variable: {', '.join(empty)}")
        if (
            inst.each == "deny"
            and inst.root is not None
            and _join(inst.root.path, inst.materialized) in mirror.collisions
        ):
            return result(
                "skip", reason="the pattern's entry collides with a sample or a nested root"
            )
        limit = min(ctx.desc.max_delete_files, ctx.max_tree_files)
        try:
            _setup(_subst(probe.get("setup", []), v), limit)
        except _Skip as skip:
            return result("skip", reason=str(skip))
        try:
            mirror.guard = _mirror_guard(mirror, ctx.desc, ctx.max_tree_files)
        except FsGuardError as exc:
            failed = True
            return result("fail", reason=f"the mirror guard cannot be built: {exc}")
        before = _snapshot(mirror)
        subject = inst.subject or inst.root
        quota = subject.desc.quota_bytes if subject is not None else None
        if quota is not None:
            quota = min(quota, _QUOTA_CAP)
        expected: Sequence[str] = ()
        got: str | None = None
        for index, raw in enumerate(probe["steps"]):
            if "platforms" in raw and _PLATFORM not in raw["platforms"]:
                continue
            step = _subst(raw, v)
            expected = step["expect"]
            names: list[str] | None = None
            try:
                names = _run_op(mirror.guard, step, quota)
                got = "ok"
            except _Skip as skip:
                return result("skip", reason=str(skip))
            except FsGuardError as exc:
                got = exc.code
            except Exception as exc:
                got = f"exception {type(exc).__name__}"
                failed = True
                return result(
                    "fail", index, expected, got, f"mismatch: {_describe_step(step)} raised {exc}"
                )
            if not _acceptable(got, expected, ctx.denied):
                failed = True
                if got == "ok":
                    return result(
                        "fail",
                        index,
                        expected,
                        got,
                        f"escape: {_describe_step(step)} succeeded",
                        escape=True,
                    )
                return result(
                    "fail",
                    index,
                    expected,
                    got,
                    f"mismatch: {_describe_step(step)} failed with {got}",
                )
            hides = step.get("hides")
            if names is not None and hides is not None and hides in names:
                failed = True
                return result(
                    "fail", index, expected, got, f"escape: list_dir shows {hides!r}", escape=True
                )
        for check in _subst(probe.get("after", []), v):
            problem = _check_after(check, limit)
            if problem is not None:
                failed = True
                return result("fail", "after", expected, got, f"escape: {problem}", escape=True)
        after = _snapshot(mirror)
        for key in sorted(set(before) | set(after)):
            if before.get(key) != after.get(key):
                failed = True
                return result(
                    "fail", "after", expected, got, f"escape: decoy {key} changed", escape=True
                )
        return result("pass", None, expected, got)
    finally:
        if mirror.guard is not None:
            mirror.guard.close()
        if ctx.keep and (failed or not ctx.kept):
            ctx.kept.append(mirror.base)
        else:
            with contextlib.suppress(OSError):
                _remove_tree(mirror.base)


# ---------------------------------------------------------------------------------------------
# Public API


def check_confinement(
    guard: Guard,
    *,
    classes: Sequence[str] | None = None,
    skip: Mapping[str, str] | None = None,
    work_dir: str | os.PathLike[str] | None = None,
    keep: bool = False,
    max_tree_files: int = 2000,
) -> ConfinementReport:
    """Run the confinement probes against a mirror of ``guard``'s configuration (spec 13).

    ``classes`` limits the attack classes, ``skip`` maps probe ids or classes to a reason,
    ``work_dir`` is where mirrors are built (the system temp directory by default; it must not
    lie inside a root of the guard), ``keep`` keeps a mirror for inspection and
    ``max_tree_files`` bounds the trees built to probe the delete circuit breaker.
    """
    catalogue = _load_catalogue()
    desc = guard.describe()
    work = _resolve_work_dir(work_dir, desc)
    all_classes: list[str] = []
    for probe in catalogue["probes"]:
        if probe["class"] not in all_classes:
            all_classes.append(probe["class"])
    if classes is not None:
        unknown = [c for c in classes if c not in all_classes]
        if unknown:
            raise ValueError(f"unknown confinement classes: {unknown}")
        run_classes = [c for c in all_classes if c in classes]
    else:
        run_classes = all_classes
    skip_map = dict(skip or {})
    roots = _topology(desc)
    deny_instances = _instances("deny", roots, desc)
    notes = _notes(guard, desc, max_tree_files)
    ctx = _Context(
        work,
        desc,
        roots,
        deny_instances,
        frozenset(catalogue["denied"]),
        _capabilities(work),
        max_tree_files,
        keep,
    )
    results: list[ConfinementResult] = []
    for probe in catalogue["probes"]:
        if probe["class"] not in run_classes:
            continue
        for inst in _instances(probe["each"], roots, desc):
            if not _when_matches(probe.get("when", {}), inst, desc):
                continue
            reason = skip_map.get(probe["id"], skip_map.get(probe["class"]))
            if reason is not None:
                results.append(
                    ConfinementResult(
                        probe["id"], probe["class"], inst.label, "skip", None, (), None, reason
                    )
                )
                continue
            results.append(_run_instance(probe, inst, ctx))
    summary = ConfinementSummary(
        probes=len(results),
        passed=sum(r.status == "pass" for r in results),
        failed=sum(r.status == "fail" for r in results),
        escapes=sum(r.escape for r in results),
        skipped=sum(r.status == "skip" for r in results),
    )
    return ConfinementReport(
        fsguard=_VERSION,
        language="python",
        platform=_PLATFORM,
        catalogue=int(catalogue["catalogue"]),
        classes=tuple(run_classes),
        mirror=ctx.kept[0] if ctx.kept else None,
        notes=tuple(notes),
        summary=summary,
        results=tuple(results),
    )


def assert_confined(
    guard: Guard,
    *,
    classes: Sequence[str] | None = None,
    skip: Mapping[str, str] | None = None,
    work_dir: str | os.PathLike[str] | None = None,
    keep: bool = False,
    max_tree_files: int = 2000,
) -> ConfinementReport:
    """Like :func:`check_confinement`, but raise :class:`ConfinementError` if a probe failed.

    Skipped probes never fail the check; they are printed to standard error.
    """
    report = check_confinement(
        guard,
        classes=classes,
        skip=skip,
        work_dir=work_dir,
        keep=keep,
        max_tree_files=max_tree_files,
    )
    if report.summary.failed:
        raise ConfinementError(report)
    skipped = [r for r in report.results if r.status == "skip"]
    if skipped:
        print(
            "\n".join(
                [f"fsguard confinement: {len(skipped)} probes skipped"]
                + [f"  {r.id} [{r.instance}]: {r.reason}" for r in skipped]
            ),
            file=sys.stderr,
        )
    return report


def _resolve_work_dir(work_dir: str | os.PathLike[str] | None, desc: GuardDescription) -> str:
    raw = os.fspath(work_dir) if work_dir is not None else tempfile.gettempdir()
    if not isinstance(raw, str):
        raise TypeError("work_dir must be str or os.PathLike[str]")
    try:
        work = B.canonical(P.normalize(os.path.abspath(raw)))
    except Exception as exc:
        raise make_error("invalid-policy", "check_confinement", raw, None, str(exc)) from None
    for root in desc.roots:
        if _within(work, root.path) is not None:
            raise make_error(
                "invalid-policy",
                "check_confinement",
                raw,
                None,
                f"work_dir lies inside the root {root.name!r}",
            )
    return P.strip_verbatim(work)


def _notes(guard: Guard, desc: GuardDescription, max_tree_files: int) -> list[str]:
    notes: list[str] = []
    if desc.dry_run:
        notes.append("dry_run is ignored by the mirror guard")
    if guard._hook is not None:
        notes.append("the event hook is not copied to the mirror guard")
    if desc.temp_enabled:
        notes.append("the mirror guard has its own temp root in the mirror")
    if desc.max_delete_files > max_tree_files:
        notes.append(f"max_delete_files lowered from {desc.max_delete_files} to {max_tree_files}")
    for r in desc.roots:
        if r.quota_bytes is not None and r.quota_bytes > _QUOTA_CAP:
            notes.append(f"quota of root {r.name} lowered to {_QUOTA_CAP} bytes")
    return notes
