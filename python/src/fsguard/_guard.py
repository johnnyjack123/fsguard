"""The Guard: decisions (spec section 4) and operations (section 6)."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import secrets
import stat as _stat
import sys
import tempfile
import threading
import time
import weakref
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import IO, Any, NoReturn

from . import _paths as P
from ._errors import (
    FsGuardError,
    PolicyError,
    Unsupported,
    _Rejected,
    make_error,
    os_error_code,
)
from ._paths import IS_LINUX, IS_WINDOWS, MARKER_NAME, DenyPattern, safe_join
from ._policy import PolicyInvalid, PolicySpec, parse_policy, parse_root
from ._types import (
    READ_ONLY,
    READ_WRITE,
    Decision,
    DeleteStats,
    DirEntry,
    Event,
    Kind,
    Metadata,
    Perm,
    PermsLike,
    SandboxStatus,
    parse_perms,
    perm_names,
)

if sys.platform == "win32":
    from . import _win as B
else:
    from . import _posix as B

PathArg = str | os.PathLike[str]

_DEFAULT_MAX_FILES = 10_000
_DEFAULT_MAX_BYTES = 1 << 30
_CHUNK = 1 << 20
_O_BINARY = getattr(os, "O_BINARY", 0)

_OPS = frozenset(
    {
        "read",
        "write",
        "append",
        "create_dir",
        "list_dir",
        "metadata",
        "exists",
        "copy",
        "rename",
        "delete_file",
        "delete_dir",
        "delete_tree",
        "open",
        "temp_file",
        "temp_dir",
    }
)
_OPEN_MODES = ("r", "w", "a", "x", "r+")
_CONTENT_OPS = frozenset({"read", "list_dir", "open", "copy"})
_MUTATING_OPS = frozenset(
    {
        "write",
        "append",
        "create_dir",
        "copy",
        "rename",
        "delete_file",
        "delete_dir",
        "delete_tree",
    }
)


@dataclass
class _Root:
    name: str
    path: str
    is_file: bool
    perms: Perm
    deny: tuple[DenyPattern, ...]
    quota: int | None
    backup: bool
    owned: bool = False
    usage: int | None = None


@dataclass
class _Target:
    given: str
    path: str
    root: _Root
    rel: tuple[str, ...]
    st: os.stat_result | None

    @property
    def kind(self) -> Kind | None:
        return None if self.st is None else B.kind_of(self.st)

    @property
    def exists(self) -> bool:
        return self.st is not None

    @property
    def size(self) -> int:
        return self.st.st_size if self.st is not None and self.kind == "file" else 0


@dataclass
class _Plan:
    op: str
    given: str | None
    given_target: str | None
    src: _Target | None = None
    dst: _Target | None = None
    code: str = "allowed"
    detail: str | None = None
    root: str | None = None
    required: Perm = Perm.NONE
    granted: Perm = Perm.NONE
    quota: list[tuple[_Root, int]] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.code == "allowed"


@dataclass
class _Counter:
    files: int = 0
    dirs: int = 0
    bytes: int = 0


def _fspath(path: PathArg) -> str:
    value = os.fspath(path)
    if not isinstance(value, str):
        raise TypeError("fsguard paths must be str or os.PathLike[str]")
    return value


def _to_bytes(data: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def _remove_tree_quietly(path: str) -> None:
    """Delete a guard-owned temp root without following links; used by finalizers."""
    with contextlib.suppress(OSError, _Rejected):
        parent, name = P.split_parent(path)
        if name is None:
            return
        with B.open_trusted_dir(parent) as d:
            with d.open_dir(name) as top:
                _purge(top)
            d.rmdir(name)


def _purge(d: Any) -> None:
    for name, kind, _size in d.entries():
        if kind == "dir":
            with d.open_dir(name) as sub:
                _purge(sub)
            d.rmdir(name)
        else:
            d.unlink(name)


class Grant:
    """A revocable root, usually a single file the user picked (spec 10.1)."""

    def __init__(self, guard: Guard, name: str, path: str) -> None:
        self._guard = weakref.ref(guard)
        self.name = name
        self.path = path
        self._active = True

    @property
    def active(self) -> bool:
        return self._active

    def revoke(self) -> None:
        """Unregister the grant; calling it again does nothing."""
        if not self._active:
            return
        self._active = False
        guard = self._guard()
        if guard is not None:
            with contextlib.suppress(PolicyError):
                guard.remove_root(self.name)

    def __enter__(self) -> Grant:
        return self

    def __exit__(self, *exc: object) -> None:
        self.revoke()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.revoke()


class Guard:
    """Deny-by-default gate for every file operation of a program.

    Register the locations the program needs with :meth:`add_root`, each with the smallest
    permission set, then perform every file operation through the guard.
    """

    def __init__(
        self,
        *,
        dry_run: bool = False,
        require_marker: bool = False,
        max_delete_files: int = _DEFAULT_MAX_FILES,
        max_delete_bytes: int = _DEFAULT_MAX_BYTES,
        deny: Iterable[str] = (),
        on_event: Callable[[Event], object] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._roots: tuple[_Root, ...] = ()
        try:
            self._global_deny = tuple(DenyPattern(p) for p in deny)
        except ValueError as exc:
            raise make_error("invalid-policy", "add_root", None, None, str(exc)) from None
        self.dry_run = dry_run
        self.require_marker = require_marker
        self.max_delete_files = max_delete_files
        self.max_delete_bytes = max_delete_bytes
        self._hook = on_event
        self._trash: str | None = None
        self._temp: str | None = None
        self._temp_finalizer: weakref.finalize[Any, Any] | None = None

    # -----------------------------------------------------------------------------------------
    # Registration

    def add_root(
        self,
        path: PathArg,
        perms: PermsLike = READ_ONLY,
        *,
        name: str | None = None,
        deny: Iterable[str] = (),
        quota_bytes: int | None = None,
        create: bool = False,
        backup: bool = False,
    ) -> str:
        """Register a directory or file root and return its name (spec section 2)."""
        given = _fspath(path)

        def fail(detail: str) -> NoReturn:
            raise make_error("invalid-policy", "add_root", given, None, detail)

        try:
            normalized = P.normalize(given)
        except _Rejected as rej:
            fail(f"{rej.code}: {rej.detail or ''}".rstrip(": "))
        try:
            granted = parse_perms(perms)
        except ValueError as exc:
            fail(str(exc))
        try:
            patterns = tuple(DenyPattern(p) for p in deny)
        except ValueError as exc:
            fail(str(exc))
        if quota_bytes is not None and (
            not isinstance(quota_bytes, int) or isinstance(quota_bytes, bool) or quota_bytes < 0
        ):
            fail("quota_bytes must be a non-negative integer")
        if name is not None and (not isinstance(name, str) or not name):
            fail("name must be a non-empty string")
        if create:
            try:
                os.makedirs(P.ext(normalized), exist_ok=True)
            except OSError as exc:
                fail(f"cannot create the root: {exc}")
        st = B.stat_follow(normalized)
        if st is None:
            fail("the root does not exist")
        try:
            canonical = B.canonical(normalized)
        except OSError as exc:
            fail(f"cannot resolve the root: {exc}")
        root = _Root(
            name=name or canonical,
            path=canonical,
            is_file=not _stat.S_ISDIR(st.st_mode),
            perms=granted,
            deny=patterns,
            quota=quota_bytes,
            backup=backup,
        )
        with self._lock:
            for other in self._roots:
                if other.name == root.name:
                    fail(f"a root named {root.name!r} already exists")
                if P.same_path(other.path, root.path):
                    fail(f"{root.path!r} is already registered as {other.name!r}")
            self._roots = (*self._roots, root)
        return root.name

    def remove_root(self, name: str) -> None:
        """Unregister the root called ``name``."""
        with self._lock:
            remaining = tuple(r for r in self._roots if r.name != name)
            if len(remaining) == len(self._roots):
                raise make_error("invalid-policy", "remove_root", name, None, "no such root")
            self._roots = remaining

    def roots(self) -> list[tuple[str, str, tuple[str, ...]]]:
        """The registered roots as (name, canonical path, permission names)."""
        return [(r.name, r.path, perm_names(r.perms)) for r in self._roots]

    def grant(self, path: PathArg, perms: PermsLike = READ_ONLY) -> Grant:
        """Register a one-off root and return a handle that unregisters it (spec 10.1).

        The root lives as long as the handle: revoking it, leaving its ``with`` block or letting
        it be garbage-collected unregisters the root.
        """
        name = f"grant-{secrets.token_hex(6)}"
        self.add_root(path, perms, name=name)
        root = self._root_by_name(name)
        return Grant(self, name, root.path)

    def _root_by_name(self, name: str) -> _Root:
        for root in self._roots:
            if root.name == name:
                return root
        raise make_error("invalid-policy", "remove_root", name, None, "no such root")

    def on_event(self, callback: Callable[[Event], object] | None) -> None:
        """Install the audit hook (spec 9.1); ``None`` removes it. Raising in it vetoes."""
        self._hook = callback

    @property
    def trash_dir(self) -> str | None:
        """Where deletes move entries to (spec 10.5); ``None`` deletes for real."""
        return self._trash

    @trash_dir.setter
    def trash_dir(self, value: PathArg | None) -> None:
        if value is None:
            self._trash = None
            return
        given = _fspath(value)
        try:
            target = self._resolve(given, self._roots)
        except _Rejected as rej:
            raise make_error(
                "invalid-policy", "load_policy", given, None, f"trash_dir: {rej.code}"
            ) from None
        if not target.root.perms & Perm.CREATE or target.root.is_file:
            raise make_error(
                "invalid-policy",
                "load_policy",
                target.path,
                None,
                "trash_dir must lie inside a root that grants create",
            )
        self._trash = target.path

    # -----------------------------------------------------------------------------------------
    # Policy files

    @classmethod
    def from_policy(
        cls,
        policy: Mapping[str, Any] | str,
        vars: Mapping[str, str] | None = None,
        *,
        base_dir: PathArg | None = None,
    ) -> Guard:
        """Build a guard from a policy document (dict or JSON text), spec 10.7."""
        doc: Any = policy
        if isinstance(policy, str):
            try:
                doc = json.loads(policy)
            except json.JSONDecodeError as exc:
                raise make_error("invalid-policy", "load_policy", None, None, str(exc)) from None
        base = _fspath(base_dir) if base_dir is not None else os.getcwd()
        try:
            spec = parse_policy(doc, vars or {}, base)
        except PolicyInvalid as exc:
            raise make_error("invalid-policy", "load_policy", None, None, str(exc)) from None
        return cls._from_spec(spec)

    @classmethod
    def from_policy_file(cls, path: PathArg, vars: Mapping[str, str] | None = None) -> Guard:
        """Load a JSON policy file; relative root paths are resolved against its directory."""
        file_path = os.path.abspath(_fspath(path))
        try:
            with open(file_path, encoding="utf-8") as f:
                text = f.read()
        except OSError as exc:
            raise make_error(
                "invalid-policy", "load_policy", file_path, None, str(exc), exc
            ) from None
        return cls.from_policy(text, vars, base_dir=os.path.dirname(file_path))

    @classmethod
    def _from_spec(cls, spec: PolicySpec) -> Guard:
        guard = cls(
            dry_run=bool(spec.dry_run),
            require_marker=bool(spec.require_marker),
            max_delete_files=(
                spec.max_delete_files if spec.max_delete_files is not None else _DEFAULT_MAX_FILES
            ),
            max_delete_bytes=(
                spec.max_delete_bytes if spec.max_delete_bytes is not None else _DEFAULT_MAX_BYTES
            ),
            deny=spec.deny,
        )
        try:
            for root in spec.roots:
                guard.add_root(
                    root.path,
                    root.perms,
                    name=root.name,
                    deny=root.deny,
                    quota_bytes=root.quota_bytes,
                    create=root.create,
                    backup=root.backup,
                )
            if spec.trash_dir is not None:
                guard.trash_dir = spec.trash_dir
            if spec.temp:
                guard.enable_temp()
        except FsGuardError as exc:
            guard.close()
            raise make_error(
                "invalid-policy", "load_policy", exc.path, None, exc.detail or exc.code
            ) from None
        return guard

    def add_root_from_policy(
        self, root: Mapping[str, Any], vars: Mapping[str, str] | None = None
    ) -> str:
        """Register a root given in policy-document form (same keys as in ``roots``)."""
        try:
            spec = parse_root(dict(root), vars or {}, os.getcwd())
        except PolicyInvalid as exc:
            raise make_error("invalid-policy", "add_root", None, None, str(exc)) from None
        return self.add_root(
            spec.path,
            spec.perms,
            name=spec.name,
            deny=spec.deny,
            quota_bytes=spec.quota_bytes,
            create=spec.create,
            backup=spec.backup,
        )

    # -----------------------------------------------------------------------------------------
    # Resolution and decisions

    def _canonicalize(self, normalized: str) -> str:
        parent, name = P.split_parent(normalized)
        if name is None:
            return B.canonical(normalized) if B.stat_follow(normalized) else normalized
        ancestor = parent
        rest: list[str] = []
        while B.stat_follow(ancestor) is None:
            up, comp = P.split_parent(ancestor)
            if comp is None:
                # Not even the volume exists; nothing can be registered there.
                return normalized
            rest.insert(0, comp)
            ancestor = up
        try:
            resolved = B.canonical(ancestor)
        except OSError as exc:
            raise _Rejected("io-error", f"cannot resolve {ancestor!r}: {exc}") from None
        path = P.join(resolved, *rest, name)
        if not rest and B.lstat(path) is not None:
            # An 8.3 alias or a differently cased name must not dodge root and deny matching.
            entry = B.canonical_entry(path)
            entry_parent, _ = P.split_parent(entry)
            if P.same_path(entry_parent, resolved):
                path = P.join(resolved, P.split_parent(entry)[1] or name)
        return path

    def _match(self, path: str, roots: Sequence[_Root]) -> tuple[_Root, tuple[str, ...]] | None:
        best: tuple[_Root, tuple[str, ...]] | None = None
        for root in roots:
            if root.is_file:
                rel: tuple[str, ...] | None = () if P.same_path(path, root.path) else None
            else:
                rel = P.within(path, root.path)
            if rel is not None and (best is None or len(root.path) > len(best[0].path)):
                best = (root, rel)
        return best

    def _denied(self, root: _Root, rel: Sequence[str]) -> bool:
        return any(p.matches(rel) for p in root.deny) or any(
            p.matches(rel) for p in self._global_deny
        )

    def _resolve(self, given: str, roots: Sequence[_Root]) -> _Target:
        normalized = P.normalize(given)
        proc_ok = IS_LINUX and any(P.is_proc(r.path) for r in roots)
        if IS_LINUX and P.is_proc(normalized) and not proc_ok:
            raise _Rejected("proc-path")
        path = self._canonicalize(normalized)
        if IS_LINUX and P.is_proc(path) and not proc_ok:
            raise _Rejected("proc-path", path=path)
        match = self._match(path, roots)
        if match is None:
            raise _Rejected("outside-roots", path=path)
        root, rel = match
        if self._denied(root, rel):
            raise _Rejected("denied-by-pattern", path=path)
        return _Target(given, path, root, rel, B.lstat(path))

    def _root_below(self, path: str, roots: Sequence[_Root]) -> bool:
        return any(not r.is_file and P.within(r.path, path) not in (None, ()) for r in roots)

    def _quota_roots(self, path: str) -> list[_Root]:
        return [
            r
            for r in self._roots
            if not r.is_file and r.quota is not None and P.within(path, r.path) is not None
        ]

    def _usage(self, root: _Root) -> int:
        with self._lock:
            if root.usage is None:
                root.usage = _scan_size(root.path)
            return root.usage

    def _check_quota(self, plan: _Plan, path: str, delta: int, *, at_open: bool = False) -> None:
        for root in self._quota_roots(path):
            assert root.quota is not None
            usage = self._usage(root)
            if (at_open and usage > root.quota) or (not at_open and usage + delta > root.quota):
                raise _Rejected(
                    "quota-exceeded", f"{root.name}: {usage} + {delta} > {root.quota} bytes"
                )
            plan.quota.append((root, delta))

    def _apply_quota(self, plan: _Plan) -> None:
        with self._lock:
            for root, delta in plan.quota:
                if root.usage is not None:
                    root.usage = max(0, root.usage + delta)

    def _forget_usage(self, *paths: str) -> None:
        with self._lock:
            for root in self._roots:
                if root.quota is not None and any(
                    P.within(p, root.path) is not None or P.within(root.path, p) is not None
                    for p in paths
                ):
                    root.usage = None

    def _check(
        self,
        op: str,
        path: PathArg,
        target: PathArg | None = None,
        *,
        mode: str | None = None,
        overwrite: bool = True,
        atomic: bool = True,
        contents_only: bool = False,
        permanent: bool = False,
        size: int = 0,
        backup: bool | None = None,
    ) -> _Plan:
        roots = self._roots
        given = _fspath(path)
        given_target = _fspath(target) if target is not None else None
        plan = _Plan(op, given, given_target)
        try:
            src = plan.src = self._resolve(given, roots)
            plan.root = src.root.name
            plan.granted = src.root.perms
            is_dir_root = not src.root.is_file and not src.rel
            if (op in ("delete_dir", "rename") and is_dir_root) or (
                op == "delete_tree" and is_dir_root and not contents_only
            ):
                raise _Rejected("root-protected", path=src.path)
            if op in ("delete_tree", "rename") and self._root_below(src.path, roots):
                raise _Rejected("root-protected", "a registered root lies below", path=src.path)
            trash = self._trash
            if (
                op in ("delete_dir", "delete_tree")
                and trash is not None
                and not permanent
                and P.within(trash, src.path) is not None
            ):
                raise _Rejected("root-protected", "the trash directory lies inside", path=src.path)
            if src.kind == "link" and (
                op in _CONTENT_OPS or op == "append" or (op == "write" and overwrite)
            ):
                raise _Rejected("link-in-path", path=src.path)
            plan.required = required = self._required(op, src, mode, overwrite)
            if required & ~src.root.perms:
                raise _Rejected("permission-missing", path=src.path)
            if src.kind == "file" and src.st is not None and src.st.st_nlink > 1:
                in_place = (
                    op == "append"
                    or (op == "open" and mode in ("w", "a", "r+"))
                    or (op == "write" and overwrite and (not atomic or src.root.is_file))
                )
                if in_place:
                    raise _Rejected("hard-link", f"{src.st.st_nlink} links", path=src.path)
            if op == "write":
                replaced = src.size if overwrite and src.kind == "file" else 0
                delta = size - replaced
                use_backup = src.root.backup if backup is None else backup
                if use_backup and replaced and not src.root.is_file and atomic:
                    bak = B.lstat(src.path + ".bak")
                    delta += src.size - (bak.st_size if bak is not None else 0)
                self._check_quota(plan, src.path, delta)
            elif op == "append":
                self._check_quota(plan, src.path, size)
            elif op == "open" and mode in ("w", "a", "x", "r+"):
                self._check_quota(plan, src.path, 0, at_open=True)
            if given_target is None:
                return plan
            dst = plan.dst = self._resolve(given_target, roots)
            plan.root = dst.root.name
            plan.granted = dst.root.perms
            if op == "rename" and not dst.root.is_file and not dst.rel:
                raise _Rejected("root-protected", path=dst.path)
            if op == "copy" and dst.kind == "link" and overwrite:
                raise _Rejected("link-in-path", path=dst.path)
            replaces = dst.exists and overwrite
            plan.required = Perm.MODIFY if replaces else Perm.CREATE
            if plan.required & ~dst.root.perms:
                raise _Rejected("permission-missing", path=dst.path)
            if (
                op == "copy"
                and dst.root.is_file
                and dst.kind == "file"
                and dst.st is not None
                and dst.st.st_nlink > 1
                and overwrite
            ):
                raise _Rejected("hard-link", path=dst.path)
            moved = src.size if op == "copy" else self._moved_size(src, dst)
            replaced_dst = dst.size if replaces and dst.kind == "file" else 0
            if op == "copy":
                self._check_quota(plan, dst.path, moved - replaced_dst)
            else:
                src_quota = {id(r) for r in self._quota_roots(src.path)}
                for root in self._quota_roots(dst.path):
                    delta = (0 if id(root) in src_quota else moved) - replaced_dst
                    assert root.quota is not None
                    usage = self._usage(root)
                    if usage + delta > root.quota:
                        raise _Rejected("quota-exceeded", path=dst.path)
                    plan.quota.append((root, delta))
                dst_quota = {id(r) for r in self._quota_roots(dst.path)}
                for root in self._quota_roots(src.path):
                    if id(root) not in dst_quota:
                        plan.quota.append((root, -moved))
        except _Rejected as rej:
            plan.code = rej.code
            plan.detail = rej.detail
        return plan

    def _moved_size(self, src: _Target, dst: _Target) -> int:
        if src.kind != "dir":
            return src.size
        src_q = {id(r) for r in self._quota_roots(src.path)}
        if all(id(r) in src_q for r in self._quota_roots(dst.path)):
            return 0
        return _scan_size(src.path)

    @staticmethod
    def _required(op: str, t: _Target, mode: str | None, overwrite: bool) -> Perm:
        if op in ("read", "list_dir", "metadata", "exists", "copy"):
            return Perm.READ
        if op == "write":
            return Perm.MODIFY if t.exists and overwrite else Perm.CREATE
        if op == "append":
            return Perm.MODIFY if t.exists else Perm.CREATE
        if op in ("create_dir", "temp_file", "temp_dir"):
            return Perm.CREATE
        if op == "rename":
            return Perm.RENAME
        if op in ("delete_file", "delete_dir", "delete_tree"):
            return Perm.DELETE
        if op == "open":
            if mode == "r":
                return Perm.READ
            if mode in ("w", "a"):
                return Perm.MODIFY if t.exists else Perm.CREATE
            if mode == "x":
                return Perm.CREATE
            return Perm.READ | Perm.MODIFY
        raise ValueError(f"unknown operation {op!r}")

    def _event(self, plan: _Plan) -> None:
        hook = self._hook
        if hook is None:
            return
        hook(
            Event(
                op=plan.op,
                path=plan.src.path if plan.src else plan.given,
                target=plan.dst.path if plan.dst else plan.given_target,
                allowed=plan.allowed,
                code=plan.code,
                root=plan.root,
                dry_run=self.dry_run,
            )
        )

    def _error(self, plan: _Plan) -> FsGuardError:
        return make_error(
            plan.code,
            plan.op,
            plan.src.path if plan.src else plan.given,
            plan.dst.path if plan.dst else plan.given_target,
            plan.detail,
        )

    def _authorize(self, op: str, path: PathArg, target: PathArg | None = None, **kw: Any) -> _Plan:
        plan = self._check(op, path, target, **kw)
        self._event(plan)
        if not plan.allowed:
            raise self._error(plan)
        return plan

    @contextlib.contextmanager
    def _acting(self, plan: _Plan, path: str | None = None) -> Iterator[None]:
        """Turn OS errors and late rejections into fsguard errors of this operation."""
        src = path or (plan.src.path if plan.src else plan.given)
        dst = plan.dst.path if plan.dst else plan.given_target
        try:
            yield
        except _Rejected as rej:
            raise make_error(rej.code, plan.op, rej.path or src, dst, rej.detail) from None
        except FsGuardError:
            raise
        except OSError as exc:
            raise make_error(os_error_code(exc), plan.op, src, dst, None, exc) from exc

    # -----------------------------------------------------------------------------------------
    # Opening directories on the checked location

    def _open_parent(self, t: _Target) -> tuple[Any, str]:
        if t.rel:
            if IS_WINDOWS:
                return B.open_trusted_dir(P.join(t.root.path, *t.rel[:-1])), t.rel[-1]
            d = B.open_trusted_dir(t.root.path)
            try:
                for comp in t.rel[:-1]:
                    nd = d.open_dir(comp)
                    d.close()
                    d = nd
            except BaseException:
                d.close()
                raise
            return d, t.rel[-1]
        parent, name = P.split_parent(t.root.path)
        if name is None:
            raise _Rejected("io-error", "cannot act on a volume root itself")
        return B.open_trusted_dir(parent), name

    def _open_as_dir(self, t: _Target) -> Any:
        if not t.rel and not t.root.is_file:
            return B.open_trusted_dir(t.root.path)
        d, name = self._open_parent(t)
        with d:
            return d.open_dir(name)

    def _make_parents(self, t: _Target) -> None:
        if not t.root.is_file and len(t.rel) >= 2:
            self._ensure_rel(t.root, t.rel[:-1])

    def _ensure_rel(self, root: _Root, rel: Sequence[str]) -> None:
        """Create the directories ``rel`` below a root, walking without following links."""
        d = B.open_trusted_dir(root.path)
        try:
            for comp in rel:
                if d.stat(comp) is None:
                    with contextlib.suppress(FileExistsError):
                        d.mkdir(comp)
                nd = d.open_dir(comp)
                d.close()
                d = nd
        finally:
            d.close()

    def _atomic_write(
        self,
        d: Any,
        name: str,
        chunks: Iterable[bytes],
        *,
        replace: bool,
        fsync: bool,
        mode_from: os.stat_result | None,
    ) -> int:
        tmp = f".{name}.fsguard-{secrets.token_hex(4)}.tmp"
        fd = d.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o666)
        done = False
        written = 0
        try:
            with os.fdopen(fd, "wb") as f:
                for chunk in chunks:
                    f.write(chunk)
                    written += len(chunk)
                f.flush()
                if mode_from is not None and sys.platform != "win32":
                    os.fchmod(f.fileno(), _stat.S_IMODE(mode_from.st_mode))
                if fsync:
                    os.fsync(f.fileno())
            d.rename(tmp, d, name, replace)
            done = True
        finally:
            if not done:
                with contextlib.suppress(OSError, _Rejected):
                    d.unlink(tmp)
        if fsync:
            d.fsync()
        return written

    def _write_in_place(
        self, d: Any, name: str, chunks: Iterable[bytes], exists: bool, fsync: bool
    ) -> None:
        # O_TRUNC only on existing files: Landlock checks it as TRUNCATE even on a new file.
        flags = os.O_WRONLY | _O_BINARY | (os.O_TRUNC if exists else os.O_CREAT | os.O_EXCL)
        fd = d.open(name, flags, 0o666)
        with os.fdopen(fd, "wb") as f:
            for chunk in chunks:
                f.write(chunk)
            f.flush()
            if fsync:
                os.fsync(f.fileno())

    # -----------------------------------------------------------------------------------------
    # Reading

    def read_bytes(self, path: PathArg) -> bytes:
        """Read a whole file (spec 6.1)."""
        plan = self._authorize("read", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            if t.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            d, name = self._open_parent(t)
            with d:
                fd = d.open(name, os.O_RDONLY | _O_BINARY)
            with os.fdopen(fd, "rb") as f:
                return f.read()

    def read_text(self, path: PathArg, encoding: str = "utf-8", errors: str = "strict") -> str:
        """Read a whole file as text; line endings are returned unchanged."""
        return self.read_bytes(path).decode(encoding, errors)

    def list_dir(self, path: PathArg) -> list[DirEntry]:
        """Entries of a directory, sorted by name, without denied entries and the marker."""
        plan = self._authorize("list_dir", path)
        t = plan.src
        assert t is not None
        roots = self._roots
        with self._acting(plan):
            if t.st is None:
                raise FileNotFoundError(2, "not found")
            if t.kind != "dir":
                raise NotADirectoryError(20, "not a directory")
            with self._open_as_dir(t) as d:
                raw = d.entries()
        out: list[DirEntry] = []
        for name, kind, _size in raw:
            if name == MARKER_NAME and kind == "file":
                continue
            child = P.join(t.path, name)
            match = self._match(child, roots)
            if match is not None and self._denied(*match):
                continue
            out.append(DirEntry(name, child, kind))
        out.sort(key=lambda e: e.name)
        return out

    def metadata(self, path: PathArg) -> Metadata:
        """Kind, size, modification time and read-only flag; a final link is not followed."""
        plan = self._authorize("metadata", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            if t.rel or t.root.is_file:
                d, name = self._open_parent(t)
                with d:
                    st = d.stat(name)
            else:
                st = B.lstat(t.path)
            if st is None:
                raise FileNotFoundError(2, "not found")
        kind = B.kind_of(st)
        if IS_WINDOWS:
            readonly = bool(getattr(st, "st_file_attributes", 0) & 0x1)
        else:
            readonly = not st.st_mode & _stat.S_IWUSR
        return Metadata(kind, st.st_size if kind == "file" else 0, st.st_mtime, readonly)

    def exists(self, path: PathArg) -> bool:
        """Whether an entry exists (a dangling link does). Outside the roots is an error."""
        plan = self._authorize("exists", path)
        assert plan.src is not None
        return plan.src.exists

    # -----------------------------------------------------------------------------------------
    # Writing

    def write(
        self,
        path: PathArg,
        data: bytes | bytearray | memoryview | str,
        *,
        atomic: bool = True,
        overwrite: bool = True,
        create_parents: bool = False,
        backup: bool | None = None,
        fsync: bool = True,
    ) -> None:
        """Write a whole file, atomically by default (spec 6.2). ``str`` is encoded as UTF-8."""
        payload = _to_bytes(data)
        plan = self._authorize(
            "write", path, overwrite=overwrite, atomic=atomic, size=len(payload), backup=backup
        )
        t = plan.src
        assert t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if t.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            if t.exists and not overwrite:
                raise FileExistsError(17, "already exists")
            if create_parents:
                self._make_parents(t)
            d, name = self._open_parent(t)
            with d:
                current = d.stat(name)
                if current is not None and not overwrite:
                    raise FileExistsError(17, "already exists")
                if t.root.is_file or not atomic:
                    self._write_in_place(d, name, [payload], current is not None, fsync)
                else:
                    use_backup = t.root.backup if backup is None else backup
                    if use_backup and current is not None and B.kind_of(current) == "file":
                        self._copy_between(d, name, d, name + ".bak", replace=True, fsync=fsync)
                    may_modify = bool(t.root.perms & Perm.MODIFY)
                    replace = overwrite and (current is not None or may_modify)
                    self._atomic_write(
                        d, name, [payload], replace=replace, fsync=fsync, mode_from=current
                    )
        self._apply_quota(plan)

    def append(
        self, path: PathArg, data: bytes | bytearray | memoryview | str, *, create: bool = True
    ) -> None:
        """Append to a file, creating it unless ``create`` is false (spec 6.2)."""
        payload = _to_bytes(data)
        plan = self._authorize("append", path, size=len(payload))
        t = plan.src
        assert t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if t.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            if not t.exists and not create:
                raise FileNotFoundError(2, "not found")
            flags = os.O_WRONLY | os.O_APPEND | _O_BINARY
            if not t.exists:
                flags |= os.O_CREAT | os.O_EXCL
            d, name = self._open_parent(t)
            with d:
                fd = d.open(name, flags, 0o666)
            with os.fdopen(fd, "ab") as f:
                f.write(payload)
        self._apply_quota(plan)

    def create_dir(
        self,
        path: PathArg,
        *,
        parents: bool = False,
        exist_ok: bool = False,
        marker: bool = False,
    ) -> None:
        """Create a directory (spec 6.2); ``marker`` drops the ownership marker into it."""
        plan = self._authorize("create_dir", path)
        t = plan.src
        assert t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if t.exists:
                if t.kind == "dir" and exist_ok:
                    return
                raise FileExistsError(17, "already exists")
            if parents:
                self._make_parents(t)
            d, name = self._open_parent(t)
            with d:
                try:
                    d.mkdir(name)
                except FileExistsError:
                    st = d.stat(name)
                    if exist_ok and st is not None and B.kind_of(st) == "dir":
                        return
                    raise
                if marker:
                    with d.open_dir(name) as nd:
                        fd = nd.open(MARKER_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
                        os.close(fd)

    def _copy_between(
        self, sd: Any, sname: str, dd: Any, dname: str, *, replace: bool, fsync: bool
    ) -> int:
        fd = sd.open(sname, os.O_RDONLY | _O_BINARY)
        with os.fdopen(fd, "rb") as src:

            def chunks() -> Iterator[bytes]:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        return
                    yield chunk

            return self._atomic_write(
                dd, dname, chunks(), replace=replace, fsync=fsync, mode_from=None
            )

    def copy(self, src: PathArg, dst: PathArg, *, overwrite: bool = False) -> None:
        """Copy a regular file; the destination is written atomically (spec 6.3)."""
        plan = self._authorize("copy", src, dst, overwrite=overwrite)
        s, t = plan.src, plan.dst
        assert s is not None and t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if not s.exists:
                raise FileNotFoundError(2, "not found")
            if s.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            if t.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            if t.exists and not overwrite:
                raise FileExistsError(17, "already exists")
            sd, sname = self._open_parent(s)
            with sd:
                dd, dname = self._open_parent(t)
                with dd:
                    if t.root.is_file:
                        fd = sd.open(sname, os.O_RDONLY | _O_BINARY)
                        with os.fdopen(fd, "rb") as f:
                            self._write_in_place(
                                dd,
                                dname,
                                iter(lambda: f.read(_CHUNK), b""),
                                dd.stat(dname) is not None,
                                True,
                            )
                    else:
                        replace = overwrite and (t.exists or bool(t.root.perms & Perm.MODIFY))
                        self._copy_between(sd, sname, dd, dname, replace=replace, fsync=True)
        self._apply_quota(plan)

    def rename(self, src: PathArg, dst: PathArg, *, overwrite: bool = False) -> None:
        """Move a file, link or directory; never copies across volumes (spec 6.3)."""
        plan = self._authorize("rename", src, dst, overwrite=overwrite)
        s, t = plan.src, plan.dst
        assert s is not None and t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if not s.exists:
                raise FileNotFoundError(2, "not found")
            if t.exists:
                if not overwrite:
                    raise FileExistsError(17, "already exists")
                if t.kind == "dir":
                    raise IsADirectoryError(21, "is a directory")
                if s.kind == "dir":
                    raise FileExistsError(17, "a directory cannot replace a file")
            sd, sname = self._open_parent(s)
            with sd:
                dd, dname = self._open_parent(t)
                with dd:
                    replace = overwrite and (t.exists or bool(t.root.perms & Perm.MODIFY))
                    sd.rename(sname, dd, dname, replace)
        if s.kind == "dir":
            self._forget_usage(s.path, t.path)
        else:
            self._apply_quota(plan)

    # -----------------------------------------------------------------------------------------
    # Deleting

    def _trash_name(self, name: str) -> str:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        return f"{stamp}-{secrets.token_hex(3)}-{name}"

    def _open_trash(self) -> Any:
        trash = self._trash
        assert trash is not None
        t = self._resolve(trash, self._roots)
        if not t.root.perms & Perm.CREATE:
            raise _Rejected("permission-missing", "trash_dir", path=t.path)
        if t.st is None:
            self._ensure_rel(t.root, t.rel)
        return self._open_as_dir(t)

    def _move_to_trash(self, d: Any, name: str) -> None:
        with self._open_trash() as trash:
            d.rename(name, trash, self._trash_name(name), False)

    def _use_trash(self, permanent: bool) -> bool:
        return self._trash is not None and not permanent

    def delete_file(self, path: PathArg, *, permanent: bool = False) -> None:
        """Delete a file or link (spec 6.4); with a trash directory it is moved there."""
        plan = self._authorize("delete_file", path)
        t = plan.src
        assert t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if not t.exists:
                raise FileNotFoundError(2, "not found")
            if t.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            d, name = self._open_parent(t)
            with d:
                if self._use_trash(permanent):
                    self._move_to_trash(d, name)
                else:
                    d.unlink(name)
        if self._use_trash(permanent):
            self._forget_usage(t.path, self._trash or t.path)
        else:
            self._usage_delta(t.path, -t.size)

    def _usage_delta(self, path: str, delta: int) -> None:
        with self._lock:
            for root in self._quota_roots(path):
                if root.usage is not None:
                    root.usage = max(0, root.usage + delta)

    def delete_dir(self, path: PathArg, *, permanent: bool = False) -> None:
        """Delete an empty directory; one holding only the ownership marker counts as empty."""
        plan = self._authorize("delete_dir", path, permanent=permanent)
        t = plan.src
        assert t is not None
        if self.dry_run:
            return
        with self._acting(plan):
            if not t.exists:
                raise FileNotFoundError(2, "not found")
            if t.kind != "dir":
                raise NotADirectoryError(20, "not a directory")
            with self._open_as_dir(t) as sub:
                entries = sub.entries()
                others = [e for e in entries if not (e[0] == MARKER_NAME and e[1] == "file")]
                if others:
                    raise OSError(errno.ENOTEMPTY, "directory not empty")
                if len(entries) != len(others) and not self._use_trash(permanent):
                    sub.unlink(MARKER_NAME)
            d, name = self._open_parent(t)
            with d:
                if self._use_trash(permanent):
                    self._move_to_trash(d, name)
                else:
                    d.rmdir(name)

    def delete_tree(
        self,
        path: PathArg,
        *,
        max_files: int | None = None,
        max_bytes: int | None = None,
        require_marker: bool | None = None,
        contents_only: bool = False,
        missing_ok: bool = False,
        permanent: bool = False,
    ) -> DeleteStats:
        """Delete recursively without following links, all-or-nothing by policy (spec 6.4)."""
        plan = self._authorize(
            "delete_tree", path, contents_only=contents_only, permanent=permanent
        )
        t = plan.src
        assert t is not None
        limit_files = self.max_delete_files if max_files is None else max_files
        limit_bytes = self.max_delete_bytes if max_bytes is None else max_bytes
        need_marker = self.require_marker if require_marker is None else require_marker
        roots = self._roots
        trash = self._use_trash(permanent)
        with self._acting(plan):
            if not t.exists:
                if missing_ok:
                    return DeleteStats(0, 0, 0)
                raise FileNotFoundError(2, "not found")
            if t.kind != "dir":
                stats = DeleteStats(1, 0, t.size)
                if stats.files > limit_files or stats.bytes > limit_bytes:
                    raise _Rejected("delete-limit-exceeded", path=t.path)
                if self.dry_run:
                    return stats
                d, name = self._open_parent(t)
                with d:
                    if trash:
                        self._move_to_trash(d, name)
                    else:
                        d.unlink(name)
                self._forget_usage(t.path)
                return stats

            def check(entry: str, kind: Kind, size: int, counter: _Counter) -> None:
                match = self._match(entry, roots)
                if match is None:
                    raise _Rejected("outside-roots", path=entry)
                root, rel = match
                if self._denied(root, rel):
                    raise _Rejected("denied-by-pattern", path=entry)
                if not root.perms & Perm.DELETE:
                    raise _Rejected("permission-missing", path=entry)
                if kind == "dir":
                    counter.dirs += 1
                else:
                    counter.files += 1
                    counter.bytes += size
                if counter.files > limit_files or counter.bytes > limit_bytes:
                    raise _Rejected(
                        "delete-limit-exceeded",
                        f"more than {limit_files} files or {limit_bytes} bytes",
                        path=t.path,
                    )

            def walk(d: Any, at: str, delete: bool, counter: _Counter) -> None:
                for name, kind, size in d.entries():
                    entry = P.join(at, name)
                    check(entry, kind, size, counter)
                    if kind == "dir":
                        with d.open_dir(name) as sub:
                            walk(sub, entry, delete, counter)
                        if delete:
                            d.rmdir(name)
                    elif delete:
                        d.unlink(name)

            with self._open_as_dir(t) as top:
                if need_marker:
                    st = top.stat(MARKER_NAME)
                    if st is None or B.kind_of(st) != "file":
                        raise _Rejected("marker-missing", path=t.path)
                scan = _Counter(dirs=0 if contents_only else 1)
                walk(top, t.path, False, scan)
                stats = DeleteStats(scan.files, scan.dirs, scan.bytes)
                if self.dry_run:
                    return stats
                if trash:
                    if contents_only:
                        for name, _kind, _size in top.entries():
                            self._move_to_trash(top, name)
                else:
                    done = _Counter(dirs=0 if contents_only else 1)
                    walk(top, t.path, True, done)
                    stats = DeleteStats(done.files, done.dirs, done.bytes)
            if not contents_only:
                d, name = self._open_parent(t)
                with d:
                    if trash:
                        self._move_to_trash(d, name)
                    else:
                        d.rmdir(name)
        self._forget_usage(t.path, *(p for p in (self._trash,) if p and trash))
        return stats

    # -----------------------------------------------------------------------------------------
    # Streams

    def open(
        self,
        path: PathArg,
        mode: str = "rb",
        *,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
        buffering: int = -1,
    ) -> IO[Any]:
        """Open a file through the guard (spec 6.5); binary unless ``mode`` lacks ``b``."""
        base, binary = _parse_mode(mode)
        plan = self._authorize("open", path, mode=base)
        t = plan.src
        assert t is not None
        py_mode = {"r": "r", "w": "w", "a": "a", "x": "w", "r+": "r+"}[base] + (
            "b" if binary else ""
        )
        if self.dry_run and base != "r":
            null_mode = py_mode.replace("r+", "w")
            if binary:
                return open(B.null_device(), null_mode, buffering)
            return open(B.null_device(), null_mode, buffering, encoding, errors, newline)
        with self._acting(plan):
            if t.kind == "dir":
                raise IsADirectoryError(21, "is a directory")
            exists = t.exists
            if base in ("r", "r+") and not exists:
                raise FileNotFoundError(2, "not found")
            if base == "x" and exists:
                raise FileExistsError(17, "already exists")
            flags = {
                "r": os.O_RDONLY,
                "w": os.O_WRONLY,
                "a": os.O_WRONLY | os.O_APPEND,
                "x": os.O_WRONLY,
                "r+": os.O_RDWR,
            }[base] | _O_BINARY
            if base == "x" or (base in ("w", "a") and not exists):
                flags |= os.O_CREAT | os.O_EXCL
            elif base == "w":
                # Only existing files are truncated; Landlock checks O_TRUNC as TRUNCATE.
                flags |= os.O_TRUNC
            d, name = self._open_parent(t)
            with d:
                fd = d.open(name, flags, 0o666)
        if binary:
            return os.fdopen(fd, py_mode, buffering)
        return os.fdopen(fd, py_mode, buffering, encoding, errors, newline)

    # -----------------------------------------------------------------------------------------
    # Temp root

    def enable_temp(self) -> str:
        """Create and register a private temp root named ``temp`` (spec 10.6)."""
        with self._lock:
            if self._temp is not None:
                return self._temp
            created = tempfile.mkdtemp(prefix="fsguard-")
            name = "temp"
            if any(r.name == name for r in self._roots):
                name = f"temp-{secrets.token_hex(3)}"
            try:
                self.add_root(created, READ_WRITE, name=name)
            except FsGuardError:
                os.rmdir(created)
                raise
            root = self._root_by_name(name)
            root.owned = True
            self._temp = root.path
            self._temp_finalizer = weakref.finalize(self, _remove_tree_quietly, root.path)
            return root.path

    def temp_file(self, prefix: str = "", suffix: str = "") -> str:
        """Create an empty file in the temp root exclusively and return its path."""
        base = self.enable_temp()
        path = safe_join(base, f"{prefix}{secrets.token_hex(8)}{suffix}")
        plan = self._authorize("temp_file", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            d, name = self._open_parent(t)
            with d:
                os.close(d.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        return t.path

    def temp_dir(self, prefix: str = "") -> str:
        """Create a directory in the temp root and return its path."""
        base = self.enable_temp()
        path = safe_join(base, f"{prefix}{secrets.token_hex(8)}")
        plan = self._authorize("temp_dir", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            d, name = self._open_parent(t)
            with d:
                d.mkdir(name)
        return t.path

    def close(self) -> None:
        """Delete the temp root created by :meth:`enable_temp`, if any."""
        with self._lock:
            temp = self._temp
            if temp is None:
                return
            self._temp = None
            finalizer = self._temp_finalizer
            self._temp_finalizer = None
            for root in self._roots:
                if root.owned:
                    self._roots = tuple(r for r in self._roots if r is not root)
                    break
        if finalizer is not None:
            finalizer()

    def __enter__(self) -> Guard:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -----------------------------------------------------------------------------------------
    # Helpers for callers

    def join(self, root_name: str, *parts: str) -> str:
        """``safe_join`` below the canonical path of the root called ``root_name``."""
        try:
            root = self._root_by_name(root_name)
        except FsGuardError:
            raise make_error(
                "invalid-policy", "safe_join", root_name, None, "no such root"
            ) from None
        return safe_join(root.path, *parts)

    def explain(self, op: str, path: PathArg, target: PathArg | None = None) -> Decision:
        """Say whether an operation would be allowed and why, without changing anything."""
        base, mode = _parse_op(op)
        plan = self._check(base, path, target, mode=mode)
        message = "allowed" if plan.allowed else str(self._error(plan))
        return Decision(
            allowed=plan.allowed,
            code=plan.code,
            op=op,
            path=plan.src.path if plan.src else plan.given,
            target=plan.dst.path if plan.dst else plan.given_target,
            root=plan.root,
            required=perm_names(plan.required),
            granted=perm_names(plan.granted),
            message=message,
        )

    def check(self, op: str, path: PathArg, target: PathArg | None = None) -> None:
        """Raise the error ``explain`` describes; for paths handed to code outside the guard."""
        base, mode = _parse_op(op)
        plan = self._check(base, path, target, mode=mode)
        if not plan.allowed:
            raise self._error(plan)

    def refresh_usage(self, root_name: str) -> int:
        """Rescan the usage of a root with a quota and return it in bytes."""
        root = self._root_by_name(root_name)
        with self._lock:
            root.usage = _scan_size(root.path) if not root.is_file else 0
            return root.usage

    def apply_kernel_sandbox(
        self, restrict_reads: bool = False, *, required: bool = False
    ) -> SandboxStatus:
        """Ask the kernel to enforce a coarse copy of the policy (spec 11); irreversible."""
        if sys.platform == "linux":
            from . import _landlock

            rules = [(r.path, r.is_file, r.perms) for r in self._roots]
            status = _landlock.apply(rules, restrict_reads)
        elif sys.platform == "win32":
            status = SandboxStatus(
                False,
                0,
                "Windows has no file-system sandbox a process can apply to itself; "
                "AppContainer can confine child processes",
            )
        else:
            status = SandboxStatus(False, 0, "no supported kernel sandbox on this platform")
        if required and not status.applied:
            raise Unsupported("unsupported", "kernel_sandbox", None, None, status.reason)
        return status


def _parse_mode(mode: str) -> tuple[str, bool]:
    if not isinstance(mode, str):
        raise TypeError("mode must be a string")
    binary = "b" in mode
    core = mode.replace("b", "").replace("t", "")
    if "b" in mode and "t" in mode:
        raise ValueError(f"invalid mode {mode!r}")
    plus = "+" in core
    core = core.replace("+", "")
    if core not in ("r", "w", "a", "x") or (plus and core != "r"):
        raise ValueError(f"unsupported mode {mode!r}; use r, w, a, x or r+")
    return ("r+" if plus else core), binary


def _parse_op(op: str) -> tuple[str, str | None]:
    if op.startswith("open:"):
        mode = op[5:]
        if mode not in _OPEN_MODES:
            raise ValueError(f"unknown open mode in {op!r}")
        return "open", mode
    if op not in _OPS:
        raise ValueError(f"unknown operation {op!r}")
    return op, ("r" if op == "open" else None)


def _scan_size(path: str) -> int:
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(P.ext(current)) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    kind = B.kind_of(st)
                    if kind == "dir":
                        stack.append(P.join(current, entry.name))
                    elif kind == "file":
                        total += st.st_size
        except OSError:
            continue
    return total


__all__ = ["Grant", "Guard"]
