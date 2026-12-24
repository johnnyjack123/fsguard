"""The Guard: decisions (spec section 4) and operations (section 6)."""

from __future__ import annotations

import contextlib
import errno
import inspect
import os
import secrets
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
    Unsupported,
    _Rejected,
    make_error,
    os_error_code,
)
from ._fold import fold
from ._json import JsonError
from ._json import loads as strict_json
from ._paths import IS_LINUX, MARKER_NAME, DenyPattern, is_marker_name, safe_join
from ._policy import MARKER_ID, PolicyInvalid, PolicySpec, parse_policy, parse_root
from ._types import (
    READ_ONLY,
    READ_WRITE,
    Decision,
    DeleteStats,
    DirEntry,
    Event,
    GuardDescription,
    Identity,
    Kind,
    Metadata,
    Perm,
    PermsLike,
    RootDescription,
    SandboxStatus,
    Stat,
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
_DEFAULT_MARKER_ID = "fsguard"
_CHUNK = 1 << 20
_O_BINARY = getattr(os, "O_BINARY", 0)
_TEMP_ROOT = "temp"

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
_DELETES = frozenset({"delete_file", "delete_dir", "delete_tree"})


@dataclass(eq=False)
class _Root:
    name: str
    path: str
    prefix: str
    comps: tuple[str, ...]
    folded: tuple[str, ...]
    is_file: bool
    # A directory root's own identity; a file root's parent directory identity (spec 4.4).
    identity: Identity
    perms: Perm
    own_deny: tuple[str, ...]
    deny: tuple[DenyPattern, ...]
    quota: int | None
    backup: bool
    grant: bool = False
    temp: bool = False
    usage: int | None = None

    @property
    def parent_path(self) -> str:
        return P.join_parts(self.prefix, self.comps[:-1])


# A containing root and the relative path below it (spec 4.4).
_Containing = tuple[_Root, tuple[str, ...]]


@dataclass
class _Target:
    norm: str
    path: str
    prefix: str
    comps: tuple[str, ...]
    folded: tuple[str, ...]
    containing: tuple[_Containing, ...]
    st: Stat | None

    @property
    def root(self) -> _Root:
        return self.containing[-1][0]

    @property
    def rel(self) -> tuple[str, ...]:
        return self.containing[-1][1]

    @property
    def kind(self) -> Kind | None:
        return None if self.st is None else self.st.kind

    @property
    def exists(self) -> bool:
        return self.st is not None

    @property
    def size(self) -> int:
        return self.st.size if self.st is not None and self.st.kind == "file" else 0

    @property
    def name(self) -> str:
        return self.comps[-1]


@dataclass
class _Plan:
    op: str
    given: str | None
    given_target: str | None
    src_norm: str | None = None
    dst_norm: str | None = None
    src: _Target | None = None
    dst: _Target | None = None
    code: str = "allowed"
    detail: str | None = None
    denied_side: str | None = None
    root: str | None = None
    required: Perm = Perm.NONE
    granted: Perm = Perm.NONE
    quota: list[tuple[_Root, int]] = field(default_factory=list)
    backup: _Target | None = None
    trash: _Target | None = None
    tree: list[tuple[tuple[str, ...], Kind, int]] | None = None

    @property
    def allowed(self) -> bool:
        return self.code == "allowed"

    def event_path(self) -> str | None:
        if self.src is not None and self.denied_side != "src":
            return self.src.path
        return self.src_norm or self.given

    def event_target(self) -> str | None:
        if self.dst is not None and self.denied_side != "dst":
            return self.dst.path
        return self.dst_norm or self.given_target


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
    """Delete a guard-owned temp root without following links; used by close and finalizers."""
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


def _marker_line(marker_id: str) -> bytes:
    return f"fsguard-owned:{marker_id}\n".encode("ascii")


class Grant:
    """A revocable root, usually a single file the user picked (spec 10.1).

    The root stays registered until :meth:`revoke`, the end of its ``with`` block or
    :meth:`Guard.close`; garbage collection never revokes it.
    """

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
            guard._drop_root(self.name)

    def __enter__(self) -> Grant:
        return self

    def __exit__(self, *exc: object) -> None:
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
        marker_id: str = _DEFAULT_MARKER_ID,
        max_delete_files: int = _DEFAULT_MAX_FILES,
        max_delete_bytes: int = _DEFAULT_MAX_BYTES,
        deny: Iterable[str] = (),
        on_event: Callable[[Event], object] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._roots: tuple[_Root, ...] = ()
        if not isinstance(marker_id, str) or not MARKER_ID.match(marker_id):
            raise make_error(
                "invalid-policy",
                "load_policy",
                None,
                None,
                "marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -",
            )
        try:
            self._global_source = tuple(deny)
            self._global_deny = tuple(DenyPattern(p) for p in self._global_source)
        except (TypeError, ValueError) as exc:
            raise make_error("invalid-policy", "load_policy", None, None, str(exc)) from None
        self.dry_run = dry_run
        self.require_marker = require_marker
        self.marker_id = marker_id
        self.max_delete_files = max_delete_files
        self.max_delete_bytes = max_delete_bytes
        self._hook = on_event
        self._trash: str | None = None
        self._temp: str | None = None
        self._temp_finalizer: weakref.finalize[Any, Any] | None = None
        self._grants: dict[str, Grant] = {}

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
        allow_filesystem_root: bool = False,
    ) -> str:
        """Register a directory or file root and return its name (spec section 2)."""
        return self._register(
            "add_root",
            path,
            perms,
            name=name,
            deny=deny,
            quota_bytes=quota_bytes,
            create=create,
            backup=backup,
            allow_filesystem_root=allow_filesystem_root,
        ).name

    def _register(
        self,
        op: str,
        path: PathArg,
        perms: PermsLike,
        *,
        name: str | None,
        deny: Iterable[str],
        quota_bytes: int | None,
        create: bool,
        backup: bool,
        allow_filesystem_root: bool,
        grant: bool = False,
        temp: bool = False,
    ) -> _Root:
        try:
            given = _fspath(path)
        except TypeError as exc:
            raise make_error("invalid-policy", op, None, None, str(exc)) from None

        def fail(detail: str, code: str = "invalid-policy", where: str | None = None) -> NoReturn:
            raise make_error(code, op, where if where is not None else given, None, detail)

        # Everything that needs no file-system access comes first (spec 2).
        try:
            norm = P.normalize(given)
        except _Rejected as rej:
            fail(rej.detail or rej.code, rej.code)
        try:
            granted = parse_perms(perms)
        except (TypeError, ValueError) as exc:
            fail(str(exc))
        try:
            own = tuple(deny) if not isinstance(deny, str) else (deny,)
            patterns = tuple(DenyPattern(p) for p in own)
        except (TypeError, ValueError) as exc:
            fail(str(exc))
        if quota_bytes is not None and (
            not isinstance(quota_bytes, int) or isinstance(quota_bytes, bool) or quota_bytes < 0
        ):
            fail("quota_bytes must be a non-negative integer")
        if name is not None and (not isinstance(name, str) or not name):
            fail("name must be a non-empty string")
        for flag, label in (
            (create, "create"),
            (backup, "backup"),
            (allow_filesystem_root, "allow_filesystem_root"),
        ):
            if not isinstance(flag, bool):
                fail(f"{label} must be true or false")
        roots = self._roots
        if name is not None and any(r.name == name for r in roots):
            fail(f"a root named {name!r} already exists")
        exists = self._stat_follow(norm, op, given) is not None
        if not exists:
            if not create:
                fail("the root does not exist")
            if self.dry_run:
                fail("a dry-run guard does not create the root")
        planned = self._root_candidate(norm, op, given, exists)
        if P.is_fs_root(planned) and not allow_filesystem_root:
            fail("a file-system root needs allow_filesystem_root")
        root_name = name if name is not None else planned
        if name is None and any(r.name == root_name for r in roots):
            fail(f"a root named {root_name!r} already exists")
        all_deny = patterns + self._global_deny
        self._check_registration_deny(planned, all_deny, roots, given, op)

        created: list[str] = []
        try:
            if not exists:
                created = self._create_dirs(norm, op, given)
            st = self._stat_follow(norm, op, given)
            if st is None:
                fail("the root does not exist")
            if st.kind not in ("dir", "file"):
                fail("the root is neither a directory nor a regular file")
            try:
                canonical = B.canonical(norm)
            except (OSError, ValueError) as exc:
                fail(f"cannot resolve the root: {exc}")
            try:
                P.check_length(canonical)
            except _Rejected as rej:
                fail(rej.detail or rej.code, rej.code)
            prefix, comps = P.split(canonical)
            is_file = st.kind == "file"
            ident_path = P.join_parts(prefix, comps[:-1]) if is_file else canonical
            ident = B.identity(ident_path)
            if ident is None:
                fail("cannot read the identity of the root")
            root = _Root(
                name=name if name is not None else canonical,
                path=canonical,
                prefix=prefix,
                comps=comps,
                folded=tuple(fold(c) for c in comps),
                is_file=is_file,
                identity=ident,
                perms=granted,
                own_deny=own,
                deny=all_deny,
                quota=quota_bytes,
                backup=backup,
                grant=grant,
                temp=temp,
            )
            if canonical != planned:
                if P.is_fs_root(canonical) and not allow_filesystem_root:
                    fail("a file-system root needs allow_filesystem_root")
                self._check_registration_deny(canonical, all_deny, roots, given, op)
            with self._lock:
                current = self._roots
                for other in current:
                    if other.name == root.name:
                        fail(f"a root named {root.name!r} already exists")
                    if (
                        other.is_file == root.is_file
                        and other.identity == root.identity
                        and (not root.is_file or other.comps[-1] == root.comps[-1])
                    ):
                        fail(f"{root.path!r} is already registered as {other.name!r}")
                if current is not roots:
                    self._check_registration_deny(root.path, all_deny, current, given, op)
                self._roots = (*current, root)
            return root
        except BaseException:
            for path_created in reversed(created):
                with contextlib.suppress(OSError):
                    os.rmdir(P.ext(path_created))
            raise

    def _stat_follow(self, norm: str, op: str, given: str) -> Stat | None:
        try:
            return B.stat_follow(norm)
        except _Rejected as rej:
            raise make_error(rej.code, op, given, None, rej.detail) from None
        except OSError as exc:
            raise make_error("invalid-policy", op, given, None, str(exc), exc) from None

    def _root_candidate(self, norm: str, op: str, given: str, exists: bool) -> str:
        """The canonical path a root at ``norm`` will have, computed before anything exists."""
        try:
            if exists:
                return B.canonical(norm)
            return self._canonicalize(norm)
        except _Rejected as rej:
            raise make_error("invalid-policy", op, given, None, rej.detail or rej.code) from None
        except (OSError, ValueError) as exc:
            raise make_error("invalid-policy", op, given, None, str(exc)) from None

    def _check_registration_deny(
        self,
        path: str,
        patterns: Sequence[DenyPattern],
        roots: Sequence[_Root],
        given: str,
        op: str,
    ) -> None:
        """A root must not lie in an area another root denies, nor deny another root (spec 2)."""
        try:
            prefix, comps = P.split(path)
        except _Rejected as rej:
            raise make_error("invalid-policy", op, given, None, rej.detail) from None
        folded = tuple(fold(c) for c in comps)
        cache: dict[str, Identity | None] = {}
        for r, rel in self._containing(prefix, comps, folded, roots, cache):
            if rel and any(p.matches([fold(c) for c in rel]) for p in r.deny):
                raise make_error(
                    "denied-by-pattern", op, given, None, f"inside an area {r.name!r} denies"
                )
        if not patterns:
            return
        ident = B.identity(path)
        for r in roots:
            if len(r.comps) <= len(comps) or not P.lenient_prefix_equal(r.prefix, prefix):
                continue
            if r.folded[: len(comps)] != folded:
                continue
            if ident is not None and B.identity(P.join_parts(r.prefix, r.comps[: len(comps)])) != (
                ident
            ):
                continue
            rel = r.folded[len(comps) :]
            if any(p.matches(rel) for p in patterns):
                raise make_error(
                    "denied-by-pattern", op, given, None, f"its patterns deny the root {r.name!r}"
                )

    def _create_dirs(self, norm: str, op: str, given: str) -> list[str]:
        """Create ``norm`` and its missing parents; returns what was created, outermost first."""
        missing: list[str] = []
        current = norm
        while B.stat_follow(current) is None:
            missing.append(current)
            parent, name = P.split_parent(current)
            if name is None:
                break
            current = parent
        created: list[str] = []
        try:
            for path in reversed(missing):
                try:
                    os.mkdir(P.ext(path))
                except FileExistsError:
                    continue
                created.append(path)
        except OSError as exc:
            for path in reversed(created):
                with contextlib.suppress(OSError):
                    os.rmdir(P.ext(path))
            raise make_error(
                "invalid-policy", op, given, None, f"cannot create the root: {exc}", exc
            ) from None
        return created

    def remove_root(self, name: str) -> None:
        """Unregister the root called ``name``; the temp root cannot be removed this way."""
        with self._lock:
            match = [r for r in self._roots if r.name == name]
            if not match:
                raise make_error("invalid-policy", "remove_root", name, None, "no such root")
            if match[0].temp:
                raise make_error(
                    "invalid-policy", "remove_root", name, None, "close() removes the temp root"
                )
            self._roots = tuple(r for r in self._roots if r.name != name)
            grant = self._grants.pop(name, None)
        if grant is not None:
            grant._active = False

    def _drop_root(self, name: str) -> None:
        with self._lock:
            self._roots = tuple(r for r in self._roots if r.name != name)
            self._grants.pop(name, None)

    def roots(self) -> list[tuple[str, str, tuple[str, ...]]]:
        """The registered roots as (name, canonical path, permission names)."""
        return [(r.name, r.path, perm_names(r.perms)) for r in self._roots]

    def describe(self) -> GuardDescription:
        """The current configuration (spec 2); touches nothing and reports no event."""
        roots = self._roots
        return GuardDescription(
            roots=tuple(
                RootDescription(
                    name=r.name,
                    path=r.path,
                    kind="file" if r.is_file else "dir",
                    perms=perm_names(r.perms),
                    deny=r.own_deny,
                    quota_bytes=r.quota,
                    backup=r.backup,
                    grant=r.grant,
                    temp=r.temp,
                )
                for r in roots
            ),
            dry_run=bool(self.dry_run),
            marker_id=self.marker_id,
            require_marker=bool(self.require_marker),
            max_delete_files=self.max_delete_files,
            max_delete_bytes=self.max_delete_bytes,
            trash_dir=self._trash,
            temp_enabled=self._temp is not None,
            deny=self._global_source,
        )

    def grant(self, path: PathArg, perms: PermsLike = READ_ONLY) -> Grant:
        """Register a one-off root and return a handle that unregisters it (spec 10.1).

        The root stays until the handle is revoked, its ``with`` block ends or the guard is
        closed; garbage collection never revokes it.
        """
        name = f"grant-{secrets.token_hex(6)}"
        root = self._register(
            "grant",
            path,
            perms,
            name=name,
            deny=(),
            quota_bytes=None,
            create=False,
            backup=False,
            allow_filesystem_root=False,
            grant=True,
        )
        handle = Grant(self, name, root.path)
        with self._lock:
            self._grants[name] = handle
        return handle

    def _root_by_name(self, name: str) -> _Root:
        for root in self._roots:
            if root.name == name:
                return root
        raise make_error("invalid-policy", "remove_root", name, None, "no such root")

    def on_event(self, callback: Callable[[Event], object] | None) -> None:
        """Install the audit hook (spec 9.1); ``None`` removes it.

        Raising in the hook vetoes the operation with the hook's exception; returning exactly
        ``False`` (or an awaitable, which a synchronous operation cannot wait for) vetoes it with
        the code ``vetoed``.
        """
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
            target = self._resolve(given, self._roots, {})
            self._deny_check(target)
        except _Rejected as rej:
            raise make_error(
                "invalid-policy", "load_policy", given, None, f"trash_dir: {rej.code}"
            ) from None
        if not target.root.perms & Perm.CREATE or target.root.is_file:
            raise make_error(
                "invalid-policy",
                "load_policy",
                given,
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
        """Build a guard from a policy document (dict or JSON text), spec 10.7.

        Relative root paths need ``base_dir`` (``from_policy_file`` passes the file's folder);
        without it only absolute paths are accepted.
        """
        try:
            doc: Any = strict_json(policy) if isinstance(policy, str) else policy
            base = _fspath(base_dir) if base_dir is not None else None
            spec = parse_policy(doc, vars or {}, base)
        except (JsonError, PolicyInvalid, TypeError, ValueError) as exc:
            raise make_error("invalid-policy", "load_policy", None, None, str(exc)) from None
        except RecursionError:
            raise make_error(
                "invalid-policy", "load_policy", None, None, "nesting too deep"
            ) from None
        return cls._from_spec(spec)

    @classmethod
    def from_policy_file(cls, path: PathArg, vars: Mapping[str, str] | None = None) -> Guard:
        """Load a JSON policy file; relative root paths are resolved against its directory."""
        try:
            file_path = os.path.abspath(_fspath(path))
        except (TypeError, ValueError, OSError) as exc:
            raise make_error("invalid-policy", "load_policy", None, None, str(exc)) from None
        try:
            with open(file_path, "rb") as f:
                raw = f.read()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise make_error("invalid-policy", "load_policy", file_path, None, str(exc)) from None
        return cls.from_policy(text, vars, base_dir=os.path.dirname(file_path))

    @classmethod
    def _from_spec(cls, spec: PolicySpec) -> Guard:
        try:
            guard = cls(
                dry_run=bool(spec.dry_run),
                require_marker=bool(spec.require_marker),
                marker_id=spec.marker_id if spec.marker_id is not None else _DEFAULT_MARKER_ID,
                max_delete_files=(
                    spec.max_delete_files
                    if spec.max_delete_files is not None
                    else _DEFAULT_MAX_FILES
                ),
                max_delete_bytes=(
                    spec.max_delete_bytes
                    if spec.max_delete_bytes is not None
                    else _DEFAULT_MAX_BYTES
                ),
                deny=spec.deny,
            )
        except FsGuardError as exc:
            raise make_error(
                "invalid-policy", "load_policy", None, None, exc.detail or exc.code
            ) from None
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
                    allow_filesystem_root=root.allow_filesystem_root,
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
        except Exception as exc:
            # Spec 7: nothing but invalid-policy may escape from loading a policy.
            guard.close()
            raise make_error(
                "invalid-policy", "load_policy", None, None, f"{type(exc).__name__}: {exc}"
            ) from None
        return guard

    def add_root_from_policy(
        self, root: Mapping[str, Any], vars: Mapping[str, str] | None = None
    ) -> str:
        """Register a root given in policy-document form (same keys as in ``roots``).

        Relative paths are not accepted: there is no policy file to resolve them against.
        """
        try:
            spec = parse_root(dict(root), vars or {}, None)
        except (PolicyInvalid, TypeError, ValueError) as exc:
            raise make_error("invalid-policy", "add_root", None, None, str(exc)) from None
        return self.add_root(
            spec.path,
            spec.perms,
            name=spec.name,
            deny=spec.deny,
            quota_bytes=spec.quota_bytes,
            create=spec.create,
            backup=spec.backup,
            allow_filesystem_root=spec.allow_filesystem_root,
        )

    # -----------------------------------------------------------------------------------------
    # Resolution (spec 4.2 to 4.4)

    def _canonicalize(self, norm: str) -> str:
        """The resolved path ``C`` of spec 4.3: links in the parent followed, stored names."""
        parent, name = P.split_parent(norm)
        if name is None:
            return B.canonical(norm) if B.stat_follow(norm) is not None else norm
        ancestor = parent
        rest: list[str] = []
        while B.stat_follow(ancestor) is None:
            up, comp = P.split_parent(ancestor)
            if comp is None:
                # Not even the volume exists; nothing can be registered there.
                return norm
            rest.insert(0, comp)
            ancestor = up
        try:
            resolved = B.canonical(ancestor)
        except OSError as exc:
            raise _Rejected("io-error", f"cannot resolve {ancestor!r}: {exc}") from None
        if not rest:
            stored = B.stored_name(resolved, name)
            if stored is not None:
                name = stored
        return P.join(resolved, *rest, name)

    def _identity(self, path: str, cache: dict[str, Identity | None]) -> Identity | None:
        if path not in cache:
            cache[path] = B.identity(path)
        return cache[path]

    def _containing(
        self,
        prefix: str,
        comps: tuple[str, ...],
        folded: tuple[str, ...],
        roots: Sequence[_Root],
        cache: dict[str, Identity | None],
    ) -> list[_Containing]:
        """Every root that contains the resolved path, the governing (deepest) one last."""
        out: list[_Containing] = []
        for r in roots:
            k = len(r.comps)
            if r.is_file:
                if len(comps) != k or comps[-1] != r.comps[-1]:
                    continue
            elif len(comps) < k:
                continue
            if r.folded != folded[:k] or not P.lenient_prefix_equal(r.prefix, prefix):
                continue
            where = P.join_parts(prefix, comps[: k - 1] if r.is_file else comps[:k])
            if self._identity(where, cache) != r.identity:
                continue
            out.append((r, comps[k:]))
        out.sort(key=lambda c: len(c[0].comps))
        return out

    def _resolve(
        self, given: str, roots: Sequence[_Root], cache: dict[str, Identity | None]
    ) -> _Target:
        return self._resolve_norm(P.normalize(given), roots, cache)

    def _resolve_norm(
        self, norm: str, roots: Sequence[_Root], cache: dict[str, Identity | None]
    ) -> _Target:
        proc_ok = IS_LINUX and any(P.is_proc(r.path) for r in roots)
        if IS_LINUX and P.is_proc(norm) and not proc_ok:
            raise _Rejected("proc-path")
        path = self._canonicalize(norm)
        P.check_length(path)
        if IS_LINUX and P.is_proc(path) and not proc_ok:
            raise _Rejected("proc-path")
        prefix, comps = P.split(path)
        folded = tuple(fold(c) for c in comps)
        containing = self._containing(prefix, comps, folded, roots, cache)
        if not containing:
            raise _Rejected("outside-roots")
        return _Target(norm, path, prefix, comps, folded, tuple(containing), B.lstat(path))

    @staticmethod
    def _denied_rel(containing: Iterable[_Containing], extra: Sequence[str] = ()) -> bool:
        folded_extra = [fold(c) for c in extra]
        for r, rel in containing:
            if not r.deny:
                continue
            full = [fold(c) for c in rel] + folded_extra
            if full and any(p.matches(full) for p in r.deny):
                return True
        return False

    def _deny_check(self, t: _Target) -> None:
        if (t.comps and is_marker_name(t.comps[-1])) or self._denied_rel(t.containing):
            raise _Rejected("denied-by-pattern")

    def _roots_below(self, t: _Target, roots: Sequence[_Root]) -> bool:
        n = len(t.comps)
        for r in roots:
            if (
                len(r.comps) > n
                and r.folded[:n] == t.folded
                and P.lenient_prefix_equal(r.prefix, t.prefix)
            ):
                return True
        return False

    @staticmethod
    def _is_dir_root(t: _Target) -> bool:
        return any(not r.is_file and not rel for r, rel in t.containing)

    # -----------------------------------------------------------------------------------------
    # Quotas (spec 10.4)

    @staticmethod
    def _quota_roots(t: _Target) -> list[_Root]:
        return [r for r, _ in t.containing if r.quota is not None and not r.is_file]

    def _usage(self, root: _Root) -> int:
        with self._lock:
            if root.usage is None:
                root.usage = _scan_size(root.path)
            return root.usage

    def _check_quota(
        self, plan: _Plan, deltas: Mapping[int, tuple[_Root, int]], explain: bool
    ) -> None:
        for root, delta in deltas.values():
            assert root.quota is not None
            usage = self._usage(root)
            over = usage > root.quota if explain else usage + delta > root.quota
            if over:
                raise _Rejected(
                    "quota-exceeded", f"{root.name}: {usage} + {delta} > {root.quota} bytes"
                )
            plan.quota.append((root, delta))

    @staticmethod
    def _add_delta(
        deltas: dict[int, tuple[_Root, int]], roots: Iterable[_Root], delta: int
    ) -> None:
        for r in roots:
            old = deltas.get(id(r))
            deltas[id(r)] = (r, (old[1] if old else 0) + delta)

    def _apply_quota(self, plan: _Plan) -> None:
        with self._lock:
            for root, delta in plan.quota:
                if root.usage is not None:
                    root.usage = max(0, root.usage + delta)

    def _forget_usage(self, *targets: _Target | None) -> None:
        with self._lock:
            for t in targets:
                if t is None:
                    continue
                for r in self._quota_roots(t):
                    r.usage = None

    # -----------------------------------------------------------------------------------------
    # Decisions (spec 4.5)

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
        explain: bool = False,
    ) -> _Plan:
        roots = self._roots
        given = _fspath(path)
        given_target = _fspath(target) if target is not None else None
        plan = _Plan(op, given, given_target)
        cache: dict[str, Identity | None] = {}
        side = "src"
        try:
            plan.src_norm = P.normalize(given)
            src = plan.src = self._resolve_norm(plan.src_norm, roots, cache)
            plan.root = src.root.name
            plan.granted = src.root.perms
            self._deny_check(src)
            if op == "rename" and src.kind == "dir" and any(r.deny for r, _ in src.containing):
                plan.tree = _subtree(src.path)
                self._tree_denied(src.containing, (), plan.tree)
            side = ""
            trash = self._trash if op in _DELETES and not permanent else None
            # 5. root-protected
            removes_root = op in ("delete_dir", "rename") or (
                op == "delete_tree" and not contents_only
            )
            if removes_root and self._is_dir_root(src):
                raise _Rejected("root-protected", "a registered root")
            if op in ("delete_dir", "delete_tree", "rename") and self._roots_below(src, roots):
                raise _Rejected("root-protected", "a registered root lies below")
            if (
                op in ("delete_dir", "delete_tree")
                and trash is not None
                and P.lenient_within(trash, src.path) is not None
            ):
                raise _Rejected("root-protected", "the trash directory lies inside")
            # 6. link-in-path and 7. special-file
            replaces_src = op in ("append",) or (op == "write" and overwrite)
            content_op = op in ("read", "list_dir", "open", "copy")
            if src.kind == "link" and (content_op or replaces_src):
                raise _Rejected("link-in-path")
            if src.kind == "other" and (content_op or replaces_src):
                raise _Rejected("special-file")
            # A backup copies the old content into a new file, so it also needs read (10.3).
            use_backup = bool(
                op == "write"
                and (src.root.backup if backup is None else backup)
                and overwrite
                and src.kind == "file"
            )
            # 8. permission-missing
            plan.required = required = self._required(op, src, mode, overwrite)
            if trash is not None or use_backup:
                plan.required = required = required | Perm.READ
            if required & ~src.root.perms:
                raise _Rejected("permission-missing")
            # 9. hard-link
            if src.kind == "file" and src.st is not None and src.st.nlink > 1:
                in_place = (
                    op == "append"
                    or (op == "open" and mode in ("w", "a", "r+"))
                    or (op == "write" and overwrite and (not atomic or src.root.is_file))
                )
                if in_place:
                    raise _Rejected("hard-link", f"{src.st.nlink} links")
            # 10. quota-exceeded
            deltas: dict[int, tuple[_Root, int]] = {}
            if op == "write":
                replaced = src.size if overwrite and src.kind == "file" else 0
                self._add_delta(deltas, self._quota_roots(src), size - replaced)
            elif op == "append":
                self._add_delta(deltas, self._quota_roots(src), size)
            elif op == "open" and mode in ("w", "a", "x", "r+"):
                # A stream may write anything: it fails only if a quota is already exceeded.
                self._add_delta(deltas, self._quota_roots(src), 0)
                explain = True
            if op not in ("rename", "copy") and not use_backup and trash is None:
                self._check_quota(plan, deltas, explain)
            # The backup target of a write (spec 10.3).
            if use_backup:
                side = "bak"
                # The derived name gets the shape checks of 4.1 (an overlong .bak name).
                bak_norm = P.normalize(plan.src_norm + ".bak")
                bak = plan.backup = self._resolve_norm(bak_norm, roots, cache)
                self._deny_check(bak)
                side = ""
                if bak.kind == "link":
                    raise _Rejected("link-in-path", "the backup target is a link")
                if bak.kind == "other":
                    raise _Rejected("special-file", "the backup target")
                need = Perm.MODIFY if bak.exists else Perm.CREATE
                if need & ~bak.root.perms:
                    plan.root = bak.root.name
                    plan.required = need
                    plan.granted = bak.root.perms
                    raise _Rejected("permission-missing", "the backup target")
                # A backup onto a file root is written in place (10.3, 4.5 step 9).
                if (
                    bak.root.is_file
                    and bak.kind == "file"
                    and bak.st is not None
                    and bak.st.nlink > 1
                ):
                    raise _Rejected("hard-link", f"the backup target has {bak.st.nlink} links")
                self._add_delta(deltas, self._quota_roots(bak), src.size - bak.size)
                self._check_quota(plan, deltas, explain)
            # The trash target of a delete (spec 10.5).
            if trash is not None:
                side = "trash"
                self._check_trash(plan, src, trash, roots, cache, deltas, explain)
                side = ""
            if given_target is None:
                return plan
            # The destination of copy and rename.
            side = "dst"
            plan.dst_norm = P.normalize(given_target)
            dst = plan.dst = self._resolve_norm(plan.dst_norm, roots, cache)
            self._deny_check(dst)
            if op == "rename" and src.kind == "dir" and any(r.deny for r, _ in dst.containing):
                if plan.tree is None:
                    plan.tree = _subtree(src.path)
                self._tree_denied(dst.containing, (), plan.tree)
            side = ""
            plan.root = dst.root.name
            plan.granted = dst.root.perms
            if op == "rename" and (self._is_dir_root(dst) or self._roots_below(dst, roots)):
                raise _Rejected("root-protected", "a registered root")
            if op == "copy" and overwrite and dst.kind == "link":
                raise _Rejected("link-in-path")
            if op == "copy" and overwrite and dst.kind == "other":
                raise _Rejected("special-file")
            replaces = dst.exists and overwrite
            plan.required = Perm.MODIFY if replaces else Perm.CREATE
            if plan.required & ~dst.root.perms:
                raise _Rejected("permission-missing")
            if (
                op == "copy"
                and dst.root.is_file
                and dst.kind == "file"
                and dst.st is not None
                and dst.st.nlink > 1
                and overwrite
            ):
                raise _Rejected("hard-link", f"{dst.st.nlink} links")
            replaced_dst = dst.size if replaces else 0
            if op == "copy":
                self._add_delta(deltas, self._quota_roots(dst), src.size - replaced_dst)
            else:
                src_q = {id(r) for r in self._quota_roots(src)}
                dst_q = {id(r) for r in self._quota_roots(dst)}
                moved = 0
                if src_q != dst_q:
                    moved = src.size if src.kind != "dir" else _scan_size(src.path)
                for r in self._quota_roots(dst):
                    self._add_delta(deltas, [r], (0 if id(r) in src_q else moved) - replaced_dst)
                for r in self._quota_roots(src):
                    if id(r) not in dst_q:
                        self._add_delta(deltas, [r], -moved)
            self._check_quota(plan, deltas, explain)
        except _Rejected as rej:
            plan.code = rej.code
            plan.detail = rej.detail
            if rej.code == "denied-by-pattern":
                plan.denied_side = side or None
        return plan

    def _tree_denied(
        self,
        containing: Sequence[_Containing],
        prefix: tuple[str, ...],
        tree: Sequence[tuple[tuple[str, ...], Kind, int]],
    ) -> None:
        """Deny check of every entry of a moved directory at a place (spec 6.3, 10.5)."""
        active = [(r, [fold(c) for c in rel] + [fold(c) for c in prefix]) for r, rel in containing]
        active = [(r, rel) for r, rel in active if r.deny]
        if not active:
            return
        for entry, _kind, _size in tree:
            if is_marker_name(entry[-1]):
                continue
            folded = [fold(c) for c in entry]
            for r, rel in active:
                full = rel + folded
                if any(p.matches(full) for p in r.deny):
                    raise _Rejected("denied-by-pattern", "an entry of the moved directory")

    def _trash_name(self, name: str) -> str:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        return P.trash_name(f"{stamp}-{secrets.token_hex(3)}-", name)

    def _check_trash(
        self,
        plan: _Plan,
        src: _Target,
        trash: str,
        roots: Sequence[_Root],
        cache: dict[str, Identity | None],
        deltas: dict[int, tuple[_Root, int]],
        explain: bool,
    ) -> None:
        entry_name = self._trash_name(src.name)
        entry = plan.trash = self._resolve_norm(P.join(trash, entry_name), roots, cache)
        if self._denied_rel(entry.containing):
            raise _Rejected("denied-by-pattern", "at its place in the trash")
        if src.kind == "dir" and any(r.deny for r, _ in entry.containing):
            if plan.tree is None:
                plan.tree = _subtree(src.path)
            self._tree_denied(entry.containing, (), plan.tree)
        if not entry.root.perms & Perm.CREATE or entry.root.is_file:
            plan.root = entry.root.name
            plan.granted = entry.root.perms
            plan.required = Perm.CREATE
            raise _Rejected("permission-missing", "the trash directory")
        src_q = {id(r) for r in self._quota_roots(src)}
        entry_q = {id(r) for r in self._quota_roots(entry)}
        moved = 0
        if src_q != entry_q:
            moved = src.size if src.kind != "dir" else _scan_size(src.path)
        for r in self._quota_roots(entry):
            if id(r) not in src_q:
                self._add_delta(deltas, [r], moved)
        for r in self._quota_roots(src):
            if id(r) not in entry_q:
                self._add_delta(deltas, [r], -moved)
        self._check_quota(plan, deltas, explain)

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
        if op in _DELETES:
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
        result = hook(
            Event(
                op=plan.op,
                path=plan.event_path(),
                target=plan.event_target(),
                allowed=plan.allowed,
                code=plan.code,
                root=plan.root,
                dry_run=bool(self.dry_run),
            )
        )
        if result is False:
            raise make_error(
                "vetoed",
                plan.op,
                plan.src_norm or plan.given,
                plan.dst_norm or plan.given_target,
                "the hook returned False",
            )
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise make_error(
                "vetoed",
                plan.op,
                plan.src_norm or plan.given,
                plan.dst_norm or plan.given_target,
                "an asynchronous hook cannot approve a synchronous operation",
            )

    def _error(self, plan: _Plan) -> FsGuardError:
        return make_error(
            plan.code,
            plan.op,
            plan.src_norm or plan.given,
            plan.dst_norm or plan.given_target,
            plan.detail,
        )

    def _authorize(self, op: str, path: PathArg, target: PathArg | None = None, **kw: Any) -> _Plan:
        plan = self._check(op, path, target, **kw)
        self._event(plan)
        if not plan.allowed:
            raise self._error(plan)
        return plan

    @contextlib.contextmanager
    def _acting(self, plan: _Plan) -> Iterator[None]:
        """Turn OS errors and late rejections into fsguard errors of this operation."""
        src = plan.src_norm or plan.given
        dst = plan.dst_norm or plan.given_target
        try:
            yield
        except _Rejected as rej:
            raise make_error(rej.code, plan.op, src, dst, rej.detail) from None
        except FsGuardError:
            raise
        except OSError as exc:
            raise make_error(os_error_code(exc), plan.op, src, dst, None, exc) from exc
        except ValueError as exc:
            raise make_error("io-error", plan.op, src, dst, str(exc), exc) from exc

    # -----------------------------------------------------------------------------------------
    # Opening directories on the checked location

    def _open_root(self, root: _Root) -> Any:
        """Open a root's directory (a file root's parent) and confirm it is still that object."""
        d = B.open_trusted_dir(root.parent_path if root.is_file else root.path)
        try:
            if d.identity() != root.identity:
                raise _Rejected("race-detected", f"the root {root.name!r} was replaced")
        except BaseException:
            d.close()
            raise
        return d

    def _open_parent(self, t: _Target) -> tuple[Any, str]:
        root, rel = t.root, t.rel
        if root.is_file:
            return self._open_root(root), root.comps[-1]
        if not rel:
            parent, name = P.split_parent(root.path)
            if name is None:
                raise _Rejected("io-error", "cannot act on a volume root itself")
            return B.open_trusted_dir(parent), name
        d = self._open_root(root)
        try:
            for comp in rel[:-1]:
                nd = d.open_dir(comp)
                d.close()
                d = nd
        except BaseException:
            d.close()
            raise
        return d, rel[-1]

    def _open_as_dir(self, t: _Target) -> Any:
        if not t.rel and not t.root.is_file:
            return self._open_root(t.root)
        d, name = self._open_parent(t)
        with d:
            return d.open_dir(name)

    def _ensure_dirs(self, root: _Root, rel: Sequence[str]) -> None:
        """Create the directories ``rel`` below a root, walking without following links."""
        d = self._open_root(root)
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

    def _make_parents(self, t: _Target) -> None:
        if not t.root.is_file and len(t.rel) >= 2:
            self._ensure_dirs(t.root, t.rel[:-1])

    def _atomic_write(
        self,
        d: Any,
        name: str,
        chunks: Iterable[bytes],
        *,
        replace: bool,
        fsync: bool,
        mode: int | None,
    ) -> int:
        """Write a temp file next to ``name`` and rename it over; ``mode`` is set before."""
        tmp = f".{name}.fsguard-{secrets.token_hex(4)}.tmp"
        if P.component_code(tmp, utf8_limit=True) is not None:
            # A name near the length limit leaves no room for the usual temp name.
            tmp = f".fsguard-{secrets.token_hex(8)}.tmp"
        # A private temp file never exposes data, even for a moment (spec 6.2).
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY
        fd = d.open(tmp, flags, 0o600 if mode is not None else 0o666)
        done = False
        written = 0
        try:
            with os.fdopen(fd, "wb") as f:
                for chunk in chunks:
                    f.write(chunk)
                    written += len(chunk)
                f.flush()
                if mode is not None:
                    B.fchmod(f.fileno(), mode)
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

    @staticmethod
    def _open_in_place(
        d: Any, name: str, flags: int, expected: Stat | None, mode: int = 0o666
    ) -> int:
        """Open the entry the decision saw (``expected``) for an in-place modification (spec 8).

        An existing file is opened without O_CREAT and must still be that file under that name
        (gone by then: ``not-found``, nothing is created); a missing one is only created
        exclusively with ``mode``, never by opening what appeared meanwhile.
        """
        if expected is None:
            try:
                return int(d.open(name, flags | os.O_CREAT | os.O_EXCL, mode))
            except FileExistsError:
                raise _Rejected("race-detected", f"{name!r} appeared after the check") from None
            except _Rejected as exc:
                # Dir.open reports a link that appeared at the name as link-in-path; any entry
                # that appeared after the decision saw none is a race (spec 8).
                if exc.code == "link-in-path":
                    raise _Rejected("race-detected", f"{name!r} appeared after the check") from None
                raise
        return int(d.open(name, flags, check_links=True, expect=expected.ident))

    def _write_in_place(
        self,
        d: Any,
        name: str,
        chunks: Iterable[bytes],
        expected: Stat | None,
        fsync: bool,
        mode: int | None = None,
    ) -> None:
        """Write a whole file root in place (6.2); an existing one keeps its mode.

        A copy or backup that creates its file root passes the source's ``mode`` (6.3, 10.3).
        The file is created with 0600 and gets that mode before the first byte, so it is never
        more readable than its source, not even for a moment (6.2).
        """
        # Opened without O_TRUNC: type, link count and identity are checked before truncating.
        create_mode = 0o666 if mode is None else 0o600
        fd = self._open_in_place(d, name, os.O_WRONLY | _O_BINARY, expected, create_mode)
        with os.fdopen(fd, "wb") as f:
            if expected is not None:
                f.truncate(0)
            elif mode is not None:
                B.fchmod(f.fileno(), mode)
            for chunk in chunks:
                f.write(chunk)
            f.flush()
            if fsync:
                os.fsync(f.fileno())

    def _valid_marker(self, d: Any, *, listed: bool = False) -> bool:
        """Whether the open directory holds a valid ownership marker of this guard (10.2).

        ``listed`` says the caller found the name ``.fsguard-owned`` in a listing of ``d``.
        """
        line = _marker_line(self.marker_id)
        try:
            st = d.stat(MARKER_NAME)
            if st is None or st.kind != "file" or st.nlink != 1 or st.size != len(line):
                return False
            # A case-insensitive volume also finds .FSGUARD-OWNED under the marker's name; only
            # the exact stored name counts, which a listing shows.
            if not listed and not any(n == MARKER_NAME for n, _k, _s in d.entries()):
                return False
            fd = d.open(MARKER_NAME, os.O_RDONLY | _O_BINARY, check_links=True)
        except (OSError, _Rejected):
            return False
        with os.fdopen(fd, "rb") as f:
            return f.read(len(line) + 1) == line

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
        """Entries of a directory sorted by name, without denied entries and marker names.

        ``DirEntry.path`` is ``path`` exactly as passed, joined with the stored name (spec 6.1).
        """
        given = _fspath(path)
        plan = self._authorize("list_dir", given)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            if t.st is None:
                raise FileNotFoundError(2, "not found")
            if t.kind != "dir":
                raise NotADirectoryError(20, "not a directory")
            with self._open_as_dir(t) as d:
                raw = d.entries()
        out: list[DirEntry] = []
        for name, kind, _size in raw:
            if is_marker_name(name) or self._denied_rel(t.containing, (name,)):
                continue
            out.append(DirEntry(name, P.caller_join(given, name), kind))
        out.sort(key=lambda e: e.name)
        return out

    def metadata(self, path: PathArg) -> Metadata:
        """Kind, size, modification time and read-only flag; a final link is not followed."""
        plan = self._authorize("metadata", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            if not t.rel and not t.root.is_file:
                with self._open_root(t.root) as d:
                    st: Stat | None = d.fstat()
            else:
                d, name = self._open_parent(t)
                with d:
                    st = d.stat(name)
            if st is None:
                raise FileNotFoundError(2, "not found")
        return Metadata(st.kind, st.size, st.mtime, st.readonly)

    def exists(self, path: PathArg) -> bool:
        """Whether an entry exists (a dangling link does). Outside the roots is an error."""
        plan = self._authorize("exists", path)
        assert plan.src is not None
        return plan.src.exists

    def canonical(self, path: PathArg) -> str:
        """The resolved path of spec 4.3 in the DOS form; needs no permission, reports no event.

        Links in intermediate components are followed, 8.3 names expanded, existing components
        carry their stored spelling and the last component is not followed. Fails like the
        decision up to ``denied-by-pattern``.
        """
        given = _fspath(path)
        norm: str | None = None
        try:
            norm = P.normalize(given)
            t = self._resolve_norm(norm, self._roots, {})
            self._deny_check(t)
        except _Rejected as rej:
            raise make_error(rej.code, "canonical", norm or given, None, rej.detail) from None
        except OSError as exc:
            raise make_error("io-error", "canonical", norm or given, None, None, exc) from exc
        return t.path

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
            if plan.backup is not None and plan.backup.kind == "dir":
                raise IsADirectoryError(21, "the backup target is a directory")
            if create_parents:
                self._make_parents(t)
            d, name = self._open_parent(t)
            with d:
                current = d.stat(name)
                in_place = t.root.is_file or not atomic
                if current is not None:
                    if in_place and t.st is None:
                        # In place, any entry that appeared where the decision saw none is a
                        # race, a link too (spec 8).
                        raise _Rejected("race-detected", f"{name!r} appeared after the check")
                    if not overwrite:
                        raise FileExistsError(17, "already exists")
                    if current.kind == "dir":
                        raise IsADirectoryError(21, "is a directory")
                    if current.kind == "link":
                        raise _Rejected("link-in-path", "the target became a link")
                    if current.kind == "other":
                        raise _Rejected("special-file")
                if plan.backup is not None and current is not None:
                    self._write_backup(d, name, plan.backup)
                if in_place:
                    self._write_in_place(d, name, [payload], t.st, fsync)
                else:
                    # Replacing needs modify: a file that appeared after a create-only
                    # decision is not replaced.
                    replace = overwrite and bool(t.root.perms & Perm.MODIFY)
                    self._atomic_write(
                        d,
                        name,
                        [payload],
                        replace=replace,
                        fsync=fsync,
                        mode=current.mode if current is not None else None,
                    )
        self._apply_quota(plan)

    def _write_backup(self, d: Any, name: str, bak: _Target) -> None:
        """Copy the current file to its backup target: atomically, with the source's mode."""
        fd = d.open(name, os.O_RDONLY | _O_BINARY)
        with os.fdopen(fd, "rb") as src:
            mode = B.fd_mode(src.fileno())
            chunks = iter(lambda: src.read(_CHUNK), b"")
            bd, bname = self._open_parent(bak)
            with bd:
                if bak.root.is_file:
                    self._write_in_place(bd, bname, chunks, bak.st, True, mode)
                else:
                    self._atomic_write(bd, bname, chunks, replace=True, fsync=True, mode=mode)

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
            d, name = self._open_parent(t)
            with d:
                fd = self._open_in_place(d, name, os.O_WRONLY | os.O_APPEND | _O_BINARY, t.st)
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
        """Create a directory (spec 6.2); ``marker`` writes the ownership marker into it."""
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
                    if exist_ok and st is not None and st.kind == "dir":
                        return
                    raise
                if marker:
                    with d.open_dir(name) as nd:
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY
                        fd = nd.open(MARKER_NAME, flags, 0o666)
                        with os.fdopen(fd, "wb") as f:
                            f.write(_marker_line(self.marker_id))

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
                fd = sd.open(sname, os.O_RDONLY | _O_BINARY)
            with os.fdopen(fd, "rb") as f:
                mode = B.fd_mode(f.fileno())
                chunks = iter(lambda: f.read(_CHUNK), b"")
                dd, dname = self._open_parent(t)
                with dd:
                    current = dd.stat(dname)
                    if current is not None:
                        if t.root.is_file and t.st is None:
                            # In place, any entry that appeared where the decision saw none is
                            # a race, a link too (spec 8).
                            raise _Rejected("race-detected", f"{dname!r} appeared after the check")
                        if not overwrite:
                            raise FileExistsError(17, "already exists")
                        if current.kind == "link":
                            raise _Rejected("link-in-path", "the target became a link")
                        if current.kind == "other":
                            raise _Rejected("special-file")
                    if t.root.is_file:
                        self._write_in_place(dd, dname, chunks, t.st, True, mode)
                    else:
                        replace = overwrite and bool(t.root.perms & Perm.MODIFY)
                        self._atomic_write(
                            dd, dname, chunks, replace=replace, fsync=True, mode=mode
                        )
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
            self._forget_usage(s, t)
        else:
            self._apply_quota(plan)

    # -----------------------------------------------------------------------------------------
    # Deleting

    def _move_to_trash(self, d: Any, name: str, entry: _Target) -> None:
        """Move ``name`` from ``d`` to the trash entry checked by the decision."""
        if not entry.root.is_file and len(entry.rel) >= 2:
            self._ensure_dirs(entry.root, entry.rel[:-1])
        td, tname = self._open_parent(entry)
        with td:
            d.rename(name, td, tname, False)

    def delete_file(self, path: PathArg, *, permanent: bool = False) -> None:
        """Delete a file, link or special file (spec 6.4); with a trash it is moved there."""
        plan = self._authorize("delete_file", path, permanent=permanent)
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
                if plan.trash is not None:
                    self._move_to_trash(d, name, plan.trash)
                else:
                    d.unlink(name)
        if plan.trash is not None:
            self._apply_quota(plan)
        else:
            self._usage_delta(t, -t.size)

    def _usage_delta(self, t: _Target, delta: int) -> None:
        with self._lock:
            for root in self._quota_roots(t):
                if root.usage is not None:
                    root.usage = max(0, root.usage + delta)

    def delete_dir(self, path: PathArg, *, permanent: bool = False) -> None:
        """Delete an empty directory; one holding only a valid ownership marker counts as empty."""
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
                if entries and not (
                    len(entries) == 1
                    and entries[0][0] == MARKER_NAME
                    and self._valid_marker(sub, listed=True)
                ):
                    raise OSError(errno.ENOTEMPTY, "directory not empty")
                if entries and plan.trash is None:
                    sub.unlink(MARKER_NAME)
            d, name = self._open_parent(t)
            with d:
                if plan.trash is not None:
                    self._move_to_trash(d, name, plan.trash)
                else:
                    d.rmdir(name)
        if plan.trash is not None:
            self._forget_usage(t, plan.trash)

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
        """Delete recursively without following links or crossing devices (spec 6.4)."""
        plan = self._authorize(
            "delete_tree", path, contents_only=contents_only, permanent=permanent
        )
        t = plan.src
        assert t is not None
        limit_files = self.max_delete_files if max_files is None else max_files
        limit_bytes = self.max_delete_bytes if max_bytes is None else max_bytes
        need_marker = self.require_marker if require_marker is None else require_marker
        trash = plan.trash
        with self._acting(plan):
            if not t.exists:
                if missing_ok:
                    return DeleteStats(0, 0, 0)
                raise FileNotFoundError(2, "not found")
            if t.kind != "dir":
                if need_marker:
                    raise _Rejected("marker-missing", "only a directory can carry the marker")
                stats = DeleteStats(1, 0, t.size)
                if stats.files > limit_files or stats.bytes > limit_bytes:
                    raise _Rejected("delete-limit-exceeded")
                if self.dry_run:
                    return stats
                d, name = self._open_parent(t)
                with d:
                    if trash is not None:
                        self._move_to_trash(d, name, trash)
                    else:
                        d.unlink(name)
                self._forget_usage(t, trash)
                return stats
            if t.rel and not t.root.is_file:
                parent, name = self._open_parent(t)
                with parent:
                    if parent.is_mount_point(name):
                        raise _Rejected("cross-device", "the directory is a mount point")
            # Entries are judged at their place now and, with a trash, at their place there.
            moved_names: dict[str, str] = {}
            trash_dir = [(r, rel[:-1]) for r, rel in trash.containing] if trash is not None else []

            def check(rel: tuple[str, ...], kind: Kind, d: Any) -> None:
                name = rel[-1]
                if is_marker_name(name):
                    valid = name == MARKER_NAME and kind == "file"
                    if valid and self._valid_marker(d, listed=True):
                        return
                    raise _Rejected("denied-by-pattern", "an entry named like the marker")
                if self._denied_rel(t.containing, rel):
                    raise _Rejected("denied-by-pattern", "an entry of the tree")
                if trash is None:
                    return
                if contents_only:
                    first = moved_names.setdefault(rel[0], self._trash_name(rel[0]))
                    where = (first, *rel[1:])
                else:
                    where = (trash.name, *rel)
                if self._denied_rel(trash_dir, where):
                    raise _Rejected("denied-by-pattern", "at its place in the trash")

            def walk(d: Any, rel: tuple[str, ...], delete: bool, counter: _Counter) -> None:
                for name, kind, size in d.entries():
                    entry = (*rel, name)
                    check(entry, kind, d)
                    if kind == "dir":
                        if d.is_mount_point(name):
                            raise _Rejected("cross-device", "a mount point in the tree")
                        counter.dirs += 1
                    else:
                        counter.files += 1
                        counter.bytes += size
                    if counter.files > limit_files or counter.bytes > limit_bytes:
                        raise _Rejected(
                            "delete-limit-exceeded",
                            f"more than {limit_files} files or {limit_bytes} bytes",
                        )
                    if kind == "dir":
                        with d.open_dir(name) as sub:
                            walk(sub, entry, delete, counter)
                    if delete:
                        if kind == "dir":
                            d.rmdir(name)
                        else:
                            d.unlink(name)

            with self._open_as_dir(t) as top:
                if need_marker and not self._valid_marker(top):
                    raise _Rejected("marker-missing")
                scan = _Counter(dirs=0 if contents_only else 1)
                walk(top, (), False, scan)
                stats = DeleteStats(scan.files, scan.dirs, scan.bytes)
                if self.dry_run:
                    return stats
                if trash is not None:
                    if contents_only:
                        for name, _kind, _size in top.entries():
                            entry_name = moved_names.get(name) or self._trash_name(name)
                            self._move_to_trash(top, name, self._trash_entry(trash, entry_name))
                else:
                    done = _Counter(dirs=0 if contents_only else 1)
                    walk(top, (), True, done)
                    stats = DeleteStats(done.files, done.dirs, done.bytes)
            if not contents_only:
                d, name = self._open_parent(t)
                with d:
                    if trash is not None:
                        self._move_to_trash(d, name, trash)
                    else:
                        d.rmdir(name)
        self._forget_usage(t, trash)
        return stats

    @staticmethod
    def _trash_entry(trash: _Target, name: str) -> _Target:
        """The trash target ``trash`` with another entry name (same folder, same roots)."""
        containing = tuple((r, (*rel[:-1], name)) for r, rel in trash.containing)
        comps = (*trash.comps[:-1], name)
        return _Target(
            P.join_parts(trash.prefix, comps),
            P.join_parts(trash.prefix, comps),
            trash.prefix,
            comps,
            (*trash.folded[:-1], fold(name)),
            containing,
            None,
        )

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
        """Open a file through the guard (spec 6.5); binary unless ``mode`` lacks ``b``.

        The file is opened without blocking and without truncation; its type and, for writing
        modes, its link count and that it is the file the decision saw are checked on the
        descriptor before mode ``w`` truncates. A missing file is created exclusively. On
        Windows a file opened in a writing mode cannot be deleted or renamed, by this guard or
        any other program, until the returned stream is closed (spec 8).
        """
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
            d, name = self._open_parent(t)
            with d:
                if base == "r":
                    fd = d.open(name, flags)
                else:
                    # Writing modes: the decision's entry, or a file created exclusively.
                    fd = self._open_in_place(d, name, flags, t.st)
            if base == "w" and exists:
                try:
                    os.ftruncate(fd, 0)
                except BaseException:
                    os.close(fd)
                    raise
        if base != "r":
            # Writes through the stream are not tracked: the next quota check rescans.
            self._forget_usage(t)
        if binary:
            return os.fdopen(fd, py_mode, buffering)
        return os.fdopen(fd, py_mode, buffering, encoding, errors, newline)

    # -----------------------------------------------------------------------------------------
    # Temp root

    def enable_temp(self) -> str:
        """Create and register a private temp root named ``temp`` (spec 10.6)."""
        return self._enable_temp_in(None)

    def _enable_temp_in(self, parent: str | None) -> str:
        # ``parent`` lets the confinement helper keep its mirror guard's temp root in the mirror.
        with self._lock:
            if self._temp is not None:
                return self._temp
            if any(r.name == _TEMP_ROOT for r in self._roots):
                raise make_error(
                    "invalid-policy", "add_root", _TEMP_ROOT, None, "a root named temp exists"
                )
            try:
                # mkdtemp creates the directory exclusively with mode 0700.
                created = tempfile.mkdtemp(prefix="fsguard-", dir=parent)
            except OSError as exc:
                raise make_error("io-error", "add_root", None, None, str(exc), exc) from None
            try:
                root = self._register(
                    "add_root",
                    created,
                    READ_WRITE,
                    name=_TEMP_ROOT,
                    deny=(),
                    quota_bytes=None,
                    create=False,
                    backup=False,
                    allow_filesystem_root=False,
                    temp=True,
                )
            except FsGuardError:
                with contextlib.suppress(OSError):
                    os.rmdir(created)
                raise
            self._temp = root.path
            self._temp_finalizer = weakref.finalize(self, _remove_tree_quietly, root.path)
            return root.path

    def _temp_name(self, op: str, prefix: str, suffix: str) -> str:
        for part in (prefix, suffix):
            if not isinstance(part, str):
                raise make_error("invalid-path", op, None, None, "prefix and suffix must be str")
            if "/" in part or "\\" in part:
                raise make_error(
                    "invalid-path", op, part, None, "prefix and suffix must not contain separators"
                )
            # Each one is validated like one safe_join component (spec 10.6), not only the name.
            if part == "..":
                raise make_error("parent-reference", op, part, None, "invalid prefix or suffix")
            part_code = P.component_code(part, utf8_limit=True) if part else None
            if part_code is not None:
                raise make_error(part_code, op, part, None, "invalid prefix or suffix")
        name = f"{prefix}{secrets.token_hex(8)}{suffix}"
        code = P.component_code(name, utf8_limit=True)
        if code is not None:
            raise make_error(code, op, name, None, "invalid prefix or suffix")
        return name

    def _temp_target(self, op: str, prefix: str, suffix: str) -> str:
        base = self.enable_temp()
        try:
            name = self._temp_name(op, prefix, suffix)
        except FsGuardError as exc:
            # One event per call, also for a refused prefix (spec 9.1).
            plan = _Plan(op, exc.path, None, code=exc.code, detail=exc.detail)
            self._event(plan)
            raise
        return P.join(base, name)

    def temp_file(self, prefix: str = "", suffix: str = "") -> str:
        """Create an empty file (mode 0600) in the temp root exclusively and return its path."""
        path = self._temp_target("temp_file", prefix, suffix)
        plan = self._authorize("temp_file", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            d, name = self._open_parent(t)
            with d:
                os.close(d.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600))
        return t.path

    def temp_dir(self, prefix: str = "") -> str:
        """Create a directory (mode 0700) in the temp root and return its path."""
        path = self._temp_target("temp_dir", prefix, "")
        plan = self._authorize("temp_dir", path)
        t = plan.src
        assert t is not None
        with self._acting(plan):
            d, name = self._open_parent(t)
            with d:
                d.mkdir(name, 0o700)
        return t.path

    def close(self) -> None:
        """Delete the temp root created by :meth:`enable_temp` and revoke every grant."""
        with self._lock:
            temp = self._temp
            self._temp = None
            finalizer = self._temp_finalizer
            self._temp_finalizer = None
            grants = list(self._grants.values())
            self._grants.clear()
            dropped = {g.name for g in grants}
            self._roots = tuple(r for r in self._roots if not r.temp and r.name not in dropped)
        for grant in grants:
            grant._active = False
        if temp is not None and finalizer is not None:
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
        plan = self._check(base, path, target, mode=mode, explain=True)
        message = "allowed" if plan.allowed else str(self._error(plan))
        return Decision(
            allowed=plan.allowed,
            code=plan.code,
            op=op,
            path=plan.event_path(),
            target=plan.event_target(),
            root=plan.root,
            required=perm_names(plan.required),
            granted=perm_names(plan.granted),
            message=message,
        )

    def check(self, op: str, path: PathArg, target: PathArg | None = None) -> None:
        """Raise the error ``explain`` describes; for paths handed to code outside the guard."""
        base, mode = _parse_op(op)
        plan = self._check(base, path, target, mode=mode, explain=True)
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
    """Total size of the regular files below ``path``; links are not followed."""
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(P.ext(current)) as it:
                for entry in it:
                    try:
                        st = B.to_stat(entry.stat(follow_symlinks=False))
                    except OSError:
                        continue
                    if st.kind == "dir":
                        stack.append(P.join(current, entry.name))
                    elif st.kind == "file":
                        total += st.size
        except (OSError, ValueError):
            continue
    return total


def _subtree(path: str) -> list[tuple[tuple[str, ...], Kind, int]]:
    """Every entry below ``path`` as (relative components, kind, size); links not followed."""
    out: list[tuple[tuple[str, ...], Kind, int]] = []
    stack: list[tuple[str, tuple[str, ...]]] = [(path, ())]
    while stack:
        current, rel = stack.pop()
        try:
            with os.scandir(P.ext(current)) as it:
                for entry in it:
                    try:
                        st = B.to_stat(entry.stat(follow_symlinks=False))
                    except OSError:
                        continue
                    entry_rel = (*rel, entry.name)
                    out.append((entry_rel, st.kind, st.size))
                    if st.kind == "dir":
                        stack.append((P.join(current, entry.name), entry_rel))
        except (OSError, ValueError):
            continue
    return out


__all__ = ["Grant", "Guard"]
