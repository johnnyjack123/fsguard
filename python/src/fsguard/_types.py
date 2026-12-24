"""Permission flags and the plain data types returned by the guard."""

from __future__ import annotations

import enum
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, TypeAlias

Kind = Literal["file", "dir", "link", "other"]
# Device and inode on POSIX; volume serial number and file id on Windows (spec 4.4).
Identity: TypeAlias = "tuple[int, ...]"


class Perm(enum.IntFlag):
    """Permissions a root can grant (specification section 3)."""

    NONE = 0
    READ = 1
    CREATE = 2
    MODIFY = 4
    DELETE = 8
    RENAME = 16


READ_ONLY = Perm.READ
READ_WRITE = Perm.READ | Perm.CREATE | Perm.MODIFY | Perm.DELETE | Perm.RENAME

PERM_ORDER: tuple[tuple[str, Perm], ...] = (
    ("read", Perm.READ),
    ("create", Perm.CREATE),
    ("modify", Perm.MODIFY),
    ("delete", Perm.DELETE),
    ("rename", Perm.RENAME),
)
_BY_NAME = dict(PERM_ORDER)

PermsLike: TypeAlias = "Perm | str | Iterable[str | Perm]"


def parse_perms(value: PermsLike) -> Perm:
    """Turn ``Perm``, ``"read-only"``, ``"read-write"``, a permission name or a list into ``Perm``.

    Raises ValueError for unknown names.
    """
    if isinstance(value, Perm):
        return value
    if isinstance(value, str):
        if value == "read-only":
            return READ_ONLY
        if value == "read-write":
            return READ_WRITE
        if value in _BY_NAME:
            return _BY_NAME[value]
        raise ValueError(f"unknown permission {value!r}")
    result = Perm.NONE
    for item in value:
        if isinstance(item, Perm):
            result |= item
        elif isinstance(item, str) and item in _BY_NAME:
            result |= _BY_NAME[item]
        else:
            raise ValueError(f"unknown permission {item!r}")
    return result


def perm_names(perms: Perm) -> tuple[str, ...]:
    """Names of the permissions in ``perms`` in specification order."""
    return tuple(name for name, flag in PERM_ORDER if perms & flag)


@dataclass(frozen=True)
class Stat:
    """Internal: what the guard needs to know about an entry, read without following a link."""

    kind: Kind
    size: int
    nlink: int
    mtime: float
    readonly: bool
    mode: int
    # Device and inode as ``os.stat`` reports them (on Windows volume serial and file id); empty
    # where unknown, which never equals an opened file's identity (spec 8).
    ident: Identity = ()


@dataclass(frozen=True)
class DirEntry:
    """One entry returned by ``Guard.list_dir``."""

    name: str
    path: str
    kind: Kind


@dataclass(frozen=True)
class Metadata:
    """Result of ``Guard.metadata``; a final link is reported as kind ``link``."""

    kind: Kind
    size: int
    modified: float
    readonly: bool


@dataclass(frozen=True)
class DeleteStats:
    """What ``delete_tree`` deleted (or would delete in a dry run)."""

    files: int
    dirs: int
    bytes: int


@dataclass(frozen=True)
class Decision:
    """Result of ``Guard.explain``."""

    allowed: bool
    code: str
    op: str
    path: str | None
    target: str | None
    root: str | None
    required: tuple[str, ...]
    granted: tuple[str, ...]
    message: str


@dataclass(frozen=True)
class Event:
    """Passed to the audit hook once per operation, before the file system is touched."""

    op: str
    path: str | None
    target: str | None
    allowed: bool
    code: str
    root: str | None
    dry_run: bool


@dataclass(frozen=True)
class RootDescription:
    """One root in ``Guard.describe()`` (spec section 2)."""

    name: str
    path: str
    kind: Literal["dir", "file"]
    perms: tuple[str, ...]
    deny: tuple[str, ...]
    quota_bytes: int | None
    backup: bool
    grant: bool
    temp: bool


@dataclass(frozen=True)
class GuardDescription:
    """The configuration of a guard, returned by ``Guard.describe()``; touches nothing."""

    roots: tuple[RootDescription, ...]
    dry_run: bool
    marker_id: str
    require_marker: bool
    max_delete_files: int
    max_delete_bytes: int
    trash_dir: str | None
    temp_enabled: bool
    deny: tuple[str, ...]


@dataclass(frozen=True)
class SandboxStatus:
    """Result of ``Guard.apply_kernel_sandbox``."""

    applied: bool
    abi: int
    reason: str
