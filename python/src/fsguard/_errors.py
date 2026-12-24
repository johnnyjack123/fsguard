"""Error types. Every failure is an FsGuardError carrying a stable kebab-case code."""

from __future__ import annotations

import errno as _errno
from typing import Any

POLICY_CODES = frozenset(
    {
        "outside-roots",
        "permission-missing",
        "denied-by-pattern",
        "link-in-path",
        "special-file",
        "hard-link",
        "proc-path",
        "root-protected",
    }
)
PATH_CODES = frozenset(
    {
        "invalid-path",
        "ambiguous-path",
        "device-namespace",
        "alternate-data-stream",
        "trailing-dot-or-space",
        "device-name",
        "absolute-path",
        "parent-reference",
    }
)
LIMIT_CODES = frozenset({"quota-exceeded", "delete-limit-exceeded", "marker-missing"})
FS_CODES = frozenset(
    {
        "not-found",
        "already-exists",
        "is-a-directory",
        "not-a-directory",
        "directory-not-empty",
        "cross-device",
        "io-error",
    }
)
# "vetoed": the hook returned exactly False or an awaitable; an exception it raises propagates
# unchanged.
OTHER_CODES = frozenset({"race-detected", "invalid-policy", "unsupported", "vetoed"})
ALL_CODES = POLICY_CODES | PATH_CODES | LIMIT_CODES | FS_CODES | OTHER_CODES

REASONS: dict[str, str] = {
    "allowed": "allowed",
    "outside-roots": "outside the registered roots",
    "permission-missing": "permission missing",
    "denied-by-pattern": "matches a deny pattern",
    "link-in-path": "a link is in the way",
    "special-file": "a FIFO, socket or device file is in the way",
    "hard-link": "in-place change of a file with several hard links",
    "proc-path": "paths through /proc are not allowed",
    "root-protected": "a registered root cannot be deleted or moved",
    "invalid-path": "invalid path",
    "ambiguous-path": "drive-relative or rooted path without a drive",
    "device-namespace": "device namespace paths are not allowed",
    "alternate-data-stream": "NTFS alternate data streams are not allowed",
    "trailing-dot-or-space": "a component ends with a dot or a space",
    "device-name": "reserved device name",
    "absolute-path": "absolute path where a relative name is required",
    "parent-reference": "parent reference ('..') where a plain name is required",
    "quota-exceeded": "the root's quota would be exceeded",
    "delete-limit-exceeded": "the delete limit would be exceeded",
    "marker-missing": "the directory has no ownership marker",
    "not-found": "not found",
    "already-exists": "already exists",
    "is-a-directory": "is a directory",
    "not-a-directory": "not a directory",
    "directory-not-empty": "directory not empty",
    "cross-device": "source and destination are on different volumes",
    "io-error": "I/O error",
    "race-detected": "the file system changed between check and use",
    "invalid-policy": "invalid policy",
    "unsupported": "not supported on this platform",
    "vetoed": "vetoed by the audit hook",
}

_ERRNO: dict[str, int] = {
    "not-found": _errno.ENOENT,
    "already-exists": _errno.EEXIST,
    "is-a-directory": _errno.EISDIR,
    "not-a-directory": _errno.ENOTDIR,
    "directory-not-empty": _errno.ENOTEMPTY,
    "cross-device": _errno.EXDEV,
    "outside-roots": _errno.EACCES,
    "permission-missing": _errno.EACCES,
    "denied-by-pattern": _errno.EACCES,
    "link-in-path": _errno.EACCES,
    "special-file": _errno.EACCES,
    "hard-link": _errno.EACCES,
    "proc-path": _errno.EACCES,
    "root-protected": _errno.EACCES,
}


def _fill_os_error(
    exc: OSError, number: int, message: str, path: str | None, target: str | None
) -> None:
    # Lets callers that only know OSError still inspect errno and filename.
    exc.errno = number
    exc.strerror = message
    exc.filename = path
    if target is not None:
        exc.filename2 = target


class FsGuardError(Exception):
    """Base class of all fsguard errors.

    ``code`` is one of the stable codes from the specification (section 7), ``op`` the operation,
    ``path`` and ``target`` the paths involved (resolved where resolution got that far) and
    ``cause`` the underlying OS error, if any.
    """

    code: str
    op: str
    path: str | None
    target: str | None
    detail: str | None
    cause: BaseException | None

    def __init__(
        self,
        code: str,
        op: str,
        path: str | None,
        target: str | None = None,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        reason = REASONS.get(code, code)
        if detail:
            reason = f"{reason} ({detail})"
        where = path if path is not None else ""
        if target is not None:
            where = f"{where} -> {target}"
        message = f"fsguard: {op} {where}: {reason}"
        super().__init__(message)
        self.code = code
        self.op = op
        self.path = path
        self.target = target
        self.detail = detail
        self.cause = cause
        self.message = message
        if isinstance(self, OSError):
            _fill_os_error(self, _ERRNO.get(code, _errno.EIO), message, path, target)
        if cause is not None:
            self.__cause__ = cause

    def __str__(self) -> str:
        return self.message

    def __reduce__(self) -> tuple[Any, ...]:
        return (
            type(self),
            (self.code, self.op, self.path, self.target, self.detail, None),
        )


class AccessDenied(FsGuardError, PermissionError):
    """The policy forbids the operation (outside the roots, missing permission, deny pattern …)."""


class InvalidPath(FsGuardError, ValueError):
    """The path has a shape fsguard rejects before looking at the file system."""


class LimitExceeded(FsGuardError):
    """A quota, the delete circuit breaker or the ownership-marker requirement stopped the call."""


class FileSystemError(FsGuardError, OSError):
    """The operation was allowed but the file system refused or failed it."""


class NotFound(FileSystemError, FileNotFoundError):
    """The path does not exist."""


class AlreadyExists(FileSystemError, FileExistsError):
    """The target exists and the call does not allow replacing it."""


class IsADirectory(FileSystemError, IsADirectoryError):
    """A file was expected but the path is a directory."""


class NotADirectory(FileSystemError, NotADirectoryError):
    """A directory was expected but the path is not one."""


class DirectoryNotEmpty(FileSystemError):
    """The directory still has entries."""


class CrossDevice(FileSystemError):
    """Source and destination lie on different volumes."""


class RaceDetected(FsGuardError):
    """The opened object did not match the checked path."""


class PolicyError(FsGuardError, ValueError):
    """The policy or a registration request is invalid."""


class Unsupported(FsGuardError):
    """The operation is not available on this platform."""


_CLASSES: dict[str, type[FsGuardError]] = {
    "not-found": NotFound,
    "already-exists": AlreadyExists,
    "is-a-directory": IsADirectory,
    "not-a-directory": NotADirectory,
    "directory-not-empty": DirectoryNotEmpty,
    "cross-device": CrossDevice,
    "io-error": FileSystemError,
    "race-detected": RaceDetected,
    "invalid-policy": PolicyError,
    "unsupported": Unsupported,
}


def error_class(code: str) -> type[FsGuardError]:
    """Return the exception class used for ``code``."""
    if code in POLICY_CODES:
        return AccessDenied
    if code in PATH_CODES:
        return InvalidPath
    if code in LIMIT_CODES:
        return LimitExceeded
    return _CLASSES.get(code, FsGuardError)


def make_error(
    code: str,
    op: str,
    path: str | None,
    target: str | None = None,
    detail: str | None = None,
    cause: BaseException | None = None,
) -> FsGuardError:
    """Build the error of the right subclass for ``code``."""
    return error_class(code)(code, op, path, target, detail, cause)


class _Rejected(Exception):
    """Internal: a check failed with ``code``; converted to a public error by the caller."""

    def __init__(self, code: str, detail: str | None = None, path: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail
        self.path = path


def os_error_code(exc: OSError) -> str:
    """Map an OSError to a specification code."""
    if isinstance(exc, FileNotFoundError):
        return "not-found"
    if isinstance(exc, FileExistsError):
        return "already-exists"
    if isinstance(exc, IsADirectoryError):
        return "is-a-directory"
    if isinstance(exc, NotADirectoryError):
        return "not-a-directory"
    en = exc.errno
    if en == _errno.ENOTEMPTY:
        return "directory-not-empty"
    if en == _errno.EXDEV:
        return "cross-device"
    winerror = getattr(exc, "winerror", None)
    if winerror in (2, 3, 161):  # file/path not found, bad pathname
        return "not-found"
    if winerror in (80, 183):  # file exists, already exists
        return "already-exists"
    if winerror == 145:  # directory not empty
        return "directory-not-empty"
    if winerror == 17:  # not same device
        return "cross-device"
    if winerror == 267:  # directory name is invalid
        return "not-a-directory"
    return "io-error"
