"""fsguard: route every file-system access of a program through registered roots.

Deny by default: a program registers the locations it needs, each with the smallest set of
permissions, and performs all file operations through a :class:`Guard`. Paths are resolved
before every decision, links can never lead out of the roots, recursive deletes never follow
links and stop at a circuit breaker. ``fsguard.testing`` attacks a mirror of a guard's
configuration in a program's own tests. See https://github.com/johnnyjack123/fsguard.
"""

from ._errors import (
    AccessDenied,
    AlreadyExists,
    CrossDevice,
    DirectoryNotEmpty,
    FileSystemError,
    FsGuardError,
    InvalidPath,
    IsADirectory,
    LimitExceeded,
    NotADirectory,
    NotFound,
    PolicyError,
    RaceDetected,
    Unsupported,
)
from ._guard import Grant, Guard
from ._paths import MARKER_NAME, safe_join
from ._types import (
    READ_ONLY,
    READ_WRITE,
    Decision,
    DeleteStats,
    DirEntry,
    Event,
    GuardDescription,
    Metadata,
    Perm,
    RootDescription,
    SandboxStatus,
)

__version__ = "1.0.0"

__all__ = [
    "MARKER_NAME",
    "READ_ONLY",
    "READ_WRITE",
    "AccessDenied",
    "AlreadyExists",
    "CrossDevice",
    "Decision",
    "DeleteStats",
    "DirEntry",
    "DirectoryNotEmpty",
    "Event",
    "FileSystemError",
    "FsGuardError",
    "Grant",
    "Guard",
    "GuardDescription",
    "InvalidPath",
    "IsADirectory",
    "LimitExceeded",
    "Metadata",
    "NotADirectory",
    "NotFound",
    "Perm",
    "PolicyError",
    "RaceDetected",
    "RootDescription",
    "SandboxStatus",
    "Unsupported",
    "__version__",
    "safe_join",
]
