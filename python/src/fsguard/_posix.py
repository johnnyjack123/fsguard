"""POSIX backend: every operation acts relative to directory descriptors opened from the root
one component at a time with O_NOFOLLOW, so no link can redirect it (level "race-free")."""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import errno
import os
import stat
import sys
from typing import Any

from ._errors import _Rejected
from ._paths import IS_LINUX, IS_MACOS, join
from ._types import Kind

assert sys.platform != "win32"

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIR_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC

_libc: Any = None


def _get_libc() -> Any:
    global _libc
    if _libc is None:
        name = ctypes.util.find_library("c") if not IS_LINUX else None
        _libc = ctypes.CDLL(name, use_errno=True)
    return _libc


def kind_of(st: os.stat_result) -> Kind:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        return "link"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    return "other"


def lstat(path: str) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


def stat_follow(path: str) -> os.stat_result | None:
    try:
        return os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None
        raise


def canonical(path: str) -> str:
    """Resolve every link in an existing path; on macOS also take the on-disk letter case."""
    if IS_MACOS:
        import fcntl

        flags = getattr(os, "O_EVTONLY", 0x8000)
        try:
            fd = os.open(path, flags | _O_CLOEXEC)
        except OSError:
            fd = -1
        if fd >= 0:
            try:
                buf = fcntl.fcntl(fd, getattr(fcntl, "F_GETPATH", 50), b"\0" * 1024)
                return os.fsdecode(buf.split(b"\0", 1)[0])
            except OSError:
                pass
            finally:
                os.close(fd)
    return os.path.realpath(path, strict=True)


def canonical_entry(path: str) -> str:
    """The on-disk spelling of an existing entry; a link is not followed.

    Only macOS needs this: its default volumes ignore case, so the typed name may differ from the
    stored one. Linux file systems have a single spelling per entry.
    """
    if not IS_MACOS:
        return path
    import fcntl

    flags = getattr(os, "O_SYMLINK", 0x200000) | getattr(os, "O_EVTONLY", 0x8000)
    try:
        fd = os.open(path, flags | _O_CLOEXEC)
    except OSError:
        return path
    try:
        buf = fcntl.fcntl(fd, getattr(fcntl, "F_GETPATH", 50), b"\0" * 1024)
        return os.fsdecode(buf.split(b"\0", 1)[0]) or path
    except OSError:
        return path
    finally:
        os.close(fd)


def _is_link_at(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


class Dir:
    """An opened directory reached without following links."""

    def __init__(self, fd: int, path: str) -> None:
        self.fd = fd
        self.path = path

    def __enter__(self) -> Dir:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def entries(self) -> list[tuple[str, Kind, int]]:
        out: list[tuple[str, Kind, int]] = []
        with os.scandir(self.fd) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                kind = kind_of(st)
                out.append((entry.name, kind, st.st_size if kind == "file" else 0))
        return out

    def open_dir(self, name: str) -> Dir:
        try:
            fd = os.open(name, _DIR_FLAGS | _O_NOFOLLOW, dir_fd=self.fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK) and _is_link_at(
                self.fd, name
            ):
                raise _Rejected("link-in-path", f"{name!r} is a link") from None
            raise
        return Dir(fd, join(self.path, name))

    def stat(self, name: str) -> os.stat_result | None:
        try:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def open(self, name: str, flags: int, mode: int = 0o666) -> int:
        """Open a file below this directory; the last component is never followed."""
        try:
            fd = os.open(name, flags | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK, mode, dir_fd=self.fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK, errno.EEXIST) and _is_link_at(
                self.fd, name
            ):
                raise _Rejected("link-in-path", f"{name!r} is a link") from None
            raise
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise IsADirectoryError(errno.EISDIR, "is a directory", join(self.path, name))
            if not stat.S_ISREG(st.st_mode):
                raise _Rejected("io-error", "not a regular file")
            if _O_NONBLOCK:
                os.set_blocking(fd, True)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def mkdir(self, name: str) -> None:
        os.mkdir(name, 0o777, dir_fd=self.fd)

    def unlink(self, name: str) -> None:
        os.unlink(name, dir_fd=self.fd)

    def rmdir(self, name: str) -> None:
        try:
            os.rmdir(name, dir_fd=self.fd)
        except OSError as exc:
            if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                raise OSError(errno.ENOTEMPTY, "directory not empty") from None
            raise

    def rename(self, name: str, dst: Dir, dst_name: str, replace: bool) -> None:
        if replace:
            os.replace(name, dst_name, src_dir_fd=self.fd, dst_dir_fd=dst.fd)
            return
        _rename_noreplace(self.fd, name, dst.fd, dst_name)

    def fsync(self) -> None:
        # Some file systems refuse fsync on directories; the data itself is already synced.
        with contextlib.suppress(OSError):
            os.fsync(self.fd)


def _rename_noreplace(src_fd: int, src: str, dst_fd: int, dst: str) -> None:
    libc = _get_libc()
    func = None
    if IS_LINUX:
        func = getattr(libc, "renameat2", None)
        flag = 1  # RENAME_NOREPLACE
    elif IS_MACOS:
        func = getattr(libc, "renameatx_np", None)
        flag = 0x4  # RENAME_EXCL
    if func is not None:
        func.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        func.restype = ctypes.c_int
        if func(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), flag) == 0:
            return
        err = ctypes.get_errno()
        if err not in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise OSError(err, os.strerror(err), dst)
    # No atomic primitive: a hard link fails if the target exists, which keeps files safe.
    st = os.stat(src, dir_fd=src_fd, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        try:
            os.link(src, dst, src_dir_fd=src_fd, dst_dir_fd=dst_fd, follow_symlinks=False)
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                raise
        else:
            os.unlink(src, dir_fd=src_fd)
            return
    try:
        os.stat(dst, dir_fd=dst_fd, follow_symlinks=False)
    except FileNotFoundError:
        os.rename(src, dst, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        return
    raise FileExistsError(errno.EEXIST, "already exists", dst)


def open_trusted_dir(path: str) -> Dir:
    """Open a root (or a root's parent) by path; roots and their ancestors are trusted."""
    return Dir(os.open(path, _DIR_FLAGS), path)


def null_device() -> str:
    return os.devnull


def platform_name() -> str:
    return "macos" if sys.platform == "darwin" else "linux"
