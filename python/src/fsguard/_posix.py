"""POSIX backend: every operation acts relative to directory descriptors opened from the root
one component at a time with O_NOFOLLOW, so no link can redirect it (level "race-free")."""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import errno
import os
import secrets
import stat
import sys
from typing import Any

from ._errors import _Rejected
from ._fold import fold, loose_fold
from ._paths import IS_LINUX, IS_MACOS, join, split
from ._types import Identity, Kind, Stat

assert sys.platform != "win32"

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIR_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC | _O_NONBLOCK
# macOS: open for F_GETPATH without read access; O_SYMLINK opens a link itself.
_O_EVTONLY = getattr(os, "O_EVTONLY", 0x8000)
_O_SYMLINK = getattr(os, "O_SYMLINK", 0x200000)
_F_GETPATH = 50

# Linux: FS_IOC_GETFLAGS = _IOR('f', 1, long); FS_CASEFOLD_FL marks a case-insensitive directory.
_FS_IOC_GETFLAGS = (2 << 30) | (ctypes.sizeof(ctypes.c_long) << 16) | (ord("f") << 8) | 1
_FS_CASEFOLD_FL = 0x40000000
# statfs magic numbers of file systems that ignore case: vfat/msdos, exfat, cifs, smb2, ntfs3,
# ntfs (ntfs-3g reports fuseblk and is not covered).
_CASELESS_FS = frozenset({0x4D44, 0x2011BAB0, 0xFF534D42, 0xFE534D42, 0x7366746E, 0x5346544E})
_STATX_ATTR_MOUNT_ROOT = 0x2000
_AT_SYMLINK_NOFOLLOW = 0x100
_STATX_BASIC_STATS = 0x7FF

_libc: Any = None


def _get_libc() -> Any:
    global _libc
    if _libc is None:
        name = ctypes.util.find_library("c") if not IS_LINUX else None
        _libc = ctypes.CDLL(name, use_errno=True)
    return _libc


def kind_of_mode(mode: int) -> Kind:
    if stat.S_ISLNK(mode):
        return "link"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    return "other"


def to_stat(st: os.stat_result) -> Stat:
    kind = kind_of_mode(st.st_mode)
    return Stat(
        kind=kind,
        size=st.st_size if kind == "file" else 0,
        nlink=st.st_nlink,
        mtime=st.st_mtime,
        readonly=not st.st_mode & stat.S_IWUSR,
        mode=stat.S_IMODE(st.st_mode),
        ident=(st.st_dev, st.st_ino),
    )


def lstat(path: str) -> Stat | None:
    try:
        return to_stat(os.lstat(path))
    except (FileNotFoundError, NotADirectoryError):
        return None


def stat_follow(path: str) -> Stat | None:
    try:
        return to_stat(os.stat(path))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None
        raise


def identity(path: str) -> Identity | None:
    """Device and inode of what ``path`` names, links followed; None if it does not exist."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _getpath_raw(fd: int) -> bytes | None:
    import fcntl

    try:
        buf = fcntl.fcntl(fd, getattr(fcntl, "F_GETPATH", _F_GETPATH), b"\0" * 1024)
    except OSError:
        return None
    return buf.split(b"\0", 1)[0] or None


def _getpath(fd: int) -> str | None:
    raw = _getpath_raw(fd)
    return None if raw is None else os.fsdecode(raw)


def _lock_dir(dir_fd: int) -> None:
    """Wait until no removal of a name in the directory is in progress (Linux, spec 8).

    Removing a name that does not exist takes the directory's lock like any removal; the kernel
    holds that lock while it drops a removed name from its cache, after it lowered the link count.
    """
    probe = ".fsguard-lock-" + secrets.token_hex(16)
    try:
        os.unlink(probe, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise _Rejected("race-detected", f"cannot lock the directory: {exc}") from None
    raise _Rejected("race-detected", f"removed an unexpected entry {probe!r}")


def _check_name_in_place(dir_fd: int, fd: int, name: str) -> None:
    """The file opened as ``name`` below ``dir_fd`` still has that name there (spec 8).

    A process could have linked an outside file into the directory and removed the link again
    after the open, so the link count read 1 while the file lies outside the roots.
    """
    if IS_LINUX:
        _lock_dir(dir_fd)
        try:
            parent = os.readlink(b"/proc/self/fd/%d" % dir_fd)
        except FileNotFoundError:
            # Without /proc the name cannot be checked, a documented residual window; only when
            # /proc/self/fd itself is missing, any other answer fails closed.
            try:
                os.lstat("/proc/self/fd")
            except FileNotFoundError:
                return
            except OSError:
                pass
            raise _Rejected("race-detected", "cannot read the directory's path") from None
        except OSError as exc:
            # Fails closed: renaming the directory's ancestors can push its path past PATH_MAX
            # (ENAMETOOLONG) although /proc is mounted.
            raise _Rejected("race-detected", f"cannot read the directory's path: {exc}") from None
        try:
            actual = os.readlink(b"/proc/self/fd/%d" % fd)
        except OSError:
            raise _Rejected("race-detected", "the opened file has no name") from None
        # One component below the parent, not compared otherwise: a case-insensitive directory
        # may report another spelling. A removed name carries the suffix " (deleted)".
        prefix = (b"" if parent == b"/" else parent) + b"/"
        rest = actual[len(prefix) :] if actual.startswith(prefix) else b""
        removed = rest.endswith(b" (deleted)") and rest != os.fsencode(name)
        if not rest or b"/" in rest or removed:
            raise _Rejected("race-detected", "the opened name was removed or moved")
    elif IS_MACOS:
        # Which name F_GETPATH reports once the opened name was removed is not documented (APFS:
        # ENOENT while another name exists, another of the file's names, or the old path once it
        # has none), so the name is also looked up again and must be the file's only name. Only
        # the directory part of F_GETPATH is compared: APFS may report the name in another case or
        # form.
        opened = _getpath_raw(fd)
        where = _getpath_raw(dir_fd)
        if opened is None or where is None or b"/" not in opened:
            raise _Rejected("race-detected", "the opened name was removed")
        cut = opened.rindex(b"/")
        if (opened[:cut] or b"/") != where:
            raise _Rejected("race-detected", "the opened name was moved")
        try:
            named = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            handle = os.fstat(fd)
        except OSError:
            raise _Rejected("race-detected", "the opened name was removed") from None
        if (named.st_dev, named.st_ino) != (handle.st_dev, handle.st_ino) or named.st_nlink != 1:
            raise _Rejected("race-detected", "the opened name now names another entry")


def _case_insensitive(fd: int) -> bool:
    import fcntl

    buf = bytearray(ctypes.sizeof(ctypes.c_long))
    try:
        fcntl.ioctl(fd, _FS_IOC_GETFLAGS, buf)
        if int.from_bytes(buf[:4], sys.byteorder) & _FS_CASEFOLD_FL:
            return True
    except OSError:
        pass
    statfs = getattr(_get_libc(), "fstatfs", None)
    if statfs is None:
        return False
    raw = ctypes.create_string_buffer(512)
    if statfs(fd, raw) != 0:
        return False
    return (ctypes.c_long.from_buffer(raw).value & 0xFFFFFFFF) in _CASELESS_FS


def _stored_in(dir_fd: int, name: str) -> str:
    """The entry name stored in a case-insensitive directory for ``name``.

    The entry must be the same object. Among several (hard links), only one spelled like
    ``name`` under ``fold`` or full case folding counts, so another hard link of a file is never
    taken for its name; a single entry with that identity is the one the lookup reached, however
    the file system folds.
    """
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return name
    want = fold(name)
    try:
        with os.scandir(dir_fd) as it:
            entries = [(e.name, e.inode()) for e in it]
    except OSError:
        return name
    if any(n == name for n, _ in entries):
        return name
    same: list[str] = []
    for cand, ino in entries:
        # d_ino of a mount point names the covered directory, so a folded name is checked too.
        if ino != st.st_ino and fold(cand) != want:
            continue
        try:
            other = os.stat(cand, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            continue
        if (other.st_dev, other.st_ino) == (st.st_dev, st.st_ino):
            same.append(cand)
    for key in (fold, loose_fold):
        wanted = key(name)
        for cand in same:
            if key(cand) == wanted:
                return cand
    return same[0] if len(same) == 1 else name


def _linux_stored_names(path: str) -> str:
    """Replace every component of an existing, link-free path by its stored name."""
    _, comps = split(path)
    out: list[str] = []
    try:
        fd = os.open("/", _DIR_FLAGS)
    except OSError:
        return path
    try:
        for i, comp in enumerate(comps):
            if _case_insensitive(fd):
                comp = _stored_in(fd, comp)
            out.append(comp)
            if i == len(comps) - 1:
                break
            try:
                nfd = os.open(comp, _DIR_FLAGS | _O_NOFOLLOW, dir_fd=fd)
            except OSError:
                return "/" + "/".join([*out, *comps[i + 1 :]])
            os.close(fd)
            fd = nfd
    finally:
        os.close(fd)
    return "/" + "/".join(out)


def _macos_dir_path(path: str) -> str | None:
    """F_GETPATH of a directory (links followed); None for anything else."""
    try:
        fd = os.open(path, _O_EVTONLY | _O_NONBLOCK | _O_CLOEXEC)
    except OSError:
        return None
    try:
        # F_GETPATH of a file may name another of its hard links; a directory has one name.
        return _getpath(fd) if stat.S_ISDIR(os.fstat(fd).st_mode) else None
    finally:
        os.close(fd)


def canonical(path: str) -> str:
    """Resolve every link in an existing path, with the stored name of every component."""
    if IS_MACOS:
        got = _macos_dir_path(path)
        if got is not None:
            return got
        resolved = os.path.realpath(path, strict=True)
        parent, _, name = resolved.rpartition("/")
        parent = parent or "/"
        parent_c = _macos_dir_path(parent) or parent
        stored = stored_name(parent_c, name) if name else None
        return join(parent_c, stored or name) if name else parent_c
    resolved = os.path.realpath(path, strict=True)
    if IS_LINUX:
        return _linux_stored_names(resolved)
    return resolved


def stored_name(parent: str, name: str) -> str | None:
    """The stored spelling of the entry ``name`` in the canonical directory ``parent``.

    A link is not followed. Returns None if there is no such entry.
    """
    full = join(parent, name)
    try:
        os.lstat(full)
    except OSError:
        return None
    if IS_MACOS:
        try:
            fd = os.open(full, _O_SYMLINK | _O_EVTONLY | _O_NONBLOCK | _O_CLOEXEC)
        except OSError:
            return name
        try:
            got = _getpath(fd)
        finally:
            os.close(fd)
        if got is None:
            return name
        got_parent, _, got_name = got.rpartition("/")
        # F_GETPATH may report another hard link of a file: trust only a name in the same folder
        # that folds like the requested one (APFS folds fully, so full folding decides).
        if not got_name or loose_fold(got_name) != loose_fold(name):
            return name
        if (got_parent or "/") == parent or _same_dir(got_parent or "/", parent):
            return got_name
        return name
    if IS_LINUX:
        try:
            fd = os.open(parent, _DIR_FLAGS)
        except OSError:
            return name
        try:
            if _case_insensitive(fd):
                return _stored_in(fd, name)
        finally:
            os.close(fd)
    return name


def _same_dir(a: str, b: str) -> bool:
    try:
        sa, sb = os.stat(a), os.stat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _statx_mount_root(dir_fd: int, name: str) -> bool:
    """Linux: whether ``name`` is the root of a mount (also a bind mount on the same device)."""
    if not IS_LINUX:
        return False
    func = getattr(_get_libc(), "statx", None)
    if func is None:
        return False
    buf = ctypes.create_string_buffer(256)
    func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    func.restype = ctypes.c_int
    if func(dir_fd, os.fsencode(name), _AT_SYMLINK_NOFOLLOW, _STATX_BASIC_STATS, buf) != 0:
        return False
    attributes = int.from_bytes(buf.raw[8:16], sys.byteorder)
    mask = int.from_bytes(buf.raw[56:64], sys.byteorder)
    return bool(mask & _STATX_ATTR_MOUNT_ROOT and attributes & _STATX_ATTR_MOUNT_ROOT)


def _is_link_at(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _special_at(dir_fd: int, name: str) -> bool:
    try:
        mode = os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
    except OSError:
        return False
    return kind_of_mode(mode) == "other"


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

    def fstat(self) -> Stat:
        return to_stat(os.fstat(self.fd))

    def identity(self) -> Identity:
        st = os.fstat(self.fd)
        return (st.st_dev, st.st_ino)

    def entries(self) -> list[tuple[str, Kind, int]]:
        """Name, kind and size (0 unless a regular file) of every entry."""
        out: list[tuple[str, Kind, int]] = []
        with os.scandir(self.fd) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                kind = kind_of_mode(st.st_mode)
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

    def stat(self, name: str) -> Stat | None:
        try:
            return to_stat(os.stat(name, dir_fd=self.fd, follow_symlinks=False))
        except FileNotFoundError:
            return None

    def is_mount_point(self, name: str) -> bool:
        """Whether the directory ``name`` lies on another device or is a mount point."""
        try:
            st = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if st.st_dev != os.fstat(self.fd).st_dev:
            return True
        return _statx_mount_root(self.fd, name)

    def open(
        self,
        name: str,
        flags: int,
        mode: int = 0o666,
        *,
        check_links: bool = False,
        expect: Identity | None = None,
    ) -> int:
        """Open a regular file below this directory; the last component is never followed.

        The file is opened without blocking and its type (``special-file``) and, with
        ``check_links``, its link count (``hard-link``) are checked on the descriptor. With
        ``expect`` (in-place modifications of an existing file) the descriptor must have that
        identity and its name must still be in place (``race-detected``, spec 8). O_TRUNC is not
        allowed here: callers truncate after the checks.
        """
        assert not flags & os.O_TRUNC
        assert expect is None or (check_links and not flags & os.O_CREAT)
        try:
            fd = os.open(name, flags | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK, mode, dir_fd=self.fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK, errno.EEXIST) and _is_link_at(
                self.fd, name
            ):
                raise _Rejected("link-in-path", f"{name!r} is a link") from None
            if exc.errno in (errno.ENXIO, errno.EOPNOTSUPP, errno.ENODEV) and _special_at(
                self.fd, name
            ):
                raise _Rejected("special-file") from None
            raise
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise IsADirectoryError(errno.EISDIR, "is a directory", join(self.path, name))
            if not stat.S_ISREG(st.st_mode):
                raise _Rejected("special-file")
            if check_links and st.st_nlink > 1:
                raise _Rejected("hard-link", f"{st.st_nlink} links")
            if expect is not None:
                if (st.st_dev, st.st_ino) != expect:
                    raise _Rejected("race-detected", "another file than the one checked")
                _check_name_in_place(self.fd, fd, name)
            if _O_NONBLOCK:
                os.set_blocking(fd, True)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def mkdir(self, name: str, mode: int = 0o777) -> None:
        os.mkdir(name, mode, dir_fd=self.fd)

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


def fchmod(fd: int, mode: int) -> None:
    os.fchmod(fd, mode & 0o777)


def fd_mode(fd: int) -> int:
    return stat.S_IMODE(os.fstat(fd).st_mode) & 0o777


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
    """Open a root (or a root's parent) by path; the caller verifies its identity."""
    return Dir(os.open(path, _DIR_FLAGS), path)


def null_device() -> str:
    return os.devnull


def platform_name() -> str:
    return "macos" if sys.platform == "darwin" else "linux"
