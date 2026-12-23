"""Windows backend.

Below a root every entry is opened with NtCreateFile relative to the handle of its parent
directory, one component at a time and without following reparse points, so a directory swapped
for a junction after the check cannot redirect the operation. Reads, writes, deletes and renames
then act through that handle; renames name their target relative to the destination directory
handle. GetFinalPathNameByHandleW additionally confirms each handle is where the decision expected.
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
from ctypes import wintypes
from typing import Any

from ._errors import _Rejected
from ._paths import ext, join, same_path, strip_verbatim
from ._types import Kind

_k32: Any = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]

_CreateFileW = _k32.CreateFileW
_CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
_CreateFileW.restype = wintypes.HANDLE
_CloseHandle = _k32.CloseHandle
_CloseHandle.argtypes = [wintypes.HANDLE]
_CloseHandle.restype = wintypes.BOOL
_GetFinalPathNameByHandleW = _k32.GetFinalPathNameByHandleW
_GetFinalPathNameByHandleW.argtypes = [
    wintypes.HANDLE,
    wintypes.LPWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
]
_GetFinalPathNameByHandleW.restype = wintypes.DWORD
_GetInfoEx = _k32.GetFileInformationByHandleEx
_GetInfoEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
_GetInfoEx.restype = wintypes.BOOL
_SetInfo = _k32.SetFileInformationByHandle
_SetInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
_SetInfo.restype = wintypes.BOOL
_ntdll: Any = ctypes.WinDLL("ntdll")  # type: ignore[attr-defined,unused-ignore]


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer", ctypes.c_wchar_p),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(_UnicodeString)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


_NtCreateFile = _ntdll.NtCreateFile
_NtCreateFile.argtypes = [
    ctypes.POINTER(wintypes.HANDLE),
    wintypes.DWORD,
    ctypes.POINTER(_ObjectAttributes),
    ctypes.POINTER(_IoStatusBlock),
    ctypes.c_void_p,
    wintypes.ULONG,
    wintypes.ULONG,
    wintypes.ULONG,
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
]
_NtCreateFile.restype = ctypes.c_long
_NtSetInformationFile = _ntdll.NtSetInformationFile
_NtSetInformationFile.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(_IoStatusBlock),
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_int,
]
_NtSetInformationFile.restype = ctypes.c_long
_FileRenameInformation = 10
_FileRenameInformationEx = 65
# STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED
_NT_FALLBACK = (0xC0000003, 0xC000000D, 0xC00000BB)
_RtlNtStatusToDosError = _ntdll.RtlNtStatusToDosError
_RtlNtStatusToDosError.argtypes = [ctypes.c_ulong]
_RtlNtStatusToDosError.restype = wintypes.ULONG

OBJ_CASE_INSENSITIVE = 0x40
FILE_OPEN = 1
FILE_CREATE = 2
FILE_OPEN_IF = 3
FILE_CREATED = 2
FILE_DIRECTORY_FILE = 0x1
FILE_SYNCHRONOUS_IO_NONALERT = 0x20
FILE_OPEN_FOR_BACKUP_INTENT = 0x4000
FILE_OPEN_REPARSE_POINT = 0x00200000
FILE_ATTRIBUTE_NORMAL = 0x80

_INVALID = ctypes.c_void_p(-1).value

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
DELETE = 0x00010000
SYNCHRONIZE = 0x00100000
FILE_READ_ATTRIBUTES = 0x80
FILE_WRITE_ATTRIBUTES = 0x100
FILE_LIST_DIRECTORY = 0x1
SHARE_ALL = 0x1 | 0x2 | 0x4
OPEN_EXISTING = 3
FLAG_BACKUP_SEMANTICS = 0x02000000
FLAG_OPEN_REPARSE_POINT = 0x00200000
ATTR_DIRECTORY = 0x10
ATTR_REPARSE_POINT = 0x400
ATTR_READONLY = 0x1
NAME_SURROGATE = 0x20000000

FileBasicInfo = 0
FileDispositionInfo = 4
FileAttributeTagInfo = 9
FileFullDirectoryInfo = 14
FileFullDirectoryRestartInfo = 15
FileDispositionInfoEx = 21

ERROR_NO_MORE_FILES = 18
_FALLBACK_ERRORS = (1, 50, 87, 124)  # invalid function, not supported, invalid parameter, level

assert sys.platform == "win32"


class _TagInfo(ctypes.Structure):
    _fields_ = [("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD)]


def _err(path: str | None = None) -> OSError:
    code = ctypes.get_last_error()
    exc = ctypes.WinError(code)
    if path is not None:
        exc.filename = path
    return exc


def kind_of(st: os.stat_result) -> Kind:
    attrs = getattr(st, "st_file_attributes", 0)
    tag = getattr(st, "st_reparse_tag", 0)
    if stat.S_ISLNK(st.st_mode) or (attrs & ATTR_REPARSE_POINT and tag & NAME_SURROGATE):
        return "link"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    if stat.S_ISREG(st.st_mode):
        return "file"
    return "other"


def lstat(path: str) -> os.stat_result | None:
    try:
        return os.lstat(ext(path))
    except (FileNotFoundError, NotADirectoryError):
        return None


def stat_follow(path: str) -> os.stat_result | None:
    try:
        return os.stat(ext(path))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        # Unresolvable links (loops, unreachable targets) count as missing.
        if getattr(exc, "winerror", None) in (1920, 1921, 4390, 4392, 4393):
            return None
        raise


def _open(path: str, access: int, disposition: int, flags: int) -> int:
    h = _CreateFileW(ext(path), access, SHARE_ALL, None, disposition, flags, None)
    if h is None or h == _INVALID:
        raise _err(path)
    return int(h)


def _close(h: int) -> None:
    _CloseHandle(h)


def final_path(h: int) -> str | None:
    buf = ctypes.create_unicode_buffer(1024)
    n = _GetFinalPathNameByHandleW(h, buf, len(buf), 0)
    if n > len(buf):
        buf = ctypes.create_unicode_buffer(n + 1)
        n = _GetFinalPathNameByHandleW(h, buf, len(buf), 0)
    if n == 0:
        return None
    return strip_verbatim(buf.value)


def _tag(h: int) -> tuple[int, int]:
    info = _TagInfo()
    if not _GetInfoEx(h, FileAttributeTagInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise _err()
    return info.FileAttributes, info.ReparseTag


def _is_surrogate(attrs: int, tag: int) -> bool:
    return bool(attrs & ATTR_REPARSE_POINT and tag & NAME_SURROGATE)


def _verify(h: int, expected: str) -> None:
    actual = final_path(h)
    # Some file systems cannot report a final path; the open already refused a final link.
    if actual is not None and not same_path(actual, expected):
        raise _Rejected("race-detected", f"opened {actual!r}")


class _BasicInfo(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("FileAttributes", wintypes.DWORD),
    ]


def _delete_handle(h: int) -> None:
    """Delete through the handle; the read-only attribute does not stop it (spec 6.4)."""
    # DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
    flags = wintypes.DWORD(0x1 | 0x2 | 0x10)
    if _SetInfo(h, FileDispositionInfoEx, ctypes.byref(flags), ctypes.sizeof(flags)):
        return
    if ctypes.get_last_error() not in _FALLBACK_ERRORS:
        raise _err()
    # Older Windows or file systems without the Ex class: clear the attribute ourselves.
    attrs, _ = _tag(h)
    if attrs & ATTR_READONLY:
        basic = _BasicInfo(0, 0, 0, 0, (attrs & ~ATTR_READONLY) or FILE_ATTRIBUTE_NORMAL)
        if not _SetInfo(h, FileBasicInfo, ctypes.byref(basic), ctypes.sizeof(basic)):
            raise _err()
    flag = ctypes.c_ubyte(1)
    if not _SetInfo(h, FileDispositionInfo, ctypes.byref(flag), ctypes.sizeof(flag)):
        raise _err()


def _nt_open(
    parent: int, name: str, access: int, disposition: int, options: int = 0
) -> tuple[int, bool]:
    """Open ``name`` inside the directory ``parent`` without following a reparse point.

    Returns the handle and whether the call created the entry.
    """
    buf = ctypes.c_wchar_p(name)
    size = len(name.encode("utf-16-le"))
    us = _UnicodeString(size, size, buf)
    oa = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes), parent, ctypes.pointer(us), OBJ_CASE_INSENSITIVE
    )
    iosb = _IoStatusBlock()
    h = wintypes.HANDLE()
    status = _NtCreateFile(
        ctypes.byref(h),
        access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
        ctypes.byref(oa),
        ctypes.byref(iosb),
        None,
        FILE_ATTRIBUTE_NORMAL,
        SHARE_ALL,
        disposition,
        options
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_OPEN_FOR_BACKUP_INTENT
        | FILE_OPEN_REPARSE_POINT,
        None,
        0,
    )
    if status < 0:
        code = _RtlNtStatusToDosError(status & 0xFFFFFFFF)
        exc = ctypes.WinError(code)
        exc.filename = name
        raise exc
    assert h.value is not None
    return int(h.value), iosb.Information == FILE_CREATED


def _rename_handle(h: int, root: int, name: str, replace: bool) -> None:
    """Rename the entry behind ``h`` to ``name`` inside the directory handle ``root``."""
    size = len(name.encode("utf-16-le"))

    class _RenameInfo(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.ULONG),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.ULONG),
            ("FileName", ctypes.c_wchar * (size // 2 + 1)),
        ]

    info = _RenameInfo()
    info.Flags = (0x1 if replace else 0) | 0x2  # REPLACE_IF_EXISTS, POSIX_SEMANTICS
    info.RootDirectory = root
    info.FileNameLength = size
    info.FileName = name
    iosb = _IoStatusBlock()
    # kernel32's SetFileInformationByHandle rejects a RootDirectory, the NT call accepts it.
    status = _NtSetInformationFile(
        h, ctypes.byref(iosb), ctypes.byref(info), ctypes.sizeof(info), _FileRenameInformationEx
    )
    if status & 0xFFFFFFFF in _NT_FALLBACK:
        info.Flags = 1 if replace else 0  # the union's BOOLEAN ReplaceIfExists
        status = _NtSetInformationFile(
            h, ctypes.byref(iosb), ctypes.byref(info), ctypes.sizeof(info), _FileRenameInformation
        )
    if status < 0:
        exc = ctypes.WinError(_RtlNtStatusToDosError(status & 0xFFFFFFFF))
        exc.filename = name
        raise exc


def canonical(path: str) -> str:
    """Resolve every link and 8.3 name in an existing path via the opened handle."""
    h = _open(path, FILE_READ_ATTRIBUTES, OPEN_EXISTING, FLAG_BACKUP_SEMANTICS)
    try:
        result = final_path(h)
    finally:
        _close(h)
    if result is None:
        raise OSError(f"cannot resolve {path!r}")
    return result


def canonical_entry(path: str) -> str:
    """The on-disk spelling of an existing entry (8.3 names expanded); a link is not followed."""
    try:
        h = _open(
            path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FLAG_BACKUP_SEMANTICS | FLAG_OPEN_REPARSE_POINT,
        )
    except OSError:
        return path
    try:
        result = final_path(h)
    finally:
        _close(h)
    return result if result is not None else path


def _open_dir_handle(path: str, access: int) -> int:
    h = _open(
        path,
        access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        OPEN_EXISTING,
        FLAG_BACKUP_SEMANTICS | FLAG_OPEN_REPARSE_POINT,
    )
    try:
        attrs, tag = _tag(h)
        if _is_surrogate(attrs, tag):
            raise _Rejected("link-in-path", f"{path!r} is a link")
        if not attrs & ATTR_DIRECTORY:
            raise NotADirectoryError(20, "not a directory", path)
        _verify(h, path)
    except BaseException:
        _close(h)
        raise
    return h


class Dir:
    """A directory handle whose location was verified."""

    def __init__(self, handle: int, path: str) -> None:
        self.handle = handle
        self.path = path

    def __enter__(self) -> Dir:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self.handle:
            _close(self.handle)
            self.handle = 0

    def entries(self) -> list[tuple[str, Kind, int]]:
        out: list[tuple[str, Kind, int]] = []
        buf = ctypes.create_string_buffer(64 * 1024)
        cls = FileFullDirectoryRestartInfo
        while True:
            if not _GetInfoEx(self.handle, cls, buf, len(buf)):
                if ctypes.get_last_error() == ERROR_NO_MORE_FILES:
                    break
                raise _err(self.path)
            cls = FileFullDirectoryInfo
            raw = buf.raw
            off = 0
            while True:
                nxt = int.from_bytes(raw[off : off + 4], "little")
                size = int.from_bytes(raw[off + 40 : off + 48], "little", signed=True)
                attrs = int.from_bytes(raw[off + 56 : off + 60], "little")
                name_len = int.from_bytes(raw[off + 60 : off + 64], "little")
                ea = int.from_bytes(raw[off + 64 : off + 68], "little")
                name = raw[off + 68 : off + 68 + name_len].decode("utf-16-le", "surrogatepass")
                if name not in (".", ".."):
                    kind: Kind
                    if _is_surrogate(attrs, ea):
                        kind = "link"
                    elif attrs & ATTR_DIRECTORY:
                        kind = "dir"
                    else:
                        kind = "file"
                    out.append((name, kind, size if kind == "file" else 0))
                if nxt == 0:
                    break
                off += nxt
        return out

    def _child(
        self, name: str, access: int, disposition: int = FILE_OPEN, options: int = 0
    ) -> tuple[int, bool, int, int]:
        """Open a child relative to this handle; returns handle, created, attributes, tag."""
        h, created = _nt_open(self.handle, name, access, disposition, options)
        try:
            attrs, tag = _tag(h)
            if not _is_surrogate(attrs, tag):
                _verify(h, join(self.path, name))
        except BaseException:
            if created:
                _delete_handle(h)
            _close(h)
            raise
        return h, created, attrs, tag

    def open_dir(self, name: str) -> Dir:
        path = join(self.path, name)
        h, _, attrs, tag = self._child(name, FILE_LIST_DIRECTORY)
        if _is_surrogate(attrs, tag):
            _close(h)
            raise _Rejected("link-in-path", f"{path!r} is a link")
        if not attrs & ATTR_DIRECTORY:
            _close(h)
            raise NotADirectoryError(20, "not a directory", path)
        return Dir(h, path)

    def stat(self, name: str) -> os.stat_result | None:
        return lstat(join(self.path, name))

    def open(self, name: str, flags: int, mode: int = 0o666) -> int:
        import msvcrt

        path = join(self.path, name)
        accmode = flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR)
        if accmode == os.O_RDWR:
            access = GENERIC_READ | GENERIC_WRITE
        elif accmode == os.O_WRONLY:
            access = GENERIC_WRITE
        else:
            access = GENERIC_READ
        create = bool(flags & os.O_CREAT)
        if create and flags & os.O_EXCL:
            disposition = FILE_CREATE
        elif create:
            disposition = FILE_OPEN_IF
        else:
            disposition = FILE_OPEN
        if create:
            # Lets a file created here be removed again through its handle if it turns out wrong.
            access |= DELETE
        h, created, attrs, tag = self._child(name, access, disposition)
        try:
            if _is_surrogate(attrs, tag):
                raise _Rejected("link-in-path", f"{name!r} is a link")
            if attrs & ATTR_DIRECTORY:
                raise IsADirectoryError(21, "is a directory", path)
            crt = 0
            if accmode == os.O_RDONLY:
                crt |= os.O_RDONLY
            if flags & os.O_APPEND:
                crt |= os.O_APPEND
            fd = msvcrt.open_osfhandle(h, crt)
        except BaseException:
            _close(h)
            raise
        if flags & os.O_TRUNC and not created:
            try:
                os.ftruncate(fd, 0)
            except BaseException:
                os.close(fd)
                raise
        return fd

    def mkdir(self, name: str) -> None:
        h, _, _, _ = self._child(
            name, FILE_LIST_DIRECTORY | DELETE, FILE_CREATE, FILE_DIRECTORY_FILE
        )
        _close(h)

    def _open_for_delete(self, name: str) -> tuple[int, int, int]:
        # FILE_WRITE_ATTRIBUTES lets the fallback clear a read-only attribute before deleting.
        h, _, attrs, tag = self._child(name, DELETE | FILE_WRITE_ATTRIBUTES)
        return h, attrs, tag

    def unlink(self, name: str) -> None:
        h, attrs, tag = self._open_for_delete(name)
        try:
            if attrs & ATTR_DIRECTORY and not _is_surrogate(attrs, tag):
                raise IsADirectoryError(21, "is a directory", join(self.path, name))
            _delete_handle(h)
        finally:
            _close(h)

    def rmdir(self, name: str) -> None:
        h, attrs, tag = self._open_for_delete(name)
        try:
            if not attrs & ATTR_DIRECTORY or _is_surrogate(attrs, tag):
                raise NotADirectoryError(20, "not a directory", join(self.path, name))
            _delete_handle(h)
        finally:
            _close(h)

    def rename(self, name: str, dst: Dir, dst_name: str, replace: bool) -> None:
        h, _, _, _ = self._child(name, DELETE)
        try:
            _rename_handle(h, dst.handle, dst_name, replace)
        finally:
            _close(h)

    def fsync(self) -> None:
        # NTFS has no directory fsync; the rename is journaled.
        pass


def open_trusted_dir(path: str) -> Dir:
    """Open a root (or a root's parent) by path; roots and their ancestors are trusted."""
    return Dir(_open_dir_handle(path, FILE_LIST_DIRECTORY), path)


def null_device() -> str:
    return os.devnull


def platform_name() -> str:
    return "windows"
