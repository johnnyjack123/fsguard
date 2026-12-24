// POSIX backend (Linux, Android, macOS, iOS).
//
// Every operation acts relative to directory descriptors opened from the root one component at a
// time with O_NOFOLLOW, so no link can redirect it (level "race-free"). Files are opened with
// O_NONBLOCK and checked on the descriptor, so a FIFO or device never blocks and is never read or
// written. The calls go to libc through dart:ffi; flag values, errno numbers and struct layouts
// differ between Linux and the Apple platforms and between CPU architectures, hence the tables
// below.

import 'dart:convert' show utf8;
import 'dart:ffi';
import 'dart:math' show Random;
import 'dart:typed_data';

import '../errors.dart';
import '../fold.dart';
import '../paths.dart';
import '../types.dart';
import 'backend.dart';
import 'memory.dart';

Backend createPosixBackend() {
  // Top-level finals are initialized on first use; that lookup must not run between a failed
  // call and reading errno.
  _errno();
  return _PosixBackend();
}

final bool _apple = isMacOS;
final Abi _abi = Abi.current();
final bool _armLinux = !_apple &&
    (_abi == Abi.linuxArm64 ||
        _abi == Abi.linuxArm ||
        _abi == Abi.androidArm64 ||
        _abi == Abi.androidArm);

final class _C {
  static final int oRdonly = 0;
  static final int oWronly = 1;
  static final int oRdwr = 2;
  static final int oNonblock = _apple ? 0x4 : 0x800;
  static final int oAppend = _apple ? 0x8 : 0x400;
  static final int oCreat = _apple ? 0x200 : 0x40;
  static final int oExcl = _apple ? 0x800 : 0x80;
  static final int oNofollow = _apple ? 0x100 : (_armLinux ? 0x8000 : 0x20000);
  static final int oDirectory =
      _apple ? 0x100000 : (_armLinux ? 0x4000 : 0x10000);
  static final int oCloexec = _apple ? 0x1000000 : 0x80000;
  static final int oSymlink = 0x200000; // Apple only
  static final int oEvtonly = 0x8000; // Apple only
  static final int atFdcwd = _apple ? -2 : -100;
  static final int atSymlinkNofollow = _apple ? 0x20 : 0x100;
  static final int atRemovedir = _apple ? 0x80 : 0x200;
  static final int atEmptyPath = 0x1000; // Linux only
  static final int fGetfl = 3;
  static final int fSetfl = 4;
  static final int fGetpath = 50; // Apple only

  static final int eperm = 1;
  static final int enoent = 2;
  static final int eintr = 4;
  static final int enxio = 6;
  static final int eexist = 17;
  static final int exdev = 18;
  static final int enodev = 19;
  static final int enotdir = 20;
  static final int eisdir = 21;
  static final int einval = 22;
  static final int emlink = 31;
  static final int enosys = _apple ? 78 : 38;
  static final int enotempty = _apple ? 66 : 39;
  static final int eloop = _apple ? 62 : 40;
  static final Set<int> enotsup = _apple ? {45, 102} : {95};
}

final int _dirFlags = _C.oRdonly | _C.oDirectory | _C.oCloexec | _C.oNonblock;

// Linux: FS_IOC_GETFLAGS = _IOR('f', 1, long); FS_CASEFOLD_FL marks a case-insensitive directory.
const int _fsIocGetflags = (2 << 30) | (8 << 16) | (0x66 << 8) | 1;
const int _fsCasefoldFl = 0x40000000;
// statfs magic numbers of file systems that ignore case: vfat/msdos, exfat, cifs, smb2, ntfs3,
// ntfs (ntfs-3g reports fuseblk and is not covered).
const Set<int> _caselessFs = {
  0x4D44,
  0x2011BAB0,
  0xFF534D42,
  0xFE534D42,
  0x7366746E,
  0x5346544E
};
const int _statxAttrMountRoot = 0x2000;

final DynamicLibrary _libc = DynamicLibrary.process();

/// The first of [names] that libc exports; Apple's x86_64 libc exports the 64-bit-inode
/// variants of stat and readdir under a `$INODE64` suffix.
String? _symbol(List<String> names) {
  for (final name in names) {
    if (_libc.providesSymbol(name)) return name;
  }
  return null;
}

final Pointer<Int32> Function() _errnoLocation = _apple
    ? _libc.lookupFunction<Pointer<Int32> Function(),
        Pointer<Int32> Function()>('__error', isLeaf: true)
    : (_libc.providesSymbol('__errno_location')
        ? _libc.lookupFunction<Pointer<Int32> Function(),
            Pointer<Int32> Function()>('__errno_location', isLeaf: true)
        : _libc.lookupFunction<Pointer<Int32> Function(),
            Pointer<Int32> Function()>('__errno', isLeaf: true));

int _errno() => _errnoLocation().value;

final int Function(int, Pointer<Uint8>, int, int) _openat =
    _libc.lookupFunction<
        Int32 Function(Int32, Pointer<Uint8>, Int32, VarArgs<(Int32,)>),
        int Function(int, Pointer<Uint8>, int, int)>('openat', isLeaf: true);
final int Function(int) _close =
    _libc.lookupFunction<Int32 Function(Int32), int Function(int)>('close',
        isLeaf: true);
final int Function(int, Pointer<Uint8>, int) _read = _libc.lookupFunction<
    IntPtr Function(Int32, Pointer<Uint8>, IntPtr),
    int Function(int, Pointer<Uint8>, int)>('read', isLeaf: true);
final int Function(int, Pointer<Uint8>, int) _write = _libc.lookupFunction<
    IntPtr Function(Int32, Pointer<Uint8>, IntPtr),
    int Function(int, Pointer<Uint8>, int)>('write', isLeaf: true);
final int Function(int) _fsync =
    _libc.lookupFunction<Int32 Function(Int32), int Function(int)>('fsync');
final int Function(int, int) _fchmod =
    _libc.lookupFunction<Int32 Function(Int32, Uint32), int Function(int, int)>(
        'fchmod',
        isLeaf: true);
final int Function(int, int) _ftruncate =
    _libc.lookupFunction<Int32 Function(Int32, Int64), int Function(int, int)>(
        'ftruncate',
        isLeaf: true);
final int Function(int, int, int) _lseek = _libc.lookupFunction<
    Int64 Function(Int32, Int64, Int32),
    int Function(int, int, int)>('lseek', isLeaf: true);
final int Function(int, Pointer<Uint8>, int) _mkdirat = _libc.lookupFunction<
    Int32 Function(Int32, Pointer<Uint8>, Uint32),
    int Function(int, Pointer<Uint8>, int)>('mkdirat', isLeaf: true);
final int Function(int, Pointer<Uint8>, int) _unlinkat = _libc.lookupFunction<
    Int32 Function(Int32, Pointer<Uint8>, Int32),
    int Function(int, Pointer<Uint8>, int)>('unlinkat', isLeaf: true);
final int Function(int, Pointer<Uint8>, int, Pointer<Uint8>) _renameat =
    _libc.lookupFunction<
            Int32 Function(Int32, Pointer<Uint8>, Int32, Pointer<Uint8>),
            int Function(int, Pointer<Uint8>, int, Pointer<Uint8>)>('renameat',
        isLeaf: true);
final String? _renameExclName =
    _symbol([_apple ? 'renameatx_np' : 'renameat2']);
final int Function(int, Pointer<Uint8>, int, Pointer<Uint8>, int)? _renameExcl =
    _renameExclName == null
        ? null
        : _libc.lookupFunction<
            Int32 Function(
                Int32, Pointer<Uint8>, Int32, Pointer<Uint8>, Uint32),
            int Function(int, Pointer<Uint8>, int, Pointer<Uint8>,
                int)>(_renameExclName!, isLeaf: true);
final int Function(int, Pointer<Uint8>, int, Pointer<Uint8>, int) _linkat =
    _libc.lookupFunction<
        Int32 Function(Int32, Pointer<Uint8>, Int32, Pointer<Uint8>, Int32),
        int Function(int, Pointer<Uint8>, int, Pointer<Uint8>,
            int)>('linkat', isLeaf: true);
final int Function(int) _dup =
    _libc.lookupFunction<Int32 Function(Int32), int Function(int)>('dup',
        isLeaf: true);
final Pointer<Void> Function(int) _fdopendir = _libc
    .lookupFunction<Pointer<Void> Function(Int32), Pointer<Void> Function(int)>(
        _symbol(['fdopendir\$INODE64', 'fdopendir']) ?? 'fdopendir',
        isLeaf: true);
final Pointer<Uint8> Function(Pointer<Void>) _readdir = _libc.lookupFunction<
        Pointer<Uint8> Function(Pointer<Void>),
        Pointer<Uint8> Function(Pointer<Void>)>(
    _symbol(['readdir\$INODE64', 'readdir']) ?? 'readdir',
    isLeaf: true);
final void Function(Pointer<Void>) _rewinddir = _libc
    .lookupFunction<Void Function(Pointer<Void>), void Function(Pointer<Void>)>(
        _symbol(['rewinddir\$INODE64', 'rewinddir']) ?? 'rewinddir',
        isLeaf: true);
final int Function(Pointer<Void>) _closedir = _libc.lookupFunction<
    Int32 Function(Pointer<Void>),
    int Function(Pointer<Void>)>('closedir', isLeaf: true);
final Pointer<Uint8> Function(Pointer<Uint8>, Pointer<Uint8>) _realpath =
    _libc.lookupFunction<
        Pointer<Uint8> Function(Pointer<Uint8>, Pointer<Uint8>),
        Pointer<Uint8> Function(Pointer<Uint8>, Pointer<Uint8>)>(
  _symbol(['realpath\$DARWIN_EXTSN', 'realpath']) ?? 'realpath',
  isLeaf: true,
);
final int Function(Pointer<Uint8>, Pointer<Uint8>, int)? _readlink = _apple
    ? null
    : _libc.lookupFunction<
        IntPtr Function(Pointer<Uint8>, Pointer<Uint8>, IntPtr),
        int Function(
            Pointer<Uint8>, Pointer<Uint8>, int)>('readlink', isLeaf: true);
final int Function(int, int, Pointer<Uint8>)? _fcntlPtr = _apple
    ? _libc.lookupFunction<
        Int32 Function(Int32, Int32, VarArgs<(Pointer<Uint8>,)>),
        int Function(int, int, Pointer<Uint8>)>('fcntl', isLeaf: true)
    : null;
final int Function(int, int, int) _fcntlInt = _libc.lookupFunction<
    Int32 Function(Int32, Int32, VarArgs<(Int32,)>),
    int Function(int, int, int)>('fcntl', isLeaf: true);
final int Function(int, int, Pointer<Uint8>)? _ioctl = _apple
    ? null
    : _libc.lookupFunction<
        Int32 Function(Int32, UnsignedLong, VarArgs<(Pointer<Uint8>,)>),
        int Function(int, int, Pointer<Uint8>)>('ioctl', isLeaf: true);
final String? _fstatfsName = _apple ? null : _symbol(['fstatfs', 'fstatfs64']);
final int Function(int, Pointer<Uint8>)? _fstatfs = _fstatfsName == null
    ? null
    : _libc.lookupFunction<Int32 Function(Int32, Pointer<Uint8>),
        int Function(int, Pointer<Uint8>)>(_fstatfsName!, isLeaf: true);

// stat: statx on Linux (one layout for every architecture), fstatat elsewhere.
final int Function(int, Pointer<Uint8>, int, int, Pointer<Uint8>)? _statx =
    _apple || _symbol(['statx']) == null
        ? null
        : _libc.lookupFunction<
            Int32 Function(
                Int32, Pointer<Uint8>, Int32, Uint32, Pointer<Uint8>),
            int Function(int, Pointer<Uint8>, int, int,
                Pointer<Uint8>)>('statx', isLeaf: true);
final String? _fstatatName =
    _symbol(['fstatat\$INODE64', 'fstatat', 'fstatat64']);
final int Function(int, Pointer<Uint8>, Pointer<Uint8>, int)? _fstatat =
    _fstatatName == null
        ? null
        : _libc.lookupFunction<
            Int32 Function(Int32, Pointer<Uint8>, Pointer<Uint8>, Int32),
            int Function(int, Pointer<Uint8>, Pointer<Uint8>,
                int)>(_fstatatName!, isLeaf: true);
final String? _fstatName = _symbol(['fstat\$INODE64', 'fstat', 'fstat64']);
final int Function(int, Pointer<Uint8>)? _fstat = _fstatName == null
    ? null
    : _libc.lookupFunction<Int32 Function(Int32, Pointer<Uint8>),
        int Function(int, Pointer<Uint8>)>(_fstatName!, isLeaf: true);
bool _statxWorks = true;

const int _sIfmt = 0xF000; // 0170000
const int _sIfdir = 0x4000; // 0040000
const int _sIfreg = 0x8000; // 0100000
const int _sIflnk = 0xA000; // 0120000

Pointer<T> _at<T extends NativeType>(Pointer<NativeType> p, int offset) =>
    Pointer<T>.fromAddress(p.address + offset);

String _codeFor(int e) {
  if (e == _C.enoent) return 'not-found';
  if (e == _C.eexist) return 'already-exists';
  if (e == _C.eisdir) return 'is-a-directory';
  if (e == _C.enotdir) return 'not-a-directory';
  if (e == _C.enotempty) return 'directory-not-empty';
  if (e == _C.exdev) return 'cross-device';
  return 'io-error';
}

Rejected _osError(int e, String? path) =>
    Rejected(_codeFor(e), 'errno $e', path, e);

EntryKind _kindOf(int mode) {
  switch (mode & _sIfmt) {
    case _sIflnk:
      return EntryKind.link;
    case _sIfdir:
      return EntryKind.dir;
    case _sIfreg:
      return EntryKind.file;
    default:
      return EntryKind.other;
  }
}

/// What one stat call reports: the metadata, the identity and the statx attributes.
typedef _Raw = ({StatInfo info, Identity id, int attrs, int attrsMask});

StatInfo _info(int mode, int size, int nlink, int sec, int nsec, Identity id) {
  final kind = _kindOf(mode);
  return StatInfo(
    kind: kind,
    size: kind == EntryKind.file ? size : 0,
    nlink: nlink,
    modified: DateTime.fromMicrosecondsSinceEpoch(sec * 1000000 + nsec ~/ 1000,
        isUtc: true),
    readonly: mode & 0x80 == 0, // S_IWUSR
    mode: mode & 0xFFF,
    id: id,
  );
}

/// glibc's `makedev`, so statx and fstat report the same device number.
int _makedev(int major, int minor) =>
    ((major & 0xfffff000) << 32) |
    ((major & 0xfff) << 8) |
    ((minor & 0xffffff00) << 12) |
    (minor & 0xff);

_Raw _parseStat(Pointer<Uint8> b) {
  if (_apple) {
    final id = (_at<Int32>(b, 0).value, _at<Uint64>(b, 8).value, 0);
    return (
      info: _info(
          _at<Uint16>(b, 4).value,
          _at<Int64>(b, 96).value,
          _at<Uint16>(b, 6).value,
          _at<Int64>(b, 48).value,
          _at<Int64>(b, 56).value,
          id),
      id: id,
      attrs: 0,
      attrsMask: 0,
    );
  }
  final id = (_at<Uint64>(b, 0).value, _at<Uint64>(b, 8).value, 0);
  if (_armLinux || _abi == Abi.linuxRiscv64) {
    return (
      info: _info(
          _at<Uint32>(b, 16).value,
          _at<Int64>(b, 48).value,
          _at<Uint32>(b, 20).value,
          _at<Int64>(b, 88).value,
          _at<Int64>(b, 96).value,
          id),
      id: id,
      attrs: 0,
      attrsMask: 0,
    );
  }
  return (
    info: _info(
        _at<Uint32>(b, 24).value,
        _at<Int64>(b, 48).value,
        _at<Uint64>(b, 16).value,
        _at<Int64>(b, 88).value,
        _at<Int64>(b, 96).value,
        id),
    id: id,
    attrs: 0,
    attrsMask: 0,
  );
}

/// Stats [name] relative to [dirFd]; an empty name stats the descriptor itself.
/// Returns null when nothing exists there (or, with [follow], a link cannot be resolved).
_Raw? _rawStatAt(int dirFd, String name, {bool follow = false}) => scoped((s) {
      final buf = s.alloc<Uint8>(256);
      final cname = s.utf8z(name);
      final emptyPath = name.isEmpty;
      if (_statx != null && _statxWorks) {
        var flags = follow ? 0 : _C.atSymlinkNofollow;
        if (emptyPath) flags |= _C.atEmptyPath;
        final r = _statx!(dirFd, cname, flags, 0x7ff, buf);
        if (r == 0) {
          final Identity id = (
            _makedev(_at<Uint32>(buf, 136).value, _at<Uint32>(buf, 140).value),
            _at<Uint64>(buf, 32).value,
            0
          );
          return (
            info: _info(
                _at<Uint16>(buf, 28).value,
                _at<Uint64>(buf, 40).value,
                _at<Uint32>(buf, 16).value,
                _at<Int64>(buf, 112).value,
                _at<Uint32>(buf, 120).value,
                id),
            id: id,
            attrs: _at<Uint64>(buf, 8).value,
            attrsMask: _at<Uint64>(buf, 56).value,
          );
        }
        final e = _errno();
        if (e != _C.enosys && !_C.enotsup.contains(e)) {
          if (e == _C.enoent || e == _C.enotdir) return null;
          if (follow && e == _C.eloop) return null;
          throw _osError(e, name);
        }
        _statxWorks = false;
      }
      final fstatat = _fstatat;
      final fstat = _fstat;
      final int r;
      if (emptyPath && fstat != null) {
        r = fstat(dirFd, buf);
      } else if (fstatat != null) {
        r = fstatat(dirFd, cname, buf, follow ? 0 : _C.atSymlinkNofollow);
      } else {
        throw Rejected(
            'unsupported', 'this libc has neither statx nor fstatat');
      }
      if (r != 0) {
        final e = _errno();
        if (e == _C.enoent || e == _C.enotdir) return null;
        if (follow && e == _C.eloop) return null;
        throw _osError(e, name);
      }
      return _parseStat(buf);
    });

StatInfo? _statAt(int dirFd, String name, {bool follow = false}) =>
    _rawStatAt(dirFd, name, follow: follow)?.info;

int _openRaw(int dirFd, String name, int flags, int mode) => scoped((s) {
      final cname = s.utf8z(name);
      while (true) {
        final fd = _openat(dirFd, cname, flags, mode);
        if (fd >= 0) return fd;
        final e = _errno();
        if (e == _C.eintr) continue;
        return -e;
      }
    });

String? _getPath(int fd) {
  final fcntl = _fcntlPtr;
  if (fcntl == null) return null;
  return scoped((s) {
    final buf = s.alloc<Uint8>(1024);
    if (fcntl(fd, _C.fGetpath, buf) != 0) return null;
    final value = fromUtf8z(buf, 1024);
    return value.isEmpty ? null : value;
  });
}

/// What F_GETPATH reports for [fd], as raw bytes; null if it fails.
Uint8List? _fcntlPath(int fd) {
  final fcntl = _fcntlPtr;
  if (fcntl == null) return null;
  return scoped((s) {
    const maxPath = 1024; // MAXPATHLEN
    final buf = s.alloc<Uint8>(maxPath);
    if (fcntl(fd, _C.fGetpath, buf) != 0) return null;
    final bytes = buf.asTypedList(maxPath);
    final n = bytes.indexOf(0);
    return n <= 0 ? null : Uint8List.fromList(bytes.sublist(0, n));
  });
}

/// What `/proc/self/fd/<fd>` reads, as raw bytes; null if it cannot be read (no /proc).
(Uint8List?, int) _procFdPath(int fd) {
  final readlink = _readlink;
  if (readlink == null) return (null, 0);
  return scoped((s) {
    final link = s.utf8z('/proc/self/fd/$fd');
    for (var size = 4096; size <= 1 << 16; size *= 4) {
      final buf = s.alloc<Uint8>(size);
      final n = readlink(link, buf, size);
      if (n < 0) return (null, _errno());
      // readlink truncates silently: a full buffer may hold only part of the path.
      if (n < size) return (Uint8List.fromList(buf.asTypedList(n)), 0);
    }
    return (null, 0);
  });
}

final List<int> _deletedSuffix = utf8.encode(' (deleted)');

bool _endsWith(List<int> a, List<int> suffix) =>
    a.length >= suffix.length &&
    _bytesEqual(a.sublist(a.length - suffix.length), suffix);

bool _bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

final Random _lockRandom = Random.secure();

Rejected _nameMoved(String full) =>
    Rejected('race-detected', 'the opened name was removed or renamed', full);

/// Waits for an unlink in progress in the directory [dirFd] to finish dropping its name.
///
/// Removing a name that does not exist takes the directory's lock, which an unlink holds until
/// its name is gone, and no LSM or Landlock hook runs for a missing name. Any other result than
/// ENOENT fails closed.
void _lockDir(int dirFd, String full) => scoped((s) {
      final hex = [
        for (var i = 0; i < 16; i++)
          _lockRandom.nextInt(256).toRadixString(16).padLeft(2, '0')
      ].join();
      final probe = s.utf8z('.fsguard-lock-$hex');
      while (true) {
        final r = _unlinkat(dirFd, probe, 0);
        final e = r == 0 ? 0 : _errno();
        if (e == _C.enoent) return;
        if (e == _C.eintr) continue;
        throw Rejected(
            'race-detected',
            'cannot take the directory lock (errno $e)',
            full,
            e == 0 ? null : e);
      }
    });

/// Whether /proc is not mounted: /proc/self/fd itself does not exist.
bool _procMissing() {
  try {
    return _rawStatAt(_C.atFdcwd, '/proc/self/fd') == null;
  } on Object {
    return false;
  }
}

/// Checks that the name [name] in the directory [dirFd], through which [fd] was opened, is
/// still in place (spec 8, "Hard links on POSIX").
///
/// No POSIX interface keeps a name from being removed while the file is open: a hard link to an
/// outside file, removed between the open and the link count, leaves the count at 1. Linux
/// without /proc and the other POSIX systems keep the documented residual window.
void _checkOpenedName(int dirFd, int fd, String name, String full) {
  if (isLinux) {
    // Without the lock the check is not enough: the kernel lowers the link count before it
    // drops the name.
    _lockDir(dirFd, full);
    final (dir, dirError) = _procFdPath(dirFd);
    if (dir == null) {
      // Only a missing /proc skips the check: the read fails with ENOENT and /proc/self/fd
      // itself does not exist. Any other failure fails closed: renaming the directory's
      // ancestors can push its path past PATH_MAX (ENAMETOOLONG).
      if (dirError == _C.enoent && _procMissing()) return;
      throw Rejected(
          'race-detected',
          'cannot read the path of the directory (errno $dirError)',
          full,
          dirError == 0 ? null : dirError);
    }
    final prefix = dir.length == 1 && dir[0] == 0x2F ? dir : [...dir, 0x2F];
    // A removed name reads with the suffix " (deleted)", a renamed one with its new path. The
    // component itself is not compared: a casefold directory may report another spelling.
    final (got, _) = _procFdPath(fd);
    if (got == null ||
        got.length <= prefix.length ||
        !_bytesEqual(got.sublist(0, prefix.length), prefix)) {
      throw _nameMoved(full);
    }
    final component = got.sublist(prefix.length);
    if (component.contains(0x2F)) throw _nameMoved(full);
    if (_endsWith(component, _deletedSuffix) &&
        !_bytesEqual(component, utf8.encode(name))) {
      throw _nameMoved(full);
    }
  } else if (_apple) {
    // Which name F_GETPATH reports once the opened name was removed is not documented (APFS:
    // ENOENT while another name exists, another of the file's names, or the old path once it has
    // none), so the name is also looked up again and must be the file's only name. Only the
    // directory part of F_GETPATH is compared: APFS may report the last component in another
    // case or normalization.
    final got = _fcntlPath(fd);
    final dir = _fcntlPath(dirFd);
    if (got == null || dir == null) throw _nameMoved(full);
    final slash = got.lastIndexOf(0x2F);
    if (slash < 0) throw _nameMoved(full);
    final parent = slash == 0 ? const [0x2F] : got.sublist(0, slash);
    if (!_bytesEqual(parent, dir)) throw _nameMoved(full);
    final named = _statAt(dirFd, name);
    final opened = _statAt(fd, '');
    if (named?.id == null || named!.id != opened?.id || named.nlink != 1) {
      throw _nameMoved(full);
    }
  }
}

/// Names in the directory [fd] (without `.` and `..`); the descriptor stays open.
List<String> _names(int fd, String path) =>
    [for (final (name, _) in _entries(fd, path)) name];

/// Names and inode numbers (`d_ino`) in the directory [fd]; the descriptor stays open.
List<(String, int)> _entries(int fd, String path) {
  final entries = <(String, int)>[];
  final dupFd = _dup(fd);
  if (dupFd < 0) throw _osError(_errno(), path);
  final dir = _fdopendir(dupFd);
  if (dir.address == 0) {
    final e = _errno();
    _close(dupFd);
    throw _osError(e, path);
  }
  try {
    // The duplicate shares the file offset, which an earlier listing left at the end.
    _rewinddir(dir);
    // d_ino is a 64-bit value at offset 0 in both struct dirent64 (Linux) and the $INODE64
    // struct dirent (macOS); the name follows the header.
    final nameOffset = _apple ? 21 : 19;
    while (true) {
      final ent = _readdir(dir);
      if (ent.address == 0) break;
      final name = fromUtf8z(_at<Uint8>(ent, nameOffset), 1024);
      if (name != '.' && name != '..') {
        entries.add((name, _at<Uint64>(ent, 0).value));
      }
    }
  } finally {
    _closedir(dir);
  }
  return entries;
}

/// Linux: whether the directory [fd] ignores letter case (casefold flag or file system type).
bool _caseInsensitive(int fd) => scoped((s) {
      final ioctl = _ioctl;
      if (ioctl != null) {
        final flags = s.alloc<Uint8>(8);
        flags.asTypedList(8).fillRange(0, 8, 0);
        if (ioctl(fd, _fsIocGetflags, flags) == 0 &&
            _at<Uint32>(flags, 0).value & _fsCasefoldFl != 0) {
          return true;
        }
      }
      final fstatfs = _fstatfs;
      if (fstatfs == null) return false;
      final buf = s.alloc<Uint8>(512);
      if (fstatfs(fd, buf) != 0) return false;
      return _caselessFs.contains(_at<Int64>(buf, 0).value & 0xFFFFFFFF);
    });

/// The entry name stored in a case-insensitive directory for [name].
///
/// The entry must be the same object. Among several (hard links), only one spelled like [name]
/// under [fold] or full case folding counts, so another hard link of a file is never taken for
/// its name; a single entry with that identity is the one the lookup reached, however the file
/// system folds.
String _storedIn(int dirFd, String name) {
  final _Raw? st;
  final List<(String, int)> all;
  try {
    st = _rawStatAt(dirFd, name);
    if (st == null) return name;
    all = _entries(dirFd, name);
  } on Rejected {
    return name;
  }
  if (all.any((e) => e.$1 == name)) return name;
  final want = fold(name);
  final ino = st.id.$2;
  final same = <String>[];
  for (final (cand, candIno) in all) {
    // d_ino of a mount point names the covered directory, so a folded name is checked too.
    if (candIno != ino && fold(cand) != want) continue;
    try {
      if (_rawStatAt(dirFd, cand)?.id == st.id) same.add(cand);
    } on Rejected {
      continue;
    }
  }
  for (final key in [fold, looseFold]) {
    final wanted = key(name);
    for (final cand in same) {
      if (key(cand) == wanted) return cand;
    }
  }
  return same.length == 1 ? same.first : name;
}

/// Replaces every component of an existing, link-free path by its stored name.
String _linuxStoredNames(String path) {
  final (_, comps) = split(path);
  final out = <String>[];
  var fd = _openRaw(_C.atFdcwd, '/', _dirFlags, 0);
  if (fd < 0) return path;
  try {
    for (var i = 0; i < comps.length; i++) {
      var comp = comps[i];
      if (_caseInsensitive(fd)) comp = _storedIn(fd, comp);
      out.add(comp);
      if (i == comps.length - 1) break;
      final next = _openRaw(fd, comp, _dirFlags | _C.oNofollow, 0);
      if (next < 0) return '/${[...out, ...comps.sublist(i + 1)].join('/')}';
      _close(fd);
      fd = next;
    }
  } finally {
    _close(fd);
  }
  return '/${out.join('/')}';
}

/// macOS: F_GETPATH of a directory (links followed); null for anything else.
String? _macosDirPath(String path) {
  final fd =
      _openRaw(_C.atFdcwd, path, _C.oEvtonly | _C.oNonblock | _C.oCloexec, 0);
  if (fd < 0) return null;
  try {
    // F_GETPATH of a file may name another of its hard links; a directory has one name.
    final st = _statAt(fd, '');
    return st?.kind == EntryKind.dir ? _getPath(fd) : null;
  } on Rejected {
    return null;
  } finally {
    _close(fd);
  }
}

String _realpathOf(String path) => scoped((s) {
      final out = s.alloc<Uint8>(4096);
      final r = _realpath(s.utf8z(path), out);
      if (r.address == 0) throw _osError(_errno(), path);
      return fromUtf8z(out, 4096);
    });

bool _sameDir(String a, String b) {
  final ia = _identityOf(a);
  return ia != null && ia == _identityOf(b);
}

Identity? _identityOf(String path) {
  try {
    return _rawStatAt(_C.atFdcwd, path, follow: true)?.id;
  } on Rejected {
    return null;
  }
}

final class _PosixBackend implements Backend {
  @override
  String get platform => _apple ? 'macos' : 'linux';

  @override
  StatInfo? lstat(String path) => _statAt(_C.atFdcwd, path);

  @override
  StatInfo? statFollow(String path) => _statAt(_C.atFdcwd, path, follow: true);

  @override
  Identity? identity(String path) => _identityOf(path);

  @override
  String canonical(String path) {
    if (_apple) {
      final got = _macosDirPath(path);
      if (got != null) return got;
      final resolved = _realpathOf(path);
      final (parent, name) = splitParent(resolved);
      final parentC = _macosDirPath(parent) ?? parent;
      if (name == null) return parentC;
      return join(parentC, [storedName(parentC, name) ?? name]);
    }
    return _linuxStoredNames(_realpathOf(path));
  }

  @override
  String? storedName(String parent, String name) {
    final full = join(parent, [name]);
    if (_statAt(_C.atFdcwd, full) == null) return null;
    if (_apple) {
      final fd = _openRaw(_C.atFdcwd, full,
          _C.oSymlink | _C.oEvtonly | _C.oNonblock | _C.oCloexec, 0);
      if (fd < 0) return name;
      final String? got;
      try {
        got = _getPath(fd);
      } finally {
        _close(fd);
      }
      if (got == null) return name;
      final (gotParent, gotName) = splitParent(got);
      // F_GETPATH may report another hard link of a file: trust only a name in the same folder
      // that folds like the requested one (APFS folds fully, so full folding decides).
      if (gotName == null || looseFold(gotName) != looseFold(name)) return name;
      if (gotParent == parent || _sameDir(gotParent, parent)) return gotName;
      return name;
    }
    final fd = _openRaw(_C.atFdcwd, parent, _dirFlags, 0);
    if (fd < 0) return name;
    try {
      if (_caseInsensitive(fd)) return _storedIn(fd, name);
    } finally {
      _close(fd);
    }
    return name;
  }

  @override
  NativeDir openTrustedDir(String path) {
    final fd = _openRaw(_C.atFdcwd, path, _dirFlags, 0);
    if (fd < 0) throw _osError(-fd, path);
    return _PosixDir(fd, path);
  }

  @override
  void mkdirPath(String path) => scoped((s) {
        if (_mkdirat(_C.atFdcwd, s.utf8z(path), 0x1ff) != 0) {
          throw _osError(_errno(), path);
        }
      });

  @override
  void rmdirPath(String path) => scoped((s) {
        if (_unlinkat(_C.atFdcwd, s.utf8z(path), _C.atRemovedir) != 0) {
          throw _osError(_errno(), path);
        }
      });
}

bool _kindAt(int dirFd, String name, EntryKind kind) {
  try {
    return _statAt(dirFd, name)?.kind == kind;
  } on Rejected {
    return false;
  }
}

final class _PosixDir implements NativeDir {
  _PosixDir(this._fd, this.path);

  int _fd;

  @override
  final String path;

  @override
  void close() {
    if (_fd >= 0) {
      _close(_fd);
      _fd = -1;
    }
  }

  @override
  List<(String, EntryKind, int)> entries() {
    final out = <(String, EntryKind, int)>[];
    for (final name in _names(_fd, path)) {
      final st = _statAt(_fd, name);
      if (st == null) continue;
      out.add((name, st.kind, st.size));
    }
    return out;
  }

  @override
  NativeDir openDir(String name) {
    final full = join(path, [name]);
    final fd = _openRaw(_fd, name, _dirFlags | _C.oNofollow, 0);
    if (fd < 0) {
      final e = -fd;
      if ((e == _C.eloop || e == _C.enotdir || e == _C.emlink) &&
          _kindAt(_fd, name, EntryKind.link)) {
        throw Rejected('link-in-path', '"$name" is a link', full);
      }
      throw _osError(e, full);
    }
    return _PosixDir(fd, full);
  }

  @override
  StatInfo? stat(String name) => _statAt(_fd, name);

  @override
  StatInfo fstat() {
    final st = _statAt(_fd, '');
    if (st == null) throw Rejected('io-error', 'cannot stat', path);
    return st;
  }

  @override
  Identity identity() {
    final st = _rawStatAt(_fd, '');
    if (st == null) throw Rejected('io-error', 'cannot stat', path);
    return st.id;
  }

  @override
  bool isMountPoint(String name) {
    final st = _rawStatAt(_fd, name);
    if (st == null) return false;
    if (st.id.$1 != identity().$1) return true;
    // A bind mount on the same device: only statx reports it.
    return st.attrsMask & _statxAttrMountRoot != 0 &&
        st.attrs & _statxAttrMountRoot != 0;
  }

  @override
  NativeFile open(String name, OpenFlags flags) {
    final full = join(path, [name]);
    var f = flags.read && (flags.write || flags.append)
        ? _C.oRdwr
        : (flags.write || flags.append ? _C.oWronly : _C.oRdonly);
    if (flags.append) f |= _C.oAppend;
    if (flags.create) f |= _C.oCreat;
    if (flags.exclusive) f |= _C.oExcl;
    f |= _C.oNofollow | _C.oCloexec | _C.oNonblock;
    final fd = _openRaw(_fd, name, f, flags.mode);
    if (fd < 0) {
      final e = -fd;
      if ((e == _C.eloop || e == _C.emlink || e == _C.eexist) &&
          _kindAt(_fd, name, EntryKind.link)) {
        throw Rejected('link-in-path', '"$name" is a link', full);
      }
      if ((e == _C.enxio || e == _C.enodev || _C.enotsup.contains(e)) &&
          _kindAt(_fd, name, EntryKind.other)) {
        throw Rejected('special-file', null, full);
      }
      throw _osError(e, full);
    }
    final file = _PosixFile(fd, full);
    try {
      final st = file.stat();
      if (st.kind == EntryKind.dir) {
        throw Rejected('is-a-directory', null, full);
      }
      if (st.kind != EntryKind.file) {
        throw Rejected('special-file', null, full);
      }
      if (flags.checkLinks && st.nlink > 1) {
        throw Rejected('hard-link', '${st.nlink} links', full);
      }
      final expect = flags.expect;
      if (expect != null && st.id != expect) {
        throw Rejected(
            'race-detected', 'another file than the one checked', full);
      }
      if (flags.checkName) _checkOpenedName(_fd, fd, name, full);
      final fl = _fcntlInt(fd, _C.fGetfl, 0);
      if (fl < 0 || _fcntlInt(fd, _C.fSetfl, fl & ~_C.oNonblock) != 0) {
        throw _osError(_errno(), full);
      }
    } catch (_) {
      file.close();
      rethrow;
    }
    return file;
  }

  @override
  void mkdir(String name, [int mode = 0x1ff]) => scoped((s) {
        if (_mkdirat(_fd, s.utf8z(name), mode) != 0) {
          throw _osError(_errno(), join(path, [name]));
        }
      });

  @override
  void unlink(String name) => scoped((s) {
        if (_unlinkat(_fd, s.utf8z(name), 0) != 0) {
          final e = _errno();
          if ((e == _C.eisdir || e == _C.eperm) &&
              _kindAt(_fd, name, EntryKind.dir)) {
            throw Rejected('is-a-directory', null, join(path, [name]));
          }
          throw _osError(e, join(path, [name]));
        }
      });

  @override
  void rmdir(String name) => scoped((s) {
        if (_unlinkat(_fd, s.utf8z(name), _C.atRemovedir) != 0) {
          final e = _errno();
          if (e == _C.enotempty || e == _C.eexist) {
            throw Rejected('directory-not-empty', null, join(path, [name]));
          }
          throw _osError(e, join(path, [name]));
        }
      });

  @override
  void rename(String name, NativeDir dst, String dstName,
      {required bool replace}) {
    final dstFd = (dst as _PosixDir)._fd;
    final target = join(dst.path, [dstName]);
    scoped((s) {
      final src = s.utf8z(name);
      final to = s.utf8z(dstName);
      if (replace) {
        if (_renameat(_fd, src, dstFd, to) != 0) {
          throw _osError(_errno(), target);
        }
        return;
      }
      final excl = _renameExcl;
      if (excl != null) {
        if (excl(_fd, src, dstFd, to, _apple ? 0x4 : 0x1) == 0) return;
        final e = _errno();
        if (e != _C.einval && e != _C.enosys && !_C.enotsup.contains(e)) {
          throw _osError(e, target);
        }
      }
      // No atomic primitive: a hard link fails if the target exists, which keeps files safe.
      final st = _statAt(_fd, name);
      if (st != null && st.kind != EntryKind.dir) {
        if (_linkat(_fd, src, dstFd, to, 0) == 0) {
          if (_unlinkat(_fd, src, 0) != 0) throw _osError(_errno(), target);
          return;
        }
        if (_errno() == _C.eexist) {
          throw Rejected('already-exists', null, target);
        }
      }
      if (_statAt(dstFd, dstName) != null) {
        throw Rejected('already-exists', null, target);
      }
      if (_renameat(_fd, src, dstFd, to) != 0) throw _osError(_errno(), target);
    });
  }

  @override
  void fsync() {
    // Some file systems refuse fsync on directories; the data itself is already synced.
    _fsync(_fd);
  }
}

final class _PosixFile implements NativeFile {
  _PosixFile(this._fd, this._path);

  int _fd;
  final String _path;

  @override
  Uint8List read(int max) => scoped((s) {
        final buf = s.alloc<Uint8>(max);
        while (true) {
          final n = _read(_fd, buf, max);
          if (n >= 0) return Uint8List.fromList(buf.asTypedList(n));
          final e = _errno();
          if (e != _C.eintr) throw _osError(e, _path);
        }
      });

  @override
  void write(List<int> data) => scoped((s) {
        if (data.isEmpty) return;
        final buf = s.alloc<Uint8>(data.length);
        buf.asTypedList(data.length).setAll(0, data);
        var off = 0;
        while (off < data.length) {
          final n = _write(_fd, _at<Uint8>(buf, off), data.length - off);
          if (n < 0) {
            final e = _errno();
            if (e == _C.eintr) continue;
            throw _osError(e, _path);
          }
          off += n;
        }
      });

  @override
  int get position {
    final r = _lseek(_fd, 0, 1);
    if (r < 0) throw _osError(_errno(), _path);
    return r;
  }

  @override
  set position(int value) {
    if (_lseek(_fd, value, 0) < 0) throw _osError(_errno(), _path);
  }

  @override
  int get length => stat().size;

  @override
  void truncate(int length) {
    if (_ftruncate(_fd, length) != 0) throw _osError(_errno(), _path);
  }

  @override
  void fsync() {
    if (_fsync(_fd) != 0) throw _osError(_errno(), _path);
  }

  @override
  void chmod(int mode) {
    if (_fchmod(_fd, mode & 0x1FF) != 0) throw _osError(_errno(), _path);
  }

  @override
  int get mode => stat().mode & 0x1FF;

  @override
  StatInfo stat() {
    final st = _statAt(_fd, '');
    if (st == null) throw Rejected('io-error', 'cannot stat', _path);
    return st;
  }

  @override
  void close() {
    if (_fd >= 0) {
      _close(_fd);
      _fd = -1;
    }
  }
}
