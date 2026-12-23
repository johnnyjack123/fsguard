// POSIX backend (Linux, Android, macOS, iOS).
//
// Every operation acts relative to directory descriptors opened from the root one component at a
// time with O_NOFOLLOW, so no link can redirect it (level "race-free"). The calls go to libc
// through dart:ffi; flag values, errno numbers and struct layouts differ between Linux and the
// Apple platforms and between CPU architectures, hence the tables below.

import 'dart:ffi';
import 'dart:typed_data';

import '../errors.dart';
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
  static final int oTrunc = _apple ? 0x400 : 0x200;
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

  static final int enoent = 2;
  static final int eperm = 1;
  static final int eintr = 4;
  static final int eexist = 17;
  static final int exdev = 18;
  static final int enotdir = 20;
  static final int eisdir = 21;
  static final int einval = 22;
  static final int emlink = 31;
  static final int enosys = _apple ? 78 : 38;
  static final int enotempty = _apple ? 66 : 39;
  static final int eloop = _apple ? 62 : 40;
  static final Set<int> enotsup = _apple ? {45, 102} : {95};
}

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
        Pointer<Uint8> Function(
            Pointer<Uint8>, Pointer<Uint8>)>('realpath', isLeaf: true);
final int Function(int, int, Pointer<Uint8>)? _fcntlPtr = _apple
    ? _libc.lookupFunction<
        Int32 Function(Int32, Int32, VarArgs<(Pointer<Uint8>,)>),
        int Function(int, int, Pointer<Uint8>)>('fcntl', isLeaf: true)
    : null;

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

StatInfo _info(int mode, int size, int nlink, int sec, int nsec) {
  final kind = _kindOf(mode);
  return StatInfo(
    kind: kind,
    size: kind == EntryKind.file ? size : 0,
    nlink: nlink,
    modified: DateTime.fromMicrosecondsSinceEpoch(sec * 1000000 + nsec ~/ 1000,
        isUtc: true),
    readonly: mode & 0x80 == 0, // S_IWUSR
    mode: mode & 0xFFF,
  );
}

StatInfo _parseStat(Pointer<Uint8> b) {
  if (_apple) {
    return _info(
        _at<Uint16>(b, 4).value,
        _at<Int64>(b, 96).value,
        _at<Uint16>(b, 6).value,
        _at<Int64>(b, 48).value,
        _at<Int64>(b, 56).value);
  }
  if (_armLinux || _abi == Abi.linuxRiscv64) {
    return _info(
        _at<Uint32>(b, 16).value,
        _at<Int64>(b, 48).value,
        _at<Uint32>(b, 20).value,
        _at<Int64>(b, 88).value,
        _at<Int64>(b, 96).value);
  }
  return _info(
      _at<Uint32>(b, 24).value,
      _at<Int64>(b, 48).value,
      _at<Uint64>(b, 16).value,
      _at<Int64>(b, 88).value,
      _at<Int64>(b, 96).value);
}

/// Stats [name] relative to [dirFd]; an empty name with [fd] semantics stats the descriptor.
/// Returns null when nothing exists there.
StatInfo? _statAt(int dirFd, String name, {bool follow = false}) => scoped((s) {
      final buf = s.alloc<Uint8>(256);
      final cname = s.utf8z(name);
      final emptyPath = name.isEmpty;
      if (_statx != null && _statxWorks) {
        var flags = follow ? 0 : _C.atSymlinkNofollow;
        if (emptyPath) flags |= _C.atEmptyPath;
        final r = _statx!(dirFd, cname, flags, 0x7ff, buf);
        if (r == 0) {
          return _info(
              _at<Uint16>(buf, 28).value,
              _at<Uint64>(buf, 40).value,
              _at<Uint32>(buf, 16).value,
              _at<Int64>(buf, 112).value,
              _at<Uint32>(buf, 120).value);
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
    if (fcntl(fd, 50 /* F_GETPATH */, buf) != 0) return null;
    return fromUtf8z(buf, 1024);
  });
}

final class _PosixBackend implements Backend {
  @override
  String get platform => _apple ? 'macos' : 'linux';

  @override
  StatInfo? lstat(String path) => _statAt(_C.atFdcwd, path);

  @override
  bool existsFollow(String path) =>
      _statAt(_C.atFdcwd, path, follow: true) != null;

  @override
  String canonical(String path) {
    if (_apple) {
      final fd = _openRaw(_C.atFdcwd, path, _C.oEvtonly | _C.oCloexec, 0);
      if (fd >= 0) {
        try {
          final got = _getPath(fd);
          if (got != null && got.isNotEmpty) return got;
        } finally {
          _close(fd);
        }
      }
    }
    return scoped((s) {
      final out = s.alloc<Uint8>(4096);
      final r = _realpath(s.utf8z(path), out);
      if (r.address == 0) throw _osError(_errno(), path);
      return fromUtf8z(out, 4096);
    });
  }

  @override
  String storedName(String path) {
    final (parent, name) = splitParent(path);
    if (!_apple || name == null) return name ?? '';
    // Only Apple volumes ignore case by default; Linux file systems have one spelling per entry.
    final fd =
        _openRaw(_C.atFdcwd, path, _C.oSymlink | _C.oEvtonly | _C.oCloexec, 0);
    if (fd < 0) return name;
    try {
      final got = _getPath(fd);
      if (got == null || got.isEmpty) return name;
      final (gotParent, gotName) = splitParent(got);
      // A file with several hard links may report another link's path.
      if (gotName == null || !samePath(gotParent, parent)) return name;
      return gotName;
    } finally {
      _close(fd);
    }
  }

  @override
  NativeDir openTrustedDir(String path) {
    final fd =
        _openRaw(_C.atFdcwd, path, _C.oRdonly | _C.oDirectory | _C.oCloexec, 0);
    if (fd < 0) throw _osError(-fd, path);
    return _PosixDir(fd, path);
  }
}

bool _isLinkAt(int dirFd, String name) {
  try {
    return _statAt(dirFd, name)?.kind == EntryKind.link;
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
    final names = <String>[];
    final dupFd = _dup(_fd);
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
      final nameOffset = _apple ? 21 : 19;
      while (true) {
        final ent = _readdir(dir);
        if (ent.address == 0) break;
        final name = fromUtf8z(_at<Uint8>(ent, nameOffset), 1024);
        if (name != '.' && name != '..') names.add(name);
      }
    } finally {
      _closedir(dir);
    }
    final out = <(String, EntryKind, int)>[];
    for (final name in names) {
      final st = _statAt(_fd, name);
      if (st == null) continue;
      out.add((name, st.kind, st.size));
    }
    return out;
  }

  @override
  NativeDir openDir(String name) {
    final full = join(path, [name]);
    final fd = _openRaw(
        _fd, name, _C.oRdonly | _C.oDirectory | _C.oCloexec | _C.oNofollow, 0);
    if (fd < 0) {
      final e = -fd;
      if ((e == _C.eloop || e == _C.enotdir || e == _C.emlink) &&
          _isLinkAt(_fd, name)) {
        throw Rejected('race-detected', '"$full" became a link', full);
      }
      throw _osError(e, full);
    }
    return _PosixDir(fd, full);
  }

  @override
  StatInfo? stat(String name) => _statAt(_fd, name);

  @override
  NativeFile open(String name, OpenFlags flags) {
    final full = join(path, [name]);
    var f = flags.read && (flags.write || flags.append)
        ? _C.oRdwr
        : (flags.write || flags.append ? _C.oWronly : _C.oRdonly);
    if (flags.append) f |= _C.oAppend;
    if (flags.create) f |= _C.oCreat;
    if (flags.exclusive) f |= _C.oExcl;
    if (flags.truncate) f |= _C.oTrunc;
    f |= _C.oNofollow | _C.oCloexec | _C.oNonblock;
    final fd = _openRaw(_fd, name, f, flags.mode);
    if (fd < 0) {
      final e = -fd;
      if ((e == _C.eloop || e == _C.emlink || e == _C.eexist) &&
          _isLinkAt(_fd, name)) {
        throw Rejected('race-detected', '"$full" became a link', full);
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
        throw Rejected('io-error', 'not a regular file', full);
      }
    } catch (_) {
      file.close();
      rethrow;
    }
    return file;
  }

  @override
  void mkdir(String name) => scoped((s) {
        if (_mkdirat(_fd, s.utf8z(name), 0x1ff) != 0) {
          throw _osError(_errno(), join(path, [name]));
        }
      });

  @override
  void unlink(String name) => scoped((s) {
        if (_unlinkat(_fd, s.utf8z(name), 0) != 0) {
          final e = _errno();
          if ((e == _C.eisdir || e == _C.eperm) &&
              _statAt(_fd, name)?.kind == EntryKind.dir) {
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
    if (_fchmod(_fd, mode & 0xFFF) != 0) throw _osError(_errno(), _path);
  }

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
