// Windows backend.
//
// Below a root every entry is opened with NtCreateFile relative to the handle of its parent
// directory, one component at a time and without following reparse points, so a directory
// swapped for a junction after the check cannot redirect the operation. Reads, writes, deletes
// and renames then act through that handle; renames name their target relative to the
// destination directory handle. GetFinalPathNameByHandleW additionally confirms that each handle
// is where the decision expected it.

import 'dart:ffi';
import 'dart:typed_data';

import '../errors.dart';
import '../fold.dart';
import '../paths.dart';
import '../types.dart';
import 'backend.dart';
import 'memory.dart';

// Every call whose failure code decides what happens next is an NT call that returns its
// NTSTATUS. GetLastError is unreliable from Dart: the VM may run its own code, which can reset
// the value, between the failed call and the separate GetLastError call. GetLastError is only
// used for the detail of errors that are reported as they are.

Backend createWindowsBackend() => _WindowsBackend();

// Win32 and NT constants.
const int _genericRead = 0x80000000;
const int _genericWrite = 0x40000000;
const int _deleteAccess = 0x00010000;
const int _synchronize = 0x00100000;
const int _fileReadAttributes = 0x80;
const int _fileWriteAttributes = 0x100;
const int _fileListDirectory = 0x1;
const int _fileAppendData = 0x4;
const int _shareAll = 0x7;
// Read and write sharing only: nobody can remove or rename the opened name while it is held.
const int _shareKeepName = 0x3;
const int _attrReadonly = 0x1;
const int _attrDirectory = 0x10;
const int _attrReparsePoint = 0x400;
const int _nameSurrogate = 0x20000000;
const int _invalidHandle = -1;

const int _objCaseInsensitive = 0x40;
const int _ntFileOpen = 1;
const int _ntFileCreate = 2;
const int _ntFileOpenIf = 3;
const int _ntFileCreated = 2;
const int _ntDirectoryFile = 0x1;
const int _ntSynchronousIo = 0x20;
const int _ntOpenForBackup = 0x4000;
const int _ntOpenReparsePoint = 0x00200000;
const int _ntAttributeNormal = 0x80;

const int _fileBasicInfo = 0;
const int _fileStandardInfo = 1;
const int _fileAttributeTagInfo = 9;
const int _fileIdInfo = 18;
const int _ntFileFullDirectoryInformation = 2;
const int _ntFileRenameInformation = 10;
const int _ntFileDispositionInformation = 13;
const int _ntFileDispositionInformationEx = 64;
const int _ntFileRenameInformationEx = 65;

const int _dispositionDelete = 0x1;
const int _dispositionPosix = 0x2;
const int _dispositionIgnoreReadonly = 0x10;

const int _statusNoMoreFiles = 0x80000006;
const int _statusNoSuchFile = 0xC000000F;
const Set<int> _notFoundErrors = {2, 3, 161, 267};
// Not found, or a name the file system cannot hold at all (invalid name, bad path name).
const Set<int> _missingErrors = {2, 3, 123, 161, 267};
const Set<int> _unresolvableLinkErrors = {1920, 1921, 4390, 4392, 4393};
// Invalid info class, invalid parameter, not supported: older Windows or other file systems.
const Set<int> _infoClassFallback = {0xC0000003, 0xC000000D, 0xC00000BB};
const int _statusFileIsADirectory = 0xC00000BA;

final DynamicLibrary _k32 = DynamicLibrary.open('kernel32.dll');
final DynamicLibrary _ntdll = DynamicLibrary.open('ntdll.dll');

final int Function(int) _closeHandle = _k32
    .lookupFunction<Int32 Function(IntPtr), int Function(int)>('CloseHandle',
        isLeaf: true);
final int Function() _getLastError =
    _k32.lookupFunction<Uint32 Function(), int Function()>('GetLastError',
        isLeaf: true);
final int Function(int, Pointer<Uint16>, int, int) _getFinalPathName =
    _k32.lookupFunction<
        Uint32 Function(IntPtr, Pointer<Uint16>, Uint32, Uint32),
        int Function(int, Pointer<Uint16>, int,
            int)>('GetFinalPathNameByHandleW', isLeaf: true);
final int Function(int, Pointer<Uint8>) _getInfo = _k32.lookupFunction<
    Int32 Function(IntPtr, Pointer<Uint8>),
    int Function(
        int, Pointer<Uint8>)>('GetFileInformationByHandle', isLeaf: true);
final int Function(int, int, Pointer<Uint8>, int) _getInfoEx =
    _k32.lookupFunction<
        Int32 Function(IntPtr, Int32, Pointer<Uint8>, Uint32),
        int Function(int, int, Pointer<Uint8>,
            int)>('GetFileInformationByHandleEx', isLeaf: true);
final int Function(int, Pointer<Uint8>, int, Pointer<Uint32>, Pointer<Void>)
    _readFile = _k32.lookupFunction<
        Int32 Function(
            IntPtr, Pointer<Uint8>, Uint32, Pointer<Uint32>, Pointer<Void>),
        int Function(int, Pointer<Uint8>, int, Pointer<Uint32>,
            Pointer<Void>)>('ReadFile');
final int Function(int, Pointer<Uint8>, int, Pointer<Uint32>, Pointer<Void>)
    _writeFile = _k32.lookupFunction<
        Int32 Function(
            IntPtr, Pointer<Uint8>, Uint32, Pointer<Uint32>, Pointer<Void>),
        int Function(int, Pointer<Uint8>, int, Pointer<Uint32>,
            Pointer<Void>)>('WriteFile');
final int Function(int) _flushFileBuffers =
    _k32.lookupFunction<Int32 Function(IntPtr), int Function(int)>(
        'FlushFileBuffers');
final int Function(int, int, Pointer<Int64>, int) _setFilePointerEx =
    _k32.lookupFunction<
        Int32 Function(IntPtr, Int64, Pointer<Int64>, Uint32),
        int Function(
            int, int, Pointer<Int64>, int)>('SetFilePointerEx', isLeaf: true);
final int Function(int) _setEndOfFile = _k32
    .lookupFunction<Int32 Function(IntPtr), int Function(int)>('SetEndOfFile',
        isLeaf: true);
final int Function(
        Pointer<Uint16>, int, Pointer<Uint8>, int, Pointer<Void>, int)
    _findFirstFileExW = _k32.lookupFunction<
        IntPtr Function(Pointer<Uint16>, Int32, Pointer<Uint8>, Int32,
            Pointer<Void>, Uint32),
        int Function(Pointer<Uint16>, int, Pointer<Uint8>, int, Pointer<Void>,
            int)>('FindFirstFileExW', isLeaf: true);
final int Function(int) _findClose =
    _k32.lookupFunction<Int32 Function(IntPtr), int Function(int)>('FindClose',
        isLeaf: true);
final int Function(Pointer<IntPtr>, int, Pointer<Uint8>, Pointer<Uint8>,
        Pointer<Void>, int, int, int, int, Pointer<Void>, int) _ntCreateFile =
    _ntdll.lookupFunction<
        Int32 Function(
            Pointer<IntPtr>,
            Uint32,
            Pointer<Uint8>,
            Pointer<Uint8>,
            Pointer<Void>,
            Uint32,
            Uint32,
            Uint32,
            Uint32,
            Pointer<Void>,
            Uint32),
        int Function(
            Pointer<IntPtr>,
            int,
            Pointer<Uint8>,
            Pointer<Uint8>,
            Pointer<Void>,
            int,
            int,
            int,
            int,
            Pointer<Void>,
            int)>('NtCreateFile', isLeaf: true);
final int Function(int, Pointer<Uint8>, Pointer<Uint8>, int, int)
    _ntSetInformationFile = _ntdll.lookupFunction<
        Int32 Function(IntPtr, Pointer<Uint8>, Pointer<Uint8>, Uint32, Int32),
        int Function(int, Pointer<Uint8>, Pointer<Uint8>, int,
            int)>('NtSetInformationFile', isLeaf: true);
// Not a leaf call: listing a directory on a slow share may block.
final int Function(int, int, Pointer<Void>, Pointer<Void>, Pointer<Uint8>,
        Pointer<Uint8>, int, int, int, Pointer<Void>, int)
    _ntQueryDirectoryFile = _ntdll.lookupFunction<
        Int32 Function(
            IntPtr,
            IntPtr,
            Pointer<Void>,
            Pointer<Void>,
            Pointer<Uint8>,
            Pointer<Uint8>,
            Uint32,
            Int32,
            Uint8,
            Pointer<Void>,
            Uint8),
        int Function(int, int, Pointer<Void>, Pointer<Void>, Pointer<Uint8>,
            Pointer<Uint8>, int, int, int, Pointer<Void>, int)>(
  'NtQueryDirectoryFile',
);
final int Function(int) _rtlNtStatusToDosError =
    _ntdll.lookupFunction<Uint32 Function(Int32), int Function(int)>(
        'RtlNtStatusToDosError',
        isLeaf: true);

Pointer<T> _at<T extends NativeType>(Pointer<NativeType> p, int offset) =>
    Pointer<T>.fromAddress(p.address + offset);

String _codeFor(int winError) {
  if (_notFoundErrors.contains(winError)) {
    return winError == 267 ? 'not-a-directory' : 'not-found';
  }
  switch (winError) {
    case 80:
    case 183:
      return 'already-exists';
    case 145:
      return 'directory-not-empty';
    case 17:
      return 'cross-device';
    default:
      return 'io-error';
  }
}

Rejected _win32Error(int code, String? path) =>
    Rejected(_codeFor(code), 'Windows error $code', path, code);

Rejected _ntError(int status, String? path) {
  final unsigned = status & 0xFFFFFFFF;
  if (unsigned == _statusFileIsADirectory) {
    return Rejected('is-a-directory', null, path);
  }
  final code = _rtlNtStatusToDosError(status);
  return Rejected(
      _codeFor(code),
      'NTSTATUS 0x${unsigned.toRadixString(16)}, Windows error $code',
      path,
      code);
}

bool _isSurrogate(int attrs, int tag) =>
    attrs & _attrReparsePoint != 0 && tag & _nameSurrogate != 0;

DateTime _fromFiletime(int ft) =>
    DateTime.fromMicrosecondsSinceEpoch((ft - 116444736000000000) ~/ 10,
        isUtc: true);

String? _finalPath(int h) => scoped((s) {
      var cap = 1024;
      var buf = s.alloc<Uint16>(cap * 2);
      var n = _getFinalPathName(h, buf, cap, 0);
      if (n > cap) {
        cap = n + 1;
        buf = s.alloc<Uint16>(cap * 2);
        n = _getFinalPathName(h, buf, cap, 0);
      }
      if (n == 0 || n > cap) return null;
      return stripVerbatim(fromUtf16(buf, n));
    });

(int, int) _tag(int h, String? path) => scoped((s) {
      final info = s.alloc<Uint8>(8);
      if (_getInfoEx(h, _fileAttributeTagInfo, info, 8) == 0) {
        throw _win32Error(_getLastError(), path);
      }
      return (_at<Uint32>(info, 0).value, _at<Uint32>(info, 4).value);
    });

StatInfo _statHandle(int h, String? path, {bool withId = false}) => scoped((s) {
      final basic = s.alloc<Uint8>(40);
      final std = s.alloc<Uint8>(24);
      final tag = s.alloc<Uint8>(8);
      if (_getInfoEx(h, _fileBasicInfo, basic, 40) == 0 ||
          _getInfoEx(h, _fileStandardInfo, std, 24) == 0 ||
          _getInfoEx(h, _fileAttributeTagInfo, tag, 8) == 0) {
        throw _win32Error(_getLastError(), path);
      }
      final attrs = _at<Uint32>(tag, 0).value;
      final reparseTag = _at<Uint32>(tag, 4).value;
      final EntryKind kind;
      if (_isSurrogate(attrs, reparseTag)) {
        kind = EntryKind.link;
      } else if (attrs & _attrDirectory != 0) {
        kind = EntryKind.dir;
      } else {
        kind = EntryKind.file;
      }
      return StatInfo(
        kind: kind,
        size: kind == EntryKind.file ? _at<Int64>(std, 8).value : 0,
        nlink: _at<Uint32>(std, 16).value,
        modified: _fromFiletime(_at<Int64>(basic, 16).value),
        readonly: attrs & _attrReadonly != 0,
        id: withId ? _identityOrNull(h, path) : null,
      );
    });

/// Volume serial number and file id of an open handle (spec 4.4).
Identity _handleIdentity(int h, String? path) => scoped((s) {
      final info = s.alloc<Uint8>(24);
      if (_getInfoEx(h, _fileIdInfo, info, 24) != 0) {
        return (
          _at<Uint64>(info, 0).value,
          _at<Uint64>(info, 8).value,
          _at<Uint64>(info, 16).value
        );
      }
      // File systems without FileIdInfo: the 64-bit index of GetFileInformationByHandle. Which
      // error FileIdInfo failed with is not reliable from Dart (see above), so any failure
      // falls back; a handle that answers neither call has no identity.
      final old = s.alloc<Uint8>(52);
      if (_getInfo(h, old) == 0) throw _win32Error(_getLastError(), path);
      return (
        _at<Uint32>(old, 28).value,
        (_at<Uint32>(old, 44).value << 32) | _at<Uint32>(old, 48).value,
        0
      );
    });

Identity? _identityOrNull(int h, String? path) {
  try {
    return _handleIdentity(h, path);
  } on Rejected {
    return null;
  }
}

/// Metadata from the directory entry, for objects that cannot be opened (access denied, in use).
StatInfo? _findStat(String path) => scoped((s) {
      final data = s.alloc<Uint8>(592);
      final h = _findFirstFileExW(s.utf16(ext(path)), 1, data, 0, nullptr, 0);
      if (h == _invalidHandle) return null;
      _findClose(h);
      final attrs = _at<Uint32>(data, 0).value;
      final tag = _at<Uint32>(data, 36).value;
      final EntryKind kind;
      if (_isSurrogate(attrs, tag)) {
        kind = EntryKind.link;
      } else if (attrs & _attrDirectory != 0) {
        kind = EntryKind.dir;
      } else {
        kind = EntryKind.file;
      }
      final size =
          (_at<Uint32>(data, 28).value << 32) | _at<Uint32>(data, 32).value;
      return StatInfo(
        kind: kind,
        size: kind == EntryKind.file ? size : 0,
        nlink: 1,
        modified: _fromFiletime(
            (_at<Uint32>(data, 24).value << 32) | _at<Uint32>(data, 20).value),
        readonly: attrs & _attrReadonly != 0,
      );
    });

/// The NT form of a path: `\\?\C:\x` becomes `\??\C:\x`.
String _ntPath(String path) {
  final e = ext(path);
  return e.startsWith(r'\\?\') ? '\\??\\${e.substring(4)}' : e;
}

/// Opens an absolute path; returns the NTSTATUS and the handle (valid if the status is >= 0).
(int, int) _openByPath(String path, int access, {required bool follow}) {
  final (status, h, _) =
      _ntCreate(0, _ntPath(path), access, _ntFileOpen, 0, follow: follow);
  return (status, h);
}

int _openPath(String path, int access, {required bool follow}) {
  final (status, h) = _openByPath(path, access, follow: follow);
  if (status < 0) throw _ntError(status, path);
  return h;
}

void _deleteHandle(int h, String? path) => scoped((s) {
      final iosb = s.alloc<Uint8>(16);
      final flags = s.alloc<Uint8>(4);
      // Read-only files are deleted like any other (spec 6.4); file systems that reject the
      // IGNORE_READONLY_ATTRIBUTE flag get the call without it.
      var status = 0;
      for (final value in const [
        _dispositionDelete | _dispositionPosix | _dispositionIgnoreReadonly,
        _dispositionDelete | _dispositionPosix,
      ]) {
        _at<Uint32>(flags, 0).value = value;
        status = _ntSetInformationFile(
            h, iosb, flags, 4, _ntFileDispositionInformationEx);
        if (!_infoClassFallback.contains(status & 0xFFFFFFFF)) break;
      }
      if (_infoClassFallback.contains(status & 0xFFFFFFFF)) {
        _at<Uint8>(flags, 0).value = 1; // DeleteFile = TRUE
        status = _ntSetInformationFile(
            h, iosb, flags, 1, _ntFileDispositionInformation);
      }
      if (status < 0) throw _ntError(status, path);
    });

/// Opens [name] inside the directory [parent] without following a reparse point.
(int, bool) _ntOpen(
    int parent, String name, int access, int disposition, int options,
    {int share = _shareAll}) {
  final (status, h, created) = _ntCreate(
      parent, name, access, disposition, options,
      follow: false, share: share);
  if (status < 0) throw _ntError(status, name);
  return (h, created);
}

/// NtCreateFile relative to [root], or with an absolute NT path when [root] is 0.
///
/// Returns the status, the handle and whether the entry was created.
(int, int, bool) _ntCreate(
        int root, String name, int access, int disposition, int options,
        {required bool follow, int share = _shareAll}) =>
    scoped((s) {
      final units = name.codeUnits;
      if (units.isEmpty || units.length > maxWindowsPath) {
        // UNICODE_STRING counts bytes in 16 bits; a longer name would wrap to a short one.
        throw Rejected('invalid-path', 'name too long for NtCreateFile', name);
      }
      final buffer = s.utf16(name);
      final us = s.alloc<Uint8>(16);
      _at<Uint16>(us, 0).value = units.length * 2;
      _at<Uint16>(us, 2).value = units.length * 2;
      _at<IntPtr>(us, 8).value = buffer.address;
      final oa = s.alloc<Uint8>(48);
      _at<Uint32>(oa, 0).value = 48;
      _at<IntPtr>(oa, 8).value = root;
      _at<IntPtr>(oa, 16).value = us.address;
      _at<Uint32>(oa, 24).value = _objCaseInsensitive;
      final iosb = s.alloc<Uint8>(16);
      final handle = s.alloc<IntPtr>(8);
      final status = _ntCreateFile(
        handle,
        access | _synchronize | _fileReadAttributes,
        oa,
        iosb,
        nullptr,
        _ntAttributeNormal,
        share,
        disposition,
        options |
            _ntSynchronousIo |
            _ntOpenForBackup |
            (follow ? 0 : _ntOpenReparsePoint),
        nullptr,
        0,
      );
      if (status < 0) return (status, 0, false);
      return (
        status,
        handle.value,
        _at<IntPtr>(iosb, 8).value == _ntFileCreated
      );
    });

/// Renames the entry behind [h] to [name] inside the directory handle [root].
void _renameHandle(int h, int root, String name, bool replace) => scoped((s) {
      final units = name.codeUnits;
      if (units.isEmpty || units.length > maxWindowsPath) {
        throw Rejected('invalid-path', 'name too long for a rename', name);
      }
      final size = 24 + units.length * 2;
      final info = s.alloc<Uint8>(size);
      _at<Uint32>(info, 0).value = (replace ? 0x1 : 0) | 0x2; // REPLACE, POSIX
      _at<IntPtr>(info, 8).value = root;
      _at<Uint32>(info, 16).value = units.length * 2;
      _at<Uint16>(info, 20).asTypedList(units.length).setAll(0, units);
      final iosb = s.alloc<Uint8>(16);
      // kernel32's SetFileInformationByHandle rejects a RootDirectory; the NT call accepts it.
      var status = _ntSetInformationFile(
          h, iosb, info, size, _ntFileRenameInformationEx);
      if (_infoClassFallback.contains(status & 0xFFFFFFFF)) {
        _at<Uint32>(info, 0).value = replace ? 1 : 0;
        status = _ntSetInformationFile(
            h, iosb, info, size, _ntFileRenameInformation);
      }
      if (status < 0) throw _ntError(status, name);
    });

bool _samePath(String a, String b) => a == b || fold(a) == fold(b);

void _verify(int h, String expected) {
  final actual = _finalPath(h);
  // Some file systems cannot report a final path; the open already refused a final link.
  if (actual != null && !_samePath(actual, expected)) {
    throw Rejected('race-detected', 'opened $actual', expected);
  }
}

final class _WindowsBackend implements Backend {
  @override
  String get platform => 'windows';

  @override
  StatInfo? lstat(String path) {
    final (status, h) = _openByPath(path, _fileReadAttributes, follow: false);
    if (status < 0) {
      final err = _rtlNtStatusToDosError(status);
      if (_missingErrors.contains(err)) return null;
      final found = _findStat(path);
      if (found != null) return found;
      throw _ntError(status, path);
    }
    try {
      // The decision records the identity, so an in-place write opens the file it checked.
      return _statHandle(h, path, withId: true);
    } finally {
      _closeHandle(h);
    }
  }

  @override
  StatInfo? statFollow(String path) {
    final (status, h) = _openByPath(path, _fileReadAttributes, follow: true);
    if (status < 0) {
      final err = _rtlNtStatusToDosError(status);
      // Unresolvable links (loops, unreachable targets) count as missing.
      if (_missingErrors.contains(err) ||
          _unresolvableLinkErrors.contains(err)) {
        return null;
      }
      if (err == 5 || err == 32) return _findStat(path);
      throw _ntError(status, path);
    }
    try {
      return _statHandle(h, path);
    } finally {
      _closeHandle(h);
    }
  }

  @override
  Identity? identity(String path) {
    final (status, h) = _openByPath(path, _fileReadAttributes, follow: true);
    if (status < 0) return null;
    try {
      return _handleIdentity(h, path);
    } on Rejected {
      return null;
    } finally {
      _closeHandle(h);
    }
  }

  @override
  String canonical(String path) {
    final h = _openPath(path, _fileReadAttributes, follow: true);
    try {
      final result = _finalPath(h);
      if (result == null) throw Rejected('io-error', 'cannot resolve', path);
      return result;
    } finally {
      _closeHandle(h);
    }
  }

  @override
  String? storedName(String parent, String name) {
    final (status, h) =
        _openByPath(join(parent, [name]), _fileReadAttributes, follow: false);
    if (status < 0) {
      return _missingErrors.contains(_rtlNtStatusToDosError(status))
          ? null
          : name;
    }
    final String? result;
    try {
      result = _finalPath(h);
    } finally {
      _closeHandle(h);
    }
    if (result == null) return name;
    try {
      final (gotParent, gotName) = splitParent(result);
      if (gotName == null || !_samePath(gotParent, parent)) return name;
      return gotName;
    } on Rejected {
      return name;
    }
  }

  @override
  NativeDir openTrustedDir(String path) {
    final h = _openPath(path, _fileListDirectory, follow: false);
    try {
      final (attrs, tag) = _tag(h, path);
      if (_isSurrogate(attrs, tag)) {
        throw Rejected('link-in-path', '"$path" is a link', path);
      }
      if (attrs & _attrDirectory == 0) {
        throw Rejected('not-a-directory', null, path);
      }
      _verify(h, path);
    } catch (_) {
      _closeHandle(h);
      rethrow;
    }
    return _WinDir(h, path);
  }

  @override
  void mkdirPath(String path) {
    final (status, h, _) = _ntCreate(
        0, _ntPath(path), _fileListDirectory, _ntFileCreate, _ntDirectoryFile,
        follow: false);
    if (status < 0) throw _ntError(status, path);
    _closeHandle(h);
  }

  @override
  void rmdirPath(String path) {
    final h = _openPath(path, _deleteAccess, follow: false);
    try {
      final (attrs, tag) = _tag(h, path);
      if (attrs & _attrDirectory == 0 || _isSurrogate(attrs, tag)) {
        throw Rejected('not-a-directory', null, path);
      }
      _deleteHandle(h, path);
    } finally {
      _closeHandle(h);
    }
  }
}

final class _WinDir implements NativeDir {
  _WinDir(this._h, this.path);

  int _h;

  @override
  final String path;

  @override
  void close() {
    if (_h != 0) {
      _closeHandle(_h);
      _h = 0;
    }
  }

  @override
  List<(String, EntryKind, int)> entries() => scoped((s) {
        final out = <(String, EntryKind, int)>[];
        const size = 64 * 1024;
        final buf = s.alloc<Uint8>(size);
        final iosb = s.alloc<Uint8>(16);
        var restart = 1;
        while (true) {
          final status = _ntQueryDirectoryFile(_h, 0, nullptr, nullptr, iosb,
              buf, size, _ntFileFullDirectoryInformation, 0, nullptr, restart);
          final unsigned = status & 0xFFFFFFFF;
          if (unsigned == _statusNoMoreFiles || unsigned == _statusNoSuchFile) {
            break;
          }
          if (status < 0) throw _ntError(status, path);
          restart = 0;
          var off = 0;
          while (true) {
            final next = _at<Uint32>(buf, off).value;
            final fileSize = _at<Int64>(buf, off + 40).value;
            final attrs = _at<Uint32>(buf, off + 56).value;
            final nameLen = _at<Uint32>(buf, off + 60).value;
            final ea = _at<Uint32>(buf, off + 64).value;
            final name = fromUtf16(_at<Uint16>(buf, off + 68), nameLen ~/ 2);
            if (name != '.' && name != '..') {
              final EntryKind kind;
              if (_isSurrogate(attrs, ea)) {
                kind = EntryKind.link;
              } else if (attrs & _attrDirectory != 0) {
                kind = EntryKind.dir;
              } else {
                kind = EntryKind.file;
              }
              out.add((name, kind, kind == EntryKind.file ? fileSize : 0));
            }
            if (next == 0) break;
            off += next;
          }
        }
        return out;
      });

  /// Opens a child relative to this handle; returns handle, created, attributes and tag.
  (int, bool, int, int) _child(String name, int access,
      [int disposition = _ntFileOpen, int options = 0, int share = _shareAll]) {
    final (h, created) =
        _ntOpen(_h, name, access, disposition, options, share: share);
    try {
      final (attrs, tag) = _tag(h, name);
      if (!_isSurrogate(attrs, tag)) _verify(h, join(path, [name]));
      return (h, created, attrs, tag);
    } catch (_) {
      _discard(h, created, name);
      rethrow;
    }
  }

  /// Closes [h]; an entry this call created is deleted through the handle first.
  void _discard(int h, bool created, String name) {
    if (created) {
      try {
        _deleteHandle(h, name);
      } on Rejected {
        // The original failure matters more than a failed cleanup.
      }
    }
    _closeHandle(h);
  }

  @override
  NativeDir openDir(String name) {
    final full = join(path, [name]);
    final (h, _, attrs, tag) = _child(name, _fileListDirectory);
    if (_isSurrogate(attrs, tag)) {
      _closeHandle(h);
      throw Rejected('link-in-path', '"$name" is a link', full);
    }
    if (attrs & _attrDirectory == 0) {
      _closeHandle(h);
      throw Rejected('not-a-directory', null, full);
    }
    return _WinDir(h, full);
  }

  @override
  StatInfo? stat(String name) {
    // Through a handle relative to this directory: the parent cannot be swapped meanwhile.
    final (status, h, _) =
        _ntCreate(_h, name, 0, _ntFileOpen, 0, follow: false);
    if (status < 0) {
      final err = _rtlNtStatusToDosError(status);
      if (_missingErrors.contains(err)) return null;
      if (err == 5 || err == 32) {
        final found = _findStat(join(path, [name]));
        if (found != null) return found;
      }
      throw _ntError(status, join(path, [name]));
    }
    try {
      return _statHandle(h, join(path, [name]));
    } finally {
      _closeHandle(h);
    }
  }

  @override
  StatInfo fstat() => _statHandle(_h, path);

  @override
  Identity identity() => _handleIdentity(_h, path);

  @override
  bool isMountPoint(String name) =>
      // Volume mount points are name-surrogate reparse points: links, never descended into.
      false;

  @override
  NativeFile open(String name, OpenFlags flags) {
    final full = join(path, [name]);
    var access = 0;
    if (flags.read) access |= _genericRead;
    if (flags.append) {
      access |= _fileAppendData | _fileWriteAttributes;
    } else if (flags.write) {
      access |= _genericWrite;
    }
    final int disposition;
    if (flags.create && flags.exclusive) {
      disposition = _ntFileCreate;
    } else if (flags.create) {
      disposition = _ntFileOpenIf;
    } else {
      disposition = _ntFileOpen;
    }
    // Lets a file created here be removed again through its handle if it turns out wrong.
    if (flags.create) access |= _deleteAccess;
    // Without delete sharing nobody can remove or rename the opened name while it is held:
    // removing a hard link right after the open would otherwise lower the link count read below
    // to 1 while the file keeps its name outside the root (spec 8). NTFS checks delete sharing
    // per name, so other names of the file stay removable; that only leaves the file with this
    // name.
    final share = flags.write || flags.append ? _shareKeepName : _shareAll;
    final (h, created, attrs, tag) =
        _child(name, access, disposition, 0, share);
    try {
      if (_isSurrogate(attrs, tag)) {
        throw Rejected('link-in-path', '"$name" is a link', full);
      }
      if (attrs & _attrDirectory != 0) {
        throw Rejected('is-a-directory', null, full);
      }
      if (flags.checkLinks && !created) {
        final nlink = _statHandle(h, full).nlink;
        if (nlink > 1) throw Rejected('hard-link', '$nlink links', full);
      }
      final expect = flags.expect;
      if (expect != null && !created && _handleIdentity(h, full) != expect) {
        throw Rejected(
            'race-detected', 'another file than the one checked', full);
      }
      return _WinFile(h, full);
    } catch (_) {
      _discard(h, created, name);
      rethrow;
    }
  }

  @override
  void mkdir(String name, [int mode = 0x1ff]) {
    final (h, _, _, _) = _child(name, _fileListDirectory | _deleteAccess,
        _ntFileCreate, _ntDirectoryFile);
    _closeHandle(h);
  }

  @override
  void unlink(String name) {
    final (h, _, attrs, tag) = _child(name, _deleteAccess);
    try {
      if (attrs & _attrDirectory != 0 && !_isSurrogate(attrs, tag)) {
        throw Rejected('is-a-directory', null, join(path, [name]));
      }
      _deleteHandle(h, join(path, [name]));
    } finally {
      _closeHandle(h);
    }
  }

  @override
  void rmdir(String name) {
    final (h, _, attrs, tag) = _child(name, _deleteAccess);
    try {
      if (attrs & _attrDirectory == 0 || _isSurrogate(attrs, tag)) {
        throw Rejected('not-a-directory', null, join(path, [name]));
      }
      _deleteHandle(h, join(path, [name]));
    } finally {
      _closeHandle(h);
    }
  }

  @override
  void rename(String name, NativeDir dst, String dstName,
      {required bool replace}) {
    final (h, _, _, _) = _child(name, _deleteAccess);
    try {
      _renameHandle(h, (dst as _WinDir)._h, dstName, replace);
    } finally {
      _closeHandle(h);
    }
  }

  @override
  void fsync() {
    // NTFS has no directory fsync; the rename is journaled.
  }
}

final class _WinFile implements NativeFile {
  _WinFile(this._h, this._path);

  int _h;
  final String _path;

  void _check(int ok) {
    if (ok == 0) throw _win32Error(_getLastError(), _path);
  }

  @override
  Uint8List read(int max) => scoped((s) {
        final buf = s.alloc<Uint8>(max);
        final got = s.alloc<Uint32>(4);
        _check(_readFile(_h, buf, max, got, nullptr));
        return Uint8List.fromList(buf.asTypedList(got.value));
      });

  @override
  void write(List<int> data) => scoped((s) {
        if (data.isEmpty) return;
        final buf = s.alloc<Uint8>(data.length);
        buf.asTypedList(data.length).setAll(0, data);
        final done = s.alloc<Uint32>(4);
        var off = 0;
        while (off < data.length) {
          _check(_writeFile(
              _h, _at<Uint8>(buf, off), data.length - off, done, nullptr));
          off += done.value;
        }
      });

  @override
  int get position => scoped((s) {
        final pos = s.alloc<Int64>(8);
        _check(_setFilePointerEx(_h, 0, pos, 1));
        return pos.value;
      });

  @override
  set position(int value) => _check(_setFilePointerEx(_h, value, nullptr, 0));

  @override
  int get length => scoped((s) {
        final std = s.alloc<Uint8>(24);
        _check(_getInfoEx(_h, _fileStandardInfo, std, 24));
        return _at<Int64>(std, 8).value;
      });

  @override
  void truncate(int length) {
    final keep = position;
    position = length;
    _check(_setEndOfFile(_h));
    position = keep < length ? keep : length;
  }

  @override
  void fsync() => _check(_flushFileBuffers(_h));

  @override
  void chmod(int mode) {}

  @override
  int get mode => 0x1b6;

  @override
  StatInfo stat() => _statHandle(_h, _path);

  @override
  void close() {
    if (_h != 0) {
      _closeHandle(_h);
      _h = 0;
    }
  }
}
