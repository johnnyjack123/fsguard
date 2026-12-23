// The contract between the guard and the platform code. Everything below a root goes through a
// [NativeDir] that was reached without following links, so the guard acts on what it checked.

import 'dart:typed_data';

import '../paths.dart' show isWindows;
import '../types.dart';
import 'posix.dart';
import 'windows.dart';

/// Metadata of one entry; a final link is never followed.
final class StatInfo {
  const StatInfo({
    required this.kind,
    required this.size,
    required this.nlink,
    required this.modified,
    required this.readonly,
    this.mode = 0,
  });

  final EntryKind kind;

  /// Size of a regular file, 0 otherwise.
  final int size;
  final int nlink;
  final DateTime modified;
  final bool readonly;

  /// POSIX permission bits, 0 on Windows.
  final int mode;
}

/// How a file below a directory is opened.
final class OpenFlags {
  const OpenFlags({
    this.read = false,
    this.write = false,
    this.append = false,
    this.create = false,
    this.exclusive = false,
    this.truncate = false,
    this.mode = 0x1b6, // 0666; the umask narrows it
  });

  final bool read;
  final bool write;
  final bool append;
  final bool create;
  final bool exclusive;

  /// Truncates an existing file. Never combined with creating one, because Landlock checks
  /// O_TRUNC as TRUNCATE even on a new file.
  final bool truncate;
  final int mode;
}

/// An open file handle (POSIX descriptor or Windows handle).
abstract interface class NativeFile {
  /// Reads up to [max] bytes; an empty list means end of file.
  Uint8List read(int max);
  void write(List<int> data);
  int get position;
  set position(int value);
  int get length;
  void truncate(int length);
  void fsync();
  void chmod(int mode);
  StatInfo stat();
  void close();
}

/// A directory reached without following links. Names are single components.
abstract interface class NativeDir {
  String get path;

  /// Entries as (name, kind, size of a regular file).
  List<(String, EntryKind, int)> entries();
  NativeDir openDir(String name);
  StatInfo? stat(String name);
  NativeFile open(String name, OpenFlags flags);
  void mkdir(String name);
  void unlink(String name);
  void rmdir(String name);
  void rename(String name, NativeDir dst, String dstName,
      {required bool replace});
  void fsync();
  void close();
}

/// Path-level primitives of a platform.
abstract interface class Backend {
  /// `windows`, `linux` or `macos`.
  String get platform;

  /// Metadata without following a final link; null if nothing exists there.
  StatInfo? lstat(String path);

  /// Whether something exists at [path], following links; unresolvable links count as missing.
  bool existsFollow(String path);

  /// Resolves every link and 8.3 name in an existing path (on macOS also the letter case).
  String canonical(String path);

  /// The stored spelling of an existing entry's last component; a link is not followed.
  String storedName(String path);

  /// Opens a root or a root's parent by path; roots and their ancestors are trusted.
  NativeDir openTrustedDir(String path);
}

Backend? _backend;

/// The backend of the running platform.
Backend get backend =>
    _backend ??= isWindows ? createWindowsBackend() : createPosixBackend();
