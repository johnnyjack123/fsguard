// The contract between the guard and the platform code. Everything below a root goes through a
// [NativeDir] that was reached without following links, so the guard acts on what it checked.

import 'dart:typed_data';

import '../paths.dart' show isWindows;
import '../types.dart';
import 'posix.dart';
import 'windows.dart';

/// The identity of a file-system object (spec 4.4): device and inode on POSIX, volume serial
/// number and the two halves of the 128-bit file id on Windows.
typedef Identity = (int, int, int);

/// Metadata of one entry; a final link is never followed.
final class StatInfo {
  const StatInfo({
    required this.kind,
    required this.size,
    required this.nlink,
    required this.modified,
    required this.readonly,
    this.mode = 0,
    this.id,
  });

  final EntryKind kind;

  /// Size of a regular file, 0 otherwise.
  final int size;
  final int nlink;
  final DateTime modified;
  final bool readonly;

  /// POSIX permission bits, 0 on Windows.
  final int mode;

  /// The identity, where the same call reports it: every POSIX stat, and Windows'
  /// [Backend.lstat] unless the entry cannot be opened for its attributes or its file system
  /// reports no file id.
  final Identity? id;
}

/// How a file below a directory is opened.
///
/// There is no truncate flag: callers truncate after the type and link-count checks on the
/// opened handle, and never pass O_TRUNC for a new file (Landlock checks it as TRUNCATE).
final class OpenFlags {
  const OpenFlags({
    this.read = false,
    this.write = false,
    this.append = false,
    this.create = false,
    this.exclusive = false,
    this.checkLinks = false,
    this.expect,
    this.checkName = false,
    this.mode = 0x1b6, // 0666; the umask narrows it
  });

  final bool read;
  final bool write;
  final bool append;
  final bool create;
  final bool exclusive;

  /// Fails with `hard-link` when an existing file has more than one link (checked on the handle).
  final bool checkLinks;

  /// The identity the decision saw: a handle on another file fails with `race-detected` before
  /// the open returns (spec 8). Null skips the comparison.
  final Identity? expect;

  /// POSIX: after the link count, the opened name must still be in place in this directory, or
  /// the open fails with `race-detected` (spec 8, "Hard links on POSIX"). Ignored on Windows,
  /// where in-place writes keep their name by sharing.
  final bool checkName;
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

  /// Sets the POSIX permission bits; does nothing on Windows.
  void chmod(int mode);

  /// The POSIX permission bits (0666 on Windows).
  int get mode;
  StatInfo stat();
  void close();
}

/// A directory reached without following links. Names are single components.
abstract interface class NativeDir {
  String get path;

  /// Entries as (name, kind, size of a regular file).
  List<(String, EntryKind, int)> entries();

  /// Opens a subdirectory; a link there fails with `link-in-path`.
  NativeDir openDir(String name);

  /// Metadata of [name] without following it; null if nothing exists there.
  StatInfo? stat(String name);

  /// Metadata of this directory itself.
  StatInfo fstat();

  /// The identity of this directory itself.
  Identity identity();

  /// Whether the directory [name] lies on another device or is a mount point.
  bool isMountPoint(String name);

  /// Opens a regular file; a link fails with `link-in-path`, a FIFO, socket or device with
  /// `special-file`, and nothing blocks.
  NativeFile open(String name, OpenFlags flags);
  void mkdir(String name, [int mode = 0x1ff]);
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

  /// Metadata following links; null if nothing exists there or a link cannot be resolved.
  StatInfo? statFollow(String path);

  /// The identity of what [path] names, links followed; null if it cannot be opened.
  Identity? identity(String path);

  /// Resolves every link and 8.3 name in an existing path, with the stored name of every
  /// component.
  String canonical(String path);

  /// The stored spelling of the entry [name] in the canonical directory [parent]; a link is not
  /// followed. Null if there is no such entry.
  String? storedName(String parent, String name);

  /// Opens a root or a root's parent by path; the caller verifies its identity.
  NativeDir openTrustedDir(String path);

  /// Creates one directory by path (only for creating a root's missing directories).
  void mkdirPath(String path);

  /// Removes one empty directory by path (only for undoing [mkdirPath]).
  void rmdirPath(String path);
}

Backend? _backend;

/// The backend of the running platform.
Backend get backend =>
    _backend ??= isWindows ? createWindowsBackend() : createPosixBackend();
