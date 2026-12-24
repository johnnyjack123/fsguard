// Plain file-system helpers of the confinement helper (spec 13.2): the mirror is the one place
// where the helper bypasses a guard. They use dart:io and their own FFI calls, so links, hard
// links, FIFOs and junctions can be prepared the way an attacker would.

import 'dart:ffi';
import 'dart:io';

import 'native/memory.dart';
import 'paths.dart' show isWindows;

/// [path] with the platform's separator.
String nativePath(String path) => isWindows ? path.replaceAll('/', r'\') : path;

/// What [path] is, links not followed.
FileSystemEntityType lstatType(String path) {
  try {
    return FileSystemEntity.typeSync(nativePath(path), followLinks: false);
  } on FileSystemException {
    return FileSystemEntityType.notFound;
  }
}

bool exists(String path) => lstatType(path) != FileSystemEntityType.notFound;

void mkdirs(String path) =>
    Directory(nativePath(path)).createSync(recursive: true);

void writeFile(String path, List<int> content) {
  final file = File(nativePath(path));
  file.parent.createSync(recursive: true);
  file.writeAsBytesSync(content, flush: true);
}

/// Deletes [path] recursively; links and junctions are removed, never followed.
void removeTree(String path) {
  final native = nativePath(path);
  switch (lstatType(native)) {
    case FileSystemEntityType.notFound:
      return;
    case FileSystemEntityType.link:
      Link(native).deleteSync();
    case FileSystemEntityType.directory:
      if (!isWindows) {
        final mode = Directory(native).statSync().mode;
        if (mode & 0x1c0 != 0x1c0) _chmod(native, 0x1c0);
      }
      for (final child in Directory(native).listSync(followLinks: false)) {
        removeTree(child.path);
      }
      Directory(native).deleteSync();
    default:
      try {
        File(native).deleteSync();
      } on FileSystemException {
        // A read-only file (Windows) cannot be deleted until the attribute is cleared.
        if (isWindows) _win.clearReadOnly(native);
        File(native).deleteSync();
      }
  }
}

/// Creates a symbolic link; on Windows [isDir] picks a directory link.
void makeSymlink(String link, String target, {required bool isDir}) {
  if (!isWindows) {
    Link(nativePath(link)).createSync(nativePath(target));
    return;
  }
  // 0x2 allows creation without admin rights in developer mode.
  final flags = 0x2 | (isDir ? 0x1 : 0);
  scoped((s) {
    if (_win.createSymbolicLink(
            s.utf16(nativePath(link)), s.utf16(nativePath(target)), flags) ==
        0) {
      throw FileSystemException(
          'cannot create a symlink (error ${_win.getLastError()})', link);
    }
  });
}

/// Creates a hard link to an existing file.
void makeHardlink(String link, String target) => scoped((s) {
      if (isWindows) {
        if (_win.createHardLink(s.utf16(nativePath(link)),
                s.utf16(nativePath(target)), nullptr) ==
            0) {
          throw FileSystemException(
              'cannot create a hard link (error ${_win.getLastError()})', link);
        }
        return;
      }
      if (_posix.link(s.utf8z(target), s.utf8z(link)) != 0) {
        throw FileSystemException('cannot create a hard link', link);
      }
    });

/// Creates a FIFO; false if the platform has none.
bool makeFifo(String path) {
  if (isWindows) return false;
  scoped((s) {
    if (_posix.mkfifo(s.utf8z(path), 0x1b6) != 0) {
      throw FileSystemException('cannot create a FIFO', path);
    }
  });
  return true;
}

void _chmod(String path, int mode) => scoped((s) {
      if (_posix.chmod(s.utf8z(path), mode) != 0) {
        throw FileSystemException('cannot change the mode', path);
      }
    });

/// POSIX: sets the permission bits of [path]; returns whether the file system kept them.
bool modesWork(String path) {
  if (isWindows) return false;
  _chmod(path, 0x1a0); // 0640
  return File(path).statSync().mode & 0x1ff == 0x1a0;
}

/// The 8.3 form of an existing path on Windows, or `''` if it has none.
String shortName(String path) {
  if (!isWindows) return '';
  final native = nativePath(path);
  return scoped((s) {
    const cap = 32768;
    final buf = s.alloc<Uint16>(cap * 2);
    final n = _win.getShortPathName(s.utf16(native), buf, cap);
    if (n == 0 || n >= cap) return '';
    final value = fromUtf16(buf, n);
    return value == native ? '' : value;
  });
}

/// Creates a Windows junction at [link] (a new directory) pointing to the directory [target].
void makeJunction(String link, String target) {
  if (!isWindows) {
    throw const FileSystemException('junctions exist only on Windows');
  }
  final native = nativePath(link);
  final full = File(nativePath(target)).absolute.path;
  Directory(native).createSync();
  var done = false;
  try {
    scoped((s) {
      // GENERIC_WRITE, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT
      final h = _win.createFile(
          s.utf16(native), 0x40000000, 0, nullptr, 3, 0x02200000, 0);
      if (h == -1) {
        throw FileSystemException(
            'cannot open the junction (error ${_win.getLastError()})', link);
      }
      try {
        final subst = '\\??\\$full'.codeUnits;
        final print = full.codeUnits;
        final pathBytes = (subst.length + 1 + print.length + 1) * 2;
        final total = 16 + pathBytes;
        final buf = s.alloc<Uint8>(total);
        buf.asTypedList(total).fillRange(0, total, 0);
        Pointer<Uint32>.fromAddress(buf.address).value = 0xA0000003;
        Pointer<Uint16>.fromAddress(buf.address + 4).value = 8 + pathBytes;
        Pointer<Uint16>.fromAddress(buf.address + 8).value = 0;
        Pointer<Uint16>.fromAddress(buf.address + 10).value = subst.length * 2;
        Pointer<Uint16>.fromAddress(buf.address + 12).value =
            (subst.length + 1) * 2;
        Pointer<Uint16>.fromAddress(buf.address + 14).value = print.length * 2;
        final names = Pointer<Uint16>.fromAddress(buf.address + 16)
            .asTypedList(subst.length + 1 + print.length + 1);
        names.setAll(0, subst);
        names.setAll(subst.length + 1, print);
        final returned = s.alloc<Uint32>(4);
        // FSCTL_SET_REPARSE_POINT
        if (_win.deviceIoControl(
                h, 0x000900A4, buf, total, nullptr, 0, returned, nullptr) ==
            0) {
          throw FileSystemException(
              'cannot set the junction (error ${_win.getLastError()})', link);
        }
      } finally {
        _win.closeHandle(h);
      }
    });
    done = true;
  } finally {
    if (!done) Directory(native).deleteSync();
  }
}

final class _Win {
  _Win._() {
    final k = DynamicLibrary.open('kernel32.dll');
    createSymbolicLink = k.lookupFunction<
        Uint8 Function(Pointer<Uint16>, Pointer<Uint16>, Uint32),
        int Function(
            Pointer<Uint16>, Pointer<Uint16>, int)>('CreateSymbolicLinkW');
    createHardLink = k.lookupFunction<
        Int32 Function(Pointer<Uint16>, Pointer<Uint16>, Pointer<Void>),
        int Function(Pointer<Uint16>, Pointer<Uint16>,
            Pointer<Void>)>('CreateHardLinkW');
    getShortPathName = k.lookupFunction<
        Uint32 Function(Pointer<Uint16>, Pointer<Uint16>, Uint32),
        int Function(
            Pointer<Uint16>, Pointer<Uint16>, int)>('GetShortPathNameW');
    getFileAttributes = k.lookupFunction<Uint32 Function(Pointer<Uint16>),
        int Function(Pointer<Uint16>)>('GetFileAttributesW');
    setFileAttributes = k.lookupFunction<
        Int32 Function(Pointer<Uint16>, Uint32),
        int Function(Pointer<Uint16>, int)>('SetFileAttributesW');
    createFile = k.lookupFunction<
        IntPtr Function(Pointer<Uint16>, Uint32, Uint32, Pointer<Void>, Uint32,
            Uint32, IntPtr),
        int Function(Pointer<Uint16>, int, int, Pointer<Void>, int, int,
            int)>('CreateFileW');
    deviceIoControl = k.lookupFunction<
        Int32 Function(IntPtr, Uint32, Pointer<Uint8>, Uint32, Pointer<Void>,
            Uint32, Pointer<Uint32>, Pointer<Void>),
        int Function(int, int, Pointer<Uint8>, int, Pointer<Void>, int,
            Pointer<Uint32>, Pointer<Void>)>('DeviceIoControl');
    closeHandle = k.lookupFunction<Int32 Function(IntPtr), int Function(int)>(
        'CloseHandle');
    getLastError =
        k.lookupFunction<Uint32 Function(), int Function()>('GetLastError');
  }

  late final int Function(Pointer<Uint16>, Pointer<Uint16>, int)
      createSymbolicLink;
  late final int Function(Pointer<Uint16>, Pointer<Uint16>, Pointer<Void>)
      createHardLink;
  late final int Function(Pointer<Uint16>, Pointer<Uint16>, int)
      getShortPathName;
  late final int Function(Pointer<Uint16>) getFileAttributes;
  late final int Function(Pointer<Uint16>, int) setFileAttributes;
  late final int Function(
      Pointer<Uint16>, int, int, Pointer<Void>, int, int, int) createFile;
  late final int Function(int, int, Pointer<Uint8>, int, Pointer<Void>, int,
      Pointer<Uint32>, Pointer<Void>) deviceIoControl;
  late final int Function(int) closeHandle;
  late final int Function() getLastError;

  void clearReadOnly(String path) => scoped((s) {
        final p = s.utf16(path);
        final attrs = getFileAttributes(p);
        if (attrs == 0xFFFFFFFF || attrs & 0x1 == 0) return;
        final updated = attrs & ~0x1;
        // FILE_ATTRIBUTE_NORMAL stands for "no attributes" and must be passed alone.
        setFileAttributes(p, updated == 0 ? 0x80 : updated);
      });
}

final class _Posix {
  _Posix._() {
    final libc = DynamicLibrary.process();
    link = libc.lookupFunction<Int32 Function(Pointer<Uint8>, Pointer<Uint8>),
        int Function(Pointer<Uint8>, Pointer<Uint8>)>('link');
    mkfifo = libc.lookupFunction<Int32 Function(Pointer<Uint8>, Uint32),
        int Function(Pointer<Uint8>, int)>('mkfifo');
    chmod = libc.lookupFunction<Int32 Function(Pointer<Uint8>, Uint32),
        int Function(Pointer<Uint8>, int)>('chmod');
  }

  late final int Function(Pointer<Uint8>, Pointer<Uint8>) link;
  late final int Function(Pointer<Uint8>, int) mkfifo;
  late final int Function(Pointer<Uint8>, int) chmod;
}

final _Win _win = _Win._();
final _Posix _posix = _Posix._();
