// Test helpers: sandboxes, link creation and a cleanup that never follows links.
//
// They use dart:io and their own FFI calls, not the package, so a bug in the guard cannot hide
// a broken setup or cleanup.

import 'dart:ffi';
import 'dart:io';

final bool isWindows = Platform.isWindows;
final String platformName =
    isWindows ? 'windows' : (Platform.isMacOS ? 'macos' : 'linux');

final class _Win {
  _Win._() {
    final k = DynamicLibrary.open('kernel32.dll');
    createSymbolicLink = k.lookupFunction<
        Uint8 Function(Pointer<Uint16>, Pointer<Uint16>, Uint32),
        int Function(Pointer<Uint16>, Pointer<Uint16>, int)>(
      'CreateSymbolicLinkW',
      isLeaf: true,
    );
    createHardLink = k.lookupFunction<
        Int32 Function(Pointer<Uint16>, Pointer<Uint16>, Pointer<Void>),
        int Function(Pointer<Uint16>, Pointer<Uint16>, Pointer<Void>)>(
      'CreateHardLinkW',
      isLeaf: true,
    );
    getFileAttributes = k.lookupFunction<Uint32 Function(Pointer<Uint16>),
        int Function(Pointer<Uint16>)>('GetFileAttributesW', isLeaf: true);
    setFileAttributes = k.lookupFunction<
        Int32 Function(Pointer<Uint16>, Uint32),
        int Function(Pointer<Uint16>, int)>('SetFileAttributesW', isLeaf: true);
    getLastError = k.lookupFunction<Uint32 Function(), int Function()>(
        'GetLastError',
        isLeaf: true);
    final heapOf =
        k.lookupFunction<IntPtr Function(), int Function()>('GetProcessHeap');
    _heap = heapOf();
    _alloc = k.lookupFunction<Pointer<Void> Function(IntPtr, Uint32, IntPtr),
        Pointer<Void> Function(int, int, int)>('HeapAlloc');
    _free = k.lookupFunction<Int32 Function(IntPtr, Uint32, Pointer<Void>),
        int Function(int, int, Pointer<Void>)>('HeapFree');
  }

  static final _Win instance = _Win._();

  late final int Function(Pointer<Uint16>, Pointer<Uint16>, int)
      createSymbolicLink;
  late final int Function(Pointer<Uint16>, Pointer<Uint16>, Pointer<Void>)
      createHardLink;
  late final int Function(Pointer<Uint16>) getFileAttributes;
  late final int Function(Pointer<Uint16>, int) setFileAttributes;
  late final int Function() getLastError;
  late final int _heap;
  late final Pointer<Void> Function(int, int, int) _alloc;
  late final int Function(int, int, Pointer<Void>) _free;

  Pointer<Uint16> wide(String s) {
    final units = s.codeUnits;
    final p = _alloc(_heap, 8, (units.length + 1) * 2).cast<Uint16>();
    p.asTypedList(units.length + 1)
      ..setAll(0, units)
      ..[units.length] = 0;
    return p;
  }

  void free(Pointer<Uint16> p) => _free(_heap, 0, p.cast());
}

void _winLink(String link, String target,
    int Function(Pointer<Uint16>, Pointer<Uint16>) call, String what) {
  final win = _Win.instance;
  final l = win.wide(link);
  final t = win.wide(target);
  try {
    if (call(l, t) == 0) {
      final err = win.getLastError();
      throw FileSystemException('cannot create $what (error $err)', link);
    }
  } finally {
    win
      ..free(l)
      ..free(t);
  }
}

/// Creates a symbolic link; on Windows [isDir] picks a directory link.
void makeSymlink(String link, String target, {required bool isDir}) {
  if (isWindows) {
    // 0x2 allows creation without admin rights in developer mode.
    final flags = 0x2 | (isDir ? 0x1 : 0);
    _winLink(link, target,
        (l, t) => _Win.instance.createSymbolicLink(l, t, flags), 'symlink');
  } else {
    Link(link).createSync(target);
  }
}

/// Creates a Windows junction, which needs no privileges.
void makeJunction(String link, String target) {
  if (!isWindows) {
    throw const FileSystemException('junctions exist only on Windows');
  }
  final r = Process.runSync('cmd', ['/c', 'mklink', '/J', link, target]);
  if (r.exitCode != 0) {
    throw FileSystemException('mklink /J failed: ${r.stdout}${r.stderr}', link);
  }
}

/// Creates a hard link to an existing file.
void makeHardlink(String link, String target) {
  if (isWindows) {
    _winLink(link, target,
        (l, t) => _Win.instance.createHardLink(l, t, nullptr), 'hard link');
    return;
  }
  final r = Process.runSync('ln', [target, link]);
  if (r.exitCode != 0) {
    throw FileSystemException('ln failed: ${r.stderr}', link);
  }
}

/// Sets or clears the read-only attribute (Windows) or switches between modes 0444 and 0644.
void setReadOnly(String path, {required bool readOnly}) {
  if (!isWindows) {
    final r = Process.runSync('chmod', [readOnly ? '0444' : '0644', path]);
    if (r.exitCode != 0) {
      throw FileSystemException('chmod failed: ${r.stderr}', path);
    }
    return;
  }
  final win = _Win.instance;
  final p = win.wide(path);
  try {
    final attrs = win.getFileAttributes(p);
    if (attrs == 0xFFFFFFFF) {
      throw FileSystemException('cannot read the attributes', path);
    }
    var updated = readOnly ? attrs | 0x1 : attrs & ~0x1;
    // FILE_ATTRIBUTE_NORMAL stands for "no attributes" and must be passed alone.
    if (updated == 0) updated = 0x80;
    if (updated != attrs && win.setFileAttributes(p, updated) == 0) {
      throw FileSystemException('cannot set the attributes', path);
    }
  } finally {
    win.free(p);
  }
}

/// Deletes [path] recursively; links (also junctions) are removed, never followed.
void removeTree(String path) {
  final type = FileSystemEntity.typeSync(path, followLinks: false);
  switch (type) {
    case FileSystemEntityType.notFound:
      return;
    case FileSystemEntityType.link:
      Link(path).deleteSync();
    case FileSystemEntityType.directory:
      for (final child in Directory(path).listSync(followLinks: false)) {
        removeTree(child.path);
      }
      Directory(path).deleteSync();
    default:
      // Vectors may leave read-only files behind; Windows refuses to delete those.
      if (isWindows) setReadOnly(path, readOnly: false);
      File(path).deleteSync();
  }
}

/// A fresh directory in the system temp folder.
String makeSandbox([String prefix = 'fsguard-conf-']) =>
    Directory.systemTemp.createTempSync(prefix).path;

/// A sandbox under its canonical path, the form the guard reports: the system temp folder can be
/// an 8.3 alias (`RUNNER~1`) on Windows and sit behind a link (`/var`) on macOS.
String makeCanonicalSandbox(String prefix) =>
    Directory(makeSandbox(prefix)).resolveSymbolicLinksSync();

Set<String>? _capabilities;

/// What the sandbox file system supports, probed once per test run.
Set<String> capabilities() => _capabilities ??= _probe();

Set<String> _probe() {
  final caps = <String>{};
  final probe = makeSandbox('fsguard-probe-');
  String at(String name) => '$probe${Platform.pathSeparator}$name';
  try {
    Directory(at('t')).createSync();
    File(at('f')).writeAsStringSync('x');
    try {
      makeSymlink(at('ld'), at('t'), isDir: true);
      makeSymlink(at('lf'), at('f'), isDir: false);
      caps.add('symlink');
    } on FileSystemException {
      // No symlink privilege (Windows without developer mode).
    }
    if (isWindows) {
      try {
        makeJunction(at('j'), at('t'));
        caps.add('junction');
      } on FileSystemException {
        // Junctions need NTFS.
      }
    }
    try {
      makeHardlink(at('h'), at('f'));
      caps.add('hardlink');
    } on FileSystemException {
      // FAT and some network shares have no hard links.
    }
    Directory(at('LongDirectoryName')).createSync();
    if (isWindows && Directory(at('LONGDI~1')).existsSync()) {
      caps.add('shortnames');
    }
    Directory(at('CaseProbe')).createSync();
    caps.add(Directory(at('caseprobe')).existsSync()
        ? 'case-insensitive-fs'
        : 'case-sensitive-fs');
  } finally {
    removeTree(probe);
  }
  return caps;
}

/// Joins a vector's `/`-separated relative path to [base] with the platform separator.
String native(String base, String rel) =>
    [base, ...rel.split('/')].join(Platform.pathSeparator);
