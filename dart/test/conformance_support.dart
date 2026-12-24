// Helpers of the conformance runner that support.dart does not have: POSIX permission bits and
// the single-line form of a status line's reason.

import 'dart:io';

import 'support.dart';

/// Sets the permission bits of [path] from an octal string such as `640` (POSIX only).
void chmod(String path, String mode) {
  if (isWindows) throw UnsupportedError('chmod exists only on POSIX');
  // dart:io has no chmod.
  final r = Process.runSync('chmod', [mode, path]);
  if (r.exitCode != 0) {
    throw FileSystemException('chmod failed: ${r.stderr}', path);
  }
}

/// The permission bits of [path] (`st_mode & 0o777`). dart:io has no lstat, so a final link is
/// followed.
int fileMode(String path) => FileStat.statSync(path).mode & 0x1ff;

/// Whether permission bits can be set and read back in the system temp folder.
bool probePosixModes() {
  final probe = makeSandbox('fsguard-probe-');
  try {
    final file = native(probe, 'm');
    File(file).writeAsStringSync('x');
    chmod(file, '640');
    return fileMode(file) == 0x1a0;
  } on Object {
    return false;
  } finally {
    removeTree(probe);
  }
}

/// Gives the owner full access below [path], so that a vector's chmod setup cannot block the
/// cleanup. `chmod -R` does not follow links it meets while recursing.
void makeRemovable(String path) {
  final r = Process.runSync('chmod', ['-R', 'u+rwX', path]);
  if (r.exitCode != 0) {
    throw FileSystemException('chmod -R failed: ${r.stderr}', path);
  }
}

/// Collapses [text] to a single ASCII line, so CI logs and their parsers stay readable.
String oneLine(String text, {int max = 600}) {
  final out = StringBuffer();
  for (final rune in text.trim().split(RegExp(r'\s+')).join(' ').runes) {
    if (rune >= 0x20 && rune < 0x7f) {
      out.writeCharCode(rune);
    } else if (rune <= 0xff) {
      out.write('\\x${rune.toRadixString(16).padLeft(2, '0')}');
    } else if (rune <= 0xffff) {
      out.write('\\u${rune.toRadixString(16).padLeft(4, '0')}');
    } else {
      out.write('\\U${rune.toRadixString(16).padLeft(8, '0')}');
    }
  }
  final flat = out.toString();
  return flat.length <= max ? flat : '${flat.substring(0, max - 3)}...';
}
