// Path shape validation, lexical normalization, safe joining and deny patterns (spec 4.1, 4.2,
// 5, 6.6). Nothing here touches the file system except reading the current directory.

import 'dart:io' show Directory, Platform;

import 'errors.dart';

final bool isWindows = Platform.isWindows;
final bool isLinux = Platform.isLinux || Platform.isAndroid;
final bool isMacOS = Platform.isMacOS || Platform.isIOS;
final String sep = isWindows ? r'\' : '/';

/// Name of the ownership marker file (spec 10.2).
const String markerName = '.fsguard-owned';

final Set<String> _deviceNames = {
  'CON', 'PRN', 'AUX', 'NUL', 'CONIN\$', 'CONOUT\$', //
  for (final c in '0123456789\u00b9\u00b2\u00b3'.split('')) ...[
    'COM$c',
    'LPT$c'
  ],
};
final RegExp _drive = RegExp(r'^[A-Za-z]:');

/// Checks one name against the Windows rules (spec 4.1 rule 2.6); returns the code or null.
String? componentCode(String comp) {
  for (final unit in comp.codeUnits) {
    if (unit < 0x20 ||
        unit == 0x3c || // <
        unit == 0x3e || // >
        unit == 0x22 || // "
        unit == 0x7c || // |
        unit == 0x3f || // ?
        unit == 0x2a) {
      // *
      return 'invalid-path';
    }
  }
  if (comp.contains(':')) return 'alternate-data-stream';
  if (comp.endsWith('.') || comp.endsWith(' ')) return 'trailing-dot-or-space';
  final dot = comp.indexOf('.');
  final stem = (dot < 0 ? comp : comp.substring(0, dot)).trimRight();
  if (_deviceNames.contains(stem.toUpperCase())) return 'device-name';
  return null;
}

/// Case-folds for Windows comparisons without changing the string's length, so that offsets
/// computed on the folded form stay valid for the original.
String fold(String s) {
  final low = s.toLowerCase();
  if (low.length == s.length) return low;
  final out = StringBuffer();
  for (final rune in s.runes) {
    final ch = String.fromCharCode(rune);
    final l = ch.toLowerCase();
    out.write(l.length == ch.length ? l : ch);
  }
  return out.toString();
}

(String, List<String>)? _splitWindows(String p) {
  if (_drive.hasMatch(p) && p.length >= 3 && p[2] == r'\') {
    return ('${p[0].toUpperCase()}:\\', p.substring(3).split(r'\'));
  }
  if (p.startsWith(r'\\')) {
    final segs = p.substring(2).split(r'\');
    if (segs.length < 2 || segs[0].isEmpty || segs[1].isEmpty) return null;
    return ('\\\\${segs[0]}\\${segs[1]}', segs.sublist(2));
  }
  return null;
}

/// Removes a `\\?\` prefix from a path the OS returned.
String stripVerbatim(String p) {
  if (p.startsWith(r'\\?\UNC\')) return '\\\\${p.substring(8)}';
  if (p.startsWith(r'\\?\')) return p.substring(4);
  return p;
}

String _normalizeWindows(String path) {
  var p = path.replaceAll('/', r'\');
  final upper = p.toUpperCase();
  if (p == r'\\.' ||
      p.startsWith(r'\\.\') ||
      p.startsWith(r'\??\') ||
      upper.startsWith(r'\\?\GLOBALROOT')) {
    throw Rejected('device-namespace');
  }
  if (p == r'\\?' || p.startsWith(r'\\?\')) {
    final rest = p.substring(p.length >= 4 ? 4 : p.length);
    if (_drive.hasMatch(rest) && (rest.length == 2 || rest[2] == r'\')) {
      p = rest.length > 2 ? rest : '$rest\\';
    } else if (rest.toUpperCase().startsWith(r'UNC\')) {
      p = '\\\\${rest.substring(4)}';
    } else {
      throw Rejected('device-namespace');
    }
  }
  String prefix;
  List<String> user;
  List<String> base;
  if (_drive.hasMatch(p)) {
    if (p.length == 2 || p[2] != r'\') throw Rejected('ambiguous-path');
    final split = _splitWindows(p)!;
    prefix = split.$1;
    user = split.$2;
    base = const [];
  } else if (p.startsWith(r'\\')) {
    final split = _splitWindows(p);
    if (split == null) {
      throw Rejected('invalid-path', 'a UNC path needs a server and a share');
    }
    prefix = split.$1;
    user = split.$2;
    base = const [];
  } else if (p.startsWith(r'\')) {
    throw Rejected('ambiguous-path');
  } else {
    final cwd = stripVerbatim(Directory.current.path).replaceAll('/', r'\');
    final split = _splitWindows(cwd);
    if (split == null) {
      throw Rejected(
          'invalid-path', 'the current directory has an unexpected form');
    }
    prefix = split.$1;
    base = split.$2;
    user = p.split(r'\');
  }
  for (final comp in user) {
    if (comp.isEmpty || comp == '.' || comp == '..') continue;
    final code = componentCode(comp);
    if (code != null) throw Rejected(code, 'component "$comp"');
  }
  final parts = <String>[];
  for (final comp in [...base, ...user]) {
    if (comp.isEmpty || comp == '.') continue;
    if (comp == '..') {
      if (parts.isNotEmpty) parts.removeLast();
      continue;
    }
    parts.add(comp);
  }
  return joinParts(prefix, parts);
}

String _normalizePosix(String path) {
  var p = path;
  if (!p.startsWith('/')) p = '${Directory.current.path}/$p';
  final parts = <String>[];
  for (final comp in p.split('/')) {
    if (comp.isEmpty || comp == '.') continue;
    if (comp == '..') {
      if (parts.isNotEmpty) parts.removeLast();
      continue;
    }
    parts.add(comp);
  }
  return '/${parts.join('/')}';
}

/// Validates the shape of [path] and returns its lexically normalized absolute form.
String normalize(String path) {
  if (path.isEmpty || path.contains('\u0000')) throw Rejected('invalid-path');
  return isWindows ? _normalizeWindows(path) : _normalizePosix(path);
}

/// Joins a prefix (`C:\`, `\\server\share` or `/`) with components.
String joinParts(String prefix, List<String> parts) {
  if (parts.isEmpty) return prefix;
  if (prefix.endsWith(sep)) return prefix + parts.join(sep);
  return prefix + sep + parts.join(sep);
}

/// Joins a canonical directory path with plain names.
String join(String base, List<String> names) {
  if (names.isEmpty) return base;
  if (base.endsWith(sep)) return base + names.join(sep);
  return base + sep + names.join(sep);
}

/// Splits a normalized absolute path into parent and last component (null for a volume root).
(String, String?) splitParent(String path) {
  if (isWindows) {
    if (path.length == 3 && path.endsWith(r':\')) return (path, null);
    if (path.startsWith(r'\\') && r'\'.allMatches(path).length == 3) {
      return (path, null);
    }
    final i = path.lastIndexOf(r'\');
    var parent = path.substring(0, i);
    final name = path.substring(i + 1);
    if (parent.length == 2 && parent.endsWith(':')) parent = '$parent\\';
    return (parent, name);
  }
  if (path == '/') return (path, null);
  final i = path.lastIndexOf('/');
  final parent = path.substring(0, i);
  return (parent.isEmpty ? '/' : parent, path.substring(i + 1));
}

/// The components of [path] below [root], or null if it is not inside it.
List<String>? within(String path, String root) {
  final p = isWindows ? fold(path) : path;
  final r = isWindows ? fold(root) : root;
  if (p == r) return const [];
  final prefix = r.endsWith(sep) ? r : r + sep;
  if (p.startsWith(prefix)) {
    final rest = path.substring(prefix.length);
    return rest.isEmpty ? const [] : rest.split(sep);
  }
  return null;
}

/// Compares two canonical paths with the platform's case rules.
bool samePath(String a, String b) => isWindows ? fold(a) == fold(b) : a == b;

/// Whether a normalized Linux path lies in /proc.
bool isProc(String path) => path == '/proc' || path.startsWith('/proc/');

/// The form handed to the OS: on Windows the verbatim form, which lifts the 260-character limit.
String ext(String path) {
  if (!isWindows) return path;
  if (path.startsWith(r'\\?\')) return path;
  if (path.startsWith(r'\\')) return '\\\\?\\UNC\\${path.substring(2)}';
  return '\\\\?\\$path';
}

/// Joins untrusted relative names below [base] (spec 6.6).
///
/// Both `/` and `\` separate components and the Windows naming rules apply on every platform,
/// so a name accepted here is safe everywhere. Throws [FsGuardError] with codes such as
/// `parent-reference`, `absolute-path` or `device-name`.
String safeJoin(String base, List<String> parts) {
  final comps = <String>[];
  try {
    if (parts.isEmpty) throw Rejected('invalid-path', 'nothing to join');
    for (final part in parts) {
      if (part.isEmpty) throw Rejected('invalid-path', 'empty name');
      final p = part.replaceAll(r'\', '/');
      if (p.startsWith('/') || _drive.hasMatch(p)) {
        throw Rejected('absolute-path', '"$part"');
      }
      for (final comp in p.split('/')) {
        if (comp.isEmpty || comp == '.') continue;
        if (comp == '..') throw Rejected('parent-reference', '"$part"');
        final code = componentCode(comp);
        if (code != null) throw Rejected(code, '"$part"');
        comps.add(comp);
      }
    }
    if (comps.isEmpty) {
      throw Rejected('invalid-path', "no name left after removing '.'");
    }
  } on Rejected catch (rej) {
    throw FsGuardError(rej.code, 'safe_join', base, detail: rej.detail);
  }
  final b = base.endsWith('/') || (isWindows && base.endsWith(r'\'))
      ? base
      : base + sep;
  return b + comps.join(sep);
}

/// A compiled deny pattern (spec section 5).
final class DenyPattern {
  factory DenyPattern(String pattern) {
    if (pattern.isEmpty) {
      throw ArgumentError('deny patterns must be non-empty strings');
    }
    var p = pattern.replaceAll(r'\', '/');
    var anchored = p.startsWith('/');
    while (p.startsWith('/')) {
      p = p.substring(1);
    }
    while (p.endsWith('/')) {
      p = p.substring(0, p.length - 1);
    }
    if (p.contains('/')) anchored = true;
    final raw = p.split('/').where((s) => s.isNotEmpty).toList();
    if (raw.isEmpty) {
      throw ArgumentError('deny pattern "$pattern" matches nothing');
    }
    return DenyPattern._(pattern, anchored,
        [for (final s in raw) s == '**' ? null : _segmentRegex(s)]);
  }

  DenyPattern._(this.source, this._anchored, this._segments);

  final String source;
  final bool _anchored;

  /// One entry per component; null stands for `**`.
  final List<RegExp?> _segments;

  static RegExp _segmentRegex(String seg) {
    final out = StringBuffer('^');
    for (final ch in seg.split('')) {
      if (ch == '*') {
        out.write('.*');
      } else if (ch == '?') {
        out.write('.');
      } else {
        out.write(RegExp.escape(ch));
      }
    }
    out.write(r'$');
    return RegExp(out.toString(), caseSensitive: false, dotAll: true);
  }

  bool matches(List<String> rel) {
    if (rel.isEmpty) return false;
    if (!_anchored) {
      final seg = _segments.first;
      if (seg == null) return true;
      return rel.any(seg.hasMatch);
    }
    for (var k = 1; k <= rel.length; k++) {
      if (_full(rel.sublist(0, k))) return true;
    }
    return false;
  }

  bool _full(List<String> comps) {
    final memo = <int, bool>{};
    bool m(int i, int j) {
      final key = i * (comps.length + 1) + j;
      final cached = memo[key];
      if (cached != null) return cached;
      bool res;
      if (i == _segments.length) {
        res = j == comps.length;
      } else {
        final seg = _segments[i];
        if (seg == null) {
          res = false;
          for (var k = j; k <= comps.length; k++) {
            if (m(i + 1, k)) {
              res = true;
              break;
            }
          }
        } else {
          res = j < comps.length && seg.hasMatch(comps[j]) && m(i + 1, j + 1);
        }
      }
      memo[key] = res;
      return res;
    }

    return m(0, 0);
  }
}
