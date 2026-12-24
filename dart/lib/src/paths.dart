// Path shape validation, lexical normalization, safe joining and deny patterns (spec 4.1, 4.2,
// 5, 6.6). Nothing here touches the file system except reading the current directory.

import 'dart:convert' show utf8;
import 'dart:io' show Directory, Platform;

import 'errors.dart';
import 'fold.dart';

final bool isWindows = Platform.isWindows;
final bool isLinux = Platform.isLinux || Platform.isAndroid;
final bool isMacOS = Platform.isMacOS || Platform.isIOS;
final String sep = isWindows ? r'\' : '/';

/// Name of the ownership marker file (spec 10.2).
const String markerName = '.fsguard-owned';
final String _markerFolded = fold(markerName);

const int maxComponent = 255;
const int maxWindowsPath = 32767;
const int maxPosixPath = 4095;

final Set<String> _deviceNames = {
  'CON', 'PRN', 'AUX', 'NUL', 'CONIN\$', 'CONOUT\$', //
  for (final c in '0123456789\u00b9\u00b2\u00b3'.split('')) ...[
    'COM$c',
    'LPT$c'
  ],
};
final RegExp _drive = RegExp(r'^[A-Za-z]:');

/// Whether [s] holds a UTF-16 surrogate without its partner.
bool hasLoneSurrogate(String s) {
  for (var k = 0; k < s.length; k++) {
    final u = s.codeUnitAt(k);
    if (u >= 0xD800 && u <= 0xDBFF) {
      if (k + 1 < s.length) {
        final next = s.codeUnitAt(k + 1);
        if (next >= 0xDC00 && next <= 0xDFFF) {
          k++;
          continue;
        }
      }
      return true;
    }
    if (u >= 0xDC00 && u <= 0xDFFF) return true;
  }
  return false;
}

/// Length of [s] in UTF-8 bytes; an unpaired surrogate counts three bytes.
int utf8Len(String s) => utf8.encode(s).length;

/// The UTF-8 length POSIX gets for [s]; a string with an unpaired surrogate has no bytes.
int _posixBytes(String s) {
  if (hasLoneSurrogate(s)) {
    throw Rejected('invalid-path', 'not representable as a file name');
  }
  return utf8Len(s);
}

/// Checks one name against the Windows rules (spec 4.1 rule 2.6); returns the code or null.
///
/// [utf8Limit] adds the 255-byte UTF-8 limit that [safeJoin] applies on every platform.
String? componentCode(String comp, {bool utf8Limit = false}) {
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
  if (comp.length > maxComponent ||
      (utf8Limit && utf8Len(comp) > maxComponent)) {
    return 'invalid-path';
  }
  if (comp.contains(':')) return 'alternate-data-stream';
  if (comp.endsWith('.') || comp.endsWith(' ')) return 'trailing-dot-or-space';
  final dot = comp.indexOf('.');
  final stem = (dot < 0 ? comp : comp.substring(0, dot)).trimRight();
  if (_deviceNames.contains(stem.toUpperCase())) return 'device-name';
  return null;
}

/// The `<name>` part of a trash name whose prefix takes [prefixUnits] units, shortened so the
/// whole name stays a valid component (spec 10.5): 255 UTF-16 code units on Windows, 255 UTF-8
/// bytes elsewhere. A name that fits is returned unchanged.
String trashNamePart(String name, int prefixUnits, {bool? windows}) {
  final win = windows ?? isWindows;
  int units(String s) => win ? s.length : utf8Len(s);
  if (prefixUnits + units(name) <= maxComponent) return name;
  var ext = '';
  final dot = name.lastIndexOf('.');
  if (dot > 0 && units(name.substring(dot)) <= 16) ext = name.substring(dot);
  final budget = maxComponent - prefixUnits - units(ext);
  final cut = StringBuffer();
  var used = 0;
  // Runes keep surrogate pairs whole; an unpaired surrogate is one rune, like one character.
  for (final rune in name.substring(0, name.length - ext.length).runes) {
    final ch = String.fromCharCode(rune);
    final n = units(ch);
    if (used + n > budget) break;
    cut.write(ch);
    used += n;
  }
  return '$cut$ext';
}

/// Whether [name] is the reserved ownership-marker name under the folding (spec 10.2).
bool isMarkerName(String name) => fold(name) == _markerFolded;

bool _isSep(int c) => c == 0x5C || c == 0x2F;

bool _hasDevicePrefix(String p) {
  if (p.startsWith(r'\??\')) return true;
  if (p.length >= 3 &&
      _isSep(p.codeUnitAt(0)) &&
      _isSep(p.codeUnitAt(1)) &&
      (p[2] == '.' || p[2] == '?')) {
    return p.length == 3 || _isSep(p.codeUnitAt(3));
  }
  return false;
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

String _cwd() {
  try {
    return Directory.current.path;
  } on Object catch (e) {
    throw Rejected('invalid-path', 'no current directory: $e');
  }
}

String _shown(String s) => s.length > 80 ? s.substring(0, 80) : s;

String _normalizeWindows(String path) {
  var p = path;
  if (_hasDevicePrefix(p)) {
    final rest = p.length >= 4 ? p.substring(4) : '';
    if (!p.startsWith(r'\\?\')) throw Rejected('device-namespace');
    if (_drive.hasMatch(rest) && rest.length >= 3 && rest[2] == r'\') {
      p = rest;
    } else if (rest.length >= 4 &&
        rest.substring(0, 4).toUpperCase() == r'UNC\') {
      p = '\\\\${rest.substring(4)}';
    } else {
      throw Rejected('device-namespace');
    }
    // Unwrapped once: what comes out must not be a device path again (spec 4.1 rule 2.2).
    if (_hasDevicePrefix(p)) throw Rejected('device-namespace');
    if (p.startsWith(r'\\')) {
      final server = p.substring(2).split(RegExp(r'[\\/]')).first;
      if (server == '.' || server == '?') throw Rejected('device-namespace');
    }
  }
  p = p.replaceAll('/', r'\');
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
    final cwd = stripVerbatim(_cwd()).replaceAll('/', r'\');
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
    if (code != null) throw Rejected(code, 'component "${_shown(comp)}"');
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
  final result = joinParts(prefix, parts);
  if (ext(result).length > maxWindowsPath) {
    throw Rejected(
        'invalid-path', 'the path is longer than 32767 UTF-16 code units');
  }
  return result;
}

String _normalizePosix(String path) {
  for (final comp in path.split('/')) {
    if (_posixBytes(comp) > maxComponent) {
      throw Rejected('invalid-path',
          'component "${_shown(comp)}" is longer than 255 bytes');
    }
  }
  final p = path.startsWith('/') ? path : '${_cwd()}/$path';
  final parts = <String>[];
  for (final comp in p.split('/')) {
    if (comp.isEmpty || comp == '.') continue;
    if (comp == '..') {
      if (parts.isNotEmpty) parts.removeLast();
      continue;
    }
    parts.add(comp);
  }
  final result = '/${parts.join('/')}';
  if (_posixBytes(result) > maxPosixPath) {
    throw Rejected('invalid-path', 'the path is longer than 4095 bytes');
  }
  return result;
}

/// Validates the shape of [path] and returns its lexically normalized absolute form `N`.
String normalize(String path) {
  if (path.isEmpty || path.contains('\u0000')) throw Rejected('invalid-path');
  try {
    return isWindows ? _normalizeWindows(path) : _normalizePosix(path);
  } on Rejected {
    rethrow;
  } on Object catch (e) {
    // Spec 7: nothing else may escape from path handling.
    throw Rejected('invalid-path', '$e');
  }
}

/// Applies the length limit of spec 4.2 to a path the guard computed (a resolved path).
void checkLength(String path) {
  if (isWindows) {
    if (ext(path).length > maxWindowsPath) {
      throw Rejected('invalid-path', 'the resolved path is too long');
    }
  } else if (_posixBytes(path) > maxPosixPath) {
    throw Rejected('invalid-path', 'the resolved path is too long');
  }
}

/// Joins a prefix (`C:\`, `\\server\share` or `/`) with components.
String joinParts(String prefix, List<String> parts) {
  if (parts.isEmpty) return prefix;
  if (prefix.endsWith(sep)) return prefix + parts.join(sep);
  return prefix + sep + parts.join(sep);
}

/// Joins a normalized directory path with plain names.
String join(String base, List<String> names) {
  if (names.isEmpty) return base;
  if (base.endsWith(sep)) return base + names.join(sep);
  return base + sep + names.join(sep);
}

/// Splits a normalized absolute path into its prefix and components.
(String, List<String>) split(String path) {
  if (isWindows) {
    final parts = _splitWindows(path);
    if (parts == null) {
      throw Rejected('invalid-path', 'unexpected path form "$path"');
    }
    return (
      parts.$1,
      [
        for (final c in parts.$2)
          if (c.isNotEmpty) c
      ]
    );
  }
  return (
    '/',
    [
      for (final c in path.split('/'))
        if (c.isNotEmpty) c
    ]
  );
}

/// Splits a normalized absolute path into parent and last component (null for a root).
(String, String?) splitParent(String path) {
  final (prefix, comps) = split(path);
  if (comps.isEmpty) return (path, null);
  return (joinParts(prefix, comps.sublist(0, comps.length - 1)), comps.last);
}

/// Whether a normalized path is a file-system root (`/`, `X:\` or a UNC share).
bool isFsRoot(String path) => split(path).$2.isEmpty;

/// Compares path prefixes with the platform's lenient rule (folded on Windows).
bool lenientPrefixEqual(String a, String b) =>
    isWindows ? fold(a) == fold(b) : a == b;

/// The components of [path] below [root] when the first components agree leniently.
List<String>? lenientWithin(String path, String root) {
  final (pp, pc) = split(path);
  final (rp, rc) = split(root);
  if (!lenientPrefixEqual(pp, rp) || pc.length < rc.length) return null;
  for (var k = 0; k < rc.length; k++) {
    if (pc[k] != rc[k] && fold(pc[k]) != fold(rc[k])) return null;
  }
  return pc.sublist(rc.length);
}

/// Whether a normalized Linux path lies in /proc.
bool isProc(String path) => path == '/proc' || path.startsWith('/proc/');

/// The form handed to the OS: on Windows the verbatim form, which lifts the 260-character limit.
String ext(String path) {
  if (!isWindows) return path;
  if (path.startsWith(r'\\?\')) return path;
  if (path.startsWith(r'\\')) return '\\\\?\\UNC\\${path.substring(2)}';
  return '\\\\?\\$path';
}

/// [given] exactly as the caller wrote it, joined with [name] (spec 6.1, listDir).
String callerJoin(String given, String name) {
  if (given.endsWith('/') || (isWindows && given.endsWith(r'\'))) {
    return given + name;
  }
  return given + sep + name;
}

/// Joins untrusted relative names below [base] (spec 6.6).
///
/// Both `/` and `\` separate components and the Windows naming rules apply on every platform,
/// so a name accepted here is safe everywhere. Throws [FsGuardError] with codes such as
/// `parent-reference`, `absolute-path` or `device-name`.
String safeJoin(String base, List<String> parts) {
  final List<String> comps;
  try {
    comps = safeComponents(parts);
  } on Rejected catch (rej) {
    throw FsGuardError(rej.code, 'safe_join', base, detail: rej.detail);
  }
  final b = base.endsWith('/') || (isWindows && base.endsWith(r'\'))
      ? base
      : base + sep;
  return b + comps.join(sep);
}

/// The validated components of [parts] (spec 6.6); throws [Rejected].
List<String> safeComponents(List<String> parts) {
  final comps = <String>[];
  if (parts.isEmpty) throw Rejected('invalid-path', 'nothing to join');
  for (final part in parts) {
    if (part.isEmpty) throw Rejected('invalid-path', 'empty name');
    final p = part.replaceAll(r'\', '/');
    if (p.startsWith('/') || _drive.hasMatch(p)) {
      throw Rejected('absolute-path', '"${_shown(part)}"');
    }
    for (final comp in p.split('/')) {
      if (comp.isEmpty || comp == '.') continue;
      if (comp == '..') throw Rejected('parent-reference', '"${_shown(part)}"');
      final code = componentCode(comp, utf8Limit: true);
      if (code != null) throw Rejected(code, '"${_shown(part)}"');
      comps.add(comp);
    }
  }
  if (comps.isEmpty) {
    throw Rejected('invalid-path', "no name left after removing '.'");
  }
  return comps;
}

/// Why [pattern] is not a valid deny pattern (spec 5), or null.
String? denySyntaxProblem(Object? pattern) {
  if (pattern is! String || pattern.isEmpty) {
    return 'deny patterns must be non-empty strings';
  }
  if (pattern.contains('\u0000')) return 'deny pattern "$pattern" contains NUL';
  if (pattern.startsWith('!')) {
    return 'deny pattern "$pattern": negation is not supported';
  }
  if (pattern.contains(RegExp(r'[\[\]{}]'))) {
    return 'deny pattern "$pattern": character classes and braces are not supported';
  }
  final comps = [
    for (final c in pattern.replaceAll(r'\', '/').split('/'))
      if (c.isNotEmpty) c
  ];
  if (comps.isEmpty) return 'deny pattern "$pattern" has no component';
  if (comps.any((c) => c == '.' || c == '..')) {
    return "deny pattern \"$pattern\": '.' and '..' components are not allowed";
  }
  return null;
}

// Tokens of a compiled component: a folded code point, or one of these wildcards.
const int _star = -1;
const int _qmark = -2;

List<int> _compileComponent(String comp) {
  final tokens = <int>[];
  final literal = StringBuffer();
  void flush() {
    if (literal.isNotEmpty) {
      tokens.addAll(fold(literal.toString()).runes);
      literal.clear();
    }
  }

  for (final rune in comp.runes) {
    if (rune == 0x2A || rune == 0x3F) {
      flush();
      final t = rune == 0x2A ? _star : _qmark;
      if (!(t == _star && tokens.isNotEmpty && tokens.last == _star)) {
        tokens.add(t);
      }
    } else {
      literal.writeCharCode(rune);
    }
  }
  flush();
  return tokens;
}

/// Glob match of one folded name given as code points; backtracks to the last `*`.
bool _matchComponent(List<int> tokens, List<int> name) {
  var p = 0, n = 0, starP = -1, starN = 0;
  while (n < name.length) {
    if (p < tokens.length && tokens[p] == _star) {
      starP = p;
      starN = n;
      p++;
    } else if (p < tokens.length &&
        (tokens[p] == _qmark || tokens[p] == name[n])) {
      p++;
      n++;
    } else if (starP >= 0) {
      starN++;
      p = starP + 1;
      n = starN;
    } else {
      return false;
    }
  }
  while (p < tokens.length && tokens[p] == _star) {
    p++;
  }
  return p == tokens.length;
}

/// A compiled deny pattern (spec section 5).
final class DenyPattern {
  /// Compiles [pattern]; throws [ArgumentError] for a pattern spec 5 does not allow.
  factory DenyPattern(String pattern) {
    final problem = denySyntaxProblem(pattern);
    if (problem != null) throw ArgumentError(problem);
    final p = pattern.replaceAll(r'\', '/');
    final comps = [
      for (final c in p.split('/'))
        if (c.isNotEmpty) c
    ];
    return DenyPattern._(pattern, p.startsWith('/') || comps.length > 1,
        [for (final c in comps) c == '**' ? null : _compileComponent(c)]);
  }

  DenyPattern._(this.source, this.anchored, this._segments);

  final String source;

  /// Whether the pattern is matched from the root (a leading `/` or several components).
  final bool anchored;

  /// One entry per component; null stands for `**`.
  final List<List<int>?> _segments;

  /// Whether a relative path, given as folded components, is denied by this pattern.
  bool matches(List<String> folded) {
    if (folded.isEmpty) return false;
    final names = [for (final c in folded) c.runes.toList()];
    if (!anchored) {
      final seg = _segments.first;
      if (seg == null) return true;
      return names.any((n) => _matchComponent(seg, n));
    }
    final n = names.length;
    final memo = <int, bool>{};
    bool m(int i, int j) {
      final key = i * (n + 1) + j;
      final hit = memo[key];
      if (hit != null) return hit;
      bool res;
      if (i == _segments.length) {
        // Some prefix c1..cj with j >= 1 matched the whole pattern.
        res = j >= 1;
      } else {
        final seg = _segments[i];
        if (seg == null) {
          res = false;
          for (var k = j; k <= n; k++) {
            if (m(i + 1, k)) {
              res = true;
              break;
            }
          }
        } else {
          res = j < n && _matchComponent(seg, names[j]) && m(i + 1, j + 1);
        }
      }
      memo[key] = res;
      return res;
    }

    return m(0, 0);
  }

  @override
  String toString() => 'DenyPattern($source)';
}
