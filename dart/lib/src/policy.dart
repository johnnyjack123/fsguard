// Validation and variable expansion for policy documents (spec section 10.7).

import 'dart:io' show Directory, Platform;
import 'dart:math' show max, min;

import 'paths.dart';
import 'types.dart';

/// Internal: the document does not match the schema.
class PolicyInvalid implements Exception {
  PolicyInvalid(this.message);
  final String message;

  @override
  String toString() => message;
}

const Set<String> _topKeys = {
  r'$schema',
  'version',
  'roots',
  'deny',
  'max_delete_files',
  'max_delete_bytes',
  'require_marker',
  'marker_id',
  'dry_run',
  'trash_dir',
  'temp',
};
const Set<String> _rootKeys = {
  'path',
  'name',
  'perms',
  'deny',
  'quota_bytes',
  'create',
  'backup',
  'allow_filesystem_root',
};
final RegExp _name = RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$');

/// `; did you mean "x"?` for the first of [unknown] that is close to a key of [valid], else ''.
///
/// A misspelled key must never pass silently (spec Appendix A); the hint helps fix it.
String didYouMean(List<String> unknown, Iterable<String> valid) {
  for (final key in unknown) {
    String? best;
    var bestDist = 1 << 30;
    for (final v in valid) {
      final d = _distance(key.toLowerCase(), v.toLowerCase());
      if (d < bestDist) {
        bestDist = d;
        best = v;
      }
    }
    if (best != null && bestDist <= max(2, best.length ~/ 3)) {
      return '; did you mean "$best"?';
    }
  }
  return '';
}

/// Levenshtein distance; `_` and `-` count as nothing, so `dryRun` is close to `dry_run`.
int _distance(String a, String b) {
  a = a.replaceAll(RegExp('[_-]'), '');
  b = b.replaceAll(RegExp('[_-]'), '');
  var prev = List<int>.generate(b.length + 1, (i) => i);
  for (var i = 1; i <= a.length; i++) {
    final cur = List<int>.filled(b.length + 1, 0)..[0] = i;
    for (var j = 1; j <= b.length; j++) {
      final cost = a.codeUnitAt(i - 1) == b.codeUnitAt(j - 1) ? 0 : 1;
      cur[j] = min(min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[b.length];
}

/// The syntax of a marker id (spec 10.2).
final RegExp markerIdPattern = RegExp(r'^[A-Za-z0-9._-]{1,64}$');
const int maxInt = 9007199254740991; // 2^53 - 1

final class RootSpec {
  RootSpec(this.path, this.perms);
  final String path;
  Perms perms;
  String? name;
  List<String> deny = const [];
  int? quotaBytes;
  bool create = false;
  bool backup = false;
  bool allowFilesystemRoot = false;
}

final class PolicySpec {
  PolicySpec(this.roots);
  final List<RootSpec> roots;
  List<String> deny = const [];
  int? maxDeleteFiles;
  int? maxDeleteBytes;
  bool? requireMarker;
  String? markerId;
  bool? dryRun;
  String? trashDir;
  bool temp = false;
}

String _tempDir() {
  if (isWindows) return Directory.systemTemp.path;
  final value = Platform.environment['TMPDIR'];
  return value != null && value.isNotEmpty ? value : '/tmp';
}

String? _builtin(String name) {
  final env = Platform.environment;
  switch (name) {
    case 'HOME':
      return env[isWindows ? 'USERPROFILE' : 'HOME'];
    case 'TEMP':
      return _tempDir();
    case 'CWD':
      try {
        return Directory.current.path;
      } on Object catch (e) {
        throw PolicyInvalid('no current directory: $e');
      }
  }
  if (isWindows) {
    return const {'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA'}.contains(name)
        ? env[name]
        : null;
  }
  const defaults = {
    'XDG_CONFIG_HOME': ['.config'],
    'XDG_DATA_HOME': ['.local', 'share'],
    'XDG_CACHE_HOME': ['.cache'],
    'XDG_STATE_HOME': ['.local', 'state'],
  };
  final parts = defaults[name];
  if (parts == null) return null;
  final value = env[name];
  if (value != null && value.startsWith('/')) return value;
  final home = env['HOME'];
  if (home == null || home.isEmpty) return null;
  var base = home;
  while (base.length > 1 && base.endsWith('/')) {
    base = base.substring(0, base.length - 1);
  }
  return [base, ...parts].join('/');
}

String _checkValue(String name, String value) {
  if (value.isEmpty) throw PolicyInvalid('variable "$name" is empty');
  if (value.contains('\u0000')) {
    throw PolicyInvalid('variable "$name" contains NUL');
  }
  final comps = value.split(isWindows ? RegExp(r'[\\/]') : RegExp('/'));
  if (comps.contains('..')) {
    throw PolicyInvalid('variable "$name" contains a ".." component');
  }
  return value;
}

/// Expands `${NAME}` and `${env:NAME}` once; every problem is a [PolicyInvalid].
String expandVariables(String value, Map<String, String> variables) {
  final out = StringBuffer();
  var i = 0;
  while (true) {
    final j = value.indexOf(r'${', i);
    if (j < 0) {
      out.write(value.substring(i));
      return out.toString();
    }
    out.write(value.substring(i, j));
    final k = value.indexOf('}', j + 2);
    if (k < 0) throw PolicyInvalid(r"'${' without a closing '}'");
    final name = value.substring(j + 2, k);
    if (name.startsWith('env:')) {
      final envName = name.substring(4);
      if (!_name.hasMatch(envName)) {
        throw PolicyInvalid('invalid variable name "$name"');
      }
      final envValue = Platform.environment[envName];
      if (envValue == null) {
        throw PolicyInvalid('environment variable "$envName" is not set');
      }
      out.write(_checkValue(name, envValue));
    } else {
      if (!_name.hasMatch(name)) {
        throw PolicyInvalid('invalid variable name "$name"');
      }
      final found =
          variables.containsKey(name) ? variables[name] : _builtin(name);
      if (found == null) {
        throw PolicyInvalid('unknown or unset variable "$name"');
      }
      out.write(_checkValue(name, found));
    }
    i = k + 1;
  }
}

List<String> _denyList(Object? v, String what) {
  if (v is! List<Object?>) {
    throw PolicyInvalid('$what must be a list of patterns');
  }
  for (final item in v) {
    final problem = denySyntaxProblem(item);
    if (problem != null) throw PolicyInvalid('$what: $problem');
  }
  return v.cast<String>().toList();
}

int _nonNegative(Object? v, String what) {
  if (v is! int || v < 0 || v > maxInt) {
    throw PolicyInvalid('$what must be an integer from 0 to 2^53 - 1');
  }
  return v;
}

bool _bool(Object? v, String what) {
  if (v is! bool) throw PolicyInvalid('$what must be true or false');
  return v;
}

String _string(Object? v, String what) {
  if (v is! String || v.isEmpty) {
    throw PolicyInvalid('$what must be a non-empty string');
  }
  if (v.contains('\u0000')) throw PolicyInvalid('$what contains NUL');
  return v;
}

Perms _perms(Object? v) {
  if (v is String) {
    if (v != 'read-only' && v != 'read-write') {
      throw PolicyInvalid(
          'perms "$v" is neither "read-only", "read-write" nor a list');
    }
    return Perms.parse(v);
  }
  if (v is List<Object?>) {
    if (v.any((x) => x is! String) || v.toSet().length != v.length) {
      throw PolicyInvalid('perms must be a list of unique permission names');
    }
    if (v.any((x) => x == 'read-only' || x == 'read-write')) {
      throw PolicyInvalid('perms lists permission names, not presets');
    }
    try {
      return Perms.parse(v);
    } on ArgumentError catch (e) {
      throw PolicyInvalid('${e.message}: ${e.invalidValue}');
    }
  }
  throw PolicyInvalid(
      'perms must be "read-only", "read-write" or a list of names');
}

final RegExp _driveLike = RegExp(r'^[A-Za-z]:');
final RegExp _driveAbsolute = RegExp(r'^[A-Za-z]:[\\/]');

bool _isAbsolute(String path) {
  if (isWindows) {
    return _driveAbsolute.hasMatch(path) ||
        path.startsWith(r'\') ||
        path.startsWith('/');
  }
  return path.startsWith('/');
}

String _resolve(String path, String? baseDir, String what) {
  if (path.isEmpty) throw PolicyInvalid('$what is empty after expansion');
  // Rooted and drive-relative Windows forms stay as they are: the guard reports them.
  if (_isAbsolute(path) || (isWindows && _driveLike.hasMatch(path))) {
    return path;
  }
  if (baseDir == null) {
    throw PolicyInvalid('$what "$path" is relative; without a policy file only '
        'absolute paths are allowed');
  }
  final sepChar = isWindows ? r'\' : '/';
  return baseDir.endsWith(sepChar) || baseDir.endsWith('/')
      ? '$baseDir$path'
      : '$baseDir$sepChar$path';
}

RootSpec parseRoot(Object? raw, Map<String, String> variables, String? baseDir,
    [Object index = '']) {
  if (raw is! Map<String, Object?>) {
    throw PolicyInvalid('root $index must be an object');
  }
  final unknown = raw.keys.where((k) => !_rootKeys.contains(k)).toList()
    ..sort();
  if (unknown.isNotEmpty) {
    throw PolicyInvalid(
        'root $index: unknown keys $unknown${didYouMean(unknown, _rootKeys)}');
  }
  if (!raw.containsKey('path')) {
    throw PolicyInvalid('root $index: path is missing');
  }
  final path = _string(raw['path'], 'root $index: path');
  final spec = RootSpec(
      _resolve(expandVariables(path, variables), baseDir, 'root $index: path'),
      Perms.readOnly);
  if (raw.containsKey('perms')) spec.perms = _perms(raw['perms']);
  if (raw.containsKey('name')) {
    spec.name = _string(raw['name'], 'root $index: name');
  }
  if (raw.containsKey('deny')) {
    spec.deny = _denyList(raw['deny'], 'root $index: deny');
  }
  if (raw.containsKey('quota_bytes')) {
    spec.quotaBytes =
        _nonNegative(raw['quota_bytes'], 'root $index: quota_bytes');
  }
  if (raw.containsKey('create')) {
    spec.create = _bool(raw['create'], 'root $index: create');
  }
  if (raw.containsKey('backup')) {
    spec.backup = _bool(raw['backup'], 'root $index: backup');
  }
  if (raw.containsKey('allow_filesystem_root')) {
    spec.allowFilesystemRoot = _bool(
        raw['allow_filesystem_root'], 'root $index: allow_filesystem_root');
  }
  return spec;
}

/// Validates [doc] against the policy schema and expands variables.
PolicySpec parsePolicy(
    Object? doc, Map<String, String> variables, String? baseDir) {
  if (doc is! Map<String, Object?>) {
    throw PolicyInvalid('the policy must be a JSON object');
  }
  final unknown = doc.keys.where((k) => !_topKeys.contains(k)).toList()..sort();
  if (unknown.isNotEmpty) {
    throw PolicyInvalid(
        'unknown keys $unknown${didYouMean(unknown, _topKeys)}');
  }
  if (doc.containsKey(r'$schema') && doc[r'$schema'] is! String) {
    throw PolicyInvalid(r'$schema must be a string');
  }
  final version = doc['version'];
  if (version is! int || version != 1) throw PolicyInvalid('version must be 1');
  if (!doc.containsKey('roots')) throw PolicyInvalid('roots is missing');
  final roots = doc['roots'];
  if (roots is! List<Object?>) throw PolicyInvalid('roots must be a list');
  final spec = PolicySpec([
    for (var i = 0; i < roots.length; i++)
      parseRoot(roots[i], variables, baseDir, i)
  ]);
  final names = [
    for (final r in spec.roots)
      if (r.name != null) r.name!
  ];
  if (names.toSet().length != names.length) {
    throw PolicyInvalid('root names must be unique');
  }
  if (doc.containsKey('deny')) spec.deny = _denyList(doc['deny'], 'deny');
  if (doc.containsKey('max_delete_files')) {
    spec.maxDeleteFiles =
        _nonNegative(doc['max_delete_files'], 'max_delete_files');
  }
  if (doc.containsKey('max_delete_bytes')) {
    spec.maxDeleteBytes =
        _nonNegative(doc['max_delete_bytes'], 'max_delete_bytes');
  }
  if (doc.containsKey('require_marker')) {
    spec.requireMarker = _bool(doc['require_marker'], 'require_marker');
  }
  if (doc.containsKey('marker_id')) {
    final markerId = doc['marker_id'];
    if (markerId is! String || !markerIdPattern.hasMatch(markerId)) {
      throw PolicyInvalid(
          'marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -');
    }
    spec.markerId = markerId;
  }
  if (doc.containsKey('dry_run')) {
    spec.dryRun = _bool(doc['dry_run'], 'dry_run');
  }
  if (doc.containsKey('trash_dir')) {
    final trash = _string(doc['trash_dir'], 'trash_dir');
    spec.trashDir =
        _resolve(expandVariables(trash, variables), baseDir, 'trash_dir');
  }
  if (doc.containsKey('temp')) spec.temp = _bool(doc['temp'], 'temp');
  return spec;
}
