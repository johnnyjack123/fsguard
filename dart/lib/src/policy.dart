// Validation and variable expansion for policy documents (spec section 10.7).

import 'dart:io' show Directory, Platform;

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
  'backup'
};
final RegExp _variable = RegExp(r'\$\{([^}]*)\}');

final class RootSpec {
  RootSpec(this.path, this.perms);
  final String path;
  Perms perms;
  String? name;
  List<String> deny = const [];
  int? quotaBytes;
  bool create = false;
  bool backup = false;
}

final class PolicySpec {
  PolicySpec(this.roots);
  final List<RootSpec> roots;
  List<String> deny = const [];
  int? maxDeleteFiles;
  int? maxDeleteBytes;
  bool? requireMarker;
  bool? dryRun;
  String? trashDir;
  bool temp = false;
}

Map<String, String> _builtinVars() {
  final env = Platform.environment;
  final home =
      (isWindows ? env['USERPROFILE'] : env['HOME']) ?? env['HOME'] ?? '';
  final out = <String, String>{
    'HOME': home,
    'TEMP': Directory.systemTemp.path,
    'CWD': Directory.current.path,
  };
  if (isWindows) {
    for (final name in const ['APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA']) {
      final value = env[name];
      if (value != null && value.isNotEmpty) out[name] = value;
    }
  } else {
    final defaults = {
      'XDG_CONFIG_HOME': '$home/.config',
      'XDG_DATA_HOME': '$home/.local/share',
      'XDG_CACHE_HOME': '$home/.cache',
      'XDG_STATE_HOME': '$home/.local/state',
    };
    defaults.forEach((name, fallback) {
      final value = env[name];
      out[name] = value != null && value.isNotEmpty ? value : fallback;
    });
  }
  return out;
}

/// Expands `${NAME}` and `${env:NAME}`; unknown or unset variables are errors.
String expandVariables(String value, Map<String, String> variables) {
  Map<String, String>? builtins;
  return value.replaceAllMapped(_variable, (m) {
    final name = m.group(1)!;
    if (name.startsWith('env:')) {
      final envName = name.substring(4);
      final envValue = Platform.environment[envName];
      if (envValue == null) {
        throw PolicyInvalid('environment variable "$envName" is not set');
      }
      return envValue;
    }
    final own = variables[name];
    if (own != null) return own;
    builtins ??= _builtinVars();
    final builtin = builtins![name];
    if (builtin != null) return builtin;
    throw PolicyInvalid('unknown variable "$name"');
  });
}

List<String> _strList(Object? v, String what) {
  if (v is! List<Object?> || v.any((x) => x is! String || x.isEmpty)) {
    throw PolicyInvalid('$what must be a list of non-empty strings');
  }
  return v.cast<String>().toList();
}

int _nonNegative(Object? v, String what) {
  if (v is! int || v < 0) {
    throw PolicyInvalid('$what must be a non-negative integer');
  }
  return v;
}

bool _bool(Object? v, String what) {
  if (v is! bool) throw PolicyInvalid('$what must be true or false');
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

String _resolve(String path, String baseDir) {
  // Rooted and drive-relative forms are left for the guard to reject or accept.
  if (path.startsWith('/') ||
      (isWindows && (path.startsWith(r'\') || _driveLike.hasMatch(path)))) {
    return path;
  }
  final sepChar = isWindows ? r'\' : '/';
  return baseDir.endsWith(sepChar) || baseDir.endsWith('/')
      ? '$baseDir$path'
      : '$baseDir$sepChar$path';
}

RootSpec parseRoot(Object? raw, Map<String, String> variables, String baseDir,
    [Object index = '']) {
  if (raw is! Map<String, Object?>) {
    throw PolicyInvalid('root $index must be an object');
  }
  final unknown = raw.keys.where((k) => !_rootKeys.contains(k)).toList()
    ..sort();
  if (unknown.isNotEmpty) {
    throw PolicyInvalid('root $index: unknown keys $unknown');
  }
  final path = raw['path'];
  if (path is! String || path.isEmpty) {
    throw PolicyInvalid('root $index: path must be a non-empty string');
  }
  final spec = RootSpec(
      _resolve(expandVariables(path, variables), baseDir), Perms.readOnly);
  if (raw.containsKey('perms')) spec.perms = _perms(raw['perms']);
  if (raw.containsKey('name')) {
    final name = raw['name'];
    if (name is! String || name.isEmpty) {
      throw PolicyInvalid('root $index: name must be a non-empty string');
    }
    spec.name = name;
  }
  if (raw.containsKey('deny')) {
    spec.deny = _strList(raw['deny'], 'root $index: deny');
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
  return spec;
}

/// Validates [doc] against the policy schema and expands variables.
PolicySpec parsePolicy(
    Object? doc, Map<String, String> variables, String baseDir) {
  if (doc is! Map<String, Object?>) {
    throw PolicyInvalid('the policy must be a JSON object');
  }
  final unknown = doc.keys.where((k) => !_topKeys.contains(k)).toList()..sort();
  if (unknown.isNotEmpty) throw PolicyInvalid('unknown keys $unknown');
  if (doc.containsKey(r'$schema') && doc[r'$schema'] is! String) {
    throw PolicyInvalid(r'$schema must be a string');
  }
  final version = doc['version'];
  if (version is! int || version != 1) throw PolicyInvalid('version must be 1');
  final roots = doc['roots'];
  if (roots is! List<Object?>) throw PolicyInvalid('roots must be a list');
  final spec = PolicySpec([
    for (var i = 0; i < roots.length; i++)
      parseRoot(roots[i], variables, baseDir, i)
  ]);
  if (doc.containsKey('deny')) spec.deny = _strList(doc['deny'], 'deny');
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
  if (doc.containsKey('dry_run')) {
    spec.dryRun = _bool(doc['dry_run'], 'dry_run');
  }
  if (doc.containsKey('trash_dir')) {
    final trash = doc['trash_dir'];
    if (trash is! String || trash.isEmpty) {
      throw PolicyInvalid('trash_dir must be a non-empty string');
    }
    spec.trashDir = _resolve(expandVariables(trash, variables), baseDir);
  }
  if (doc.containsKey('temp')) spec.temp = _bool(doc['temp'], 'temp');
  return spec;
}
