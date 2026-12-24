// Runs the shared conformance vectors in ../conformance against this package.
//
// The runner follows the rules of conformance/README.md: it checks the vector files against
// suite.json, fails vectors that use a feature it does not know, skips only for `platforms` and
// `requires` (failing instead with FSGUARD_CONFORMANCE_STRICT=1 when capabilities.json expects
// the capability), applies expected-failures.json, prints one `FSGUARD-CONFORMANCE` line per
// vector and checks the vector count at the end.

import 'dart:convert';
import 'dart:io';

import 'package:fsguard/fsguard.dart';
import 'package:fsguard/testing.dart';
import 'package:test/test.dart';

import 'conformance_support.dart';
import 'support.dart';

typedef Json = Map<String, Object?>;

const String language = 'dart';
const List<String> platformNames = ['windows', 'linux', 'macos'];
const List<String> statuses = ['PASS', 'FAIL', 'XFAIL', 'XPASS', 'SKIP'];

final String confDir =
    [Directory.current.path, '..', 'conformance'].join(Platform.pathSeparator);
final bool strict = Platform.environment['FSGUARD_CONFORMANCE_STRICT'] == '1';
final String? filter =
    switch (Platform.environment['FSGUARD_CONFORMANCE_FILTER']) {
  null || '' => null,
  final value => value,
};

// ---------------------------------------------------------------------------------------------
// Vector format (conformance/README.md, mirrored by lint_vector in tools/conformance.py)

const Set<String> topKeys = {
  'id',
  'description',
  'platforms',
  'requires',
  'setup',
  'policy',
  'hook',
  'steps',
  'after',
};

/// Checked in this order: a symlink entry also carries `dir`.
const Map<String, Set<String>> setupKinds = {
  'symlink': {'symlink', 'target', 'dir'},
  'junction': {'junction', 'target'},
  'hardlink': {'hardlink', 'target'},
  'chmod': {'chmod', 'mode'},
  'file': {'file', 'content', 'readonly'},
  'dir': {'dir'},
};

const Map<String, Set<String>> afterKinds = {
  'exists': {'exists'},
  'missing': {'missing'},
  'content': {'content', 'equals'},
  'count': {'count', 'equals'},
  'mode': {'mode', 'equals'},
  'names': {'names', 'like'},
};

const Set<String> commonStep = {'op', 'path', 'expect'};

const Map<String, Set<String>> stepFields = {
  'read': {},
  'write': {'content', 'options'},
  'append': {'content', 'options'},
  'create_dir': {'options'},
  'list_dir': {},
  'metadata': {},
  'exists': {},
  'copy': {'target', 'options'},
  'rename': {'target', 'options'},
  'delete_file': {'options'},
  'delete_dir': {'options'},
  'delete_tree': {'options'},
  'open': {'mode', 'content'},
  'explain': {'for', 'target'},
  'canonical': {},
  'safe_join': {'base', 'parts'},
  'add_root': {'root'},
  'remove_root': {'name'},
  'load_policy': {'policy', 'policy_text', 'vars'},
  'grant': {'perms', 'as'},
  'revoke': {'grant'},
  'events': {},
  'confinement': {},
};

const Map<String, Set<String>> successFields = {
  'read': {'content'},
  'list_dir': {'entries', 'paths'},
  'metadata': {'kind', 'size'},
  'exists': {'value'},
  'delete_tree': {'stats'},
  'open': {'content'},
  'canonical': {'path'},
  'safe_join': {'path'},
  'events': {'events'},
  'confinement': {'failed'},
};

const Set<String> eventKeys = {
  'op',
  'allowed',
  'code',
  'root',
  'dry_run',
  'path_end',
  'target_end',
};

// ---------------------------------------------------------------------------------------------
// Loading and suite checks (runner rules 1 and 5)

String confPath(List<String> parts) =>
    [confDir, ...parts].join(Platform.pathSeparator);

Json readJson(List<String> parts) =>
    jsonDecode(File(confPath(parts)).readAsStringSync()) as Json;

final class Loaded {
  final List<Json> vectors = [];
  final Map<String, int> fileCounts = {};
  final List<String> problems = [];
}

Loaded loadVectors() {
  final loaded = Loaded();
  final files = Directory(confPath(['vectors']))
      .listSync()
      .whereType<File>()
      .where((f) => f.path.endsWith('.json'))
      .toList()
    ..sort((a, b) => a.path.compareTo(b.path));
  for (final file in files) {
    final name = file.path.split(Platform.pathSeparator).last;
    final List<Object?> items;
    try {
      items = (jsonDecode(file.readAsStringSync()) as Json)['vectors']
          as List<Object?>;
    } on Object catch (e) {
      loaded.problems.add('$name: cannot load: $e');
      continue;
    }
    loaded.fileCounts[name] = items.length;
    for (var i = 0; i < items.length; i++) {
      final vector = items[i];
      if (vector is Json && vector['id'] is String) {
        loaded.vectors.add(vector);
      } else {
        // Keeps the malformed vector so that it fails instead of vanishing.
        loaded.vectors.add({'id': '$name#$i', r'$malformed': vector});
      }
    }
  }
  return loaded;
}

final Loaded loaded = loadVectors();
final Json suite = readJson(['suite.json']);
final Json capabilityFile = readJson(['capabilities.json']);
final Set<String> knownCapabilities =
    (capabilityFile['capabilities'] as Json).keys.toSet();
final Set<String> expectedCapabilities = {
  for (final c in ((capabilityFile['expected'] as Json)[platformName]
          as List<Object?>? ??
      const []))
    c as String
};
final Json xfail =
    readJson(['expected-failures.json'])[language] as Json? ?? const {};
final Set<String> xfailHere = {
  for (final e in xfail.entries)
    if ((e.value as List<Object?>).contains(platformName)) e.key
};

/// What this machine supports: the shared probe plus POSIX permission bits.
final Set<String> available = {
  ...capabilities(),
  if (!isWindows && probePosixModes()) 'posix-modes',
  if (Platform.environment['FSGUARD_CONFORMANCE_EMPTY'] == '') 'env-empty',
};

List<String> suiteProblems() {
  final problems = [...loaded.problems];
  final want = {
    for (final e in (suite['files'] as Json).entries) e.key: e.value as int
  };
  final have = loaded.fileCounts;
  for (final name in ({...want.keys, ...have.keys}.toList()..sort())) {
    if (!have.containsKey(name)) {
      if (!loaded.problems.any((p) => p.startsWith('$name:'))) {
        problems.add('suite.json lists $name, which is missing');
      }
    } else if (!want.containsKey(name)) {
      problems.add('$name is not listed in suite.json');
    } else if (have[name] != want[name]) {
      problems.add(
          '$name has ${have[name]} vectors, suite.json says ${want[name]}');
    }
  }
  final sum = want.values.fold(0, (a, b) => a + b);
  if (suite['total'] != sum) {
    problems
        .add('suite.json total ${suite['total']} is not the sum of its files');
  }
  final seen = <String>{};
  for (final vector in loaded.vectors) {
    final id = vector['id'] as String;
    if (!seen.add(id)) problems.add('duplicate vector id $id');
  }
  for (final id in xfail.keys.toList()..sort()) {
    if (!seen.contains(id)) {
      problems.add('expected-failures.json names the unknown vector $id');
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------------------------
// Format check (runner rule 2)

List<Object?>? stringList(Object? value) =>
    value is List<Object?> && value.every((v) => v is String) ? value : null;

String? stepProblem(Object? raw) {
  if (raw is! Json) return 'not an object';
  final op = raw['op'];
  final fields = stepFields[op];
  if (op is! String || fields == null) return 'unknown op ${jsonEncode(op)}';
  final extra = raw.keys.toSet().difference({...commonStep, ...fields});
  if (extra.isNotEmpty) return "unknown field '${extra.first}' for $op";
  if (op == 'load_policy') {
    if (raw.containsKey('policy') == raw.containsKey('policy_text')) {
      return 'load_policy needs exactly one of policy, policy_text';
    }
    if (raw.containsKey('policy_text') && raw['policy_text'] is! String) {
      return 'policy_text is not a string';
    }
    final vars = raw['vars'] ?? const <String, Object?>{};
    if (vars is! Json || !vars.values.every((v) => v is String)) {
      return 'vars is not an object of strings';
    }
  }
  final exp = raw['expect'];
  if (exp is! Json || exp.isEmpty) return 'missing expect';
  if (op == 'explain') {
    if (!{'allowed', 'code'}.containsAll(exp.keys)) {
      return 'explain expects only allowed and code, not ${exp.keys.toList()}';
    }
  } else if (exp.containsKey('ok')) {
    if (exp['ok'] != true) return 'ok must be true';
    final extra = exp.keys
        .toSet()
        .difference({'ok', ...successFields[op] ?? const <String>{}});
    if (extra.isNotEmpty) {
      return "unknown expect field '${extra.first}' for $op";
    }
    final events = exp['events'] ?? const <Object?>[];
    if (events is! List<Object?>) return 'events is not a list';
    for (final event in events) {
      if (event is! Json || !eventKeys.containsAll(event.keys)) {
        return 'unknown event keys in $event';
      }
    }
  } else if (exp.containsKey('error')) {
    final codes = exp['error'];
    final wellFormed =
        codes is String || (stringList(codes)?.isNotEmpty ?? false);
    if (exp.length != 1 || !wellFormed) {
      return 'malformed error expectation $exp';
    }
  } else if (!(exp.length == 1 && exp['error_any'] == true)) {
    return 'malformed expect $exp';
  }
  return null;
}

/// The first thing in [vector] the format does not define.
String? vectorProblem(Json vector) {
  if (vector.containsKey(r'$malformed')) {
    return 'the vector is not an object with an id';
  }
  for (final key in vector.keys) {
    if (!topKeys.contains(key)) return "unknown top-level key '$key'";
  }
  final steps = vector['steps'];
  if (steps is! List<Object?> || steps.isEmpty) return 'missing steps';
  final platforms = stringList(vector['platforms'] ?? const <Object?>[]);
  if (platforms == null) return 'platforms is not a list of strings';
  for (final p in platforms) {
    if (!platformNames.contains(p)) return "unknown platform '$p'";
  }
  final requires = stringList(vector['requires'] ?? const <Object?>[]);
  if (requires == null) return 'requires is not a list of strings';
  for (final c in requires) {
    if (!knownCapabilities.contains(c)) return "unknown capability '$c'";
  }
  final setup = vector['setup'] ?? const <Object?>[];
  if (setup is! List<Object?>) return 'setup is not a list';
  for (final entry in setup) {
    final kind = entry is Json
        ? setupKinds.keys.where(entry.containsKey).firstOrNull
        : null;
    if (kind == null || !setupKinds[kind]!.containsAll((entry as Json).keys)) {
      return 'unsupported setup entry $entry';
    }
    if (kind == 'chmod' && !requires.contains('posix-modes')) {
      return 'chmod setup without requires: posix-modes';
    }
  }
  final after = vector['after'] ?? const <Object?>[];
  if (after is! List<Object?>) return 'after is not a list';
  for (final check in after) {
    final kind = check is Json
        ? afterKinds.keys.where(check.containsKey).firstOrNull
        : null;
    final keys = kind == null ? null : (check as Json).keys.toSet();
    if (kind == null ||
        keys!.length != afterKinds[kind]!.length ||
        !afterKinds[kind]!.containsAll(keys)) {
      return 'unsupported after entry $check';
    }
    if (kind == 'mode' && !requires.contains('posix-modes')) {
      return 'mode check without requires: posix-modes';
    }
  }
  final hook = vector['hook'] ?? const <String, Object?>{};
  if (hook is! Json || !{'veto'}.containsAll(hook.keys)) {
    return 'unsupported hook $hook';
  }
  if (stringList(hook['veto'] ?? const <Object?>[]) == null) {
    return 'veto is not a list of strings';
  }
  for (var i = 0; i < steps.length; i++) {
    final problem = stepProblem(steps[i]);
    if (problem != null) return 'step $i: $problem';
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Running a vector

/// A step or check did not behave as the vector expects; [message] is the reason.
final class VectorFailure implements Exception {
  VectorFailure(this.message);
  final String message;

  @override
  String toString() => message;
}

/// Thrown by the recording hook for vetoed operations; reported as the code `vetoed`.
final class Vetoed implements Exception {
  Vetoed(this.op);
  final String op;
}

final class Recorder {
  Recorder(Json spec)
      : veto = {
          for (final v in spec['veto'] as List<Object?>? ?? const [])
            v as String
        };
  final Set<String> veto;
  List<Event> events = [];

  void call(Event event) {
    events.add(event);
    if (veto.contains(event.op)) throw Vetoed(event.op);
  }
}

/// State one vector's steps share.
final class Context {
  Context(this.sandbox, this.recorder);
  final String sandbox;
  final Recorder? recorder;
  final Map<String, Grant> grants = {};

  /// The current guard; `load_policy` replaces it. Cleanup closes whatever is here.
  Guard? guard;

  late final Map<String, String> variables = {
    r'${S}': sandbox,
    // Expands 8.3 names and restores the stored letter case on Windows, too.
    r'${S_REAL}': Directory(sandbox).resolveSymbolicLinksSync(),
  };

  /// policy_text is parsed as JSON afterwards, so its variables are inserted JSON-escaped.
  late final Map<String, String> escaped = {
    for (final e in variables.entries)
      e.key: e.value.replaceAll(r'\', r'\\').replaceAll('"', r'\"')
  };
}

Object? subst(Object? value, Map<String, String> variables) {
  if (value is String) {
    var out = value;
    for (final e in variables.entries) {
      out = out.replaceAll(e.key, e.value);
    }
    return out;
  }
  if (value is List<Object?>) {
    return [for (final v in value) subst(v, variables)];
  }
  if (value is Json) {
    return <String, Object?>{
      for (final e in value.entries) e.key: subst(e.value, variables)
    };
  }
  return value;
}

void setUpEntries(String sandbox, List<Object?> entries) {
  for (final raw in entries) {
    final entry = raw as Json;
    String at(String key) => native(sandbox, entry[key] as String);
    void parentOf(String path) => File(path).parent.createSync(recursive: true);
    if (entry.containsKey('symlink')) {
      final link = at('symlink');
      parentOf(link);
      makeSymlink(link, at('target'), isDir: entry['dir'] == true);
    } else if (entry.containsKey('junction')) {
      final link = at('junction');
      parentOf(link);
      makeJunction(link, at('target'));
    } else if (entry.containsKey('hardlink')) {
      final link = at('hardlink');
      parentOf(link);
      makeHardlink(link, at('target'));
    } else if (entry.containsKey('chmod')) {
      chmod(at('chmod'), entry['mode'] as String);
    } else if (entry.containsKey('file')) {
      final path = at('file');
      parentOf(path);
      File(path)
          .writeAsBytesSync(utf8.encode(entry['content'] as String? ?? ''));
      if (entry['readonly'] == true) setReadOnly(path, readOnly: true);
    } else {
      Directory(at('dir')).createSync(recursive: true);
    }
  }
}

Object? normSep(Object? value) {
  if (!isWindows) return value;
  if (value is String) return value.replaceAll(r'\', '/');
  if (value is List<Object?>) return [for (final v in value) normSep(v)];
  return value;
}

/// Structural JSON equality.
bool same(Object? got, Object? want) {
  if (got is Map<Object?, Object?> && want is Map<Object?, Object?>) {
    return got.length == want.length &&
        want.keys.every((k) => got.containsKey(k) && same(got[k], want[k]));
  }
  if (got is List<Object?> && want is List<Object?>) {
    if (got.length != want.length) return false;
    for (var i = 0; i < got.length; i++) {
      if (!same(got[i], want[i])) return false;
    }
    return true;
  }
  return got == want;
}

bool endsWith(String? value, String end) {
  if (value == null) return false;
  var got = normSep(value) as String;
  var want = '/$end';
  if (isWindows) {
    got = got.toLowerCase();
    want = want.toLowerCase();
  }
  return got.endsWith(want);
}

void checkEvents(List<Event> got, List<Object?> expected, String where) {
  final summary = [
    for (final e in got) '(${e.op} ${e.allowed} ${e.code} ${e.path})'
  ];
  if (got.length != expected.length) {
    throw VectorFailure(
        '$where: ${got.length} events $summary, expected $expected');
  }
  for (var i = 0; i < got.length; i++) {
    final event = got[i];
    for (final MapEntry(:key, :value) in (expected[i] as Json).entries) {
      final ok = switch (key) {
        'path_end' => endsWith(event.path, value as String),
        'target_end' => endsWith(event.target, value as String),
        'op' => same(event.op, value),
        'allowed' => same(event.allowed, value),
        'code' => same(event.code, value),
        'root' => same(event.root, value),
        'dry_run' => same(event.dryRun, value),
        _ => throw VectorFailure('$where: unknown event key $key'),
      };
      if (!ok) {
        throw VectorFailure(
            '$where: event $i ${summary[i]}: $key is not $value');
      }
    }
  }
}

/// Reads a vector's options and fails on keys the runner does not map.
final class Options {
  Options(this._raw, this._where);
  final Json _raw;
  final String _where;
  final Set<String> _used = {};

  T? get<T>(String key) {
    _used.add(key);
    return _raw[key] as T?;
  }

  void done() {
    final unused = _raw.keys.toSet().difference(_used);
    if (unused.isNotEmpty) {
      throw VectorFailure('$_where: options this runner cannot pass: $unused');
    }
  }
}

/// Runs the confinement helper on [guard]; failures are printed for the log.
Json confinement(Guard guard) {
  final report = checkConfinement(guard);
  final failed = report.summary.failed;
  if (failed > 0) print(report.describeFailures());
  return {'failed': failed};
}

/// [Perms.parse] for a vector's `perms`; an unknown name is what the typed Dart API turns into
/// an `ArgumentError` before the guard sees it, which the vectors call `invalid-policy`.
Perms parsePerms(Object value, String op) {
  try {
    return Perms.parse(value);
  } on ArgumentError catch (e) {
    throw FsGuardError('invalid-policy', op, null, detail: '${e.message}');
  }
}

(Guard, Json) runStep(Guard guard, Json step, Context ctx) {
  final op = step['op'] as String;
  final o = Options(step['options'] as Json? ?? const {}, op);
  final path = step['path'] as String? ?? '';
  final target = step['target'] as String? ?? '';
  final content = step['content'] as String? ?? '';
  Json result = const {};
  switch (op) {
    case 'read':
      result = {'content': guard.readText(path)};
    case 'write':
      guard.write(path, content,
          atomic: o.get<bool>('atomic') ?? true,
          overwrite: o.get<bool>('overwrite') ?? true,
          createParents: o.get<bool>('create_parents') ?? false,
          backup: o.get<bool>('backup'));
    case 'append':
      guard.append(path, content, create: o.get<bool>('create') ?? true);
    case 'create_dir':
      guard.createDir(path,
          parents: o.get<bool>('parents') ?? false,
          existOk: o.get<bool>('exist_ok') ?? false,
          marker: o.get<bool>('marker') ?? false);
    case 'list_dir':
      final entries = guard.listDir(path);
      result = {
        'entries': [for (final e in entries) e.name],
        'paths': [for (final e in entries) e.path],
      };
    case 'metadata':
      final meta = guard.metadata(path);
      result = {'kind': meta.kind.name, 'size': meta.size};
    case 'exists':
      result = {'value': guard.exists(path)};
    case 'copy':
      guard.copy(path, target, overwrite: o.get<bool>('overwrite') ?? false);
    case 'rename':
      guard.rename(path, target, overwrite: o.get<bool>('overwrite') ?? false);
    case 'delete_file':
      guard.deleteFile(path, permanent: o.get<bool>('permanent') ?? false);
    case 'delete_dir':
      guard.deleteDir(path, permanent: o.get<bool>('permanent') ?? false);
    case 'delete_tree':
      final stats = guard.deleteTree(path,
          maxFiles: o.get<int>('max_files'),
          maxBytes: o.get<int>('max_bytes'),
          requireMarker: o.get<bool>('require_marker'),
          contentsOnly: o.get<bool>('contents_only') ?? false,
          missingOk: o.get<bool>('missing_ok') ?? false,
          permanent: o.get<bool>('permanent') ?? false);
      result = {
        'stats': {
          'files': stats.files,
          'dirs': stats.dirs,
          'bytes': stats.bytes
        }
      };
    case 'open':
      final f = guard.open(path, step['mode'] as String);
      try {
        if (step.containsKey('content')) {
          f.writeString(content);
        } else {
          result = {'content': f.readAsString()};
        }
      } finally {
        f.close();
      }
    case 'explain':
      final d = guard.explain(
          step['for'] as String, path, target.isEmpty ? null : target);
      result = {'allowed': d.allowed, 'code': d.code};
    case 'safe_join':
      result = {
        'path': safeJoin(step['base'] as String,
            [for (final p in step['parts'] as List<Object?>) p as String])
      };
    case 'add_root':
      final r = Options(step['root'] as Json, 'add_root root');
      guard.addRoot(r.get<String>('path')!,
          perms: parsePerms(r.get<Object>('perms') ?? 'read-only', op),
          name: r.get<String>('name'),
          deny: [
            for (final p in r.get<List<Object?>>('deny') ?? const <Object?>[])
              p as String
          ],
          quotaBytes: r.get<int>('quota_bytes'),
          create: r.get<bool>('create') ?? false,
          backup: r.get<bool>('backup') ?? false,
          allowFilesystemRoot: r.get<bool>('allow_filesystem_root') ?? false);
      r.done();
    case 'remove_root':
      guard.removeRoot(step['name'] as String);
    case 'grant':
      ctx.grants[step['as'] as String] =
          guard.grant(path, parsePerms(step['perms'] ?? 'read-only', op));
    case 'revoke':
      ctx.grants.remove(step['grant'] as String)!.revoke();
    case 'load_policy':
      final vars = {
        for (final e in (step['vars'] as Json? ?? const {}).entries)
          e.key: e.value as String
      };
      vars.putIfAbsent('S', () => ctx.sandbox);
      final text = step['policy_text'] as String? ?? jsonEncode(step['policy']);
      final fresh = Guard.fromPolicy(text, vars: vars);
      guard.close();
      o.done();
      return (fresh, const {});
    case 'canonical':
      result = {'path': guard.canonical(path)};
    case 'confinement':
      result = confinement(guard);
    default:
      throw VectorFailure('unsupported vector feature: op $op');
  }
  o.done();
  return (guard, result);
}

/// Runs one step on `ctx.guard` and compares the outcome with its `expect`.
void checkStep(Json raw, int index, Context ctx) {
  final step = <String, Object?>{
    for (final e in raw.entries)
      e.key:
          subst(e.value, e.key == 'policy_text' ? ctx.escaped : ctx.variables)
  };
  final op = step['op'] as String;
  final expectation = step['expect'] as Json;
  final where = raw.containsKey('path')
      ? 'step $index ($op ${raw['path']})'
      : 'step $index ($op)';
  Json result = const {};
  String? code;
  var message = '';
  if (op == 'events') {
    final recorder = ctx.recorder;
    if (recorder == null) throw VectorFailure('$where: the vector has no hook');
    result = {'events': recorder.events};
    recorder.events = [];
  } else {
    try {
      final previous = ctx.guard!;
      final (next, r) = runStep(previous, step, ctx);
      ctx.guard = next;
      if (!identical(next, previous) && ctx.recorder != null) {
        next.onEvent(ctx.recorder!.call);
      }
      result = r;
    } on Vetoed catch (e) {
      code = 'vetoed';
      message = 'vetoed by the hook: ${e.op}';
    } on FsGuardError catch (e) {
      code = e.code;
      message = '$e';
    }
  }
  if (expectation.containsKey('error')) {
    final want = expectation['error'];
    final codes = want is List<Object?>
        ? [for (final c in want) c as String]
        : [want as String];
    if (code == null) {
      throw VectorFailure(
          '$where: expected error ${codes.join('|')}, got success $result');
    }
    if (!codes.contains(code)) {
      throw VectorFailure(
          '$where: expected error ${codes.join('|')}, got $code: $message');
    }
    return;
  }
  if (expectation.containsKey('error_any')) {
    if (code == null) {
      throw VectorFailure('$where: expected an error, got success $result');
    }
    return;
  }
  if (code != null) {
    throw VectorFailure('$where: unexpected error $code: $message');
  }
  for (final MapEntry(:key, value: want) in expectation.entries) {
    if (key == 'ok') continue;
    if (key == 'events') {
      checkEvents(
          result['events'] as List<Event>, want as List<Object?>, where);
      continue;
    }
    var got = result[key];
    var expected = want;
    if (key == 'path' || key == 'paths') {
      got = normSep(got);
      expected = normSep(want);
    }
    if (!same(got, expected)) {
      throw VectorFailure('$where: $key = $got, expected $expected');
    }
  }
}

void checkAfter(String sandbox, List<Object?> checks) {
  for (final raw in checks) {
    final check = raw as Json;
    String at(String key) => native(sandbox, check[key] as String);
    FileSystemEntityType type(String p) =>
        FileSystemEntity.typeSync(p, followLinks: false);
    if (check.containsKey('exists')) {
      if (type(at('exists')) == FileSystemEntityType.notFound) {
        throw VectorFailure('after: ${check['exists']} does not exist');
      }
    } else if (check.containsKey('missing')) {
      if (type(at('missing')) != FileSystemEntityType.notFound) {
        throw VectorFailure('after: ${check['missing']} exists');
      }
    } else if (check.containsKey('content')) {
      final got = utf8.decode(File(at('content')).readAsBytesSync());
      if (got != check['equals']) {
        throw VectorFailure('after: ${check['content']} contains '
            '${jsonEncode(got)}, expected $check');
      }
    } else if (check.containsKey('count')) {
      final count = Directory(at('count')).listSync(followLinks: false).length;
      if (count != check['equals']) {
        throw VectorFailure(
            'after: ${check['count']} has $count entries, expected $check');
      }
    } else if (check.containsKey('names')) {
      final names = [
        for (final e in Directory(at('names')).listSync(followLinks: false))
          e.path.split(Platform.pathSeparator).last
      ];
      final like = check['like'] as String;
      if (names.isEmpty) {
        throw VectorFailure(
            'after: ${check['names']} is empty, expected $check');
      }
      for (final name in names) {
        if (!likeMatch(like.runes.toList(), name.runes.toList())) {
          throw VectorFailure('after: ${check['names']} holds '
              '${jsonEncode(name)}, expected names like ${jsonEncode(like)}');
        }
      }
    } else {
      final mode = fileMode(at('mode'));
      if (mode != int.parse(check['equals'] as String, radix: 8)) {
        throw VectorFailure('after: ${check['mode']} has mode '
            '${mode.toRadixString(8)}, expected $check');
      }
    }
  }
}

/// Whether [name] matches [pattern]: `?` is one character, `*` any run (README, "names").
bool likeMatch(List<int> pattern, List<int> name) {
  var p = 0, n = 0, star = -1, mark = 0;
  while (n < name.length) {
    if (p < pattern.length &&
        (pattern[p] == 0x3F || (pattern[p] != 0x2A && pattern[p] == name[n]))) {
      p++;
      n++;
    } else if (p < pattern.length && pattern[p] == 0x2A) {
      star = p++;
      mark = n;
    } else if (star >= 0) {
      p = star + 1;
      n = ++mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] == 0x2A) {
    p++;
  }
  return p == pattern.length;
}

/// Runs a valid vector in a fresh sandbox; returns why it failed, or null.
String? execute(Json vector) {
  final sandbox = makeSandbox();
  final hookSpec = vector['hook'] as Json?;
  final recorder = hookSpec == null ? null : Recorder(hookSpec);
  final setup = vector['setup'] as List<Object?>? ?? const [];
  final ctx = Context(sandbox, recorder);
  String? reason;
  try {
    setUpEntries(sandbox, setup);
    final policy = vector['policy'];
    final Guard guard;
    try {
      guard = policy == null
          ? Guard()
          : Guard.fromPolicy(subst(policy, ctx.variables)!,
              vars: {'S': sandbox});
    } on FsGuardError catch (e) {
      throw VectorFailure('policy: unexpected error ${e.code}: $e');
    }
    ctx.guard = guard;
    if (recorder != null) guard.onEvent(recorder.call);
    final steps = vector['steps'] as List<Object?>;
    for (var index = 0; index < steps.length; index++) {
      checkStep(steps[index] as Json, index, ctx);
    }
    checkAfter(sandbox, vector['after'] as List<Object?>? ?? const []);
  } on VectorFailure catch (e) {
    reason = e.message;
  } on Object catch (e) {
    reason = '${e.runtimeType}: $e';
  }
  try {
    for (final g in ctx.grants.values) {
      g.revoke();
    }
    ctx.guard?.close();
    if (setup.any((e) => e is Json && e.containsKey('chmod'))) {
      makeRemovable(sandbox);
    }
    // A vector may leave paths beyond MAX_PATH behind, which only the verbatim form reaches.
    removeTree(
        isWindows && !sandbox.startsWith(r'\\') ? '\\\\?\\$sandbox' : sandbox);
  } on Object catch (e) {
    final failed = 'cleanup failed: ${e.runtimeType}: $e';
    reason = reason == null ? failed : '$reason; $failed';
  }
  return reason;
}

/// Runner rule 3: SKIP for platforms and requires, FAIL for a missing expected capability.
(String, String)? skipOrStrict(Json vector) {
  final platforms = (vector['platforms'] as List<Object?>?)?.cast<String>();
  if (platforms != null &&
      platforms.isNotEmpty &&
      !platforms.contains(platformName)) {
    return ('SKIP', 'only on ${platforms.join(', ')}');
  }
  final missing = [
    for (final r in (vector['requires'] as List<Object?>? ?? const []))
      if (!available.contains(r)) r as String
  ];
  if (missing.isEmpty) return null;
  final expected = missing.where(expectedCapabilities.contains).toList();
  if (strict && expected.isNotEmpty) {
    return (
      'FAIL',
      'capability ${expected.join(', ')} is unavailable although '
          'capabilities.json expects it on $platformName '
          '(FSGUARD_CONFORMANCE_STRICT=1)'
    );
  }
  return ('SKIP', 'missing capability: ${missing.join(', ')}');
}

/// Status and reason of one vector after applying expected-failures.json.
(String, String) classify(Json vector) {
  final problem = vectorProblem(vector);
  final String? reason;
  if (problem != null) {
    reason = 'unsupported vector feature: $problem';
  } else {
    final skip = skipOrStrict(vector);
    if (skip != null) return skip;
    reason = execute(vector);
  }
  final listed = xfailHere.contains(vector['id']);
  if (reason == null) {
    return listed
        ? (
            'XPASS',
            'passed although expected-failures.json lists it for $platformName'
          )
        : ('PASS', '');
  }
  return (listed ? 'XFAIL' : 'FAIL', reason);
}

String statusLine(String status, String id, String reason) {
  final line = 'FSGUARD-CONFORMANCE $status $language $platformName $id';
  return reason.isEmpty ? line : '$line ${oneLine(reason)}';
}

void main() {
  final problems = suiteProblems();
  final pattern = filter == null ? null : RegExp(filter!);
  final counts = {for (final s in statuses) s: 0};

  test('suite matches suite.json', () {
    if (problems.isNotEmpty) fail(problems.join('\n'));
  });

  group('conformance', () {
    for (final vector in loaded.vectors) {
      final id = vector['id'] as String;
      if (pattern != null && !pattern.hasMatch(id)) continue;
      test(id, () {
        final (status, reason) = classify(vector);
        counts[status] = counts[status]! + 1;
        // The expanded reporter shows the print output of passing tests too, so every line
        // reaches the CI log.
        print(statusLine(status, id, reason));
        switch (status) {
          case 'SKIP':
            markTestSkipped(reason);
          case 'PASS' || 'XFAIL':
            break;
          default:
            fail('$status: $reason');
        }
      });
    }
  });

  // Runner rule 6, after all tests of this file.
  tearDownAll(() {
    final ran = counts.values.fold(0, (a, b) => a + b);
    final summary = [for (final s in statuses) '${counts[s]} $s'].join(', ');
    print('fsguard conformance: $language on $platformName: '
        '$ran vectors: $summary');
    final failures = [...problems];
    if (filter != null) {
      print('FSGUARD_CONFORMANCE_FILTER=$filter is set: count check skipped');
    } else if (ran != suite['total']) {
      failures.add('count check failed: $ran vectors run or skipped, '
          'suite.json lists ${suite['total']} '
          '(use FSGUARD_CONFORMANCE_FILTER to run a subset)');
    }
    if (counts['FAIL']! > 0 || counts['XPASS']! > 0) {
      failures.add('${counts['FAIL']} FAIL and ${counts['XPASS']} XPASS');
    }
    for (final f in failures) {
      print('conformance suite failed: $f');
    }
    if (failures.isEmpty) {
      print('conformance suite passed');
    } else {
      fail(failures.join('\n'));
    }
  });
}
