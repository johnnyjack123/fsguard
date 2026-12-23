// Runs the shared conformance vectors in ../conformance/vectors against this package.

import 'dart:convert';
import 'dart:io';

import 'package:fsguard/fsguard.dart';
import 'package:test/test.dart';

import 'support.dart';

typedef Json = Map<String, Object?>;

final String vectorDir = [
  Directory.current.path,
  '..',
  'conformance',
  'vectors',
].join(Platform.pathSeparator);

List<Json> loadVectors() {
  final files = Directory(vectorDir)
      .listSync()
      .whereType<File>()
      .where((f) => f.path.endsWith('.json'))
      .toList()
    ..sort((a, b) => a.path.compareTo(b.path));
  return [
    for (final f in files)
      for (final v in (jsonDecode(f.readAsStringSync()) as Json)['vectors']
          as List<Object?>)
        v as Json
  ];
}

Object? subst(Object? value, String sandbox) {
  if (value is String) return value.replaceAll(r'${S}', sandbox);
  if (value is List) return [for (final v in value) subst(v, sandbox)];
  if (value is Map) {
    return <String, Object?>{
      for (final e in value.entries) e.key as String: subst(e.value, sandbox)
    };
  }
  return value;
}

void setUpEntries(String sandbox, List<Object?> entries) {
  for (final raw in entries) {
    final entry = raw as Json;
    String at(String key) => native(sandbox, entry[key] as String);
    void parentOf(String path) => File(path).parent.createSync(recursive: true);
    if (entry.containsKey('dir') && !entry.containsKey('symlink')) {
      Directory(at('dir')).createSync(recursive: true);
    } else if (entry.containsKey('file')) {
      final path = at('file');
      parentOf(path);
      File(path)
          .writeAsBytesSync(utf8.encode(entry['content'] as String? ?? ''));
      if (entry['readonly'] == true) setReadOnly(path, readOnly: true);
    } else if (entry.containsKey('symlink')) {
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
    } else {
      fail('unknown setup entry $entry');
    }
  }
}

String normSep(String path) => isWindows ? path.replaceAll(r'\', '/') : path;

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

bool endsWith(String? value, String end) {
  if (value == null) return false;
  var got = normSep(value);
  var want = '/$end';
  if (isWindows) {
    got = got.toLowerCase();
    want = want.toLowerCase();
  }
  return got.endsWith(want);
}

void checkEvents(Recorder? recorder, List<Object?> expected, String where) {
  expect(recorder, isNotNull, reason: '$where: vector has no hook');
  final got = recorder!.events;
  recorder.events = [];
  final summary = [
    for (final e in got) '(${e.op} ${e.allowed} ${e.code} ${e.path})'
  ];
  expect(got.length, expected.length,
      reason: '$where: events $summary, expected $expected');
  for (var i = 0; i < got.length; i++) {
    final event = got[i];
    final want = expected[i] as Json;
    for (final MapEntry(:key, :value) in want.entries) {
      final reason = '$where: event $i ${summary[i]} $key';
      switch (key) {
        case 'path_end':
          expect(endsWith(event.path, value as String), isTrue, reason: reason);
        case 'target_end':
          expect(endsWith(event.target, value as String), isTrue,
              reason: reason);
        case 'op':
          expect(event.op, value, reason: reason);
        case 'allowed':
          expect(event.allowed, value, reason: reason);
        case 'code':
          expect(event.code, value, reason: reason);
        case 'root':
          expect(event.root, value, reason: reason);
        case 'dry_run':
          expect(event.dryRun, value, reason: reason);
        default:
          fail('$where: unknown event key $key');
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
    if (unused.isNotEmpty) fail('$_where: unhandled options $unused');
  }
}

(Guard, Json) runStep(
    Guard guard, Json step, String sandbox, Map<String, Grant> grants) {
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
      result = {
        'entries': [for (final e in guard.listDir(path)) e.name]..sort()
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
          perms: Perms.parse(r.get<Object>('perms') ?? 'read-only'),
          name: r.get<String>('name'),
          deny: [
            for (final p in r.get<List<Object?>>('deny') ?? const <Object?>[])
              p as String
          ],
          quotaBytes: r.get<int>('quota_bytes'),
          create: r.get<bool>('create') ?? false,
          backup: r.get<bool>('backup') ?? false);
      r.done();
    case 'remove_root':
      guard.removeRoot(step['name'] as String);
    case 'grant':
      grants[step['as'] as String] =
          guard.grant(path, Perms.parse(step['perms'] ?? 'read-only'));
    case 'revoke':
      grants.remove(step['grant'] as String)!.revoke();
    case 'load_policy':
      final fresh = Guard.fromPolicy(step['policy']!, vars: {'S': sandbox});
      guard.close();
      o.done();
      return (fresh, const {});
    default:
      fail('unknown op $op');
  }
  o.done();
  return (guard, result);
}

void checkAfter(String sandbox, List<Object?> checks) {
  for (final raw in checks) {
    final check = raw as Json;
    String at(String key) => native(sandbox, check[key] as String);
    FileSystemEntityType type(String p) =>
        FileSystemEntity.typeSync(p, followLinks: false);
    if (check.containsKey('exists')) {
      expect(type(at('exists')), isNot(FileSystemEntityType.notFound),
          reason: 'after: $check');
    } else if (check.containsKey('missing')) {
      expect(type(at('missing')), FileSystemEntityType.notFound,
          reason: 'after: $check');
    } else if (check.containsKey('content')) {
      expect(
          utf8.decode(File(at('content')).readAsBytesSync()), check['equals'],
          reason: 'after: $check');
    } else if (check.containsKey('count')) {
      expect(Directory(at('count')).listSync(followLinks: false).length,
          check['equals'],
          reason: 'after: $check');
    } else {
      fail('unknown after check $check');
    }
  }
}

String? skipReason(Json vector) {
  final platforms = (vector['platforms'] as List<Object?>?)?.cast<String>();
  if (platforms != null && !platforms.contains(platformName)) {
    return 'only on ${platforms.join(', ')}';
  }
  final missing = [
    for (final r in (vector['requires'] as List<Object?>? ?? const []))
      if (!capabilities().contains(r)) r
  ];
  if (missing.isNotEmpty) return 'missing capability: ${missing.join(', ')}';
  return null;
}

void runVector(Json vector) {
  final sandbox = makeSandbox();
  Guard? guard;
  final grants = <String, Grant>{};
  final hookSpec = vector['hook'] as Json?;
  final recorder = hookSpec == null ? null : Recorder(hookSpec);
  try {
    setUpEntries(sandbox, vector['setup'] as List<Object?>? ?? const []);
    final policy = vector['policy'];
    guard = policy == null
        ? Guard()
        : Guard.fromPolicy(policy, vars: {'S': sandbox});
    if (recorder != null) guard.onEvent(recorder.call);
    final steps = vector['steps'] as List<Object?>;
    for (var index = 0; index < steps.length; index++) {
      final raw = steps[index] as Json;
      // A policy document keeps its ${S}: the loader substitutes it like any variable.
      final step = <String, Object?>{
        for (final e in raw.entries)
          e.key: e.key == 'policy' ? e.value : subst(e.value, sandbox)
      };
      final expectation = step['expect'] as Json;
      final where = 'step $index (${raw['op']} ${raw['path'] ?? ''})';
      if (step['op'] == 'events') {
        checkEvents(recorder, expectation['events'] as List<Object?>, where);
        continue;
      }
      final Json result;
      try {
        final previous = guard!;
        final (next, r) = runStep(previous, step, sandbox, grants);
        guard = next;
        result = r;
        if (!identical(next, previous) && recorder != null) {
          next.onEvent(recorder.call);
        }
      } on Vetoed {
        expect(expectation['error'], 'vetoed',
            reason: '$where: unexpected veto');
        continue;
      } on FsGuardError catch (e) {
        if (!expectation.containsKey('error')) {
          fail('$where: unexpected error ${e.code}: $e');
        }
        expect(e.code, expectation['error'], reason: '$where: got $e');
        continue;
      }
      expect(expectation.containsKey('error'), isFalse,
          reason: '$where: expected ${expectation['error']}, got $result');
      for (final MapEntry(:key, :value) in expectation.entries) {
        if (key == 'ok') continue;
        var want = value;
        var got = result[key];
        if (key == 'path') {
          want = normSep(want as String);
          got = normSep(got as String);
        }
        expect(got, equals(want), reason: '$where: $key');
      }
    }
    checkAfter(sandbox, vector['after'] as List<Object?>? ?? const []);
  } finally {
    for (final g in grants.values) {
      g.revoke();
    }
    guard?.close();
    removeTree(sandbox);
  }
}

void main() {
  final vectors = loadVectors();
  test('finds the shared vectors', () {
    expect(vectors.length, greaterThanOrEqualTo(85));
    final ids = {for (final v in vectors) v['id']};
    expect(ids.length, vectors.length, reason: 'vector ids must be unique');
  });
  group('conformance', () {
    for (final vector in vectors) {
      test(vector['id'] as String, () => runVector(vector),
          skip: skipReason(vector));
    }
  });
}
