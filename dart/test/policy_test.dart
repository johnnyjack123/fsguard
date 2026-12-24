// Policy documents and files (spec 10.7).

import 'dart:convert';
import 'dart:io';

import 'package:fsguard/fsguard.dart';
import 'package:fsguard/src/policy.dart' show expandVariables, PolicyInvalid;
import 'package:test/test.dart';

import 'support.dart';

late String sandbox;

String at(String rel) => native(sandbox, rel);

String writePolicy(String dir, Object doc) {
  final path = native(dir, 'policy.json');
  File(path)
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(jsonEncode(doc));
  return path;
}

Matcher throwsCode(String code) =>
    throwsA(isA<FsGuardError>().having((e) => e.code, 'code', code));

void main() {
  setUp(() => sandbox = makeCanonicalSandbox('fsguard-policy-'));
  tearDown(() => removeTree(sandbox));

  test('a policy file resolves relative paths, variables and options', () {
    Directory(at('input')).createSync();
    final policy = writePolicy(at('cfg'), {
      'version': 1,
      'roots': [
        {'name': 'data', 'path': 'data', 'perms': 'read-write', 'create': true},
        {
          'name': 'in',
          'path': r'${BASE}/input',
          'deny': ['*.tmp']
        },
        {
          'name': 'out',
          'path': r'${OUT}',
          'perms': ['create'],
          'create': true
        },
      ],
      'deny': ['.git'],
      'max_delete_files': 3,
      'max_delete_bytes': 100,
      'require_marker': true,
      'temp': true,
    });
    final guard =
        Guard.fromPolicyFile(policy, vars: {'BASE': sandbox, 'OUT': at('out')});
    try {
      final roots = {for (final r in guard.roots) r.name: r};
      expect(roots['data']!.path, at('cfg/data'));
      expect(roots['data']!.perms, Perms.readWrite);
      expect(roots['in']!.path, at('input'));
      expect(roots['in']!.perms, Perms.readOnly);
      expect(roots['out']!.perms, Perms.create);
      expect(roots.keys, contains('temp'));
      expect(guard.maxDeleteFiles, 3);
      expect(guard.maxDeleteBytes, 100);
      expect(guard.requireMarker, isTrue);
      expect(() => guard.write(at('cfg/data/.git/x'), 'x'),
          throwsCode('denied-by-pattern'));
      expect(guard.explain('read', at('input/a.tmp')).allowed, isFalse);
      guard.write(at('out/new.txt'), 'n');
    } finally {
      guard.close();
    }
  });

  test('environment and built-in variables expand', () {
    final env = Platform.environment;
    final name = env.containsKey('PATH') ? 'PATH' : env.keys.first;
    expect(expandVariables('\${env:$name}', const {}), env[name]);
    // POSIX: TMPDIR as it is (macOS ends it with a slash), else /tmp (spec 10.7).
    final tmpdir = env['TMPDIR'] ?? '';
    final temp = isWindows
        ? Directory.systemTemp.path
        : (tmpdir.isNotEmpty ? tmpdir : '/tmp');
    expect(expandVariables(r'${TEMP}/x', const {}), '$temp/x');
    expect(expandVariables(r'${A}${A}', {'A': 'z'}), 'zz');
    expect(() => expandVariables(r'${NOPE_NOT_SET}', const {}),
        throwsA(isA<PolicyInvalid>()));
  });

  test('policy text and maps load the same way', () {
    Directory(at('r')).createSync();
    final doc = {
      'version': 1,
      'roots': [
        {'path': r'${S}/r', 'perms': 'read-write'}
      ],
      'dry_run': true,
    };
    final fromText = Guard.fromPolicy(jsonEncode(doc), vars: {'S': sandbox});
    final fromMap = Guard.fromPolicy(doc, vars: {'S': sandbox});
    expect(fromText.dryRun, isTrue);
    expect(fromMap.roots.single.path, fromText.roots.single.path);
  });

  final invalid = <String, Object>{
    'not an object': [1],
    'wrong version': {'version': 2, 'roots': <Object>[]},
    'float version': {'version': 1.0, 'roots': <Object>[]},
    'unknown key': {'version': 1, 'roots': <Object>[], 'extra': 1},
    'unknown root key': {
      'version': 1,
      'roots': [
        {'path': '/x', 'color': 'red'}
      ]
    },
    'bad perms': {
      'version': 1,
      'roots': [
        {'path': '/x', 'perms': 'all'}
      ]
    },
    'negative limit': {
      'version': 1,
      'roots': <Object>[],
      'max_delete_files': -1
    },
    'missing root': {
      'version': 1,
      'roots': [
        {'path': r'${S}/does-not-exist'}
      ]
    },
  };
  for (final MapEntry(:key, :value) in invalid.entries) {
    test('rejects $key', () {
      expect(() => Guard.fromPolicy(value, vars: {'S': sandbox}),
          throwsCode('invalid-policy'));
    });
  }

  test('invalid JSON and missing files are invalid-policy', () {
    expect(() => Guard.fromPolicy('{nope'), throwsCode('invalid-policy'));
    expect(() => Guard.fromPolicyFile(at('missing.json')),
        throwsCode('invalid-policy'));
  });

  test('trash_dir must lie inside a root that grants create', () {
    Directory(at('r')).createSync();
    final guard = Guard.fromPolicy({
      'version': 1,
      'roots': [
        {'path': r'${S}/r', 'perms': 'read-write'}
      ],
      'trash_dir': r'${S}/r/.trash',
    }, vars: {
      'S': sandbox
    });
    expect(guard.trashDir, at('r/.trash'));
    expect(
        () => Guard.fromPolicy({
              'version': 1,
              'roots': [
                {'path': r'${S}/r'}
              ],
              'trash_dir': r'${S}/r/.trash',
            }, vars: {
              'S': sandbox
            }),
        throwsCode('invalid-policy'));
  });

  test('addRootFromPolicy takes one root entry', () {
    Directory(at('r')).createSync();
    final guard = Guard();
    final name = guard.addRootFromPolicy({
      'name': 'r',
      'path': r'${S}/r',
      'perms': ['read', 'create']
    }, vars: {
      'S': sandbox
    });
    expect(name, 'r');
    expect(guard.roots.single.perms, Perms.read | Perms.create);
    expect(() => guard.addRootFromPolicy({'path': 1}),
        throwsCode('invalid-policy'));
  });

  test('a misspelled key is refused with the closest valid key', () {
    Directory(at('r')).createSync();
    final guard = Guard();
    expect(
        () => guard.addRootFromPolicy({'path': r'${S}/r', 'quota_byte': 5},
            vars: {'S': sandbox}),
        throwsA(isA<FsGuardError>()
            .having((e) => e.code, 'code', 'invalid-policy')
            .having((e) => e.toString(), 'message',
                contains('did you mean "quota_bytes"?'))));
    expect(
        () => Guard.fromPolicy({
              'version': 1,
              'dryRun': true,
              'roots': [
                {'path': r'${S}/r'}
              ],
            }, vars: {
              'S': sandbox
            }),
        throwsA(isA<FsGuardError>()
            .having((e) => e.code, 'code', 'invalid-policy')
            .having((e) => e.toString(), 'message',
                contains('did you mean "dry_run"?'))));
    expect(guard.roots, isEmpty);
  });
}
