// Additions of specification 1.0 beyond the shared vectors: describe, canonical, hook vetoes,
// grants without finalizers and the confinement helper.

import 'dart:convert';
import 'dart:io';

import 'package:fsguard/fsguard.dart';
import 'package:fsguard/src/catalogue.dart';
import 'package:fsguard/src/errors.dart';
import 'package:fsguard/src/native/backend.dart';
import 'package:fsguard/testing.dart';
import 'package:test/test.dart';

import 'support.dart';

late String sandbox;

String at(String rel) => native(sandbox, rel);

String file(String path, [String content = 'x']) {
  File(path)
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(content);
  return path;
}

Matcher throwsCode(String code) =>
    throwsA(isA<FsGuardError>().having((e) => e.code, 'code', code));

void main() {
  setUp(() => sandbox = makeCanonicalSandbox('fsguard-v1-'));
  tearDown(() => removeTree(sandbox));

  test('the shipped catalogue equals the conformance copy', () {
    final reference =
        File('../conformance/confinement/catalogue.json').readAsStringSync();
    expect(catalogueJson, reference.replaceAll('\r\n', '\n'));
  });

  test('describe reports the configuration', () {
    final data = at('data');
    Directory(data).createSync();
    final picked = file(at('picked.txt'));
    final guard = Guard(markerId: 'app', deny: ['*.pem'], maxDeleteFiles: 7);
    guard.addRoot(data,
        perms: Perms.readWrite,
        name: 'data',
        deny: ['.git'],
        quotaBytes: 100,
        backup: true);
    final grant = guard.grant(picked);
    guard.trashDir = native(data, '.trash');
    final d = guard.describe();
    expect([for (final r in d.roots) r.name], ['data', grant.name]);
    final root = d.roots.first;
    expect(root.kind, EntryKind.dir);
    expect(root.deny, ['.git']);
    expect(root.quotaBytes, 100);
    expect(root.backup, isTrue);
    expect(root.grant, isFalse);
    expect(root.perms.names, contains('create'));
    expect(d.roots[1].kind, EntryKind.file);
    expect(d.roots[1].grant, isTrue);
    expect(d.markerId, 'app');
    expect(d.maxDeleteFiles, 7);
    expect(d.deny, ['*.pem']);
    expect(d.tempEnabled, isFalse);
    expect(d.trashDir, endsWith('.trash'));
    guard.enableTemp();
    expect(guard.describe().tempEnabled, isTrue);
    expect(guard.describe().roots.any((r) => r.temp), isTrue);
    guard.close();
    expect([for (final r in guard.describe().roots) r.name], ['data']);
  });

  test('canonical resolves without permission or event', () {
    final data = at('Data');
    file(native(data, 'Sub/f.txt'));
    final events = <Event>[];
    final guard = Guard(onEvent: events.add);
    guard.addRoot(data, perms: Perms.parse(<String>[]), deny: ['secret']);
    expect(guard.canonical(native(data, 'Sub/../Sub/f.txt')),
        native(data, 'Sub/f.txt'));
    expect(guard.canonical(native(data, 'Sub/new.txt')),
        native(data, 'Sub/new.txt'));
    expect(
        () => guard.canonical(native(data, 'secret')),
        throwsA(isA<FsGuardError>()
            .having((e) => e.code, 'code', 'denied-by-pattern')
            .having((e) => e.op, 'op', 'canonical')));
    expect(() => guard.canonical(at('elsewhere')), throwsCode('outside-roots'));
    expect(events, isEmpty);
  });

  test('an asynchronous hook vetoes', () {
    final guard = Guard(onEvent: (e) async {});
    guard.addRoot(sandbox, perms: Perms.readWrite);
    expect(() => guard.write(at('f.txt'), 'x'), throwsCode('vetoed'));
    expect(File(at('f.txt')).existsSync(), isFalse);
  });

  test('registration validates before creating anything', () {
    final target = at('new/deeper');
    expect(
        () => Guard().addRoot(target,
            perms: Perms.readWrite, create: true, deny: ['[x]']),
        throwsCode('invalid-policy'));
    expect(Directory(at('new')).existsSync(), isFalse);
    expect(
        () => Guard(dryRun: true)
            .addRoot(target, perms: Perms.readWrite, create: true),
        throwsA(isA<FsGuardError>()));
    expect(Directory(at('new')).existsSync(), isFalse);
  });

  test('a temp prefix is validated like one name', () {
    final guard = Guard()..enableTemp();
    expect(() => guard.tempDir(prefix: '..'), throwsCode('parent-reference'));
    expect(() => guard.tempFile(prefix: 'a/b'), throwsCode('invalid-path'));
    expect(() => guard.tempFile(suffix: 'x:y'),
        throwsCode('alternate-data-stream'));
    expect(guard.tempFile(prefix: '.x', suffix: '.txt'), endsWith('.txt'));
    guard.close();
  });

  test('a grant lives until it is revoked or the guard is closed', () {
    final picked = file(at('picked.txt'), 'p');
    final guard = Guard();
    final grant = guard.grant(picked);
    expect(guard.readText(picked), 'p');
    guard.close();
    expect(grant.active, isFalse);
    expect(() => guard.readText(picked), throwsCode('outside-roots'));
  });

  test('a root named temp makes enableTemp invalid-policy', () {
    Directory(at('t')).createSync();
    final guard = Guard()..addRoot(at('t'), name: 'temp');
    expect(guard.enableTemp, throwsCode('invalid-policy'));
  });

  test('checkConfinement reports in the shared JSON form', () {
    file(at('data/a.txt'));
    final guard = Guard(dryRun: true)
      ..addRoot(at('data'), perms: Perms.readWrite, deny: ['*.key']);
    final report = checkConfinement(guard,
        classes: ['outside', 'deny'], skip: {'deny/deeper': 'slow'});
    final doc = jsonDecode(report.toJsonString()) as Map<String, Object?>;
    expect(doc.keys.toSet(), {
      'fsguard',
      'language',
      'platform',
      'catalogue',
      'classes',
      'mirror',
      'notes',
      'summary',
      'results',
    });
    expect(doc['language'], 'dart');
    expect(doc['catalogue'], 1);
    expect(doc['classes'], ['outside', 'deny']);
    expect(
        (doc['notes']! as List).any((n) => '$n'.contains('dry_run')), isTrue);
    expect((doc['summary']! as Map)['failed'], 0,
        reason: report.describeFailures());
    final results = [
      for (final r in doc['results']! as List) r as Map<String, Object?>
    ];
    final skipped = [
      for (final r in results)
        if (r['id'] == 'deny/deeper') r
    ];
    expect(skipped, isNotEmpty);
    for (final r in skipped) {
      expect(r['status'], 'skip');
      expect(r['reason'], 'slow');
    }
    expect(results.first.keys.toSet(), {
      'id',
      'class',
      'instance',
      'status',
      'step',
      'expected',
      'got',
      'reason',
    });
    // The guard under test was never used: dry run stays on.
    expect(guard.describe().dryRun, isTrue);
    expect(assertConfined(guard, classes: ['outside']).summary.failed, 0);
    expect(() => checkConfinement(guard, classes: ['nonsense']),
        throwsArgumentError);
  });

  test('checkConfinement refuses a work directory inside a root', () {
    final guard = Guard()..addRoot(sandbox);
    expect(() => checkConfinement(guard, workDir: at('w')),
        throwsCode('invalid-policy'));
  });

  test('ConfinementError is an Error that lists the failures', () {
    const result = ConfinementResult(
        id: 'outside/x',
        probeClass: 'outside',
        instance: 'guard',
        status: 'fail',
        step: 0,
        expected: ['denied'],
        got: 'ok',
        reason: 'escape: read',
        escape: true);
    const report = ConfinementReport(
        fsguard: '1.0.0',
        language: 'dart',
        platform: 'linux',
        catalogue: 1,
        classes: ['outside'],
        mirror: null,
        notes: [],
        summary: ConfinementSummary(
            probes: 1, passed: 0, failed: 1, escapes: 1, skipped: 0),
        results: [result]);
    final error = ConfinementError(report);
    expect(error, isA<Error>());
    expect(error.message, contains('outside/x'));
    expect(error.toString(), startsWith('ConfinementError: '));
    expect(error.toString(), contains('escape: read'));
    expect(identical(error.report, report), isTrue);
  });

  // Ancestors renamed after the open can push the directory's path past PATH_MAX, so that
  // reading it through /proc fails with ENAMETOOLONG although /proc is mounted (spec 8): the
  // name check must fail closed then, not treat the failure like a missing /proc.
  test('the name check fails closed when the directory path is too long', () {
    const levels = 17;
    String short(int i) =>
        [sandbox, for (var j = 0; j <= i; j++) 'c$j'].join('/');
    String long(int i) => '${i.toString().padLeft(2, '0')}${'l' * 253}';
    final deep = short(levels - 1);
    file('$deep/f.txt');
    final dir = backend.openTrustedDir(deep);
    try {
      final flags = OpenFlags(
          write: true,
          checkLinks: true,
          expect: dir.stat('f.txt')!.id,
          checkName: true);
      dir.open('f.txt', flags).close();
      // Bottom up, so every path renamed is still short; top down back for the same reason.
      for (var i = levels - 1; i >= 0; i--) {
        final from = Directory(short(i));
        from.renameSync('${from.parent.path}/${long(i)}');
      }
      try {
        expect(
            () => dir.open('f.txt', flags),
            throwsA(isA<Rejected>()
                .having((e) => e.code, 'code', 'race-detected')));
      } finally {
        var at = sandbox;
        for (var i = 0; i < levels; i++) {
          Directory('$at/${long(i)}').renameSync('$at/c$i');
          at = '$at/c$i';
        }
      }
    } finally {
      dir.close();
    }
  }, testOn: 'linux');

  // F_GETPATH reports the opened path while the file has another name, so only the link count of
  // the second lookup shows that the opened file also lives outside (spec 8).
  test('the name check refuses a file with another name', () {
    final inside = at('in');
    file('$inside/f.txt');
    final dir = backend.openTrustedDir(inside);
    try {
      const flags = OpenFlags(write: true, checkName: true);
      dir.open('f.txt', flags).close();
      // dart:io has no hard links.
      final result =
          Process.runSync('ln', ['$inside/f.txt', '$sandbox/outside.txt']);
      expect(result.exitCode, 0, reason: '${result.stderr}');
      expect(
          () => dir.open('f.txt', flags),
          throwsA(
              isA<Rejected>().having((e) => e.code, 'code', 'race-detected')));
    } finally {
      dir.close();
    }
  }, testOn: 'mac-os');
}
