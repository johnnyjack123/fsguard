// Dart API, extras and race behaviour beyond the shared vectors.

import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:fsguard/fsguard.dart';
import 'package:test/test.dart';

import 'support.dart';

late String sandbox;
late String root;

String at(String base, String rel) => native(base, rel);

String file(String path, [String content = '']) {
  File(path)
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(content);
  return path;
}

String readFile(String path) => File(path).readAsStringSync();

/// A directory link that needs no privileges: a junction on Windows, a symlink elsewhere.
void makeDirLink(String link, String target) {
  if (isWindows) {
    makeJunction(link, target);
  } else {
    makeSymlink(link, target, isDir: true);
  }
}

Matcher throwsCode(String code) =>
    throwsA(isA<FsGuardError>().having((e) => e.code, 'code', code));

/// Not an FsGuardError, so a veto is told apart from a refusal.
final class StopIt implements Exception {}

void main() {
  setUp(() {
    sandbox = makeCanonicalSandbox('fsguard-api-');
    root = at(sandbox, 'root');
    Directory(root).createSync();
  });
  tearDown(() => removeTree(sandbox));

  group('errors', () {
    test('carry code, op, path and a fixed message form', () {
      final guard = Guard();
      final path = at(sandbox, 'elsewhere.txt');
      try {
        guard.read(path);
        fail('read outside the roots succeeded');
      } on FsGuardError catch (e) {
        expect(e.code, 'outside-roots');
        expect(e.op, 'read');
        expect(e.path, endsWith('elsewhere.txt'));
        expect(e.category, ErrorCategory.deniedByPolicy);
        expect(e.message, startsWith('fsguard: read '));
        expect(e.toString(), e.message);
      }
    });

    test('name both paths for two-path operations', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      file(at(root, 'a.txt'), 'a');
      try {
        guard.copy(at(root, 'a.txt'), at(sandbox, 'out.txt'));
        fail('copy outside the roots succeeded');
      } on FsGuardError catch (e) {
        expect(e.code, 'outside-roots');
        expect(e.target, endsWith('out.txt'));
        expect(e.message, contains('-> '));
      }
    });

    test('map OS failures to codes', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      expect(
          () => guard.read(at(root, 'missing.txt')), throwsCode('not-found'));
      Directory(at(root, 'd')).createSync();
      file(at(root, 'd/x.txt'));
      expect(() => guard.deleteDir(at(root, 'd')),
          throwsCode('directory-not-empty'));
      expect(() => guard.read(at(root, 'd')), throwsCode('is-a-directory'));
    });
  });

  group('roots and permissions', () {
    test('parse presets, names and lists', () {
      expect(Perms.parse('read-only'), Perms.readOnly);
      expect(Perms.parse('read-write'), Perms.readWrite);
      expect(Perms.parse(['read', 'create']), Perms.read | Perms.create);
      expect(Perms.parse('delete'), Perms.delete);
      expect(Perms.readWrite.names,
          ['read', 'create', 'modify', 'delete', 'rename']);
      expect(() => Perms.parse('everything'), throwsArgumentError);
      expect(() => Perms.parse(42), throwsArgumentError);
    });

    test('reject bad registrations', () {
      final guard = Guard()..addRoot(root, name: 'data');
      expect(() => guard.addRoot(at(sandbox, 'missing')),
          throwsCode('invalid-policy'));
      expect(() => guard.addRoot(at(sandbox, 'x'), name: 'data', create: true),
          throwsCode('invalid-policy'));
      expect(() => guard.addRoot(root, name: 'again'),
          throwsCode('invalid-policy'));
      expect(() => guard.addRoot(root, name: 'other', deny: ['']),
          throwsCode('invalid-policy'));
      expect(() => guard.removeRoot('nope'), throwsCode('invalid-policy'));
    });

    test('create makes the root directory', () {
      final guard = Guard();
      final made = at(sandbox, 'new/nested');
      guard.addRoot(made, perms: Perms.readWrite, create: true, name: 'n');
      expect(Directory(made).existsSync(), isTrue);
      expect(guard.roots.single.name, 'n');
      expect(guard.roots.single.isFile, isFalse);
    });

    test('create-only allows new files but no overwrite or read', () {
      final guard = Guard()..addRoot(root, perms: Perms.create);
      final path = at(root, 'log.txt');
      guard.write(path, 'one');
      expect(readFile(path), 'one');
      expect(() => guard.write(path, 'two'), throwsCode('permission-missing'));
      expect(() => guard.read(path), throwsCode('permission-missing'));
    });

    test('the most specific root wins and nothing is merged', () {
      final inner = at(root, 'inner');
      Directory(inner).createSync();
      final guard = Guard()
        ..addRoot(root, perms: Perms.readWrite)
        ..addRoot(inner);
      guard.write(at(root, 'a.txt'), 'a');
      expect(() => guard.write(at(inner, 'b.txt'), 'b'),
          throwsCode('permission-missing'));
    });

    test('global and root deny patterns hide entries', () {
      file(at(root, '.git/config'), 'x');
      file(at(root, 'secret.key'), 'k');
      file(at(root, 'ok.txt'), 'o');
      final guard = Guard(deny: ['.git'])
        ..addRoot(root, perms: Perms.readWrite, deny: ['*.KEY']);
      expect(() => guard.read(at(root, '.git/config')),
          throwsCode('denied-by-pattern'));
      expect(() => guard.read(at(root, 'secret.key')),
          throwsCode('denied-by-pattern'));
      expect([for (final e in guard.listDir(root)) e.name], ['ok.txt']);
    });
  });

  group('explain and check', () {
    test('report the decision without acting', () {
      final guard = Guard()..addRoot(root, name: 'data');
      final path = at(root, 'a.txt');
      final d = guard.explain('write', path);
      expect(d.allowed, isFalse);
      expect(d.code, 'permission-missing');
      expect(d.root, 'data');
      expect(d.required, ['create']);
      expect(d.granted, ['read']);
      expect(d.message, startsWith('fsguard: write '));
      expect(guard.explain('open:r', path).allowed, isTrue);
      expect(() => guard.explain('frobnicate', path), throwsArgumentError);
      expect(
          () => guard.check('write', path), throwsCode('permission-missing'));
      guard.check('read', path);
      expect(File(path).existsSync(), isFalse);
    });
  });

  group('audit hook', () {
    test('one event per call, none from queries and root management', () {
      final events = <Event>[];
      final guard = Guard(onEvent: events.add)
        ..addRoot(root, perms: Perms.readWrite, name: 'data');
      final a = at(root, 'a.txt');
      guard
        ..explain('read', a)
        ..check('write', a)
        ..join('data', ['a.txt']);
      safeJoin(root, ['x']);
      final temp = guard.enableTemp();
      expect(events, isEmpty);
      guard.write(a, 'a');
      guard.copy(a, at(root, 'b.txt'));
      expect(() => guard.read(at(sandbox, 'out.txt')), throwsA(anything));
      guard.tempFile();
      guard.close();
      expect([for (final e in events) e.op],
          ['write', 'copy', 'read', 'temp_file']);
      expect(events[0].allowed, isTrue);
      expect(events[0].code, 'allowed');
      expect(events[0].root, 'data');
      expect(events[1].target, endsWith('b.txt'));
      expect(events[2].allowed, isFalse);
      expect(events[2].code, 'outside-roots');
      expect(events[3].path, startsWith(temp));
    });

    test('a throwing hook vetoes before anything is touched', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      guard.onEvent((e) {
        if (e.op == 'write') throw StopIt();
      });
      final path = at(root, 'a.txt');
      expect(() => guard.write(path, 'x'), throwsA(isA<StopIt>()));
      expect(File(path).existsSync(), isFalse);
      guard.onEvent(null);
      guard.write(path, 'x');
      expect(readFile(path), 'x');
    });
  });

  group('dry run', () {
    test('checks and reports but changes nothing', () {
      final events = <Event>[];
      file(at(root, 'tree/x.txt'), 'xx');
      final guard = Guard(dryRun: true, onEvent: events.add)
        ..addRoot(root, perms: Perms.readWrite);
      guard.write(at(root, 'a.txt'), 'a');
      guard.deleteFile(at(root, 'missing.txt'));
      guard.createDir(at(root, 'd'));
      final stats = guard.deleteTree(at(root, 'tree'));
      expect((stats.files, stats.dirs, stats.bytes), (1, 1, 2));
      final f = guard.open(at(root, 'b.txt'), 'w')..writeString('discarded');
      f.close();
      expect(
          () => guard.deleteTree(at(root, 'nothing')), throwsCode('not-found'));
      expect(() => guard.write(at(sandbox, 'out.txt'), 'x'),
          throwsCode('outside-roots'));
      expect(Directory(root).listSync().map((e) => e.path), [at(root, 'tree')]);
      expect(readFile(at(root, 'tree/x.txt')), 'xx');
      expect(events.every((e) => e.dryRun), isTrue);
      final temp = guard.tempFile();
      expect(File(temp).existsSync(), isTrue);
      guard.close();
    });
  });

  group('reading and writing', () {
    test('bytes and text round trip', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final bin = at(root, 'b.bin');
      guard.write(bin, Uint8List.fromList([0, 1, 255]));
      expect(guard.read(bin), [0, 1, 255]);
      final txt = at(root, 't.txt');
      guard.write(txt, 'Grüße\r\nline');
      expect(guard.readText(txt), 'Grüße\r\nline');
      expect(File(txt).readAsBytesSync(), utf8.encode('Grüße\r\nline'));
      expect(() => guard.write(txt, 42), throwsArgumentError);
    });

    test('open modes', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final path = at(root, 'f.txt');
      expect(() => guard.open(path), throwsCode('not-found'));
      guard.open(path, 'x')
        ..writeString('abc')
        ..close();
      expect(() => guard.open(path, 'x'), throwsCode('already-exists'));
      guard.open(path, 'ab')
        ..writeString('def')
        ..close();
      final rw = guard.open(path, 'r+');
      expect(rw.length, 6);
      rw.position = 1;
      rw.writeString('Z');
      rw.position = 0;
      expect(rw.readAsString(), 'aZcdef');
      rw.truncate(2);
      rw.flush();
      rw.close();
      expect(readFile(path), 'aZ');
      guard.open(path, 'w')
        ..writeString('new')
        ..close();
      final r = guard.open(path, 'rb');
      expect(r.read(2), utf8.encode('ne'));
      expect(r.read(), utf8.encode('w'));
      r.close();
      expect(() => guard.open(path, 'w+'), throwsArgumentError);
      expect(() => guard.open(path, 'q'), throwsArgumentError);
    });

    test('append creates unless told not to', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final path = at(root, 'log.txt');
      expect(() => guard.append(path, 'x', create: false),
          throwsCode('not-found'));
      guard
        ..append(path, 'a')
        ..append(path, 'b');
      expect(readFile(path), 'ab');
    });

    test('atomic writes leave no temporary files', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final path = at(root, 'a.txt');
      for (var i = 0; i < 5; i++) {
        guard.write(path, 'v$i');
      }
      expect(Directory(root).listSync().map((e) => e.path), [path]);
      expect(readFile(path), 'v4');
    });

    test('write options', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final path = at(root, 'a.txt');
      guard.write(path, 'one');
      guard.write(path, 'two', backup: true);
      expect(readFile('$path.bak'), 'one');
      expect(() => guard.write(path, 'x', overwrite: false),
          throwsCode('already-exists'));
      guard.write(path, 'three', atomic: false, fsync: false);
      expect(readFile(path), 'three');
      final deep = at(root, 'a/b/c.txt');
      expect(() => guard.write(deep, 'c'), throwsCode('not-found'));
      guard.write(deep, 'c', createParents: true);
      expect(readFile(deep), 'c');
    });

    test('metadata and sorted listings', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      file(at(root, 'b.txt'), 'bbb');
      Directory(at(root, 'a')).createSync();
      final meta = guard.metadata(at(root, 'b.txt'));
      expect(meta.kind, EntryKind.file);
      expect(meta.size, 3);
      expect(meta.readonly, isFalse);
      expect(meta.modified.difference(DateTime.now()).inMinutes.abs(),
          lessThan(5));
      expect(guard.metadata(at(root, 'a')).kind, EntryKind.dir);
      final entries = guard.listDir(root);
      expect([for (final e in entries) (e.name, e.kind)],
          [('a', EntryKind.dir), ('b.txt', EntryKind.file)]);
      expect(entries.last.path, at(root, 'b.txt'));
      expect(guard.exists(at(root, 'nope')), isFalse);
    });
  });

  group('deleting', () {
    test('ownership marker', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final owned = at(root, 'cache');
      final foreign = at(root, 'foreign');
      guard
        ..createDir(owned, marker: true)
        ..createDir(foreign);
      file(at(owned, 'x.txt'));
      expect(File(at(owned, markerName)).existsSync(), isTrue);
      expect(guard.listDir(owned).map((e) => e.name), ['x.txt']);
      expect(() => guard.deleteTree(foreign, requireMarker: true),
          throwsCode('marker-missing'));
      guard.requireMarker = true;
      expect(() => guard.deleteTree(foreign), throwsCode('marker-missing'));
      guard.deleteTree(owned);
      expect(Directory(owned).existsSync(), isFalse);
      guard.createDir(owned, marker: true);
      guard.deleteDir(owned);
      expect(Directory(owned).existsSync(), isFalse);
    });

    test('circuit breaker deletes nothing when it trips', () {
      final guard = Guard(maxDeleteFiles: 2)
        ..addRoot(root, perms: Perms.readWrite);
      for (var i = 0; i < 3; i++) {
        file(at(root, 't/f$i.txt'), 'x');
      }
      expect(() => guard.deleteTree(at(root, 't')),
          throwsCode('delete-limit-exceeded'));
      expect(Directory(at(root, 't')).listSync(), hasLength(3));
      expect(() => guard.deleteTree(at(root, 't'), maxFiles: 10, maxBytes: 2),
          throwsCode('delete-limit-exceeded'));
      final stats = guard.deleteTree(at(root, 't'), maxFiles: 3);
      expect((stats.files, stats.dirs, stats.bytes), (3, 1, 3));
      final kept = guard.deleteTree(at(root, 'gone'), missingOk: true);
      expect(kept.files, 0);
    });

    test('trash keeps deleted entries', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final trash = at(root, '.trash');
      guard.trashDir = trash;
      expect(guard.trashDir, trash);
      file(at(root, 'a.txt'), 'a');
      file(at(root, 'd/b.txt'), 'b');
      guard.deleteFile(at(root, 'a.txt'));
      guard.deleteTree(at(root, 'd'));
      final names = Directory(trash)
          .listSync()
          .map((e) => e.uri.pathSegments.where((s) => s.isNotEmpty).last)
          .toList()
        ..sort();
      expect(names, hasLength(2));
      final pattern = RegExp(r'^\d{8}T\d{6}Z-[0-9a-f]{6}-(a\.txt|d)$');
      expect(names.every(pattern.hasMatch), isTrue, reason: '$names');
      file(at(root, 'c.txt'), 'c');
      guard.deleteFile(at(root, 'c.txt'), permanent: true);
      expect(Directory(trash).listSync(), hasLength(2));
      expect(() => guard.deleteTree(root, contentsOnly: true),
          throwsCode('root-protected'));
      expect(() => guard.trashDir = at(sandbox, 'elsewhere'),
          throwsCode('invalid-policy'));
      guard.trashDir = null;
      expect(guard.trashDir, isNull);
    });

    test('read-only files go like any other, also into the trash', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final kept = file(at(root, 'kept.txt'), 'k');
      final gone = file(at(root, 'd/gone.txt'), 'g');
      setReadOnly(kept, readOnly: true);
      setReadOnly(gone, readOnly: true);
      guard.trashDir = at(root, '.trash');
      guard.deleteFile(kept);
      expect(File(kept).existsSync(), isFalse);
      expect(Directory(at(root, '.trash')).listSync(), hasLength(1));
      final stats =
          guard.deleteTree(at(root, 'd'), contentsOnly: true, permanent: true);
      expect(stats.files, 1);
      expect(File(gone).existsSync(), isFalse);
    });

    test('a directory link is removed, never followed', () {
      final outside = at(sandbox, 'outside');
      final victim = file(at(outside, 'keep.txt'), 'keep');
      final tree = at(root, 'tree');
      Directory(tree).createSync();
      makeDirLink(at(tree, 'link'), outside);
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final stats = guard.deleteTree(tree);
      expect(stats.files, 1);
      expect(Directory(tree).existsSync(), isFalse);
      expect(readFile(victim), 'keep');
    },
        skip: capabilities().contains(isWindows ? 'junction' : 'symlink')
            ? null
            : 'no directory links');
  });

  group('quotas', () {
    test('count the guard\'s own writes and rescan on request', () {
      file(at(root, 'old.txt'), '12345');
      final guard = Guard()
        ..addRoot(root, perms: Perms.readWrite, quotaBytes: 10, name: 'q');
      guard.write(at(root, 'a.txt'), '123');
      expect(() => guard.write(at(root, 'b.txt'), '123'),
          throwsCode('quota-exceeded'));
      guard.write(at(root, 'a.txt'), '12345');
      guard.deleteFile(at(root, 'old.txt'));
      guard.write(at(root, 'b.txt'), '12345');
      File(at(root, 'b.txt')).deleteSync();
      expect(() => guard.append(at(root, 'a.txt'), '1'),
          throwsCode('quota-exceeded'));
      expect(guard.refreshUsage('q'), 5);
      guard.append(at(root, 'a.txt'), '1');
    });
  });

  group('joins', () {
    test('safeJoin and guard.join keep names below the base', () {
      final guard = Guard()..addRoot(root, name: 'data');
      expect(guard.join('data', ['a', 'b.txt']), at(root, 'a/b.txt'));
      expect(safeJoin(root, ['x/y']), at(root, 'x/y'));
      expect(() => safeJoin(root, ['..', 'x']), throwsCode('parent-reference'));
      expect(
          () => safeJoin(root, ['/etc/passwd']), throwsCode('absolute-path'));
      expect(() => safeJoin(root, ['C:/x']), throwsCode('absolute-path'));
      expect(() => safeJoin(root, ['con.txt']), throwsCode('device-name'));
      expect(
          () => safeJoin(root, ['ab:c']), throwsCode('alternate-data-stream'));
      expect(() => safeJoin(root, ['a.']), throwsCode('trailing-dot-or-space'));
      expect(() => safeJoin(root, []), throwsCode('invalid-path'));
      expect(() => guard.join('nope', ['a']), throwsCode('invalid-policy'));
    });
  });

  group('temp root', () {
    test('lives until close and the guard stays usable', () {
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      final temp = guard.enableTemp();
      expect(guard.enableTemp(), temp);
      expect(guard.roots.map((r) => r.name), contains('temp'));
      final f = guard.tempFile(prefix: 'p-', suffix: '.txt');
      final d = guard.tempDir(prefix: 'd-');
      expect(f, startsWith(temp));
      expect(f, endsWith('.txt'));
      expect(Directory(d).existsSync(), isTrue);
      guard.write(f, 'data');
      expect(guard.readText(f), 'data');
      guard.close();
      expect(Directory(temp).existsSync(), isFalse);
      expect(guard.roots.map((r) => r.name), isNot(contains('temp')));
      guard.write(at(root, 'a.txt'), 'still works');
      guard.close();
    });
  });

  group('grants', () {
    test('a picked file is readable until revoked', () {
      final picked = file(at(sandbox, 'picked.txt'), 'p');
      final guard = Guard();
      final grant = guard.grant(picked);
      expect(grant.active, isTrue);
      expect(grant.path, endsWith('picked.txt'));
      expect(guard.readText(picked), 'p');
      expect(() => guard.write(picked, 'x'), throwsCode('permission-missing'));
      grant.revoke();
      grant.revoke();
      expect(grant.active, isFalse);
      expect(() => guard.readText(picked), throwsCode('outside-roots'));
      final rw = guard.grant(picked, Perms.read | Perms.modify);
      guard.write(picked, 'q');
      rw.revoke();
      expect(readFile(picked), 'q');
    });
  });

  group('kernel sandbox', () {
    test('is not applied from Dart and says why', () {
      final status = Guard().applyKernelSandbox();
      expect(status.applied, isFalse);
      expect(status.reason, isNotEmpty);
    });
  });

  group('isolates', () {
    test('a guard works inside Isolate.run', () async {
      final path = file(at(root, 'a.txt'), 'from isolate');
      final dir = root;
      final text = await Isolate.run(() {
        final guard = Guard()..addRoot(dir);
        return guard.readText(path);
      });
      expect(text, 'from isolate');
    });
  });

  group('races', () {
    final linkSkip = capabilities().contains(isWindows ? 'junction' : 'symlink')
        ? null
        : 'no directory links';

    test('a directory swapped for a link after the check is caught', () {
      final outside = at(sandbox, 'outside');
      final victim = file(at(outside, 'f.txt'), 'original');
      final sub = at(root, 'd');
      Directory(sub).createSync();
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      guard.onEvent((e) {
        if (!e.allowed) return;
        Directory(sub).renameSync('$sub.old');
        makeDirLink(sub, outside);
      });
      expect(
          () => guard.write(at(sub, 'f.txt'), 'evil'),
          throwsA(isA<FsGuardError>().having(
              (e) => e.code, 'code', anyOf('race-detected', 'link-in-path'))));
      expect(readFile(victim), 'original');
    }, skip: linkSkip);

    test('a rename into a swapped directory is caught', () {
      final outside = at(sandbox, 'outside');
      Directory(outside).createSync();
      final src = file(at(root, 'a.txt'), 'a');
      final dst = at(root, 'dst');
      Directory(dst).createSync();
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      guard.onEvent((e) {
        if (!e.allowed) return;
        Directory(dst).renameSync('$dst.old');
        makeDirLink(dst, outside);
      });
      expect(
          () => guard.rename(src, at(dst, 'a.txt')),
          throwsA(isA<FsGuardError>().having(
              (e) => e.code, 'code', anyOf('race-detected', 'link-in-path'))));
      expect(Directory(outside).listSync(), isEmpty);
      expect(File(src).existsSync(), isTrue);
    }, skip: linkSkip);

    test('deleteTree removes a link swapped in during the call', () {
      final outside = at(sandbox, 'outside');
      final victim = file(at(outside, 'keep.txt'), 'keep');
      final tree = at(root, 'tree');
      file(at(tree, 'inner/x.txt'), 'x');
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      guard.onEvent((e) {
        if (!e.allowed || e.op != 'delete_tree') return;
        final inner = at(tree, 'inner');
        Directory(inner).renameSync(at(root, 'moved'));
        makeDirLink(inner, outside);
      });
      guard.deleteTree(tree);
      expect(Directory(tree).existsSync(), isFalse);
      expect(readFile(victim), 'keep');
    }, skip: linkSkip);

    // Spec 8: an in-place modification holds its file without delete sharing on Windows, so the
    // opened hard link cannot be removed between the open and the link-count check. Delete
    // sharing is checked per name: the outside name stays removable, which only leaves the file
    // inside the root.
    test('writing streams keep their name on Windows', () {
      final path = file(at(root, 'a.txt'), 'inside');
      final outside = at(sandbox, 'outside.txt');
      final guard = Guard()..addRoot(root, perms: Perms.readWrite);
      makeHardlink(outside, path);
      for (final mode in ['r+', 'w', 'a']) {
        expect(() => guard.open(path, mode), throwsCode('hard-link'),
            reason: mode);
      }
      File(outside).deleteSync();
      final fresh = at(root, 'fresh.txt');
      for (final (mode, target) in [
        ('r+', path),
        ('w', path),
        ('a', path),
        ('x', fresh)
      ]) {
        final f = guard.open(target, mode);
        try {
          expect(
              () => File(target).deleteSync(),
              throwsA(isA<FileSystemException>()
                  .having((e) => e.osError?.errorCode, 'error code', 32)),
              reason: '$mode: sharing violation');
          expect(() => File(target).renameSync(at(root, 'b.txt')),
              throwsA(isA<FileSystemException>()),
              reason: mode);
          expect(() => guard.deleteFile(target), throwsCode('io-error'),
              reason: "$mode: the guard's own delete waits too");
        } finally {
          f.close();
        }
        expect(File(target).existsSync(), isTrue, reason: mode);
      }
      makeHardlink(outside, path);
      final r = guard.open(path);
      File(outside).deleteSync();
      File(path).deleteSync();
      r.close();
      expect(File(path).existsSync(), isFalse);
    }, skip: isWindows ? null : 'delete sharing exists only on Windows');

    // Spec 8: in-place modifications open the entry the decision saw. The audit hook runs after
    // the decision and before the file system is touched, so whatever it puts at the name is
    // what the operation finds.
    group('in-place modifications', () {
      late Guard guard;
      var round = 0;

      /// Puts a different file at [path] once the decision has passed; returns its content.
      String replaceAfterDecision(String path) {
        final content = 'replacement ${++round}';
        final other = file(at(sandbox, 'other.txt'), content);
        File(other).renameSync(path);
        return content;
      }

      setUp(() {
        guard = Guard()..addRoot(root, perms: Perms.readWrite, name: 'data');
      });

      test('an existing file replaced after the decision is not changed', () {
        final path = file(at(root, 'f.txt'), 'checked');
        String? placed;
        guard.onEvent((e) {
          if (e.allowed) placed = replaceAfterDecision(path);
        });
        final cases = <String, void Function()>{
          'append': () => guard.append(path, 'evil'),
          'write atomic false': () => guard.write(path, 'evil', atomic: false),
          'open r+': () => guard.open(path, 'r+').close(),
          'open w': () => guard.open(path, 'w').close(),
          'open a': () => guard.open(path, 'a').close(),
        };
        for (final MapEntry(key: name, value: op) in cases.entries) {
          expect(op, throwsCode('race-detected'), reason: name);
          expect(readFile(path), placed, reason: name);
        }
      });

      test('a file removed after the decision is not created again', () {
        final path = at(root, 'f.txt');
        guard.onEvent((e) {
          if (e.allowed) File(path).deleteSync();
        });
        final cases = <String, void Function()>{
          'append': () => guard.append(path, 'evil'),
          'write atomic false': () => guard.write(path, 'evil', atomic: false),
          'open r+': () => guard.open(path, 'r+').close(),
          'open w': () => guard.open(path, 'w').close(),
          'open a': () => guard.open(path, 'a').close(),
        };
        for (final MapEntry(key: name, value: op) in cases.entries) {
          file(path, 'checked');
          expect(op, throwsCode('not-found'), reason: name);
          expect(File(path).existsSync(), isFalse, reason: name);
        }
      });

      test('a file that appeared after the decision is not opened', () {
        final path = at(root, 'new.txt');
        String? placed;
        guard.onEvent((e) {
          if (!e.allowed) return;
          placed = 'appeared ${++round}';
          file(path, placed!);
        });
        final cases = <String, void Function()>{
          'append': () => guard.append(path, 'evil'),
          'write atomic false': () => guard.write(path, 'evil', atomic: false),
          'open a': () => guard.open(path, 'a').close(),
          'open w': () => guard.open(path, 'w').close(),
          'open x': () => guard.open(path, 'x').close(),
        };
        for (final MapEntry(key: name, value: op) in cases.entries) {
          if (File(path).existsSync()) File(path).deleteSync();
          expect(op, throwsCode('race-detected'), reason: name);
          expect(readFile(path), placed, reason: name);
        }
      });

      test('file roots, copies and backups check the file they write', () {
        final picked = file(at(sandbox, 'picked.txt'), 'checked');
        final src = file(at(root, 'src.txt'), 'evil');
        final target = file(at(root, 'f.txt'), 'checked');
        final bak = file(at(root, 'f.txt.bak'), 'old backup');
        guard
          ..grant(picked, Perms.readWrite)
          ..grant(bak, Perms.readWrite);
        String? placed;
        String? watched;
        guard.onEvent((e) {
          final path = watched;
          if (e.allowed && path != null) placed = replaceAfterDecision(path);
        });
        final cases = <String, (String, void Function())>{
          'write onto a file root': (
            picked,
            () => guard.write(picked, 'evil'),
          ),
          'copy onto a file root': (
            picked,
            () => guard.copy(src, picked, overwrite: true),
          ),
          'backup onto a file root': (
            bak,
            () => guard.write(target, 'new', backup: true),
          ),
        };
        for (final MapEntry(key: name, value: (path, op)) in cases.entries) {
          watched = path;
          expect(op, throwsCode('race-detected'), reason: name);
          expect(readFile(path), placed, reason: name);
        }
        expect(readFile(target), 'checked');
      });

      test('the decision-time file is still written in place', () {
        final path = file(at(root, 'f.txt'), 'one');
        guard.append(path, '+two');
        guard.write(path, 'three', atomic: false);
        final f = guard.open(path, 'a');
        f.writeString('+four');
        f.close();
        expect(readFile(path), 'three+four');
      });
    });
  });
}
