// Path shape rules (spec 4.1) and deny patterns (spec 5) on the internal helpers.

import 'package:fsguard/src/errors.dart';
import 'package:fsguard/src/fold.dart';
import 'package:fsguard/src/paths.dart';
import 'package:test/test.dart';

Matcher rejects(String code) =>
    throwsA(isA<Rejected>().having((r) => r.code, 'code', code));

void main() {
  group('Windows shapes', () {
    test('normalize separators, case of the drive and dot segments', () {
      expect(normalize('c:/Users/x/../y/./z'), r'C:\Users\y\z');
      expect(normalize(r'\\?\C:\a\b'), r'C:\a\b');
      expect(normalize(r'\\?\UNC\srv\share\a'), r'\\srv\share\a');
      expect(normalize(r'\\srv\share\a\..\..\..'), r'\\srv\share');
      expect(normalize(r'C:\a\..\..\..'), r'C:\');
    });

    test('reject what Windows would reinterpret', () {
      expect(() => normalize(r'C:a.txt'), rejects('ambiguous-path'));
      expect(() => normalize(r'\a.txt'), rejects('ambiguous-path'));
      expect(() => normalize(r'\\.\C:\a'), rejects('device-namespace'));
      expect(() => normalize(r'\??\C:\a'), rejects('device-namespace'));
      expect(() => normalize(r'\\?\GLOBALROOT\Device'),
          rejects('device-namespace'));
      expect(() => normalize(r'C:\a\file.txt:stream'),
          rejects('alternate-data-stream'));
      expect(() => normalize(r'C:\a\name. '), rejects('trailing-dot-or-space'));
      expect(() => normalize(r'C:\a\NUL.txt'), rejects('device-name'));
      expect(() => normalize(r'C:\a\com1 .log'), rejects('device-name'));
      expect(() => normalize(r'C:\a\b?c'), rejects('invalid-path'));
      expect(() => normalize(r'\\srv'), rejects('invalid-path'));
      expect(() => normalize(''), rejects('invalid-path'));
      expect(() => normalize('C:\\a\u0000b'), rejects('invalid-path'));
    });

    test('compare leniently under the folding', () {
      expect(lenientWithin(r'C:\Data\X.txt', r'c:\data\x.TXT'), isEmpty);
      expect(lenientWithin(r'C:\Data\Sub\f', r'c:\data'), ['Sub', 'f']);
      expect(lenientWithin(r'C:\Database', r'C:\Data'), isNull);
    });
  }, skip: isWindows ? null : 'Windows path rules apply only on Windows');

  group('POSIX shapes', () {
    test('normalize lexically and keep every other name', () {
      expect(normalize('/a//b/./c/../d'), '/a/b/d');
      expect(normalize('/../..'), '/');
      expect(normalize('/a/name. '), '/a/name. ');
      expect(normalize(r'/a/b\c:d'), r'/a/b\c:d');
      expect(lenientWithin('/data/x', '/data'), ['x']);
      expect(lenientWithin('/database', '/data'), isNull);
      // Candidates are compared leniently; the identity check decides (spec 3).
      expect(lenientWithin('/Data/x', '/data'), ['x']);
    });
  }, skip: isWindows ? 'POSIX path rules do not apply on Windows' : null);

  group('deny patterns', () {
    bool m(String pattern, String rel) =>
        DenyPattern(pattern).matches([for (final c in rel.split('/')) fold(c)]);

    test('unanchored names match at any depth, case-insensitively', () {
      expect(m('.git', '.git'), isTrue);
      expect(m('.git', 'a/.GIT/config'), isTrue);
      expect(m('*.key', 'x/server.KEY'), isTrue);
      expect(m('*.key', 'x/server.keys'), isFalse);
      expect(m('secret?', 'secret1'), isTrue);
    });

    test('a slash anchors the pattern at the root', () {
      expect(m('/build', 'build/x'), isTrue);
      expect(m('/build', 'src/build'), isFalse);
      expect(m('docs/*.md', 'docs/a.md'), isTrue);
      expect(m('docs/*.md', 'x/docs/a.md'), isFalse);
      expect(m('a/**/z', 'a/z'), isTrue);
      expect(m('a/**/z', 'a/b/c/z/file'), isTrue);
      expect(m('**/cache', 'deep/er/cache/x'), isTrue);
      expect(m(r'dir\sub', 'dir/sub'), isTrue);
    });

    test('empty patterns are refused', () {
      expect(() => DenyPattern(''), throwsArgumentError);
      expect(() => DenyPattern('/'), throwsArgumentError);
    });
  });

  group('trash names (spec 10.5)', () {
    test('a name that fits is unchanged', () {
      expect(trashNamePart('a.txt', 24, windows: true), 'a.txt');
      final fits = 'x' * 231;
      expect(trashNamePart(fits, 24, windows: false), fits);
    });

    test('a long name keeps a short extension', () {
      final got = trashNamePart('${'t' * 244}.txt', 24, windows: true);
      expect(got, '${'t' * 227}.txt');
      expect(24 + got.length, 255);
    });

    test('an extension over 16 units or a leading dot is not kept', () {
      expect(trashNamePart('${'t' * 200}.${'x' * 40}', 24, windows: true),
          '${'t' * 200}.${'x' * 30}');
      expect(
          trashNamePart('.${'h' * 240}', 24, windows: false), '.${'h' * 230}');
    });

    test('the cut never splits a character', () {
      // POSIX counts UTF-8 bytes: 227 bytes hold 113 two-byte characters.
      expect(trashNamePart('${'\u00e9' * 120}.txt', 24, windows: false),
          '${'\u00e9' * 113}.txt');
      // Windows counts UTF-16 units: 227 units hold 113 surrogate pairs.
      final face = String.fromCharCode(0x1F600);
      expect(trashNamePart('${face * 122}.txt', 24, windows: true),
          '${face * 113}.txt');
      // An unpaired surrogate counts as one character.
      final lone = String.fromCharCode(0xD800);
      final got =
          trashNamePart('${'a' * 230}$lone${'b' * 10}', 24, windows: true);
      expect(got, '${'a' * 230}$lone');
    });
  });
}
