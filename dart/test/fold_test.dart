import 'dart:convert';
import 'dart:io';

import 'package:fsguard/src/fold.dart';
import 'package:test/test.dart';

String _text(Map<String, Object?> c, String key) {
  // Lone surrogates are given as code point lists, which JSON text cannot carry.
  final direct = c[key];
  if (direct is String) return direct;
  return String.fromCharCodes(
      [for (final cp in c['${key}_cps']! as List<Object?>) cp! as int]);
}

void main() {
  final file = File('../tools/unicode/fold-tests.json');
  final cases = (jsonDecode(file.readAsStringSync()) as List<Object?>)
      .cast<Map<String, Object?>>();
  test('fold matches tools/unicode/fold-tests.json', () {
    final bad = <String>[];
    for (final c in cases) {
      final got = fold(_text(c, 'in'));
      if (got != _text(c, 'out')) {
        bad.add('${c['note']}: ${got.runes.toList()}');
      }
    }
    expect(bad, isEmpty);
    expect(cases.length, greaterThan(500));
  });
}
