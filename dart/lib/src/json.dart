// The strict JSON reader for policy documents (spec 10.7).
//
// dart:convert accepts duplicate keys (the last wins), floats, signed numbers, unpaired surrogate
// escapes and nesting deep enough to exhaust the stack. The same policy must mean the same in all
// six implementations, so this small recursive-descent reader accepts exactly RFC 8259 minus
// those.

const int _maxDepth = 64;
const int _maxInt = 9007199254740991; // 2^53 - 1

/// The text is not a policy document the strict reader accepts.
final class JsonError implements Exception {
  JsonError(this.message);
  final String message;

  @override
  String toString() => message;
}

const Map<int, String> _escapes = {
  0x22: '"',
  0x5C: r'\',
  0x2F: '/',
  0x62: '\b',
  0x66: '\f',
  0x6E: '\n',
  0x72: '\r',
  0x74: '\t',
};

bool _isDigit(int c) => c >= 0x30 && c <= 0x39;

final class _Reader {
  _Reader(this.s);
  final String s;
  int i = 0;

  JsonError fail(String what) => JsonError('$what at offset $i');

  int peek() => i < s.length ? s.codeUnitAt(i) : -1;

  void ws() {
    while (i < s.length) {
      final c = s.codeUnitAt(i);
      if (c != 0x20 && c != 0x09 && c != 0x0A && c != 0x0D) break;
      i++;
    }
  }

  Object? value(int depth) {
    ws();
    if (i >= s.length) throw fail('unexpected end of input');
    final c = s.codeUnitAt(i);
    if (c == 0x7B) return obj(depth + 1);
    if (c == 0x5B) return arr(depth + 1);
    if (c == 0x22) return string();
    if (c == 0x2D || _isDigit(c)) return number();
    for (final (word, val) in const [
      ('true', true),
      ('false', false),
      ('null', null)
    ]) {
      if (s.startsWith(word, i)) {
        i += word.length;
        return val;
      }
    }
    throw fail('unexpected character ${String.fromCharCode(c)}');
  }

  Map<String, Object?> obj(int depth) {
    if (depth > _maxDepth) throw fail('nesting deeper than $_maxDepth levels');
    i++;
    final out = <String, Object?>{};
    ws();
    if (peek() == 0x7D) {
      i++;
      return out;
    }
    while (true) {
      ws();
      if (peek() != 0x22) throw fail('expected a string key');
      final key = string();
      if (out.containsKey(key)) throw fail('duplicate key "$key"');
      ws();
      if (peek() != 0x3A) throw fail("expected ':'");
      i++;
      out[key] = value(depth);
      ws();
      final c = peek();
      i++;
      if (c == 0x7D) return out;
      if (c != 0x2C) throw fail("expected ',' or '}'");
    }
  }

  List<Object?> arr(int depth) {
    if (depth > _maxDepth) throw fail('nesting deeper than $_maxDepth levels');
    i++;
    final out = <Object?>[];
    ws();
    if (peek() == 0x5D) {
      i++;
      return out;
    }
    while (true) {
      out.add(value(depth));
      ws();
      final c = peek();
      i++;
      if (c == 0x5D) return out;
      if (c != 0x2C) throw fail("expected ',' or ']'");
    }
  }

  int hex4() {
    if (i + 4 > s.length) throw fail(r'invalid \u escape');
    final digits = s.substring(i, i + 4);
    if (!RegExp(r'^[0-9a-fA-F]{4}$').hasMatch(digits)) {
      throw fail(r'invalid \u escape');
    }
    i += 4;
    return int.parse(digits, radix: 16);
  }

  String string() {
    i++;
    final out = StringBuffer();
    while (true) {
      if (i >= s.length) throw fail('unterminated string');
      final c = s.codeUnitAt(i);
      i++;
      if (c == 0x22) return out.toString();
      if (c == 0x5C) {
        final e = peek();
        i++;
        final simple = _escapes[e];
        if (simple != null) {
          out.write(simple);
          continue;
        }
        if (e != 0x75) throw fail('invalid escape');
        var cp = hex4();
        if (cp >= 0xD800 && cp <= 0xDBFF) {
          if (!s.startsWith(r'\u', i)) throw fail('unpaired surrogate escape');
          i += 2;
          final low = hex4();
          if (low < 0xDC00 || low > 0xDFFF) {
            throw fail('unpaired surrogate escape');
          }
          cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
          throw fail('unpaired surrogate escape');
        }
        if (cp == 0) throw fail('NUL in a string');
        out.writeCharCode(cp);
        continue;
      }
      if (c < 0x20) throw fail('control character in a string');
      out.writeCharCode(c);
    }
  }

  int number() {
    final start = i;
    if (peek() == 0x2D) i++;
    while (i < s.length) {
      final c = s.codeUnitAt(i);
      if (!_isDigit(c) &&
          c != 0x2B &&
          c != 0x2D &&
          c != 0x2E &&
          c != 0x65 &&
          c != 0x45) {
        break;
      }
      i++;
    }
    final token = s.substring(start, i);
    if (token.isEmpty || !token.codeUnits.every(_isDigit)) {
      throw fail(
          'number $token: only integers without sign, fraction or exponent');
    }
    if (token.length > 1 && token.startsWith('0')) {
      throw fail('number $token has a leading zero');
    }
    if (token.length > 16 || int.parse(token) > _maxInt) {
      throw fail('number $token is larger than 2^53 - 1');
    }
    return int.parse(token);
  }
}

/// Parses [text] with the rules of spec 10.7; throws [JsonError].
Object? strictJsonDecode(String text) {
  for (var k = 0; k < text.length; k++) {
    final u = text.codeUnitAt(k);
    if (u >= 0xD800 && u <= 0xDBFF) {
      if (k + 1 < text.length) {
        final next = text.codeUnitAt(k + 1);
        if (next >= 0xDC00 && next <= 0xDFFF) {
          k++;
          continue;
        }
      }
      throw JsonError('the text is not valid UTF-8 (unpaired surrogate)');
    }
    if (u >= 0xDC00 && u <= 0xDFFF) {
      throw JsonError('the text is not valid UTF-8 (unpaired surrogate)');
    }
  }
  final reader = _Reader(text);
  final value = reader.value(0);
  reader.ws();
  if (reader.i != text.length) {
    throw reader.fail('unexpected text after the document');
  }
  return value;
}
