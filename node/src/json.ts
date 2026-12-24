// A strict RFC 8259 parser for policy documents (spec 10.7). JSON.parse accepts duplicate keys
// (the last one wins), numbers like 1.0, 1e400 and -0, and lone surrogate escapes, all of which
// would let two implementations read the same document differently.

/** A parsed JSON value; objects have no prototype, so a key like `__proto__` is just a key. */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/** Most nesting levels of arrays and objects. */
export const MAX_DEPTH = 64;

/** Largest integer a policy may contain, 2^53 − 1. */
const MAX_INTEGER = Number.MAX_SAFE_INTEGER;

/** Thrown for any deviation; the message says where. */
export class JsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JsonError';
  }
}

class Parser {
  private pos = 0;

  constructor(private readonly text: string) {}

  parse(): JsonValue {
    if (this.text.charCodeAt(0) === 0xfeff) {
      this.fail('a byte order mark is not allowed');
    }
    this.skipSpace();
    const value = this.value(1);
    this.skipSpace();
    if (this.pos !== this.text.length) {
      this.fail('unexpected text after the document');
    }
    return value;
  }

  private fail(message: string): never {
    throw new JsonError(`${message} (at offset ${this.pos})`);
  }

  private skipSpace(): void {
    for (;;) {
      const c = this.text.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        this.pos += 1;
      } else {
        return;
      }
    }
  }

  private value(depth: number): JsonValue {
    const c = this.text[this.pos];
    switch (c) {
      case '{':
        return this.object(depth);
      case '[':
        return this.array(depth);
      case '"':
        return this.string();
      case 't':
        return this.literal('true', true);
      case 'f':
        return this.literal('false', false);
      case 'n':
        return this.literal('null', null);
      default:
        if (c !== undefined && c >= '0' && c <= '9') {
          return this.integer();
        }
        if (c === '-') {
          this.fail('negative numbers are not allowed');
        }
        return this.fail(c === undefined ? 'unexpected end of the document' : `unexpected character ${JSON.stringify(c)}`);
    }
  }

  private literal<T extends JsonValue>(word: string, value: T): T {
    if (this.text.startsWith(word, this.pos)) {
      this.pos += word.length;
      return value;
    }
    return this.fail('invalid literal');
  }

  private integer(): number {
    const start = this.pos;
    if (this.text[this.pos] === '0') {
      this.pos += 1;
    } else {
      while (this.pos < this.text.length && this.text[this.pos]! >= '0' && this.text[this.pos]! <= '9') {
        this.pos += 1;
      }
    }
    const next = this.text[this.pos];
    if (next === '.' || next === 'e' || next === 'E' || (next !== undefined && next >= '0' && next <= '9')) {
      this.fail('numbers must be integers written as 0 or 1-9 followed by digits');
    }
    const digits = this.text.slice(start, this.pos);
    // Compared as text first: Number() would round 9007199254740993 down to a valid value.
    if (digits.length > 16 || Number(digits) > MAX_INTEGER) {
      this.fail(`the number ${digits} is larger than 2^53 - 1`);
    }
    return Number(digits);
  }

  private string(): string {
    this.pos += 1;
    let out = '';
    for (;;) {
      const c = this.text.charCodeAt(this.pos);
      if (Number.isNaN(c)) {
        this.fail('unterminated string');
      }
      if (c === 0x22) {
        this.pos += 1;
        return out;
      }
      if (c < 0x20) {
        this.fail('control characters must be escaped');
      }
      if (c === 0x5c) {
        out += this.escape();
        continue;
      }
      if (c >= 0xd800 && c <= 0xdbff) {
        const d = this.text.charCodeAt(this.pos + 1);
        if (!(d >= 0xdc00 && d <= 0xdfff)) {
          this.fail('unpaired surrogate');
        }
        out += this.text.slice(this.pos, this.pos + 2);
        this.pos += 2;
        continue;
      }
      if (c >= 0xdc00 && c <= 0xdfff) {
        this.fail('unpaired surrogate');
      }
      out += this.text[this.pos];
      this.pos += 1;
    }
  }

  private hex4(): number {
    const digits = this.text.slice(this.pos, this.pos + 4);
    if (!/^[0-9A-Fa-f]{4}$/.test(digits)) {
      this.fail('invalid \\u escape');
    }
    this.pos += 4;
    return parseInt(digits, 16);
  }

  private escape(): string {
    this.pos += 1;
    const c = this.text[this.pos];
    this.pos += 1;
    switch (c) {
      case '"':
      case '\\':
      case '/':
        return c;
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'u': {
        const unit = this.hex4();
        if (unit === 0) {
          this.fail('NUL is not allowed in strings');
        }
        if (unit >= 0xdc00 && unit <= 0xdfff) {
          this.fail('unpaired surrogate escape');
        }
        if (unit >= 0xd800 && unit <= 0xdbff) {
          if (this.text[this.pos] !== '\\' || this.text[this.pos + 1] !== 'u') {
            this.fail('unpaired surrogate escape');
          }
          this.pos += 2;
          const low = this.hex4();
          if (!(low >= 0xdc00 && low <= 0xdfff)) {
            this.fail('unpaired surrogate escape');
          }
          return String.fromCharCode(unit, low);
        }
        return String.fromCharCode(unit);
      }
      default:
        return this.fail('invalid escape');
    }
  }

  private array(depth: number): JsonValue[] {
    if (depth > MAX_DEPTH) {
      this.fail(`nesting deeper than ${MAX_DEPTH} levels`);
    }
    this.pos += 1;
    const out: JsonValue[] = [];
    this.skipSpace();
    if (this.text[this.pos] === ']') {
      this.pos += 1;
      return out;
    }
    for (;;) {
      this.skipSpace();
      out.push(this.value(depth + 1));
      this.skipSpace();
      const c = this.text[this.pos];
      this.pos += 1;
      if (c === ']') {
        return out;
      }
      if (c !== ',') {
        this.fail('expected "," or "]"');
      }
    }
  }

  private object(depth: number): { [key: string]: JsonValue } {
    if (depth > MAX_DEPTH) {
      this.fail(`nesting deeper than ${MAX_DEPTH} levels`);
    }
    this.pos += 1;
    const out = Object.create(null) as { [key: string]: JsonValue };
    this.skipSpace();
    if (this.text[this.pos] === '}') {
      this.pos += 1;
      return out;
    }
    for (;;) {
      this.skipSpace();
      if (this.text[this.pos] !== '"') {
        this.fail('expected a key in double quotes');
      }
      const key = this.string();
      if (Object.prototype.hasOwnProperty.call(out, key)) {
        this.fail(`duplicate key ${JSON.stringify(key)}`);
      }
      this.skipSpace();
      if (this.text[this.pos] !== ':') {
        this.fail('expected ":"');
      }
      this.pos += 1;
      this.skipSpace();
      out[key] = this.value(depth + 1);
      this.skipSpace();
      const c = this.text[this.pos];
      this.pos += 1;
      if (c === '}') {
        return out;
      }
      if (c !== ',') {
        this.fail('expected "," or "}"');
      }
    }
  }
}

/** Parses a policy document strictly; throws a {@link JsonError} for every deviation. */
export function parseStrictJson(text: string): JsonValue {
  return new Parser(text).parse();
}

/** Decodes UTF-8 bytes strictly: invalid sequences and a byte order mark are errors. */
export function decodeStrictUtf8(bytes: Uint8Array): string {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new JsonError('a byte order mark is not allowed');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new JsonError('the document is not valid UTF-8');
  }
}

/**
 * Checks a document that was handed over as a JavaScript value instead of text by the rules the
 * parser applies, and copies it into prototype-free objects.
 */
export function checkJsonValue(value: unknown, depth = 1): JsonValue {
  if (value === null || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0 || Object.is(value, -0)) {
      throw new JsonError(`the number ${String(value)} is not an integer from 0 to 2^53 - 1`);
    }
    return value;
  }
  if (typeof value === 'string') {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c === 0) {
        throw new JsonError('NUL is not allowed in strings');
      }
      if (c >= 0xd800 && c <= 0xdbff) {
        const d = value.charCodeAt(i + 1);
        if (!(d >= 0xdc00 && d <= 0xdfff)) {
          throw new JsonError('unpaired surrogate');
        }
        i += 1;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        throw new JsonError('unpaired surrogate');
      }
    }
    return value;
  }
  if (depth > MAX_DEPTH) {
    throw new JsonError(`nesting deeper than ${MAX_DEPTH} levels`);
  }
  if (Array.isArray(value)) {
    return value.map((item) => checkJsonValue(item, depth + 1));
  }
  const proto = typeof value === 'object' ? (Object.getPrototypeOf(value) as unknown) : undefined;
  if (typeof value === 'object' && (proto === Object.prototype || proto === null)) {
    const out = Object.create(null) as { [key: string]: JsonValue };
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      checkJsonValue(key, depth);
      out[key] = checkJsonValue(item, depth + 1);
    }
    return out;
  }
  throw new JsonError(`a policy document cannot contain ${typeof value} values`);
}
