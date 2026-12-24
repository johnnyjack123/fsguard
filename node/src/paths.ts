import * as nodePath from 'node:path';
import { FsGuardError, type ErrorCode } from './errors.js';

/** True on Windows, where the Windows path rules of the specification apply. */
export const IS_WINDOWS = process.platform === 'win32';
export const IS_LINUX = process.platform === 'linux';
export const SEP = IS_WINDOWS ? '\\' : '/';

/**
 * A lexically normalized absolute path: `prefix` is `C:` or `\\server\share` on Windows and empty
 * on POSIX; `parts` are the components below it.
 */
export interface ParsedPath {
  prefix: string;
  parts: string[];
}

const DEVICE_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'CONIN$',
  'CONOUT$',
  ...Array.from({ length: 10 }, (_, i) => `COM${i}`),
  ...Array.from({ length: 10 }, (_, i) => `LPT${i}`),
  'COM\u00b9',
  'COM\u00b2',
  'COM\u00b3',
  'LPT\u00b9',
  'LPT\u00b2',
  'LPT\u00b3',
]);

const FORBIDDEN_CHARS = '<>"|?*';

/** Applies the Windows component rules (spec 4.1 rule 2.6); returns the failing code or null. */
export function checkWindowsComponent(component: string): ErrorCode | null {
  if (component.length > MAX_COMPONENT) {
    return 'invalid-path';
  }
  for (const ch of component) {
    if ((ch.codePointAt(0) ?? 0) < 0x20 || FORBIDDEN_CHARS.includes(ch)) {
      return 'invalid-path';
    }
  }
  if (component.includes(':')) {
    return 'alternate-data-stream';
  }
  if (component.endsWith('.') || component.endsWith(' ')) {
    return 'trailing-dot-or-space';
  }
  const dot = component.indexOf('.');
  const base = (dot >= 0 ? component.slice(0, dot) : component).replace(/ +$/, '').toUpperCase();
  if (DEVICE_NAMES.has(base)) {
    return 'device-name';
  }
  return null;
}

/** Longest component: 255 UTF-16 code units on Windows, 255 UTF-8 bytes on POSIX (spec 4.1). */
const MAX_COMPONENT = 255;

/** Longest normalized path: 32 767 UTF-16 units in verbatim form, 4 095 bytes on POSIX (spec 4.2). */
const MAX_WINDOWS_VERBATIM = 32767;
const MAX_POSIX_BYTES = 4095;

function utf8Length(text: string): number {
  return Buffer.byteLength(text, 'utf8');
}

function normalizeParts(base: string[], parts: string[]): string[] {
  const out = [...base];
  for (const part of parts) {
    if (part === '' || part === '.') {
      continue;
    }
    if (part === '..') {
      out.pop();
      continue;
    }
    out.push(part);
  }
  return out;
}

type ParseResult = { ok: true; path: ParsedPath } | { ok: false; code: ErrorCode };

// Two separators in any mix followed by "." or "?" and a separator, or "\\??\\" (spec 4.1 rule 2.1).
const DEVICE_PREFIX = /^(?:[\\/][\\/][.?](?:[\\/]|$)|[\\/]\?\?[\\/])/;

function parseWindows(input: string, checked: boolean): ParseResult {
  let q = input;
  if (q.startsWith('\\\\?\\')) {
    // Only the exact verbatim prefix is unwrapped, and only once.
    const rest = q.slice(4);
    if (/^UNC\\/i.test(rest)) {
      q = `\\\\${rest.slice(4)}`;
    } else if (/^[A-Za-z]:\\/.test(rest)) {
      q = rest;
    } else {
      return { ok: false, code: 'device-namespace' };
    }
    if (DEVICE_PREFIX.test(q)) {
      return { ok: false, code: 'device-namespace' };
    }
  } else if (DEVICE_PREFIX.test(q)) {
    return { ok: false, code: 'device-namespace' };
  }
  q = q.replace(/\//g, '\\');
  if (q.startsWith('\\\\')) {
    const server = q.slice(2).split('\\')[0] ?? '';
    if (server === '.' || server === '?') {
      return { ok: false, code: 'device-namespace' };
    }
  }
  let prefix: string;
  let base: string[] = [];
  let body: string[];
  if (q.startsWith('\\\\')) {
    const pieces = q.slice(2).split('\\');
    const server = pieces[0] ?? '';
    const share = pieces[1] ?? '';
    if (server === '' || share === '') {
      return { ok: false, code: 'invalid-path' };
    }
    if (checked) {
      for (const piece of [server, share]) {
        const code = checkWindowsComponent(piece);
        if (code !== null) {
          return { ok: false, code };
        }
      }
    }
    prefix = `\\\\${server}\\${share}`;
    body = pieces.slice(2);
  } else if (/^[A-Za-z]:/.test(q)) {
    if (q.length === 2 || q[2] !== '\\') {
      return { ok: false, code: 'ambiguous-path' };
    }
    prefix = q.slice(0, 2);
    body = q.slice(3).split('\\');
  } else if (q.startsWith('\\')) {
    return { ok: false, code: 'ambiguous-path' };
  } else {
    const cwd = parseWindows(process.cwd(), false);
    if (!cwd.ok) {
      return cwd;
    }
    prefix = cwd.path.prefix;
    base = cwd.path.parts;
    body = q.split('\\');
  }
  if (checked) {
    for (const part of body) {
      if (part === '' || part === '.' || part === '..') {
        continue;
      }
      const code = checkWindowsComponent(part);
      if (code !== null) {
        return { ok: false, code };
      }
    }
  }
  return { ok: true, path: { prefix, parts: normalizeParts(base, body) } };
}

function parsePosix(input: string, checked: boolean): ParseResult {
  const body = input.split('/');
  if (checked && body.some((part) => utf8Length(part) > MAX_COMPONENT)) {
    return { ok: false, code: 'invalid-path' };
  }
  const base = input.startsWith('/') ? [] : normalizeParts([], process.cwd().split('/'));
  return { ok: true, path: { prefix: '', parts: normalizeParts(base, body) } };
}

/** True if the normalized path exceeds the length limit of spec 4.2. */
function tooLong(path: ParsedPath): boolean {
  const text = formatPath(path);
  if (IS_WINDOWS) {
    const verbatim = text.startsWith('\\\\') ? 8 + text.length - 2 : 4 + text.length;
    return verbatim > MAX_WINDOWS_VERBATIM;
  }
  return utf8Length(text) > MAX_POSIX_BYTES;
}

/**
 * Validates the shape of a path and normalizes it lexically (spec 4.1 and 4.2). Relative paths are
 * joined to the current directory; `..` is resolved before any file-system access.
 */
export function parseInput(input: string): ParseResult {
  if (typeof input !== 'string' || input === '' || input.includes('\0')) {
    return { ok: false, code: 'invalid-path' };
  }
  try {
    const result = IS_WINDOWS ? parseWindows(input, true) : parsePosix(input, true);
    if (result.ok && tooLong(result.path)) {
      return { ok: false, code: 'invalid-path' };
    }
    return result;
  } catch {
    // Nothing but a shape error may come out of path handling (spec 7).
    return { ok: false, code: 'invalid-path' };
  }
}

/** Parses a path that comes from the platform (current directory, realpath), without shape rules. */
export function parseTrusted(path: string): ParsedPath {
  const result = IS_WINDOWS ? parseWindows(path, false) : parsePosix(path, false);
  if (!result.ok) {
    throw new Error(`fsguard: cannot parse platform path ${path}`);
  }
  return result.path;
}

/** Formats a parsed path with the platform separator. */
export function formatPath(path: ParsedPath): string {
  if (IS_WINDOWS) {
    return `${path.prefix}\\${path.parts.join('\\')}`;
  }
  return `/${path.parts.join('/')}`;
}

/** Appends components to a platform path string. */
export function joinPath(base: string, ...parts: string[]): string {
  if (parts.length === 0) {
    return base;
  }
  const trimmed = base.endsWith(SEP) ? base : base + SEP;
  return trimmed + parts.join(SEP);
}

/** Comparison key: case-insensitive on Windows, exact elsewhere (spec 4.4). */
export function pathKey(path: string): string {
  return IS_WINDOWS ? path.toLowerCase() : path;
}

/** True if `key` equals `rootKey` or lies below it, by whole components. */
export function keyWithin(rootKey: string, key: string): boolean {
  if (key === rootKey) {
    return true;
  }
  const prefix = rootKey.endsWith(SEP) ? rootKey : rootKey + SEP;
  return key.startsWith(prefix);
}

/** Components of `path` below `root` (which must contain it). */
export function relativeParts(root: string, path: string): string[] {
  if (path.length <= root.length) {
    return [];
  }
  const start = root.endsWith(SEP) ? root.length : root.length + 1;
  return path.slice(start).split(SEP).filter((part) => part !== '');
}

/** Parent directory of a platform path (the path itself for a file-system root). */
export function parentOf(path: string): string {
  return IS_WINDOWS ? nodePath.win32.dirname(path) : nodePath.posix.dirname(path);
}

/** Last component of a platform path. */
export function baseName(path: string): string {
  return IS_WINDOWS ? nodePath.win32.basename(path) : nodePath.posix.basename(path);
}

/** True if `path` is absolute on this platform. */
export function isAbsolute(path: string): boolean {
  return IS_WINDOWS ? nodePath.win32.isAbsolute(path) : nodePath.posix.isAbsolute(path);
}

/**
 * Joins untrusted relative names below `base` (spec 6.6) without touching the file system. Both
 * `/` and `\` separate components, and the Windows name rules apply on every platform, so a name
 * accepted here is safe on any operating system.
 */
export function safeJoin(base: string, ...parts: string[]): string {
  const components: string[] = [];
  const fail = (code: ErrorCode, part: string): never => {
    throw new FsGuardError(code, 'safe_join', base, { failing: JSON.stringify(part) });
  };
  for (const part of parts) {
    if (typeof part !== 'string' || part === '') {
      fail('invalid-path', String(part));
    }
    if (part.startsWith('/') || part.startsWith('\\') || /^[A-Za-z]:/.test(part)) {
      fail('absolute-path', part);
    }
    for (const component of part.split(/[\\/]/)) {
      if (component === '' || component === '.') {
        continue;
      }
      if (component === '..') {
        fail('parent-reference', part);
      }
      const code = utf8Length(component) > MAX_COMPONENT ? 'invalid-path' : checkWindowsComponent(component);
      if (code !== null) {
        fail(code, part);
      }
      components.push(component);
    }
  }
  if (components.length === 0) {
    fail('invalid-path', parts.join(''));
  }
  return joinPath(base, ...components);
}
