/** A compiled deny pattern (spec section 5). */
export interface DenyPattern {
  readonly source: string;
  readonly anchored: boolean;
  readonly segments: ReadonlyArray<RegExp | '**'>;
}

function escapeRegex(ch: string): string {
  return /[\\^$.*+?()[\]{}|/]/.test(ch) ? `\\${ch}` : ch;
}

function compileSegment(segment: string): RegExp | '**' {
  if (segment === '**') {
    return '**';
  }
  let source = '';
  for (const ch of segment) {
    source += ch === '*' ? '.*' : ch === '?' ? '.' : escapeRegex(ch);
  }
  return new RegExp(`^${source}$`, 'su');
}

/** Compiles a deny pattern; throws a `TypeError` if it is empty. */
export function compilePattern(pattern: string): DenyPattern {
  if (typeof pattern !== 'string' || pattern === '') {
    throw new TypeError('deny patterns must be non-empty strings');
  }
  const pieces = pattern.toLowerCase().split(/[\\/]/);
  const leading = pieces.length > 1 && pieces[0] === '';
  const segments = pieces.filter((piece) => piece !== '');
  if (segments.length === 0) {
    throw new TypeError(`deny pattern ${JSON.stringify(pattern)} has no components`);
  }
  return {
    source: pattern,
    anchored: leading || segments.length > 1,
    segments: segments.map(compileSegment),
  };
}

// True if the segments match some non-empty prefix of `parts` starting at `j`.
function matchPrefix(segments: ReadonlyArray<RegExp | '**'>, i: number, parts: string[], j: number): boolean {
  if (i === segments.length) {
    return j > 0;
  }
  const segment = segments[i];
  if (segment === '**') {
    for (let k = j; k <= parts.length; k++) {
      if (matchPrefix(segments, i + 1, parts, k)) {
        return true;
      }
    }
    return false;
  }
  if (segment === undefined || j >= parts.length) {
    return false;
  }
  return segment.test(parts[j] ?? '') && matchPrefix(segments, i + 1, parts, j + 1);
}

/**
 * True if the relative path `parts` (components below the root) is denied by the pattern: some
 * prefix of it matches. Matching is case-insensitive on every platform.
 */
export function patternDenies(pattern: DenyPattern, parts: readonly string[]): boolean {
  if (parts.length === 0) {
    return false;
  }
  const lower = parts.map((part) => part.toLowerCase());
  if (!pattern.anchored) {
    const segment = pattern.segments[0];
    if (segment === '**') {
      return true;
    }
    return lower.some((part) => segment !== undefined && segment.test(part));
  }
  return matchPrefix(pattern.segments, 0, lower, 0);
}
