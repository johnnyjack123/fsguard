import { fold, foldCodePoints } from './unicode.js';

/** One component of a deny pattern: `**` across components, or a folded glob within one. */
type Segment = '**' | readonly Token[];

/** A literal folded code point, or a wildcard. */
type Token = number | '*' | '?';

/** A compiled deny pattern (spec section 5). */
export interface DenyPattern {
  readonly source: string;
  readonly anchored: boolean;
  readonly segments: readonly Segment[];
}

/** Why a pattern is invalid, or undefined if it is valid (spec section 5, strict syntax). */
export function patternProblem(pattern: unknown): string | undefined {
  if (typeof pattern !== 'string' || pattern === '') {
    return 'deny patterns must be non-empty strings';
  }
  if (pattern.includes('\0')) {
    return `deny pattern ${JSON.stringify(pattern)} contains NUL`;
  }
  if (pattern.startsWith('!')) {
    return `deny pattern ${JSON.stringify(pattern)}: negation ("!") is not supported`;
  }
  if (/[[\]{}]/.test(pattern)) {
    return `deny pattern ${JSON.stringify(pattern)}: character classes and braces ("[", "]", "{", "}") are not supported`;
  }
  const components = pattern.split(/[\\/]/).filter((piece) => piece !== '');
  if (components.length === 0) {
    return `deny pattern ${JSON.stringify(pattern)} has no components`;
  }
  if (components.some((piece) => piece === '.' || piece === '..')) {
    return `deny pattern ${JSON.stringify(pattern)} has a "." or ".." component`;
  }
  return undefined;
}

// Literal runs are folded on their own (spec Appendix B); "**" inside a component means "*".
function compileSegment(component: string): Segment {
  if (component === '**') {
    return '**';
  }
  const tokens: Token[] = [];
  let literal = '';
  const flush = (): void => {
    if (literal !== '') {
      tokens.push(...foldCodePoints(literal));
      literal = '';
    }
  };
  for (const ch of component) {
    if (ch === '*' || ch === '?') {
      flush();
      if (!(ch === '*' && tokens[tokens.length - 1] === '*')) {
        tokens.push(ch);
      }
    } else {
      literal += ch;
    }
  }
  flush();
  return tokens;
}

/** Compiles a deny pattern; throws a `TypeError` with the reason if it is invalid. */
export function compilePattern(pattern: string): DenyPattern {
  const problem = patternProblem(pattern);
  if (problem !== undefined) {
    throw new TypeError(problem);
  }
  const pieces = pattern.split(/[\\/]/);
  const components = pieces.filter((piece) => piece !== '');
  // A trailing separator is ignored; any other separator anchors the pattern at the root.
  const inner = pieces.slice(0, pieces.length - (pieces[pieces.length - 1] === '' ? 1 : 0));
  const anchored = inner.length > 1;
  return { source: pattern, anchored, segments: components.map(compileSegment) };
}

/** Glob match of folded tokens against a folded name, backtracking to the last `*`. */
function matchTokens(tokens: readonly Token[], name: readonly number[]): boolean {
  let p = 0;
  let n = 0;
  let starP = -1;
  let starN = 0;
  while (n < name.length) {
    const token = tokens[p];
    if (token === '*') {
      starP = p;
      starN = n;
      p += 1;
    } else if (token !== undefined && (token === '?' || token === name[n])) {
      p += 1;
      n += 1;
    } else if (starP >= 0) {
      starN += 1;
      p = starP + 1;
      n = starN;
    } else {
      return false;
    }
  }
  while (tokens[p] === '*') {
    p += 1;
  }
  return p === tokens.length;
}

function matchSegment(segment: Segment, name: readonly number[]): boolean {
  return segment === '**' ? true : matchTokens(segment, name);
}

// True if the segments from i match the components from j to exactly the end of `parts`.
function matchAll(segments: readonly Segment[], i: number, parts: readonly (readonly number[])[], j: number): boolean {
  if (i === segments.length) {
    return j === parts.length;
  }
  const segment = segments[i] as Segment;
  if (segment === '**') {
    for (let k = j; k <= parts.length; k++) {
      if (matchAll(segments, i + 1, parts, k)) {
        return true;
      }
    }
    return false;
  }
  return j < parts.length && matchTokens(segment, parts[j] as readonly number[]) && matchAll(segments, i + 1, parts, j + 1);
}

/** Folded components of a relative path, computed once for all patterns of a check. */
export function foldParts(parts: readonly string[]): number[][] {
  return parts.map((part) => foldCodePoints(part));
}

/**
 * True if the relative path (folded components below the root) is denied by the pattern: some
 * prefix `c1/…/ck` (k ≥ 1) matches it; an unanchored pattern matches a prefix through its last
 * component (spec section 5).
 */
export function patternDenies(pattern: DenyPattern, folded: readonly (readonly number[])[]): boolean {
  if (folded.length === 0) {
    return false;
  }
  if (!pattern.anchored) {
    const segment = pattern.segments[0] as Segment;
    return folded.some((part) => matchSegment(segment, part));
  }
  for (let k = 1; k <= folded.length; k++) {
    if (matchAll(pattern.segments, 0, folded.slice(0, k), 0)) {
      return true;
    }
  }
  return false;
}

/** True if a name is the reserved marker name under folding (spec 10.2). */
export function isMarkerName(name: string): boolean {
  return fold(name) === '.fsguard-owned';
}
