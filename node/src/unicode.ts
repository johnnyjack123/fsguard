// The folding of spec Appendix B, fold(s) = NFC(simple_case_fold(NFC(s))), computed from the
// tables generated from Unicode 15.1.0 (tools/unicode/). String.prototype.normalize is not used:
// it follows the ICU version of the running Node.js, and the same policy has to deny the same
// names everywhere.
import {
  CCC_CLASSES,
  CCC_CODE_POINTS,
  COMPOSE_FIRST,
  COMPOSE_RESULT,
  COMPOSE_SECOND,
  DECOMP_CODE_POINTS,
  DECOMP_FIRST,
  DECOMP_SECOND,
  FOLD_FROM,
  FOLD_TO,
} from './unicodeTables.js';

// Unicode 15.1.0, section 3.12 (conjoining jamo behavior).
const S_BASE = 0xac00;
const L_BASE = 0x1100;
const V_BASE = 0x1161;
const T_BASE = 0x11a7;
const L_COUNT = 19;
const V_COUNT = 21;
const T_COUNT = 28;
const N_COUNT = V_COUNT * T_COUNT;
const S_COUNT = L_COUNT * N_COUNT;

interface Tables {
  fold: Map<number, number>;
  ccc: Map<number, number>;
  decomp: Map<number, [number, number]>;
  compose: Map<number, number>;
}

let tables: Tables | undefined;

function zip(keys: readonly number[], values: readonly number[]): Map<number, number> {
  const map = new Map<number, number>();
  keys.forEach((key, i) => map.set(key, values[i] as number));
  return map;
}

// Both parts of a pair are below 0x110000, so first * 0x110000 + second is a unique safe integer.
function pairKey(first: number, second: number): number {
  return first * 0x110000 + second;
}

function load(): Tables {
  if (tables === undefined) {
    const decomp = new Map<number, [number, number]>();
    DECOMP_CODE_POINTS.forEach((cp, i) => decomp.set(cp, [DECOMP_FIRST[i] as number, DECOMP_SECOND[i] as number]));
    const compose = new Map<number, number>();
    COMPOSE_FIRST.forEach((first, i) => compose.set(pairKey(first, COMPOSE_SECOND[i] as number), COMPOSE_RESULT[i] as number));
    tables = { fold: zip(FOLD_FROM, FOLD_TO), ccc: zip(CCC_CODE_POINTS, CCC_CLASSES), decomp, compose };
  }
  return tables;
}

function decompose(cp: number, t: Tables, out: number[]): void {
  const sIndex = cp - S_BASE;
  if (sIndex >= 0 && sIndex < S_COUNT) {
    out.push(L_BASE + Math.floor(sIndex / N_COUNT));
    out.push(V_BASE + Math.floor((sIndex % N_COUNT) / T_COUNT));
    if (sIndex % T_COUNT !== 0) {
      out.push(T_BASE + (sIndex % T_COUNT));
    }
    return;
  }
  const parts = t.decomp.get(cp);
  if (parts === undefined) {
    out.push(cp);
    return;
  }
  decompose(parts[0], t, out);
  if (parts[1] !== 0) {
    out.push(parts[1]);
  }
}

function nfd(cps: readonly number[], t: Tables): number[] {
  const out: number[] = [];
  for (const cp of cps) {
    decompose(cp, t, out);
  }
  // Canonical ordering: a stable sort of every run of non-starters by combining class.
  let i = 0;
  while (i < out.length) {
    if ((t.ccc.get(out[i] as number) ?? 0) === 0) {
      i += 1;
      continue;
    }
    let j = i;
    while (j < out.length && (t.ccc.get(out[j] as number) ?? 0) !== 0) {
      j += 1;
    }
    const run = out.slice(i, j).map((cp, index) => ({ cp, index, ccc: t.ccc.get(cp) ?? 0 }));
    run.sort((a, b) => a.ccc - b.ccc || a.index - b.index);
    run.forEach((item, k) => (out[i + k] = item.cp));
    i = j;
  }
  return out;
}

function composePair(first: number, second: number, t: Tables): number | undefined {
  const lIndex = first - L_BASE;
  if (lIndex >= 0 && lIndex < L_COUNT) {
    const vIndex = second - V_BASE;
    return vIndex >= 0 && vIndex < V_COUNT ? S_BASE + (lIndex * V_COUNT + vIndex) * T_COUNT : undefined;
  }
  const sIndex = first - S_BASE;
  if (sIndex >= 0 && sIndex < S_COUNT && sIndex % T_COUNT === 0) {
    // T_BASE itself is not a trailing consonant; valid ones are T_BASE + 1 .. T_BASE + 27.
    const tIndex = second - T_BASE;
    return tIndex > 0 && tIndex < T_COUNT ? first + tIndex : undefined;
  }
  return t.compose.get(pairKey(first, second));
}

function compose(cps: number[], t: Tables): number[] {
  if (cps.length === 0) {
    return [];
  }
  const out = [cps[0] as number];
  let starter = 0;
  // A string that starts with a non-starter has no starter to compose with until the next one;
  // 256 is above every combining class, so nothing counts as unblocked.
  let lastClass = (t.ccc.get(cps[0] as number) ?? 0) !== 0 ? 256 : 0;
  for (let i = 1; i < cps.length; i++) {
    const cp = cps[i] as number;
    const cpClass = t.ccc.get(cp) ?? 0;
    if (lastClass < cpClass || lastClass === 0) {
      const composite = composePair(out[starter] as number, cp, t);
      if (composite !== undefined) {
        out[starter] = composite;
        continue;
      }
    }
    if (cpClass === 0) {
      starter = out.length;
    }
    lastClass = cpClass;
    out.push(cp);
  }
  return out;
}

/** The code points of a string; an unpaired surrogate is one code point of its own. */
function codePoints(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) {
    out.push(ch.codePointAt(0) as number);
  }
  return out;
}

function fromCodePoints(cps: readonly number[]): string {
  let out = '';
  for (let i = 0; i < cps.length; i += 4096) {
    out += String.fromCodePoint(...cps.slice(i, i + 4096));
  }
  return out;
}

// Printable ASCII and control characters fold by lowering A-Z and are already in NFC.
function isAscii(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) >= 0x80) {
      return false;
    }
  }
  return true;
}

/** Normalization Form C with the pinned Unicode 15.1.0 data. */
export function nfc(s: string): string {
  if (isAscii(s)) {
    return s;
  }
  const t = load();
  return fromCodePoints(compose(nfd(codePoints(s), t), t));
}

/** Folded code points of a string (spec Appendix B); used where `?` has to count code points. */
export function foldCodePoints(s: string): number[] {
  const t = load();
  if (isAscii(s)) {
    return codePoints(s.replace(/[A-Z]/g, (c) => c.toLowerCase()));
  }
  const folded = compose(nfd(codePoints(s), t), t).map((cp) => t.fold.get(cp) ?? cp);
  return compose(nfd(folded, t), t);
}

/**
 * `fold(s) = NFC(simple_case_fold(NFC(s)))` with Unicode 15.1.0 (spec Appendix B). Deny patterns
 * and the lenient comparison of root paths compare folded names.
 */
export function fold(s: string): string {
  if (isAscii(s)) {
    return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
  }
  return fromCodePoints(foldCodePoints(s));
}
