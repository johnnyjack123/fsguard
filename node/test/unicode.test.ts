// fold() against the shared test cases of tools/unicode/fold-tests.json (spec Appendix B).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fold } from '../src/unicode.js';
import { findRepoRoot } from './helpers.js';

interface FoldCase {
  in?: string;
  out?: string;
  in_cps?: number[];
  out_cps?: number[];
  note: string;
}

const repoRoot = findRepoRoot(path.dirname(fileURLToPath(import.meta.url)));
const cases = JSON.parse(fs.readFileSync(path.join(repoRoot, 'tools', 'unicode', 'fold-tests.json'), 'utf8')) as FoldCase[];

function text(value: string | undefined, cps: number[] | undefined): string {
  if (value !== undefined) {
    return value;
  }
  // Unpaired surrogates come as code points: strict JSON parsers reject them in strings.
  return String.fromCodePoint(...(cps ?? []));
}

test('fold matches every case of tools/unicode/fold-tests.json', () => {
  assert.ok(cases.length > 100, 'the shared fold tests are present');
  const failures: string[] = [];
  for (const entry of cases) {
    const input = text(entry.in, entry.in_cps);
    const expected = text(entry.out, entry.out_cps);
    const actual = fold(input);
    if (actual !== expected) {
      const cps = (s: string) => [...s].map((ch) => (ch.codePointAt(0) as number).toString(16)).join(' ');
      failures.push(`${entry.note}: fold(${cps(input)}) = ${cps(actual)}, expected ${cps(expected)}`);
    }
  }
  assert.deepEqual(failures, []);
});

test('fold is idempotent on the shared cases', () => {
  for (const entry of cases) {
    const once = fold(text(entry.in, entry.in_cps));
    assert.equal(fold(once), once, entry.note);
  }
});
