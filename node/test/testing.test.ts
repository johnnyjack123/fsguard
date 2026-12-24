// Unit tests for fsguard/testing (spec 13): report shape, options and the work-directory rule.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FsGuardError, Guard } from '../src/index.js';
import { CATALOGUE_TEXT } from '../src/testing/catalogue.js';
import { ConfinementError, VERSION, assertConfined, checkConfinement } from '../src/testing/index.js';
import { sandbox } from './helpers.js';

function sampleGuard(dir: string): Guard {
  fs.mkdirSync(path.join(dir, 'proj', 'config'), { recursive: true });
  const guard = new Guard({ deny: ['*.key'] });
  guard.addRoot(path.join(dir, 'proj'), 'read-write', { name: 'proj', deny: ['secret*'] });
  guard.addRoot(path.join(dir, 'proj', 'config'), ['read'], { name: 'config' });
  return guard;
}

test('the shipped catalogue is the conformance catalogue', () => {
  // Compiled to node/dist/tests/test/, four levels below the repository.
  const file = fileURLToPath(new URL('../../../../conformance/confinement/catalogue.json', import.meta.url));
  assert.equal(CATALOGUE_TEXT, fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n'));
});

test('checkConfinement reports every probe of the selected classes', async () => {
  const { dir, cleanup } = sandbox();
  const guard = sampleGuard(dir);
  try {
    const report = await checkConfinement(guard, { classes: ['traversal', 'deny', 'nested-root'], skip: { 'deny/deeper': 'not needed here' } });
    const json = report.toJSON();
    assert.equal(json.fsguard, VERSION);
    assert.equal(json.language, 'node');
    assert.equal(json.catalogue, 1);
    assert.deepEqual([...(json.classes as string[])].sort(), ['deny', 'nested-root', 'traversal']);
    assert.equal(json.mirror, null);
    assert.ok(report.results.length > 0);
    assert.ok(report.results.every((result) => ['traversal', 'deny', 'nested-root'].includes(result.class)));
    const skipped = report.results.filter((result) => result.id === 'deny/deeper');
    assert.ok(skipped.length > 0);
    assert.ok(skipped.every((result) => result.status === 'skip' && result.reason === 'not needed here'));
    assert.equal(report.summary.failed, 0, JSON.stringify(report.results.filter((result) => result.status === 'fail')));
    assert.equal(report.summary.probes, report.results.length);
    // The checked guard is only described, never used: no mirror is left behind in its roots.
    assert.deepEqual(fs.readdirSync(path.join(dir, 'proj')).sort(), ['config']);
  } finally {
    guard.close();
    cleanup();
  }
});

test('assertConfined returns the report when nothing failed', async () => {
  const { dir, cleanup } = sandbox();
  const guard = sampleGuard(dir);
  try {
    const report = await assertConfined(guard, { classes: ['outside'] });
    assert.equal(report.summary.failed, 0);
    assert.ok(new ConfinementError(report) instanceof assert.AssertionError);
  } finally {
    guard.close();
    cleanup();
  }
});

test('keep leaves the mirrors in the work directory', async () => {
  const { dir, cleanup } = sandbox();
  const work = path.join(dir, 'work');
  fs.mkdirSync(work);
  const guard = sampleGuard(dir);
  try {
    const report = await checkConfinement(guard, { classes: ['outside'], workDir: work, keep: true });
    assert.equal(report.mirror, fs.realpathSync.native(work));
    assert.ok(fs.readdirSync(work).some((name) => name.startsWith('fsguard-confined-')));
  } finally {
    guard.close();
    cleanup();
  }
});

test('a work directory inside a root and unknown classes are refused', async () => {
  const { dir, cleanup } = sandbox();
  const guard = sampleGuard(dir);
  try {
    await assert.rejects(
      checkConfinement(guard, { workDir: path.join(dir, 'proj') }),
      (error: unknown) => error instanceof FsGuardError && error.code === 'invalid-policy',
    );
    await assert.rejects(checkConfinement(guard, { classes: ['no-such-class'] }), TypeError);
    await assert.rejects(checkConfinement(guard, { maxTreeFiles: 0 }), TypeError);
  } finally {
    guard.close();
    cleanup();
  }
});
