// Unit tests for the API added in 1.0: describe(), canonical(), hook semantics, temp root rules,
// marker ids and grants revoked by close().
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { FsGuardError, Guard, type GuardEvent } from '../src/index.js';
import { sandbox } from './helpers.js';

function code(error: unknown): string | undefined {
  return error instanceof FsGuardError ? error.code : undefined;
}

function throwsCode(fn: () => unknown, expected: string): void {
  assert.throws(fn, (error: unknown) => code(error) === expected, `expected ${expected}`);
}

async function rejectsCode(promise: Promise<unknown>, expected: string): Promise<void> {
  await assert.rejects(promise, (error: unknown) => code(error) === expected, `expected ${expected}`);
}

test('describe reports roots in registration order and the options', () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'a'));
    fs.writeFileSync(path.join(dir, 'f.txt'), 'f');
    const guard = new Guard({ markerId: 'app.1', maxDeleteFiles: 5, deny: ['*.key'] });
    guard.addRoot(path.join(dir, 'a'), 'read-write', { name: 'a', deny: ['.git'], quotaBytes: 100, backup: true });
    const grant = guard.grant(path.join(dir, 'f.txt'), ['read']);
    guard.enableTemp();
    const description = guard.describe();
    assert.deepEqual(
      description.roots.map((root) => [root.name, root.kind, root.grant, root.temp]),
      [
        ['a', 'dir', false, false],
        [grant.name, 'file', true, false],
        ['temp', 'dir', false, true],
      ],
    );
    assert.deepEqual(description.roots[0]?.deny, ['.git']);
    assert.equal(description.roots[0]?.quotaBytes, 100);
    assert.equal(description.roots[0]?.backup, true);
    assert.deepEqual(description.roots[1]?.perms, ['read']);
    assert.equal(description.markerId, 'app.1');
    assert.equal(description.maxDeleteFiles, 5);
    assert.deepEqual(description.deny, ['*.key']);
    assert.equal(description.temp, true);
    guard.close();
    assert.deepEqual(
      guard.describe().roots.map((root) => root.name),
      ['a'],
    );
  } finally {
    cleanup();
  }
});

test('canonical returns stored spellings without a permission or an event', async () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'root', 'Sub'), { recursive: true });
    const guard = new Guard();
    guard.addRoot(path.join(dir, 'root'), [], { deny: ['secret'] });
    const events: GuardEvent[] = [];
    guard.onEvent((event) => {
      events.push(event);
    });
    const root = guard.listRoots()[0]?.path as string;
    assert.equal(guard.canonicalSync(path.join(dir, 'root', 'Sub', 'new.txt')), path.join(root, 'Sub', 'new.txt'));
    if (process.platform === 'win32') {
      assert.equal(await guard.canonical(path.join(dir, 'root', 'SUB')), path.join(root, 'Sub'));
    }
    throwsCode(() => guard.canonicalSync(path.join(dir, 'elsewhere')), 'outside-roots');
    throwsCode(() => guard.canonicalSync(path.join(dir, 'root', 'secret', 'x')), 'denied-by-pattern');
    throwsCode(() => guard.canonicalSync('relative\0'), 'invalid-path');
    assert.equal(events.length, 0);
  } finally {
    cleanup();
  }
});

test('a hook returning false vetoes; the promise API awaits an asynchronous hook', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    const file = path.join(dir, 'a.txt');
    guard.onEvent(() => false);
    throwsCode(() => guard.writeSync(file, 'x'), 'vetoed');
    await rejectsCode(guard.write(file, 'x'), 'vetoed');
    assert.equal(fs.existsSync(file), false);

    guard.onEvent(async () => true);
    // The synchronous API cannot wait for the hook and must not ignore it.
    throwsCode(() => guard.writeSync(file, 'x'), 'vetoed');
    assert.equal(fs.existsSync(file), false);
    await guard.write(file, 'x');
    assert.equal(fs.readFileSync(file, 'utf8'), 'x');

    guard.onEvent(async () => false);
    await rejectsCode(guard.write(file, 'y'), 'vetoed');
    guard.onEvent(async () => {
      throw new Error('hook says no');
    });
    await assert.rejects(guard.write(file, 'y'), /hook says no/);
    assert.equal(fs.readFileSync(file, 'utf8'), 'x');
  } finally {
    cleanup();
  }
});

test('the temp root cannot be removed or shadowed, and prefixes are single components', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.enableTemp();
    throwsCode(() => guard.removeRoot('temp'), 'invalid-policy');
    throwsCode(() => guard.tempFileSync('a/b'), 'invalid-path');
    throwsCode(() => guard.tempFileSync('..'), 'parent-reference');
    await rejectsCode(guard.tempFile('x', 'a\\b'), 'invalid-path');
    const file = await guard.tempFile('pre-', '.txt');
    assert.ok(path.basename(file).startsWith('pre-') && file.endsWith('.txt'));
    guard.close();
    assert.equal(fs.existsSync(file), false);

    const other = new Guard();
    other.addRoot(dir, 'read-only', { name: 'temp' });
    throwsCode(() => other.enableTemp(), 'invalid-policy');
  } finally {
    cleanup();
  }
});

test('markers carry the marker id and only valid markers count', () => {
  const { dir, cleanup } = sandbox();
  try {
    throwsCode(() => new Guard({ markerId: 'no spaces' }), 'invalid-policy');
    throwsCode(() => new Guard({ markerId: '' }), 'invalid-policy');
    const guard = new Guard({ markerId: 'my-app' });
    guard.addRoot(dir, 'read-write');
    const owned = path.join(dir, 'owned');
    guard.createDirSync(owned, { marker: true });
    assert.equal(fs.readFileSync(path.join(owned, '.fsguard-owned'), 'utf8'), 'fsguard-owned:my-app\n');
    assert.deepEqual(guard.listDirSync(owned), []);
    const foreign = new Guard({ requireMarker: true });
    foreign.addRoot(dir, 'read-write');
    throwsCode(() => foreign.deleteTreeSync(owned), 'marker-missing');
    guard.deleteDirSync(owned);
    assert.equal(fs.existsSync(owned), false);
  } finally {
    cleanup();
  }
});

test('close revokes grants and loading a policy reports only invalid-policy', () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'root', '.git'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'picked.txt'), 'p');
    const guard = new Guard();
    guard.addRoot(path.join(dir, 'root'), 'read-write');
    guard.grant(path.join(dir, 'picked.txt'));
    assert.equal(guard.readTextSync(path.join(dir, 'picked.txt')), 'p');
    guard.close();
    throwsCode(() => guard.readSync(path.join(dir, 'picked.txt')), 'outside-roots');

    const policy = {
      version: 1,
      roots: [
        { path: path.join(dir, 'root'), perms: 'read-write', deny: ['.git'] },
        { path: path.join(dir, 'root', '.git'), perms: 'read-write' },
      ],
    };
    throwsCode(() => Guard.fromPolicy(policy), 'invalid-policy');
    throwsCode(() => Guard.fromPolicy('{"version": 1, "roots": [], "version": 1}'), 'invalid-policy');
  } finally {
    cleanup();
  }
});

test('list_dir paths keep the caller spelling', () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'd'));
    fs.writeFileSync(path.join(dir, 'd', 'b.txt'), 'b');
    fs.writeFileSync(path.join(dir, 'd', 'a.txt'), 'a');
    const guard = new Guard();
    guard.addRoot(dir, 'read-only');
    const spelled = `${dir}${path.sep}.${path.sep}d${path.sep}`;
    assert.deepEqual(
      guard.listDirSync(spelled).map((entry) => entry.path),
      [`${spelled}a.txt`, `${spelled}b.txt`],
    );
  } finally {
    cleanup();
  }
});
