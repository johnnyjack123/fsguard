// Unit tests for the API added in 1.0: describe(), canonical(), hook semantics, temp root rules,
// marker ids and grants revoked by close().
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { FsGuardError, Guard, type GuardEvent } from '../src/index.js';
import { checkOpenedName, openDir, RaceError } from '../src/fsx.js';
import { trashName } from '../src/guard.js';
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

test('unknown option names are invalid-policy and name the closest option', async () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.writeFileSync(path.join(dir, 'a.txt'), 'a');
    const options = (value: object) => value as never;
    const message = (fn: () => unknown): string => {
      try {
        fn();
      } catch (error) {
        assert.equal(code(error), 'invalid-policy');
        return (error as Error).message;
      }
      return assert.fail('expected invalid-policy');
    };
    assert.match(message(() => new Guard(options({ dryrun: true }))), /did you mean "dryRun"/);
    assert.match(message(() => new Guard(options({ trashDir: dir }))), /setTrashDir/);
    assert.match(message(() => new Guard(options({ dry_run: true }))), /did you mean "dryRun"/);
    const guard = new Guard();
    assert.match(message(() => guard.addRoot(dir, 'read-write', options({ quota: 5 }))), /quotaBytes/);
    guard.addRoot(dir, 'read-write');
    const file = path.join(dir, 'a.txt');
    assert.match(message(() => guard.writeSync(file, 'x', options({ bakup: true }))), /did you mean "backup"/);
    throwsCode(() => guard.appendSync(file, 'x', options({ create_new: true })), 'invalid-policy');
    throwsCode(() => guard.createDirSync(path.join(dir, 'd'), options({ exist_ok: true })), 'invalid-policy');
    throwsCode(() => guard.copySync(file, path.join(dir, 'b.txt'), options({ overwrites: true })), 'invalid-policy');
    throwsCode(() => guard.renameSync(file, path.join(dir, 'b.txt'), options({ force: true })), 'invalid-policy');
    throwsCode(() => guard.deleteFileSync(file, options({ permament: true })), 'invalid-policy');
    throwsCode(() => guard.deleteDirSync(dir, options({ recursive: true })), 'invalid-policy');
    throwsCode(() => guard.deleteTreeSync(dir, options({ dryRun: true })), 'invalid-policy');
    throwsCode(() => guard.writeSync(file, 'x', options(null as unknown as object)), 'invalid-policy');
    await rejectsCode(guard.write(file, 'x', options({ atomc: false })), 'invalid-policy');
    await rejectsCode(guard.deleteTree(dir, options({ max_files: 1 })), 'invalid-policy');
    // Variables are strings: an options object in their place would be ignored.
    const policy = { version: 1, roots: [{ path: dir, perms: 'read-write' }] };
    assert.match(message(() => Guard.fromPolicy(policy, options({ dryRun: true }))), /did you mean the policy key "dry_run"/);
    throwsCode(() => Guard.fromPolicy(policy, options({ S: 5 })), 'invalid-policy');
    assert.match(message(() => guard.applyKernelSandbox(options({ restrictreads: true }))), /did you mean "restrictReads"/);
    assert.match(message(() => guard.nodePermissionFlags(options({ extraReads: ['/app'] }))), /did you mean "extraRead"/);
    // required: true, as in Python and C#, fails instead of returning applied: false (spec 11).
    throwsCode(() => guard.applyKernelSandbox({ required: true }), 'unsupported');
    assert.equal(guard.applyKernelSandbox({ required: false }).applied, false);
    // Nothing happened, and valid options still work.
    assert.equal(fs.readFileSync(file, 'utf8'), 'a');
    guard.writeSync(file, 'b', { atomic: false, fsync: false });
    assert.equal(fs.readFileSync(file, 'utf8'), 'b');
  } finally {
    cleanup();
  }
});

test('trash names are shortened to one valid component', () => {
  const prefix = '20261224T120000Z-abcdef-';
  assert.equal(trashName(prefix, 'short.txt', true), `${prefix}short.txt`);
  const long = `${'t'.repeat(244)}.txt`;
  assert.equal(trashName(prefix, long, true), `${prefix}${'t'.repeat(227)}.txt`);
  assert.equal(trashName(prefix, `${'t'.repeat(200)}.${'x'.repeat(40)}`, false), `${prefix}${'t'.repeat(200)}.${'x'.repeat(30)}`);
  assert.equal(trashName(prefix, `.${'h'.repeat(240)}`, true), `${prefix}.${'h'.repeat(230)}`);
  // POSIX counts UTF-8 bytes, Windows UTF-16 units; neither splits a character.
  assert.equal(trashName(prefix, `${'\u00e9'.repeat(120)}.txt`, false), `${prefix}${'\u00e9'.repeat(113)}.txt`);
  assert.equal(trashName(prefix, `${'\u{1F600}'.repeat(122)}.txt`, true), `${prefix}${'\u{1F600}'.repeat(113)}.txt`);
  for (const windows of [true, false]) {
    const name = trashName(prefix, `${'\u{1F600}'.repeat(200)}`, windows);
    assert.ok((windows ? name.length : Buffer.byteLength(name)) <= 255);
    assert.equal(name.endsWith('\u{1F600}'), true);
  }
});

test('copies and backups onto a file root are made in place', () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'root'));
    fs.mkdirSync(path.join(dir, 'picked'));
    fs.writeFileSync(path.join(dir, 'root', 'a.txt'), 'new');
    const target = path.join(dir, 'picked', 'f.txt');
    fs.writeFileSync(target, 'old');
    fs.writeFileSync(`${target}.bak`, 'older');
    const before = fs.statSync(target, { bigint: true }).ino;
    const guard = new Guard();
    guard.addRoot(path.join(dir, 'root'), 'read-write');
    guard.addRoot(target, 'read-write');
    guard.addRoot(`${target}.bak`, 'read-write');
    guard.copySync(path.join(dir, 'root', 'a.txt'), target, { overwrite: true });
    assert.equal(fs.statSync(target, { bigint: true }).ino, before);
    guard.writeSync(target, 'newest', { backup: true });
    assert.equal(fs.readFileSync(`${target}.bak`, 'utf8'), 'new');
    assert.equal(fs.readFileSync(target, 'utf8'), 'newest');
    assert.deepEqual(fs.readdirSync(path.join(dir, 'picked')).sort(), ['f.txt', 'f.txt.bak']);
  } finally {
    cleanup();
  }
});

test('in-place modifications open only the entry the decision saw', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const file = path.join(dir, 'x.txt');
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    let swap: (() => void) | undefined;
    // The hook runs after the decision and before the file system is touched (spec 9.1).
    guard.onEvent(() => {
      const run = swap;
      swap = undefined;
      run?.();
    });
    const replace = (): void => {
      fs.renameSync(file, path.join(dir, 'aside.txt'));
      fs.writeFileSync(file, 'other');
    };
    const cases: [string, () => unknown][] = [
      ['appendSync', () => guard.appendSync(file, 'X')],
      ['writeSync atomic false', () => guard.writeSync(file, 'X', { atomic: false })],
      ['openSync r+', () => fs.closeSync(guard.openSync(file, 'r+'))],
    ];
    for (const [label, run] of cases) {
      fs.rmSync(path.join(dir, 'aside.txt'), { force: true });
      fs.writeFileSync(file, 'checked');
      swap = replace;
      throwsCode(run, 'race-detected');
      assert.equal(fs.readFileSync(file, 'utf8'), 'other', label);
      assert.equal(fs.readFileSync(path.join(dir, 'aside.txt'), 'utf8'), 'checked', label);
    }
    fs.writeFileSync(file, 'checked');
    fs.rmSync(path.join(dir, 'aside.txt'), { force: true });
    swap = replace;
    await rejectsCode(guard.append(file, 'X'), 'race-detected');
    assert.equal(fs.readFileSync(file, 'utf8'), 'other');
    // A file that appears after the decision saw none is never opened.
    const fresh = path.join(dir, 'fresh.txt');
    for (const run of [() => guard.appendSync(fresh, 'X'), () => fs.closeSync(guard.openSync(fresh, 'a'))]) {
      fs.rmSync(fresh, { force: true });
      swap = () => fs.writeFileSync(fresh, 'appeared');
      throwsCode(run, 'race-detected');
      assert.equal(fs.readFileSync(fresh, 'utf8'), 'appeared');
    }
  } finally {
    cleanup();
  }
});

// Ancestors renamed after the open can push the directory's path past PATH_MAX, so that reading it
// through /proc fails with ENAMETOOLONG although /proc is mounted (spec 8): the name check fails
// closed with race-detected.
test('the name check fails closed when the directory path is too long', { skip: process.platform !== 'linux' }, () => {
  const { dir: box, cleanup } = sandbox();
  const levels = 17;
  const short = (i: number): string => path.join(box, ...Array.from({ length: i + 1 }, (_, j) => `c${j}`));
  const long = (i: number): string => `${String(i).padStart(2, '0')}${'l'.repeat(253)}`;
  try {
    const deep = short(levels - 1);
    fs.mkdirSync(deep, { recursive: true });
    fs.writeFileSync(path.join(deep, 'f.txt'), 'x');
    const st = fs.statSync(deep, { bigint: true });
    const { dir } = openDir({ path: deep, dev: st.dev, ino: st.ino }, []);
    const fd = fs.openSync(path.join(deep, 'f.txt'), 'r+');
    try {
      checkOpenedName(dir, 'f.txt', fd);
      // Bottom up, so every path renamed is still short; top down back for the same reason.
      for (let i = levels - 1; i >= 0; i--) {
        fs.renameSync(short(i), path.join(path.dirname(short(i)), long(i)));
      }
      try {
        assert.throws(() => checkOpenedName(dir, 'f.txt', fd), RaceError);
      } finally {
        let at = box;
        for (let i = 0; i < levels; i++) {
          fs.renameSync(path.join(at, long(i)), path.join(at, `c${i}`));
          at = path.join(at, `c${i}`);
        }
      }
    } finally {
      fs.closeSync(fd);
      dir.close();
    }
  } finally {
    cleanup();
  }
});
