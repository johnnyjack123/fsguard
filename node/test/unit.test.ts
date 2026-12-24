import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import { FsGuardError, Guard, READ_WRITE, safeJoin, type GuardEvent } from '../src/index.js';
import { sandbox } from './helpers.js';

const IS_WINDOWS = process.platform === 'win32';
// Size of the default ownership marker `fsguard-owned:fsguard\n` (spec 10.2).
const MARKER_BYTES = 22;

function errorCode(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    if (error instanceof FsGuardError) {
      return error.code;
    }
    throw error;
  }
  return undefined;
}

async function asyncErrorCode(fn: () => Promise<unknown>): Promise<string | undefined> {
  try {
    await fn();
  } catch (error) {
    if (error instanceof FsGuardError) {
      return error.code;
    }
    throw error;
  }
  return undefined;
}

// Directory link that works without developer mode on Windows.
function linkDir(target: string, link: string): void {
  fs.symlinkSync(target, link, IS_WINDOWS ? 'junction' : 'dir');
}

test('sync and async APIs produce the same results', async () => {
  const { dir, cleanup } = sandbox();
  try {
    for (const flavour of ['sync', 'async']) {
      const root = path.join(dir, flavour);
      fs.mkdirSync(root);
      const guard = new Guard();
      guard.addRoot(root, 'read-write');
      const f = path.join(root, 'a.txt');
      if (flavour === 'sync') {
        guard.writeSync(f, 'one');
        guard.appendSync(f, '+two');
        guard.createDirSync(path.join(root, 'd'), { marker: true });
        guard.copySync(f, path.join(root, 'd', 'b.txt'));
        guard.renameSync(path.join(root, 'd', 'b.txt'), path.join(root, 'd', 'c.txt'));
        assert.equal(guard.readTextSync(f), 'one+two');
        assert.deepEqual(guard.listDirSync(path.join(root, 'd')).map((e) => e.name), ['c.txt']);
        assert.equal(guard.metadataSync(f).size, 7);
        assert.equal(guard.existsSync(path.join(root, 'd', 'b.txt')), false);
        assert.deepEqual(guard.deleteTreeSync(path.join(root, 'd'), { requireMarker: true }), { files: 2, dirs: 1, bytes: 7 + MARKER_BYTES });
        guard.deleteFileSync(f);
      } else {
        await guard.write(f, 'one');
        await guard.append(f, '+two');
        await guard.createDir(path.join(root, 'd'), { marker: true });
        await guard.copy(f, path.join(root, 'd', 'b.txt'));
        await guard.rename(path.join(root, 'd', 'b.txt'), path.join(root, 'd', 'c.txt'));
        assert.equal(await guard.readText(f), 'one+two');
        assert.deepEqual((await guard.listDir(path.join(root, 'd'))).map((e) => e.name), ['c.txt']);
        assert.equal((await guard.metadata(f)).size, 7);
        assert.equal(await guard.exists(path.join(root, 'd', 'b.txt')), false);
        assert.deepEqual(await guard.deleteTree(path.join(root, 'd'), { requireMarker: true }), { files: 2, dirs: 1, bytes: 7 + MARKER_BYTES });
        await guard.deleteFile(f);
      }
      assert.deepEqual(fs.readdirSync(root), []);
    }
  } finally {
    cleanup();
  }
});

test('open returns a FileHandle (async) and a descriptor (sync)', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    const f = path.join(dir, 'f.txt');
    const handle = await guard.open(f, 'wb');
    await handle.writeFile('async');
    await handle.close();
    const fd = guard.openSync(f, 'r');
    assert.equal(typeof fd, 'number');
    assert.equal(fs.readFileSync(fd, 'utf8'), 'async');
    fs.closeSync(fd);
    assert.throws(() => guard.openSync(f, 'q' as 'r'), TypeError);
  } finally {
    cleanup();
  }
});

test('the audit hook sees allowed and denied operations and can veto', () => {
  const { dir, cleanup } = sandbox();
  try {
    const root = path.join(dir, 'root');
    fs.mkdirSync(root);
    const guard = new Guard();
    guard.addRoot(root, ['read', 'create'], { name: 'data' });
    const events: GuardEvent[] = [];
    guard.onEvent((event) => events.push(event));
    guard.writeSync(path.join(root, 'a.txt'), 'a');
    assert.equal(errorCode(() => guard.deleteFileSync(path.join(root, 'a.txt'))), 'permission-missing');
    assert.equal(errorCode(() => guard.readSync(path.join(dir, 'outside.txt'))), 'outside-roots');
    assert.equal(events.length, 3);
    assert.deepEqual(
      events.map((e) => [e.op, e.allowed, e.code, e.root, e.dryRun]),
      [
        ['write', true, 'allowed', 'data', false],
        ['delete_file', false, 'permission-missing', 'data', false],
        ['read', false, 'outside-roots', undefined, false],
      ],
    );
    assert.equal(events[0]?.path, fs.realpathSync.native(path.join(root, 'a.txt')));

    guard.onEvent((event) => {
      if (event.op === 'write') {
        throw new Error('vetoed');
      }
    });
    assert.throws(() => guard.writeSync(path.join(root, 'b.txt'), 'b'), /vetoed/);
    assert.equal(fs.existsSync(path.join(root, 'b.txt')), false);
    guard.onEvent(undefined);
    guard.writeSync(path.join(root, 'b.txt'), 'b');
  } finally {
    cleanup();
  }
});

test('every operation reports exactly one event per call (spec 9.1)', async () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'tree', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'tree', 'sub', 'x.txt'), 'x');
    const guard = new Guard();
    guard.addRoot(dir, 'read-write', { name: 'box', backup: true });
    guard.setTrashDir(path.join(dir, '.trash'));
    const ops: string[] = [];
    guard.onEvent((event) => {
      ops.push(event.op);
    });
    const f = path.join(dir, 'f.txt');
    const expectOne = async (op: string, action: () => unknown) => {
      ops.length = 0;
      await action();
      assert.deepEqual(ops, [op], `${op}: one event`);
    };
    for (const async of [false, true]) {
      await expectOne('write', () => (async ? guard.write(f, 'a') : guard.writeSync(f, 'a')));
      // Backups, created parents and trash moves are part of the call.
      await expectOne('write', () => (async ? guard.write(f, 'b') : guard.writeSync(f, 'b')));
      const deep = path.join(dir, async ? 'p2' : 'p1', 'q', 'n.txt');
      await expectOne('write', () => (async ? guard.write(deep, 'n', { createParents: true }) : guard.writeSync(deep, 'n', { createParents: true })));
      await expectOne('read', () => (async ? guard.readText(f) : guard.readTextSync(f)));
      await expectOne('read', () => (async ? guard.read(f) : guard.readSync(f)));
      await expectOne('append', () => (async ? guard.append(f, 'c') : guard.appendSync(f, 'c')));
      const d = path.join(dir, async ? 'd2' : 'd1');
      await expectOne('create_dir', () => (async ? guard.createDir(d, { marker: true }) : guard.createDirSync(d, { marker: true })));
      await expectOne('list_dir', () => (async ? guard.listDir(dir) : guard.listDirSync(dir)));
      await expectOne('metadata', () => (async ? guard.metadata(f) : guard.metadataSync(f)));
      await expectOne('exists', () => (async ? guard.exists(f) : guard.existsSync(f)));
      const g = path.join(dir, 'g.txt');
      await expectOne('copy', () => (async ? guard.copy(f, g) : guard.copySync(f, g)));
      const h = path.join(dir, 'h.txt');
      await expectOne('rename', () => (async ? guard.rename(g, h) : guard.renameSync(g, h)));
      await expectOne('delete_file', () => (async ? guard.deleteFile(h) : guard.deleteFileSync(h)));
      await expectOne('delete_dir', () => (async ? guard.deleteDir(d) : guard.deleteDirSync(d)));
      await expectOne('open', async () => {
        if (async) {
          await (await guard.open(f, 'r+')).close();
        } else {
          fs.closeSync(guard.openSync(f, 'a'));
        }
      });
      await expectOne('temp_file', () => (async ? guard.tempFile() : guard.tempFileSync()));
      await expectOne('temp_dir', () => (async ? guard.tempDir() : guard.tempDirSync()));
    }
    await expectOne('delete_tree', () => guard.deleteTree(path.join(dir, 'tree')));
    await expectOne('delete_tree', () => guard.deleteTreeSync(path.join(dir, 'p1'), { permanent: true }));
    await expectOne('read', () => assert.throws(() => guard.readSync(path.join(dir, '..', 'outside.txt'))));

    ops.length = 0;
    guard.explain('write', f);
    guard.check('read', f);
    guard.join('box', 'x');
    safeJoin(dir, 'x');
    guard.grant(f).revoke();
    guard.removeRoot(guard.addRoot(path.join(dir, 'p2')));
    guard.refreshUsage('box');
    guard.close();
    assert.deepEqual(ops, [], 'no events from explain, check, joins and root management');
  } finally {
    cleanup();
  }
});

test('dry-run events carry the flag and nothing changes', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard({ dryRun: true });
    guard.addRoot(dir, 'read-write');
    const events: GuardEvent[] = [];
    guard.onEvent((event) => events.push(event));
    guard.writeSync(path.join(dir, 'x.txt'), 'x');
    assert.equal(events[0]?.dryRun, true);
    assert.equal(fs.existsSync(path.join(dir, 'x.txt')), false);
  } finally {
    cleanup();
  }
});

test('dry runs report success after the decision and skip errors only performing would reveal', async () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'full'));
    fs.writeFileSync(path.join(dir, 'full', 'x.txt'), 'x');
    fs.writeFileSync(path.join(dir, 'a.txt'), 'a');
    const guard = new Guard({ dryRun: true, maxDeleteFiles: 0 });
    guard.addRoot(dir, ['read', 'create', 'modify', 'delete', 'rename']);
    const missing = path.join(dir, 'missing.txt');
    const full = path.join(dir, 'full');
    const a = path.join(dir, 'a.txt');
    const before = () => JSON.stringify([fs.readdirSync(dir).sort(), fs.readdirSync(full), fs.readFileSync(a, 'utf8')]);
    const snapshot = before();
    for (const flavour of ['sync', 'async'] as const) {
      const run = async (syncCall: () => unknown, asyncCall: () => Promise<unknown>) => {
        await (flavour === 'sync' ? syncCall() : asyncCall());
      };
      await run(() => guard.deleteFileSync(missing), () => guard.deleteFile(missing));
      await run(() => guard.deleteFileSync(full), () => guard.deleteFile(full));
      await run(() => guard.deleteDirSync(full), () => guard.deleteDir(full));
      await run(() => guard.deleteDirSync(missing), () => guard.deleteDir(missing));
      await run(() => guard.writeSync(full, 'w'), () => guard.write(full, 'w'));
      await run(() => guard.writeSync(a, 'w', { overwrite: false }), () => guard.write(a, 'w', { overwrite: false }));
      await run(() => guard.writeSync(path.join(dir, 'no', 'dir.txt'), 'w'), () => guard.write(path.join(dir, 'no', 'dir.txt'), 'w'));
      await run(() => guard.appendSync(full, 'w'), () => guard.append(full, 'w'));
      await run(() => guard.appendSync(missing, 'w', { create: false }), () => guard.append(missing, 'w', { create: false }));
      await run(() => guard.createDirSync(full), () => guard.createDir(full));
      await run(() => guard.copySync(missing, path.join(dir, 'c.txt')), () => guard.copy(missing, path.join(dir, 'c.txt')));
      await run(() => guard.copySync(a, path.join(full, 'x.txt')), () => guard.copy(a, path.join(full, 'x.txt')));
      await run(() => guard.renameSync(missing, path.join(dir, 'r.txt')), () => guard.rename(missing, path.join(dir, 'r.txt')));
      await run(() => guard.renameSync(a, path.join(full, 'x.txt')), () => guard.rename(a, path.join(full, 'x.txt')));
      await run(
        () => fs.closeSync(guard.openSync(missing, 'r+')),
        async () => (await guard.open(full, 'x')).close(),
      );
      // The decision still applies, and so does phase 1 of delete_tree.
      const outside = path.join(dir, '..', 'outside.txt');
      assert.equal(
        flavour === 'sync' ? errorCode(() => guard.deleteFileSync(outside)) : await asyncErrorCode(() => guard.deleteFile(outside)),
        'outside-roots',
      );
      assert.equal(errorCode(() => guard.deleteTreeSync(full)), 'delete-limit-exceeded');
      assert.equal(await asyncErrorCode(() => guard.deleteTree(missing)), 'not-found');
      assert.deepEqual(guard.deleteTreeSync(missing, { missingOk: true }), { files: 0, dirs: 0, bytes: 0 });
      // Reading works normally.
      assert.equal(errorCode(() => guard.readSync(missing)), 'not-found');
      assert.equal(errorCode(() => guard.openSync(missing, 'r')), 'not-found');
    }
    assert.equal(before(), snapshot);
  } finally {
    cleanup();
  }
});

test('the temp root is private, idempotent and removed on close', () => {
  const guard = new Guard();
  const temp = guard.enableTemp();
  assert.equal(guard.enableTemp(), temp);
  assert.ok(path.basename(temp).startsWith('fsguard-'));
  const file = guard.tempFileSync('pre-', '.txt');
  assert.ok(path.basename(file).startsWith('pre-') && file.endsWith('.txt'));
  guard.writeSync(file, 'temp data');
  const sub = guard.tempDirSync('d-');
  guard.writeSync(path.join(sub, 'inner.txt'), 'x');
  assert.ok(guard.listRoots().some((root) => root.name === 'temp'));
  guard.close();
  assert.equal(fs.existsSync(temp), false);
  assert.ok(!guard.listRoots().some((root) => root.name === 'temp'));
  assert.equal(errorCode(() => guard.readSync(file)), 'outside-roots');
  guard.close();
});

test('temp files are created for real in dry-run mode', () => {
  const guard = new Guard({ dryRun: true });
  try {
    const file = guard.tempFileSync();
    assert.ok(fs.existsSync(file));
  } finally {
    guard.close();
  }
});

test('a grant is revoked by revoke() and by Symbol.dispose', () => {
  const { dir, cleanup } = sandbox();
  try {
    const picked = path.join(dir, 'picked.txt');
    fs.writeFileSync(picked, 'p');
    const guard = new Guard();
    const grant = guard.grant(picked, 'read-only');
    assert.equal(guard.readTextSync(picked), 'p');
    grant.revoke();
    grant.revoke();
    assert.equal(errorCode(() => guard.readSync(picked)), 'outside-roots');
    {
      const scoped = guard.grant(picked);
      assert.equal(guard.readTextSync(picked), 'p');
      scoped[Symbol.dispose]();
    }
    assert.equal(errorCode(() => guard.readSync(picked)), 'outside-roots');
  } finally {
    cleanup();
  }
});

test('explain reports resolved paths, root and permissions', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, ['read', 'create'], { name: 'box' });
    const file = path.join(dir, 'sub', '..', 'f.txt');
    const decision = guard.explain('write', file);
    assert.equal(decision.allowed, true);
    assert.equal(decision.code, 'allowed');
    assert.equal(decision.op, 'write');
    assert.equal(decision.path, path.join(fs.realpathSync.native(dir), 'f.txt'));
    assert.equal(decision.root, 'box');
    assert.deepEqual(decision.required, ['create']);
    assert.deepEqual(decision.granted, ['read', 'create']);
    const denied = guard.explain('delete_tree', dir);
    assert.equal(denied.code, 'root-protected');
    const del = guard.explain('open:r+', path.join(dir, 'x'));
    assert.deepEqual([del.code, del.required], ['permission-missing', ['read', 'modify']]);
    assert.match(del.message, /root does not grant/);
    assert.throws(() => guard.explain('frobnicate' as 'read', dir), TypeError);
  } finally {
    cleanup();
  }
});

test('check throws the error explain describes', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir);
    guard.check('read', path.join(dir, 'x'));
    assert.equal(errorCode(() => guard.check('write', path.join(dir, 'x'))), 'permission-missing');
  } finally {
    cleanup();
  }
});

test('errors carry code, op, paths, errno and a readable message', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    const missing = path.join(dir, 'missing.txt');
    try {
      guard.readSync(missing);
      assert.fail('expected an error');
    } catch (error) {
      assert.ok(error instanceof FsGuardError);
      assert.ok(error instanceof Error);
      assert.equal(error.name, 'FsGuardError');
      assert.equal(error.code, 'not-found');
      assert.equal(error.op, 'read');
      // Errors carry the normalized input N, not the resolved path (spec 7); the runner's temp
      // directory can be an 8.3 spelling (RUNNER~1) that resolution would expand.
      assert.equal(error.path, path.resolve(missing));
      assert.match(error.message, /^fsguard: read .*missing\.txt: not found$/);
    }
    fs.writeFileSync(path.join(dir, 'a'), 'a');
    fs.writeFileSync(path.join(dir, 'b'), 'b');
    try {
      guard.renameSync(path.join(dir, 'a'), path.join(dir, 'b'));
      assert.fail('expected an error');
    } catch (error) {
      assert.ok(error instanceof FsGuardError);
      assert.equal(error.code, 'already-exists');
      assert.ok(error.target?.endsWith('b'));
    }
    try {
      guard.renameSync(path.join(dir, 'a'), path.join(dir, 'no', 'such', 'dir'));
    } catch (error) {
      assert.ok(error instanceof FsGuardError);
      assert.equal(error.code, 'not-found');
    }
    try {
      guard.createDirSync(path.join(dir, 'a', 'b'));
    } catch (error) {
      assert.ok(error instanceof FsGuardError);
      assert.ok(['not-a-directory', 'not-found'].includes(error.code));
    }
  } finally {
    cleanup();
  }
});

test('safeJoin and guard.join', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, 'read-only', { name: 'r' });
    const joined = guard.join('r', 'a/b', 'c.txt');
    assert.equal(joined, path.join(fs.realpathSync.native(dir), 'a', 'b', 'c.txt'));
    assert.equal(errorCode(() => safeJoin(dir, '../x')), 'parent-reference');
    assert.equal(errorCode(() => guard.join('nope', 'x')), 'invalid-policy');
  } finally {
    cleanup();
  }
});

test('policy files resolve relative roots against their directory and expand variables', () => {
  const { dir, cleanup } = sandbox();
  const envName = 'FSGUARD_NODE_UNIT_VAR';
  try {
    fs.mkdirSync(path.join(dir, 'data'));
    fs.mkdirSync(path.join(dir, 'fromvar'));
    fs.mkdirSync(path.join(dir, 'fromenv'));
    process.env[envName] = path.join(dir, 'fromenv');
    const file = path.join(dir, 'policy.json');
    fs.writeFileSync(
      file,
      JSON.stringify({
        version: 1,
        roots: [
          { name: 'data', path: 'data', perms: 'read-write', deny: ['*.key'] },
          { name: 'var', path: '${BASE}/fromvar' },
          { name: 'env', path: `\${env:${envName}}`, perms: ['read', 'create'] },
        ],
        deny: ['secret'],
        max_delete_files: 7,
        require_marker: true,
        trash_dir: 'data/.trash',
      }),
    );
    const guard = Guard.fromPolicyFile(file, { BASE: dir });
    const roots = guard.listRoots();
    assert.deepEqual(
      roots.map((root) => [root.name, root.path, root.perms]),
      [
        ['data', fs.realpathSync.native(path.join(dir, 'data')), [...READ_WRITE]],
        ['var', fs.realpathSync.native(path.join(dir, 'fromvar')), ['read']],
        ['env', fs.realpathSync.native(path.join(dir, 'fromenv')), ['read', 'create']],
      ],
    );
    assert.equal(guard.maxDeleteFiles, 7);
    assert.equal(guard.requireMarker, true);
    assert.equal(errorCode(() => guard.writeSync(path.join(dir, 'data', 'secret'), 'x')), 'denied-by-pattern');
    guard.writeSync(path.join(dir, 'data', 'a.txt'), 'a');
    guard.deleteFileSync(path.join(dir, 'data', 'a.txt'));
    assert.equal(fs.readdirSync(path.join(dir, 'data', '.trash')).length, 1);
    assert.match(fs.readdirSync(path.join(dir, 'data', '.trash'))[0] ?? '', /^\d{8}T\d{6}Z-[0-9a-f]{6}-a\.txt$/);
    assert.equal(errorCode(() => Guard.fromPolicyFile(path.join(dir, 'missing.json'))), 'invalid-policy');
    assert.equal(errorCode(() => Guard.fromPolicy('{not json')), 'invalid-policy');
  } finally {
    delete process.env[envName];
    cleanup();
  }
});

test('setTrashDir needs a root that grants create', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, 'read-only');
    assert.equal(errorCode(() => guard.setTrashDir(path.join(dir, 'trash'))), 'invalid-policy');
    assert.equal(errorCode(() => guard.setTrashDir(os.tmpdir())), 'invalid-policy');
  } finally {
    cleanup();
  }
});

test('the trash cannot receive itself or a tree containing it', () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'data', '.trash'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'data', 'a.txt'), 'a');
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    guard.setTrashDir(path.join(dir, 'data', '.trash'));
    assert.equal(errorCode(() => guard.deleteDirSync(path.join(dir, 'data', '.trash'))), 'root-protected');
    assert.equal(errorCode(() => guard.deleteTreeSync(path.join(dir, 'data'), { contentsOnly: true })), 'root-protected');
    assert.equal(guard.explain('delete_tree', path.join(dir, 'data')).code, 'root-protected');
    assert.ok(fs.existsSync(path.join(dir, 'data', 'a.txt')));
    guard.deleteDirSync(path.join(dir, 'data', '.trash'), { permanent: true });
    assert.equal(fs.existsSync(path.join(dir, 'data', '.trash')), false);
  } finally {
    cleanup();
  }
});

test('read-only files are deleted, trashed and dry-run deleted like any other (spec 6.4)', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const readOnly = (rel: string) => {
      const file = path.join(dir, ...rel.split('/'));
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, rel);
      fs.chmodSync(file, 0o444);
      return file;
    };
    const dry = new Guard({ dryRun: true });
    dry.addRoot(dir, 'read-write');
    dry.deleteFileSync(readOnly('dry/a.txt'));
    assert.deepEqual(await dry.deleteTree(path.join(dir, 'dry')), { files: 1, dirs: 1, bytes: 9 });
    assert.ok(fs.existsSync(path.join(dir, 'dry', 'a.txt')));

    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    guard.setTrashDir(path.join(dir, '.trash'));
    guard.deleteFileSync(readOnly('t/one.txt'));
    await guard.deleteFile(readOnly('t/two.txt'));
    assert.equal(fs.readdirSync(path.join(dir, '.trash')).length, 2);
    readOnly('t/sub/three.txt');
    guard.deleteTreeSync(path.join(dir, 't'));
    assert.equal(fs.readdirSync(path.join(dir, '.trash')).length, 3);

    guard.deleteFileSync(readOnly('p/one.txt'), { permanent: true });
    await guard.deleteFile(readOnly('p/two.txt'), { permanent: true });
    readOnly('p/sub/three.txt');
    fs.writeFileSync(path.join(dir, 'p', 'sub', '.fsguard-owned'), 'fsguard-owned:fsguard\n');
    fs.chmodSync(path.join(dir, 'p', 'sub', '.fsguard-owned'), 0o444);
    assert.deepEqual(await guard.deleteTree(path.join(dir, 'p', 'sub'), { permanent: true, contentsOnly: true }), {
      files: 2,
      dirs: 0,
      bytes: 15 + MARKER_BYTES,
    });
    guard.deleteDirSync(path.join(dir, 'p', 'sub'), { permanent: true });
    guard.deleteTreeSync(path.join(dir, 'dry'), { permanent: true });
    assert.deepEqual(fs.readdirSync(path.join(dir, 'p')), []);
    assert.equal(fs.existsSync(path.join(dir, 'dry')), false);
  } finally {
    cleanup();
  }
});

test('quota usage is rescanned by refreshUsage', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    guard.addRoot(dir, 'read-write', { name: 'q', quotaBytes: 10 });
    guard.writeSync(path.join(dir, 'a'), '12345');
    fs.writeFileSync(path.join(dir, 'external'), '12345');
    assert.equal(guard.refreshUsage('q'), 10);
    assert.equal(errorCode(() => guard.writeSync(path.join(dir, 'b'), '1')), 'quota-exceeded');
    assert.equal(guard.explain('write', path.join(dir, 'b')).code, 'allowed');
    fs.writeFileSync(path.join(dir, 'more'), '1');
    guard.refreshUsage('q');
    assert.equal(guard.explain('write', path.join(dir, 'b')).code, 'quota-exceeded');
    assert.equal(errorCode(() => guard.openSync(path.join(dir, 'c'), 'w')), 'quota-exceeded');
  } finally {
    cleanup();
  }
});

test('nodePermissionFlags maps permissions to Node permission-model flags', () => {
  const { dir, cleanup } = sandbox();
  try {
    fs.mkdirSync(path.join(dir, 'ro'));
    fs.mkdirSync(path.join(dir, 'rw'));
    fs.mkdirSync(path.join(dir, 'wo'));
    const guard = new Guard();
    guard.addRoot(path.join(dir, 'ro'));
    guard.addRoot(path.join(dir, 'rw'), 'read-write');
    guard.addRoot(path.join(dir, 'wo'), ['create']);
    const real = (name: string) => fs.realpathSync.native(path.join(dir, name));
    assert.deepEqual(guard.nodePermissionFlags({ extraRead: ['/app'] }), [
      '--permission',
      `--allow-fs-read=${real('ro')}`,
      `--allow-fs-read=${real('rw')}`,
      '--allow-fs-read=/app',
      `--allow-fs-write=${real('rw')}`,
      `--allow-fs-write=${real('wo')}`,
    ]);
    const report = guard.applyKernelSandbox();
    assert.equal(report.applied, false);
    assert.match(report.reason, /permission model/);
  } finally {
    cleanup();
  }
});

test('atomic writes keep the permission bits of the replaced file', { skip: IS_WINDOWS ? 'POSIX permission bits' : false }, () => {
  const { dir, cleanup } = sandbox();
  try {
    const file = path.join(dir, 'secret.cfg');
    fs.writeFileSync(file, 'old');
    fs.chmodSync(file, 0o600);
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    guard.writeSync(file, 'new');
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  } finally {
    cleanup();
  }
});

test('a parent replaced by a link between check and use is detected', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const root = path.join(dir, 'root');
    const outside = path.join(dir, 'outside');
    fs.mkdirSync(path.join(root, 'sub'), { recursive: true });
    fs.mkdirSync(outside);
    const guard = new Guard();
    guard.addRoot(root, 'read-write');
    let armed = true;
    guard.onEvent(() => {
      if (armed) {
        armed = false;
        fs.renameSync(path.join(root, 'sub'), path.join(root, 'moved'));
        linkDir(outside, path.join(root, 'sub'));
      }
    });
    assert.equal(errorCode(() => guard.writeSync(path.join(root, 'sub', 'f.txt'), 'x')), 'race-detected');
    assert.deepEqual(fs.readdirSync(outside), []);
    // Junctions are removed with rmdir, POSIX symlinks with unlink.
    (IS_WINDOWS ? fs.rmdirSync : fs.unlinkSync)(path.join(root, 'sub'));
    fs.renameSync(path.join(root, 'moved'), path.join(root, 'sub'));
    armed = true;
    assert.equal(await asyncErrorCode(() => guard.append(path.join(root, 'sub', 'g.txt'), 'x')), 'race-detected');
    assert.deepEqual(fs.readdirSync(outside), []);
  } finally {
    cleanup();
  }
});

test('a file replaced between check and use is detected', async () => {
  const { dir, cleanup } = sandbox();
  try {
    const file = path.join(dir, 'a.txt');
    fs.writeFileSync(file, 'checked');
    const guard = new Guard();
    guard.addRoot(dir, 'read-write');
    // Rename over the file instead of deleting it first, so the new file cannot reuse the inode.
    const swap = () => {
      fs.writeFileSync(path.join(dir, 'other.txt'), 'replacement');
      fs.renameSync(path.join(dir, 'other.txt'), file);
    };
    guard.onEvent(swap);
    assert.equal(errorCode(() => guard.readSync(file)), 'race-detected');
    assert.equal(await asyncErrorCode(() => guard.read(file)), 'race-detected');
    assert.equal(errorCode(() => guard.appendSync(file, '!')), 'race-detected');
    assert.equal(errorCode(() => guard.deleteFileSync(file)), 'race-detected');
    guard.onEvent(undefined);
    assert.equal(fs.readFileSync(file, 'utf8'), 'replacement');
  } finally {
    cleanup();
  }
});

test('delete_tree never follows a link that replaces a directory after the scan', () => {
  const { dir, cleanup } = sandbox();
  try {
    const root = path.join(dir, 'root');
    const outside = path.join(dir, 'outside');
    fs.mkdirSync(path.join(root, 'victim', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(root, 'victim', 'sub', 'x.txt'), 'x');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'precious.txt'), 'precious');
    const guard = new Guard();
    guard.addRoot(root, 'read-write');
    guard.onEvent(() => {
      fs.renameSync(path.join(root, 'victim', 'sub'), path.join(root, 'stash'));
      linkDir(outside, path.join(root, 'victim', 'sub'));
    });
    guard.deleteTreeSync(path.join(root, 'victim'));
    assert.equal(fs.readFileSync(path.join(outside, 'precious.txt'), 'utf8'), 'precious');
    assert.equal(fs.existsSync(path.join(root, 'victim')), false);
  } finally {
    cleanup();
  }
});

test('a root registered through a link resolves to its target', () => {
  const { dir, cleanup } = sandbox();
  try {
    const real = path.join(dir, 'real');
    fs.mkdirSync(real);
    fs.writeFileSync(path.join(real, 'f.txt'), 'f');
    linkDir(real, path.join(dir, 'alias'));
    const guard = new Guard();
    guard.addRoot(path.join(dir, 'alias'), 'read-write');
    assert.equal(guard.listRoots()[0]?.path, fs.realpathSync.native(real));
    assert.equal(guard.readTextSync(path.join(dir, 'alias', 'f.txt')), 'f');
    assert.equal(errorCode(() => guard.deleteTreeSync(path.join(dir, 'alias'))), 'outside-roots');
  } finally {
    cleanup();
  }
});

test('registration errors are invalid-policy', () => {
  const { dir, cleanup } = sandbox();
  try {
    const guard = new Guard();
    assert.equal(errorCode(() => guard.addRoot(path.join(dir, 'missing'))), 'invalid-policy');
    assert.equal(errorCode(() => guard.addRoot(dir, ['read', 'fly'] as never)), 'invalid-policy');
    assert.equal(errorCode(() => guard.addRoot(dir, 'read-only', { deny: [''] })), 'invalid-policy');
    fs.writeFileSync(path.join(dir, 'f'), '');
    assert.equal(errorCode(() => guard.addRoot(path.join(dir, 'f'), 'read-write', { backup: true })), 'invalid-policy');
    guard.addRoot(path.join(dir, 'made', 'here'), 'read-only', { create: true });
    assert.ok(fs.statSync(path.join(dir, 'made', 'here')).isDirectory());
    assert.equal(errorCode(() => guard.removeRoot('nope')), 'invalid-policy');
  } finally {
    cleanup();
  }
});

test('the ESM and CommonJS entry points both load', async () => {
  // The package name resolves to the built output through the "exports" map (self-reference).
  const name = 'fsguard';
  const esm = (await import(name)) as typeof import('../src/index.js');
  const cjs = createRequire(import.meta.url)(name) as typeof esm;
  for (const mod of [esm, cjs]) {
    assert.equal(typeof mod.Guard, 'function');
    assert.equal(typeof mod.safeJoin, 'function');
    assert.equal(typeof mod.FsGuardError, 'function');
    assert.deepEqual(mod.READ_ONLY, ['read']);
  }
  assert.notEqual(esm.Guard, cjs.Guard);
});

// Spec 8: an in-place modification must keep its name until the link count is read. libuv can
// only deny all sharing, so on Windows a writing handle locks its file completely until closed.
test('writing handles keep their file unshared on Windows', { skip: IS_WINDOWS ? false : 'share modes exist only on Windows' }, async () => {
  const { dir, cleanup } = sandbox();
  try {
    const root = path.join(dir, 'root');
    fs.mkdirSync(root);
    const file = path.join(root, 'a.txt');
    const moved = path.join(root, 'b.txt');
    const outside = path.join(dir, 'outside.txt');
    fs.writeFileSync(file, 'inside');
    fs.linkSync(file, outside);
    const guard = new Guard();
    guard.addRoot(root, 'read-write');
    const writing = ['r+', 'w', 'a', 'x'] as const;
    for (const mode of ['r+', 'w', 'a'] as const) {
      assert.equal(errorCode(() => fs.closeSync(guard.openSync(file, mode))), 'hard-link', mode);
    }
    fs.unlinkSync(outside);
    const busy = (error: NodeJS.ErrnoException) => error.code === 'EBUSY' || error.code === 'EPERM';
    for (const mode of writing) {
      if (mode === 'x') {
        fs.unlinkSync(file);
      }
      const fd = guard.openSync(file, mode);
      try {
        assert.throws(() => fs.unlinkSync(file), busy, `${mode}: unlink`);
        assert.throws(() => fs.renameSync(file, moved), busy, `${mode}: rename`);
        assert.throws(() => fs.readFileSync(file), busy, `${mode}: other readers are locked out too`);
        assert.equal(errorCode(() => guard.deleteFileSync(file)), 'io-error', mode);
        assert.equal(errorCode(() => guard.renameSync(file, moved)), 'io-error', mode);
        assert.equal(fs.lstatSync(file).nlink, 1, `${mode}: metadata stays readable`);
      } finally {
        fs.closeSync(fd);
      }
      assert.ok(fs.existsSync(file), mode);
      assert.equal(fs.existsSync(moved), false, mode);
    }
    const handle = await guard.open(file, 'a');
    try {
      assert.throws(() => fs.unlinkSync(file), busy, 'promise API: unlink');
      assert.throws(() => fs.renameSync(file, moved), busy, 'promise API: rename');
    } finally {
      await handle.close();
    }
    // Reading keeps full sharing: both names can go while a reader is open.
    fs.linkSync(file, outside);
    const reader = guard.openSync(file, 'r');
    try {
      fs.unlinkSync(outside);
      fs.unlinkSync(file);
    } finally {
      fs.closeSync(reader);
    }
    assert.equal(fs.existsSync(file), false);
  } finally {
    cleanup();
  }
});
