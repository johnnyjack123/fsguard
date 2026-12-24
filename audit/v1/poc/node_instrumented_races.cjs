// Deterministic demonstration of the Node.js namespace-operation windows (spec "checked" level).
// The attacker's swap is injected right before the guard's own fs call (instrumented scheduler),
// i.e. this shows what happens when a concurrent attacker wins the race. Everything happens in a
// fresh %TEMP%\fsguard-audit-* sandbox; the "outside" folder is a decoy created here.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Guard } = require('../../../node/dist/cjs/index.js');

const IS_WIN = process.platform === 'win32';

function sandbox() {
  const S = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-audit-'));
  fs.mkdirSync(path.join(S, 'root', 't', 'sub'), { recursive: true });
  fs.mkdirSync(path.join(S, 'decoy', 'e'), { recursive: true });
  fs.mkdirSync(path.join(S, 'stash'));
  fs.writeFileSync(path.join(S, 'root', 't', 'sub', 'f.txt'), 'INSIDE');
  fs.writeFileSync(path.join(S, 'root', 't', 'src.txt'), 'SRC');
  fs.writeFileSync(path.join(S, 'decoy', 'f.txt'), 'DECOY');
  fs.mkdirSync(path.join(S, 'root', 't', 'sub', 'e'));
  return S;
}

// Replaces root/t/sub by a link to the decoy (junction on Windows, symlink elsewhere).
function swap(S) {
  const sub = path.join(S, 'root', 't', 'sub');
  fs.renameSync(sub, path.join(S, 'stash', 'sub.real'));
  fs.symlinkSync(path.join(S, 'decoy'), sub, IS_WIN ? 'junction' : 'dir');
}

function decoyState(S) {
  const d = path.join(S, 'decoy');
  const out = {};
  for (const n of fs.readdirSync(d).sort()) {
    const p = path.join(d, n);
    out[n] = fs.lstatSync(p).isDirectory() ? '<dir>' : fs.readFileSync(p, 'utf8');
  }
  return out;
}

function cleanup(S) {
  const sub = path.join(S, 'root', 't', 'sub');
  try { if (fs.lstatSync(sub).isSymbolicLink()) fs.unlinkSync(sub); } catch { /* gone */ }
  fs.rmSync(S, { recursive: true, force: true });
}

// Runs `action` with `fs[fnName]` instrumented: the first call whose first argument passes
// `match` performs the swap before the real call.
function scenario(name, fnName, match, action) {
  const S = sandbox();
  const g = Guard.fromPolicy({ version: 1, roots: [{ path: path.join(S, 'root'), perms: 'read-write' }] }, {});
  const original = fs[fnName];
  let fired = false;
  fs[fnName] = function (...args) {
    if (!fired && match(String(args[0]), args)) {
      fired = true;
      swap(S);
    }
    return original.apply(this, args);
  };
  let result;
  try {
    action(g, S);
    result = 'ok';
  } catch (e) {
    result = `${e.code || e.name}: ${e.message}`;
  } finally {
    fs[fnName] = original;
  }
  const before = { e: '<dir>', 'f.txt': 'DECOY' };
  const after = decoyState(S);
  const damaged = JSON.stringify(after) !== JSON.stringify(before);
  console.log(`${damaged ? 'ESCAPE' : 'safe  '} ${name}: guard returned ${result}`);
  console.log(`        decoy before ${JSON.stringify(before)} after ${JSON.stringify(after)}`);
  cleanup(S);
}

const P = (S, ...p) => path.join(S, 'root', 't', ...p);

scenario('delete_file (unlink after the last check)', 'unlinkSync', (p) => p.endsWith('f.txt'),
  (g, S) => g.deleteFileSync(P(S, 'sub', 'f.txt'), { permanent: true }));

scenario('delete_tree of t (unlink of a file inside sub)', 'unlinkSync', (p) => p.endsWith('f.txt'),
  (g, S) => g.deleteTreeSync(P(S), { permanent: true }));

scenario('delete_tree of t (rmdir of an emptied subfolder)', 'rmdirSync', (p) => p.endsWith(path.sep + 'e'),
  (g, S) => g.deleteTreeSync(P(S), { permanent: true }));

scenario('delete_dir (rmdir after the last check)', 'rmdirSync', (p) => p.endsWith(path.sep + 'e'),
  (g, S) => g.deleteDirSync(P(S, 'sub', 'e'), { permanent: true }));

scenario('rename, destination parent swapped (overwrite)', 'renameSync', (p, a) => String(a[1]).endsWith('f.txt'),
  (g, S) => g.renameSync(P(S, 'src.txt'), P(S, 'sub', 'f.txt'), { overwrite: true }));

scenario('rename, source parent swapped', 'renameSync', (p) => p.endsWith('f.txt'),
  (g, S) => g.renameSync(P(S, 'sub', 'f.txt'), P(S, 'moved.txt')));

scenario('create_dir', 'mkdirSync', (p) => p.endsWith('nd'),
  (g, S) => g.createDirSync(P(S, 'sub', 'nd')));

scenario('write (create, non-atomic)', 'openSync', (p) => p.endsWith('new.txt'),
  (g, S) => g.writeSync(P(S, 'sub', 'new.txt'), 'PWNED', { atomic: false }));

scenario('write (atomic, commit rename)', 'renameSync', (p, a) => String(a[1]).endsWith('f.txt'),
  (g, S) => g.writeSync(P(S, 'sub', 'f.txt'), 'PWNED'));

scenario('copy (destination commit rename)', 'renameSync', (p, a) => String(a[1]).endsWith('c.txt'),
  (g, S) => g.copySync(P(S, 'src.txt'), P(S, 'sub', 'c.txt')));
