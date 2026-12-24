// Backup between two file roots whose folder is no root (spec 10.3): does Node.js create a
// temporary file in the folder outside the roots? Watches the folder during the write.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Guard } = require('../../../node/dist/cjs/index.js');

const S = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-audit-'));
const A = path.join(S, 'A');
fs.mkdirSync(A);
fs.writeFileSync(path.join(A, 'f.txt'), 'one');
fs.writeFileSync(path.join(A, 'f.txt.bak'), 'old');
const g = Guard.fromPolicy({ version: 1, roots: [
  { path: path.join(A, 'f.txt'), perms: 'read-write' },
  { path: path.join(A, 'f.txt.bak'), perms: 'read-write' },
] }, {});
const seen = new Set();
const origOpen = fs.openSync;
fs.openSync = function (p, ...rest) {
  seen.add(path.basename(String(p)));
  return origOpen.call(this, p, ...rest);
};
const ino = () => fs.statSync(path.join(A, 'f.txt.bak'), { bigint: true }).ino;
const before = ino();
const step = (label, fn) => {
  try { console.log(`${label}: ${JSON.stringify(fn() ?? 'ok')}`); } catch (e) { console.log(`${label}: ${e.code}`); }
};
step('write f.txt backup', () => g.writeSync(path.join(A, 'f.txt'), 'two', { backup: true }));
fs.openSync = origOpen;
console.log('files opened by the guard:', [...seen].join(', '));
console.log('backup inode changed:', before !== ino());
step('read f.txt.bak', () => g.readSync(path.join(A, 'f.txt.bak')).toString());
step('write f.txt.bak directly', () => g.writeSync(path.join(A, 'f.txt.bak'), 'direct'));
step('write f.txt backup again', () => g.writeSync(path.join(A, 'f.txt'), 'three', { backup: true }));
console.log('folder:', fs.readdirSync(A).join(', '));
fs.rmSync(S, { recursive: true, force: true });
