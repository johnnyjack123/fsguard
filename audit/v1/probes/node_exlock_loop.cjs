// Counts transient io-errors of Node.js in-place appends on Windows (EXLOCK) over many appends,
// e.g. from scanners or indexers that briefly open the file. Fresh fsguard-audit-* temp folder.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Guard } = require('../../../node/dist/cjs/index.js');

const S = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-audit-'));
fs.mkdirSync(path.join(S, 'root'));
const g = Guard.fromPolicy({ version: 1, roots: [{ path: path.join(S, 'root'), perms: 'read-write' }] }, {});
const n = Number(process.argv[2] || 2000);
const errors = {};
for (let i = 0; i < n; i++) {
  const f = path.join(S, 'root', `log${i % 20}.txt`);
  try {
    g.appendSync(f, `entry ${i}\n`);
  } catch (e) {
    errors[e.code] = (errors[e.code] || 0) + 1;
  }
}
console.log(`appends ${n}, errors ${JSON.stringify(errors)}`);
fs.rmSync(S, { recursive: true, force: true });
