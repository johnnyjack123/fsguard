// Node.js on Windows: what an EXLOCK in-place open (share mode 0) means for other programs and for
// the guard itself. Runs in a fresh fsguard-audit-* temp folder.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Guard } = require('../../../node/dist/cjs/index.js');

const S = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-audit-'));
const log = path.join(S, 'root', 'app.log');
fs.mkdirSync(path.dirname(log));
fs.writeFileSync(log, 'start\n');
const g = Guard.fromPolicy({ version: 1, roots: [{ path: path.join(S, 'root'), perms: 'read-write' }] }, {});

function attempt(label, fn) {
  try {
    fn();
    console.log(`${label}: ok`);
  } catch (e) {
    console.log(`${label}: ${e.code} (${String(e.message).split(':').slice(-2).join(':').trim()})`);
  }
}

// 1. Another program holds the file open for reading with full sharing, as a log viewer does
//    (tail -f, Get-Content -Wait). A plain read-only fd from Node itself stands in for it.
const reader = fs.openSync(log, 'r');
attempt('appendSync while another handle reads the file', () => g.appendSync(log, 'entry\n'));
attempt('writeSync atomic:false while another handle reads', () => g.writeSync(log, 'x\n', { atomic: false }));
attempt('writeSync atomic (default) while another handle reads', () => g.writeSync(log, 'y\n'));
fs.closeSync(reader);
attempt('appendSync after the reader closed', () => g.appendSync(log, 'entry\n'));

// 2. A writing handle from the guard is open: other readers and the guard's own read.
const fd = g.openSync(log, 'a');
attempt('fs.readFileSync by another reader while guard holds openSync(a)', () => fs.readFileSync(log));
attempt('guard.readSync while guard holds openSync(a)', () => g.readSync(log));
fs.closeSync(fd);

// 3. A second process that keeps the file open (child Python with default sharing).
const child = spawn(process.env.PYTHON || 'python', ['-c', `import time;f=open(r'''${log}''','rb');print('open',flush=True);time.sleep(3)`]);
child.stdout.once('data', () => {
  attempt('appendSync while another process has the file open', () => g.appendSync(log, 'entry\n'));
  child.on('exit', () => {
    attempt('appendSync after that process exited', () => g.appendSync(log, 'entry\n'));
    fs.rmSync(S, { recursive: true, force: true });
  });
});
