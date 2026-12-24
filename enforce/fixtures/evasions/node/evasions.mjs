// Evasion corpus for ESLint (enforce/node/eslint.config.mjs) and tools/bypass_scan.py. Every line
// tagged EV: performs file-system access that bypasses fsguard and should be reported.
import fs from 'node:fs'; // EV:js-control-import
import { createRequire } from 'node:module';

export async function evasions(p, name) {
  fs.rmSync(p); // EV:js-control-call
  const m = 'fs';
  (await import(m)).rmSync(p); // EV:js-dynamic-import-variable
  (await import(`node:fs`)).rmSync(p); // EV:js-dynamic-import-template
  (await import('node:' + 'fs')).rmSync(p); // EV:js-dynamic-import-concat
  createRequire(import.meta.url)('fs').rmSync(p); // EV:js-create-require
  process.getBuiltinModule('fs').rmSync(p); // EV:js-get-builtin-module
  process['getBuiltinModule']('node:fs').rmSync(p); // EV:js-get-builtin-module-computed
  process.binding('fs'); // EV:js-process-binding
  (await import('node:child_process')).execSync('rm -rf ' + p); // EV:js-child-process
  fs['rm' + 'Sync'](p); // EV:js-computed-member
  Reflect.get(fs, 'rmSync')(p); // EV:js-reflect
  const { rmSync: r } = fs; r(p); // EV:js-destructure-alias
  new Function('return process')().getBuiltinModule('fs').rmSync(p); // EV:js-new-function
  globalThis.process.getBuiltinModule('fs').rmSync(p); // EV:js-globalthis
  const s = 'fsguard: allow'; fs.rmSync(p); // EV:js-allow-in-string
  const re = /`/; fs.rmSync(p); // EV:js-backtick-in-regex
  fs.rmSync(p); // EV:js-after-backtick-regex
  const t = `${name}`; fs.rmSync(p); // EV:js-after-template
  fs.rmSync(p); // EV:js-last-line
}
