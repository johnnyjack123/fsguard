// Deliberate bypasses for the enforcement tests. BYPASS marks lines both ESLint with
// enforce/node/eslint.config.mjs and tools/bypass_scan.py must flag.
import { writeFileSync } from 'node:fs'; // BYPASS
import * as fsp from 'fs/promises'; // BYPASS
import rimraf from 'rimraf'; // BYPASS
import path from 'node:path';

const fs = require('fs'); // BYPASS
const lazy = await import('node:fs/promises'); // BYPASS

export function bypasses(p) {
  writeFileSync(p, 'x');
  fs.rmSync(p, { recursive: true });
  return [fsp, rimraf, lazy];
}

export function fine(p) {
  return path.join(p, 'fs', 'promises') + 'require("fs") in a string is fine';
}
