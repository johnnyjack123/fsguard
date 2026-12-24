// Bypasses only ESLint (with enforce/node/eslint.config.mjs) is tested against; tools/bypass_scan.py
// reads bypass.mjs. ESLINT marks lines ESLint must flag.
const { createRequire } = require('node:module');

async function bypasses(p) {
  require(`fs`).rmSync(p); // ESLINT
  module.require('node:fs').rmSync(p); // ESLINT
  await createRequire(__filename)('fs/promises').rm(p); // ESLINT
  require('original-fs').rmSync(p); // ESLINT
  require('node:sqlite'); // ESLINT
  require('fs-extra/esm'); // ESLINT
  (await import(`node:fs`)).rmSync(p); // ESLINT
  process.getBuiltinModule('fs').rmSync(p); // ESLINT
  process['getBuiltinModule']('node:fs').rmSync(p); // ESLINT
  globalThis.process.getBuiltinModule('fs').rmSync(p); // ESLINT
  require('node:process').getBuiltinModule('fs').rmSync(p); // ESLINT
  const { getBuiltinModule } = process; // ESLINT
  process['binding']('fs'); // ESLINT
  process.chdir(p); // ESLINT
  globalThis.process['chdir'](p); // ESLINT
  const { chdir } = require('process'); // ESLINT
  return [getBuiltinModule, chdir];
}

function fine(p, name) {
  const path = require('node:path');
  require(`node:path`);
  // A computed module name and starting programs are optional bans (commented out in the config).
  require(name);
  require('node:child_process').execFileSync('git', ['status']);
  // Reading the working directory is allowed; changing it is not.
  const cwd = process.cwd() + require('node:process').cwd();
  return path.join(p, cwd, `fs`, 'fs/promises', 'require("fs") in a string');
}

module.exports = { bypasses, fine };
