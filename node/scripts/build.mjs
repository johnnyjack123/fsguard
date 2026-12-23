// Builds the ESM and CommonJS outputs (and, with --tests, the compiled tests).
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const nodeDir = fileURLToPath(new URL('..', import.meta.url));
const tsc = createRequire(import.meta.url).resolve('typescript/bin/tsc');

function tscProject(name) {
  const result = spawnSync(process.execPath, [tsc, '-p', join(nodeDir, name)], { stdio: 'inherit' });
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

const dist = join(nodeDir, 'dist');
rmSync(dist, { recursive: true, force: true });
tscProject('tsconfig.esm.json');
tscProject('tsconfig.cjs.json');
// The package is "type": "module"; this marker makes Node load the CommonJS build as CommonJS.
mkdirSync(join(dist, 'cjs'), { recursive: true });
writeFileSync(join(dist, 'cjs', 'package.json'), '{\n  "type": "commonjs"\n}\n');

if (process.argv.includes('--tests')) {
  
  tscProject('tsconfig.test.json');
}
