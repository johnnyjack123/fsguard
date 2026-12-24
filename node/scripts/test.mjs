// Runs the compiled tests; lists the files itself because `node --test <dir>` differs between Node 20 and 22+.
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const testDir = fileURLToPath(new URL('../dist/tests/test/', import.meta.url));
const files = readdirSync(testDir)
  .filter((name) => name.endsWith('.test.js'))
  .sort()
  .map((name) => join(testDir, name));
// The spec reporter prints the tests' stdout unchanged, so the FSGUARD-CONFORMANCE lines of the
// conformance runner reach the CI log as written. Node 20 would pick TAP for a non-terminal,
// which prefixes them with "# " and escapes backslashes.
const result = spawnSync(process.execPath, ['--test', '--test-reporter=spec', ...files], { stdio: 'inherit' });
process.exit(result.status ?? 1);
