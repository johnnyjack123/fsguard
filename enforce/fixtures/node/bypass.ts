// TypeScript forms for ESLint with enforce/node/eslint.config.mjs and typescript-eslint's parser.
// ESLINT marks lines ESLint must flag; tools/bypass_scan.py reads bypass.mjs.
import * as fs from 'node:fs'; // ESLINT
import type { Stats } from 'node:fs';
import { type Dirent } from 'fs';
import fsp = require('fs/promises'); // ESLINT
import type fsTypes = require('fs');
import path from 'node:path';
import nodeProcess, { chdir, getBuiltinModule as builtinModule } from 'node:process'; // ESLINT

export { rmSync } from 'node:fs'; // ESLINT
export type { PathLike } from 'fs';

export async function bypasses(p: string): Promise<Stats | undefined> {
  fs.rmSync(p);
  await fsp.rm(<string>p);
  const lazy: typeof import('node:fs') = await import(`node:fs`); // ESLINT
  const builtin = process.getBuiltinModule('fs') as typeof fsTypes; // ESLINT
  chdir(p);
  builtinModule('fs');
  return lazy.statSync(p) ?? builtin.statSync(p);
}

export function fine(entry: Dirent): string {
  // Reading the working directory is allowed; changing it is not.
  return path.join(nodeProcess.cwd(), entry.name, 'fs');
}
