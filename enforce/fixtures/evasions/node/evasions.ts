// TypeScript evasions; every line tagged EV: should be reported.
import * as fs from 'node:fs'; // EV:ts-import
import type { Stats } from 'node:fs';

export function wipe(p: string): Stats | undefined {
  fs.rmSync(p); // EV:ts-call
  const x = <string>p; fs.rmSync(x); // EV:ts-angle-cast
  return undefined;
}
