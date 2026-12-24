// Option objects are checked at run time: JavaScript callers have no compiler that rejects a
// misspelled key, and an ignored `dryrun` or `trashDir` would delete for real (spec, Appendix A).
import { FsGuardError, type Op } from './errors.js';

/** Valid keys of each option object, in the camelCase spelling of this package. */
export const OPTION_KEYS = {
  guard: ['dryRun', 'requireMarker', 'markerId', 'maxDeleteFiles', 'maxDeleteBytes', 'deny'],
  root: ['name', 'deny', 'quotaBytes', 'create', 'backup', 'allowFilesystemRoot'],
  write: ['atomic', 'overwrite', 'createParents', 'backup', 'fsync'],
  append: ['create'],
  createDir: ['parents', 'existOk', 'marker'],
  overwrite: ['overwrite'],
  delete: ['permanent'],
  deleteTree: ['permanent', 'maxFiles', 'maxBytes', 'requireMarker', 'contentsOnly', 'missingOk'],
  confinement: ['classes', 'skip', 'workDir', 'keep', 'maxTreeFiles'],
  kernelSandbox: ['restrictReads', 'required'],
  permissionFlags: ['extraRead', 'extraWrite'],
} as const;

/** Settings that exist, but not as an option of the guard's constructor. */
const GUARD_HINTS: Readonly<Record<string, string>> = {
  trashdir: 'set the trash directory with guard.setTrashDir()',
  temp: 'enable the temp root with guard.enableTemp()',
  roots: 'register roots with guard.addRoot() or build the guard with Guard.fromPolicy()',
  onevent: 'install the audit hook with guard.onEvent()',
  hook: 'install the audit hook with guard.onEvent()',
};

function squash(key: string): string {
  return key.replace(/[_-]/g, '').toLowerCase();
}

function distance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      current[j] = Math.min((previous[j] as number) + 1, (current[j - 1] as number) + 1, (previous[j - 1] as number) + cost);
    }
    previous = current;
  }
  return previous[b.length] as number;
}

/** The valid key a misspelled one most likely meant, if any is close enough. */
export function closestKey(key: string, valid: readonly string[]): string | undefined {
  const wanted = squash(key);
  const exact = valid.find((name) => squash(name) === wanted);
  if (exact !== undefined) {
    return exact;
  }
  let best: { name: string; score: number } | undefined;
  for (const name of valid) {
    const score = distance(wanted, squash(name));
    if (score <= Math.max(1, Math.floor(name.length / 3)) && (best === undefined || score < best.score)) {
      best = { name, score };
    }
  }
  return best?.name;
}

/**
 * Throws `invalid-policy` if `options` is not an object or has a key outside `valid`; the message
 * names the closest valid key. `undefined` stands for "no options".
 */
export function checkOptions(op: Op, path: string, options: unknown, valid: readonly string[], kind = 'option'): void {
  if (options === undefined) {
    return;
  }
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new FsGuardError('invalid-policy', op, path, { detail: `the ${kind}s must be an object` });
  }
  for (const key of Object.keys(options)) {
    if ((valid as readonly string[]).includes(key)) {
      continue;
    }
    const hint = valid === OPTION_KEYS.guard ? GUARD_HINTS[squash(key)] : undefined;
    const close = hint === undefined ? closestKey(key, valid) : undefined;
    const advice =
      hint !== undefined
        ? `; ${hint}`
        : close !== undefined
          ? ` (did you mean ${JSON.stringify(close)}?)`
          : `; valid ${kind}s: ${valid.join(', ')}`;
    throw new FsGuardError('invalid-policy', op, path, { detail: `unknown ${kind} ${JSON.stringify(key)}${advice}` });
  }
}
