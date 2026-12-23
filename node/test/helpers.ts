import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

/** Walks up from `start` to the directory that holds `conformance/vectors`. */
export function findRepoRoot(start: string): string {
  let dir = start;
  for (;;) {
    if (fs.existsSync(path.join(dir, 'conformance', 'vectors'))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      throw new Error(`conformance/vectors not found above ${start}`);
    }
    dir = parent;
  }
}

/** Deletes a test directory without ever following a link or junction. */
export function removeTree(target: string): void {
  const stat = fs.lstatSync(target, { throwIfNoEntry: false });
  if (stat === undefined) {
    return;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    if (stat.isFile() && (stat.mode & 0o200) === 0) {
      // Clear the read-only attribute or mode that test setups may leave behind.
      fs.chmodSync(target, 0o644);
    }
    try {
      fs.unlinkSync(target);
    } catch (error) {
      // Windows removes directory symlinks with rmdir.
      if (stat.isSymbolicLink()) {
        fs.rmdirSync(target);
      } else {
        throw error;
      }
    }
    return;
  }
  for (const name of fs.readdirSync(target)) {
    removeTree(path.join(target, name));
  }
  fs.rmdirSync(target);
}

/** A fresh directory in the system temp directory, removed by the returned function. */
export function sandbox(): { dir: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-unit-'));
  return { dir, cleanup: () => removeTree(dir) };
}
