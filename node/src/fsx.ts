// Platform layer of the Node.js guard: identities, verified directory references and the opens
// that act on what the decision checked (spec section 8).
//
// Node.js has no openat/unlinkat/renameat. Where the platform offers a path that names a directory
// by what it is rather than where it is, the guard uses it and is race-free relative to that
// directory:
//   - Linux: /proc/self/fd/<fd>/<name>, where <fd> is a directory opened one component at a time
//     with O_NOFOLLOW from a root whose identity was checked (the kernel resolves the magic link to
//     the opened directory itself, like openat(fd, name)).
//   - macOS: /.vol/<dev>/<ino>/<name> (volfs), which looks the directory up by its identity.
// Elsewhere (Windows, or when neither is usable) directories are addressed by their canonical path
// and re-verified around each call: the "checked" level of spec 8 for namespace operations. Content
// opens are verified on the handle: macOS refuses every link with O_NOFOLLOW_ANY, Windows compares
// identities before and after the open.
import * as fs from 'node:fs';

export const IS_WINDOWS = process.platform === 'win32';
export const IS_MAC = process.platform === 'darwin';
export const IS_LINUX = process.platform === 'linux';

const C = fs.constants;
/** Windows has no O_NOFOLLOW; there the handle is verified after opening instead. */
export const O_NOFOLLOW = C.O_NOFOLLOW ?? 0;
export const O_NONBLOCK = C.O_NONBLOCK ?? 0;
export const O_DIRECTORY = C.O_DIRECTORY ?? 0;

export type Stat = fs.BigIntStats;
export type EntryKind = 'file' | 'dir' | 'link' | 'other';

/** The file system changed between the decision and the use (spec 7, `race-detected`). */
export class RaceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RaceError';
  }
}

export function errnoOf(error: unknown): string | undefined {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' ? code : undefined;
}

/** lstat without following a final link; undefined if the entry does not exist. */
export function lstatOrUndefined(path: string): Stat | undefined {
  try {
    return fs.lstatSync(path, { bigint: true });
  } catch (error) {
    const code = errnoOf(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return undefined;
    }
    throw error;
  }
}

/** stat following links; undefined if the path or a link's target does not exist. */
export function statOrUndefined(path: string): Stat | undefined {
  try {
    return fs.statSync(path, { bigint: true });
  } catch (error) {
    const code = errnoOf(error);
    if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'ELOOP' || code === 'EINVAL' || code === 'EACCES' || code === 'EPERM') {
      return undefined;
    }
    throw error;
  }
}

export function kindOf(stat: Stat | fs.Stats): EntryKind {
  if (stat.isSymbolicLink()) {
    return 'link';
  }
  if (stat.isDirectory()) {
    return 'dir';
  }
  return stat.isFile() ? 'file' : 'other';
}

export function sameIdentity(a: { dev: bigint; ino: bigint }, b: { dev: bigint; ino: bigint }): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

// ------------------------------------------------------------------------------------------------
// Capabilities, probed once

let procFd: boolean | undefined;

/** Linux: /proc/self/fd paths resolve to the opened directory (procfs is mounted and usable). */
export function hasProcFd(): boolean {
  if (procFd === undefined) {
    procFd = false;
    if (IS_LINUX) {
      let fd: number | undefined;
      try {
        fd = fs.openSync('/', C.O_RDONLY | O_DIRECTORY);
        const viaProc = fs.statSync(`/proc/self/fd/${fd}`, { bigint: true });
        const direct = fs.fstatSync(fd, { bigint: true });
        procFd = sameIdentity(viaProc, direct) && viaProc.isDirectory();
      } catch {
        procFd = false;
      } finally {
        if (fd !== undefined) {
          fs.closeSync(fd);
        }
      }
    }
  }
  return procFd;
}

// macOS 11 and later: O_NOFOLLOW_ANY makes open fail with ELOOP if any component is a link.
const MAC_O_NOFOLLOW_ANY = 0x20000000;
let noFollowAny: number | undefined;

/** The O_NOFOLLOW_ANY flag if the kernel honours it, otherwise 0. */
export function oNoFollowAny(): number {
  if (noFollowAny === undefined) {
    noFollowAny = 0;
    if (IS_MAC) {
      // /tmp is a symbolic link on every macOS; a kernel that knows the flag refuses to open it.
      let fd: number | undefined;
      try {
        fd = fs.openSync('/tmp', C.O_RDONLY | MAC_O_NOFOLLOW_ANY);
      } catch (error) {
        if (errnoOf(error) === 'ELOOP') {
          noFollowAny = MAC_O_NOFOLLOW_ANY;
        }
      } finally {
        if (fd !== undefined) {
          fs.closeSync(fd);
        }
      }
    }
  }
  return noFollowAny;
}

let volfs: boolean | undefined;

/** macOS: /.vol/<dev>/<ino> names a directory by its identity. */
export function hasVolfs(): boolean {
  if (volfs === undefined) {
    volfs = false;
    if (IS_MAC && process.env.FSGUARD_NODE_NO_VOLFS !== '1') {
      try {
        const real = fs.realpathSync.native(process.env.TMPDIR || '/tmp');
        const st = fs.lstatSync(real, { bigint: true });
        const via = fs.lstatSync(`/.vol/${st.dev}/${st.ino}`, { bigint: true });
        volfs = sameIdentity(st, via) && via.isDirectory();
      } catch {
        volfs = false;
      }
    }
  }
  return volfs;
}

/** How namespace operations are protected on this machine (for the README and describe()). */
export function namespaceLevel(): 'race-free' | 'checked' {
  return hasProcFd() || hasVolfs() ? 'race-free' : 'checked';
}

// ------------------------------------------------------------------------------------------------
// macOS firmlinks

let firmlinks: [string, string][] | undefined;

function loadFirmlinks(): [string, string][] {
  if (firmlinks === undefined) {
    const pairs: [string, string][] = [];
    try {
      // Lines are "<path on the system volume>\t<path relative to the data volume>".
      for (const line of fs.readFileSync('/usr/share/firmlinks', 'utf8').split('\n')) {
        const [system, data] = line.split('\t');
        if (system !== undefined && data !== undefined && system.startsWith('/') && data !== '') {
          pairs.push([system, `/System/Volumes/Data/${data}`]);
        }
      }
    } catch {
      for (const name of ['Applications', 'Library', 'Users', 'Volumes', 'cores', 'opt', 'private', 'usr/local']) {
        pairs.push([`/${name}`, `/System/Volumes/Data/${name}`]);
      }
    }
    // Longest data path first, so /usr/local wins over a shorter match.
    pairs.sort((a, b) => b[1].length - a[1].length);
    firmlinks = pairs;
  }
  return firmlinks;
}

/**
 * Maps a path below the data volume to its firmlinked spelling (/System/Volumes/Data/private/var/x
 * → /private/var/x), as fcntl(F_GETPATH) does; realpath(3) leaves it alone.
 */
export function mapFirmlinks(path: string): string {
  if (!IS_MAC || !path.startsWith('/System/Volumes/Data/')) {
    return path;
  }
  for (const [system, data] of loadFirmlinks()) {
    if (path === data || path.startsWith(`${data}/`)) {
      return system + path.slice(data.length);
    }
  }
  return path;
}

// ------------------------------------------------------------------------------------------------
// Linux mount points (bind mounts keep st_dev, so delete_tree also asks the mount table)

function unescapeMountPath(field: string): string {
  return field.replace(/\\([0-7]{3})/g, (_m, octal: string) => String.fromCharCode(parseInt(octal, 8)));
}

/** The mount points of this process's mount namespace (Linux), or undefined if unknown. */
export function readMountPoints(): Set<string> | undefined {
  if (!IS_LINUX) {
    return undefined;
  }
  try {
    const points = new Set<string>();
    for (const line of fs.readFileSync('/proc/self/mountinfo', 'latin1').split('\n')) {
      const field = line.split(' ')[4];
      if (field !== undefined) {
        // mountinfo is bytes; decode the octal escapes, then the UTF-8 of the whole path.
        points.add(Buffer.from(unescapeMountPath(field), 'latin1').toString('utf8'));
      }
    }
    return points;
  } catch {
    return undefined;
  }
}

// ------------------------------------------------------------------------------------------------
// Directory references

/** A known directory: where it is and what it is. */
export interface Anchor {
  path: string;
  dev: bigint;
  ino: bigint;
}

/** A verified reference to a directory through which its entries are addressed. */
export interface DirRef {
  /** Canonical path of the directory (for messages and the path-based levels). */
  readonly path: string;
  readonly dev: bigint;
  readonly ino: bigint;
  /** True if entries are addressed through the directory's identity, not its path. */
  readonly raceFree: boolean;
  /** Path that addresses the entry `name` of this directory. */
  entry(name: string): string;
  /** Throws {@link RaceError} if the directory is no longer where it was (path-based levels). */
  verify(): void;
  /** Opens a subdirectory without following a link; undefined if it does not exist. */
  child(name: string): DirRef | undefined;
  close(): void;
}

function joinName(dir: string, name: string): string {
  const sep = IS_WINDOWS ? '\\' : '/';
  return dir.endsWith(sep) ? dir + name : dir + sep + name;
}

function openDirFd(path: string, noFollow: boolean): number | undefined {
  try {
    return fs.openSync(path, C.O_RDONLY | O_DIRECTORY | (noFollow ? O_NOFOLLOW : 0));
  } catch (error) {
    const code = errnoOf(error);
    if (code === 'ENOENT') {
      return undefined;
    }
    if (code === 'ELOOP' || code === 'ENOTDIR' || code === 'EMLINK') {
      const stat = lstatOrUndefined(path);
      if (stat === undefined) {
        return undefined;
      }
      if (stat.isSymbolicLink()) {
        throw new RaceError(`${path} is a link`);
      }
      throw error;
    }
    throw error;
  }
}

/** Linux: a directory descriptor addressed through /proc/self/fd. */
class ProcDir implements DirRef {
  readonly raceFree = true;
  readonly dev: bigint;
  readonly ino: bigint;
  private fd: number | undefined;

  constructor(
    fd: number,
    readonly path: string,
  ) {
    this.fd = fd;
    const st = fs.fstatSync(fd, { bigint: true });
    this.dev = st.dev;
    this.ino = st.ino;
  }

  private get base(): string {
    if (this.fd === undefined) {
      throw new Error('fsguard: directory reference used after close');
    }
    return `/proc/self/fd/${this.fd}`;
  }

  entry(name: string): string {
    return `${this.base}/${name}`;
  }

  verify(): void {}

  child(name: string): DirRef | undefined {
    const fd = openDirFd(this.entry(name), true);
    return fd === undefined ? undefined : new ProcDir(fd, joinName(this.path, name));
  }

  close(): void {
    if (this.fd !== undefined) {
      const fd = this.fd;
      this.fd = undefined;
      fs.closeSync(fd);
    }
  }
}

/** macOS: a directory addressed through volfs by its identity. */
class VolDir implements DirRef {
  readonly raceFree = true;

  constructor(
    readonly path: string,
    readonly dev: bigint,
    readonly ino: bigint,
  ) {}

  entry(name: string): string {
    return `/.vol/${this.dev}/${this.ino}/${name}`;
  }

  verify(): void {}

  child(name: string): DirRef | undefined {
    const fd = openDirFd(this.entry(name), true);
    if (fd === undefined) {
      return undefined;
    }
    try {
      const st = fs.fstatSync(fd, { bigint: true });
      return new VolDir(joinName(this.path, name), st.dev, st.ino);
    } finally {
      fs.closeSync(fd);
    }
  }

  close(): void {}
}

/** Windows and fallbacks: a directory addressed by its canonical path and re-verified. */
class PathDir implements DirRef {
  readonly raceFree = false;

  constructor(
    readonly path: string,
    readonly dev: bigint,
    readonly ino: bigint,
    private readonly chain: readonly Anchor[],
  ) {}

  entry(name: string): string {
    return joinName(this.path, name);
  }

  verify(): void {
    for (const link of [...this.chain, { path: this.path, dev: this.dev, ino: this.ino }]) {
      const st = lstatOrUndefined(link.path);
      if (st === undefined || st.isSymbolicLink() || !st.isDirectory() || !sameIdentity(st, link)) {
        throw new RaceError(`${link.path} changed`);
      }
    }
  }

  child(name: string): DirRef | undefined {
    const path = this.entry(name);
    const st = lstatOrUndefined(path);
    if (st === undefined) {
      return undefined;
    }
    if (st.isSymbolicLink()) {
      throw new RaceError(`${path} is a link`);
    }
    if (!st.isDirectory()) {
      const error = new Error(`not a directory: ${path}`) as NodeJS.ErrnoException;
      error.code = 'ENOTDIR';
      throw error;
    }
    const dir = new PathDir(path, st.dev, st.ino, [...this.chain, { path: this.path, dev: this.dev, ino: this.ino }]);
    this.verify();
    return dir;
  }

  close(): void {}
}

/**
 * Opens a reference to the directory `anchor` (whose identity the guard knows) and walks `rest`
 * below it without following links. Returns the deepest directory reached and the number of
 * components of `rest` that existed.
 */
export function openDir(anchor: Anchor, rest: readonly string[]): { dir: DirRef; reached: number } {
  let dir: DirRef;
  if (hasProcFd()) {
    // Links above a root are allowed (spec 2), so the root itself is opened by path; its identity
    // then proves it is the root.
    const fd = openDirFd(anchor.path, false);
    if (fd === undefined) {
      throw new RaceError(`${anchor.path} no longer exists`);
    }
    dir = new ProcDir(fd, anchor.path);
  } else if (hasVolfs()) {
    dir = new VolDir(anchor.path, anchor.dev, anchor.ino);
  } else {
    const st = lstatOrUndefined(anchor.path);
    if (st === undefined) {
      throw new RaceError(`${anchor.path} no longer exists`);
    }
    dir = new PathDir(anchor.path, st.dev, st.ino, []);
  }
  if (!sameIdentity(dir, anchor)) {
    dir.close();
    throw new RaceError(`${anchor.path} is no longer the directory that was registered`);
  }
  let reached = 0;
  try {
    for (const name of rest) {
      const next = dir.child(name);
      if (next === undefined) {
        break;
      }
      dir.close();
      dir = next;
      reached += 1;
    }
  } catch (error) {
    dir.close();
    throw error;
  }
  return { dir, reached };
}

// ------------------------------------------------------------------------------------------------
// Opening files through a directory reference

/** What an opened file turned out to be. */
export interface Opened {
  fd: number;
  stat: Stat;
}

function closeQuietly(fd: number): void {
  try {
    fs.closeSync(fd);
  } catch {
    // Already failing; the descriptor is gone either way.
  }
}

/** Flags and path for opening the entry `name` of `dir` without following a link. */
export function openSpec(dir: DirRef, name: string, flags: number): { path: string; flags: number } {
  let extra = O_NOFOLLOW | O_NONBLOCK;
  if (!dir.raceFree && IS_MAC) {
    extra |= oNoFollowAny();
  }
  return { path: dir.entry(name), flags: flags | extra };
}

/**
 * Checks an opened descriptor against the entry it was meant to open. Race-free references and
 * O_NOFOLLOW_ANY already guarantee it; on the path-based levels the identity of the handle must
 * equal the entry at the checked path, and the directory must not have moved, both before and
 * after the comparison.
 */
export function verifyOpened(dir: DirRef, name: string, stat: Stat): void {
  if (dir.raceFree || (IS_MAC && oNoFollowAny() !== 0)) {
    return;
  }
  dir.verify();
  const now = lstatOrUndefined(dir.entry(name));
  if (now === undefined || now.isSymbolicLink() || !sameIdentity(now, stat)) {
    throw new RaceError(`${dir.entry(name)} changed while it was opened`);
  }
  dir.verify();
}

/** Opens the entry `name` of `dir` synchronously and verifies the handle (spec 8). */
export function openEntrySync(dir: DirRef, name: string, flags: number, mode = 0o666): Opened {
  if (!dir.raceFree) {
    dir.verify();
  }
  const spec = openSpec(dir, name, flags);
  const fd = fs.openSync(spec.path, spec.flags, mode);
  try {
    const stat = fs.fstatSync(fd, { bigint: true });
    verifyOpened(dir, name, stat);
    return { fd, stat };
  } catch (error) {
    closeQuietly(fd);
    throw error;
  }
}

/** Removes an entry this guard just created and that turned out to be in the wrong place. */
export function discardCreated(dir: DirRef, name: string, identity: { dev: bigint; ino: bigint }, isDir: boolean): void {
  try {
    const path = dir.entry(name);
    const st = lstatOrUndefined(path);
    if (st !== undefined && sameIdentity(st, identity)) {
      if (isDir) {
        fs.rmdirSync(path);
      } else {
        fs.unlinkSync(path);
      }
    }
  } catch {
    // Best effort: the race is reported either way.
  }
}

/**
 * Windows: true if a directory entry is a name-surrogate reparse point that `fs.lstat` reports as
 * a plain directory (a volume mount point, a junction to a volume GUID path). Such an entry
 * resolves somewhere other than itself.
 */
export function redirects(path: string, expected: string): boolean {
  if (!IS_WINDOWS) {
    return false;
  }
  try {
    return fs.realpathSync.native(path).toLowerCase() !== expected.toLowerCase();
  } catch {
    return true;
  }
}
