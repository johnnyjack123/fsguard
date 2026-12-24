// Platform layer of the Node.js guard: identities, verified directory references and the opens
// that act on what the decision checked (spec section 8).
//
// Node.js has no openat/unlinkat/renameat. Where the platform offers a path that names a directory
// by what it is rather than where it is, the guard uses it:
//   - Linux: /proc/self/fd/<fd>/<name>, where <fd> is a directory opened one component at a time
//     with O_NOFOLLOW from a root whose identity was checked (the kernel resolves the magic link to
//     the opened directory itself, like openat(fd, name)). Race-free for every operation.
//   - macOS 11 and later: namespace calls (unlink, rename, mkdir, rmdir) use /.vol/<dev>/<ino>/<name>
//     (volfs). The kernel translates it into the directory's current path and looks that up, so a
//     link swapped into that path during the lookup is still followed: the window shrinks to the
//     kernel's lookup, the level stays "checked" (D12). Opens, and the walk from the root, use the
//     canonical path with O_NOFOLLOW_ANY (volfs paths reject that flag with EINVAL), which refuses
//     a link anywhere in the path, and compare the opened identity with the volfs entry.
// Elsewhere (Windows, or when neither is usable) directories are addressed by their canonical path
// and re-verified around each call: the "checked" level of spec 8 for namespace operations. Content
// opens are verified on the handle: macOS refuses every link with O_NOFOLLOW_ANY, Windows compares
// identities before and after the open.
//
// Windows additionally pins the directories a namespace call works in (see PathDir.pin): NTFS
// refuses to rename a directory while a file below it is open, so an open pin file keeps the
// directory and its ancestors in place, and a junction cannot be swapped in.
import * as fs from 'node:fs';
import { randomBytes } from 'node:crypto';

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

/** macOS: /.vol/<dev>/<ino> finds a directory by its identity (see the header for its limit). */
export function hasVolfs(): boolean {
  if (volfs === undefined) {
    volfs = false;
    if (IS_MAC && process.env.FSGUARD_NODE_NO_VOLFS !== '1' && oNoFollowAny() !== 0) {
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

/** How namespace operations are protected on this machine. */
export function namespaceLevel(): 'race-free' | 'checked' {
  return hasProcFd() ? 'race-free' : 'checked';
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
  /**
   * False for the parent of a file root that no directory root covers: the guard creates nothing
   * there, not even a pin file (spec 6.2, 8).
   */
  pins?: boolean;
}

/** A verified reference to a directory through which its entries are addressed. */
export interface DirRef {
  /** Canonical path of the directory (for messages and the path-based levels). */
  readonly path: string;
  readonly dev: bigint;
  readonly ino: bigint;
  /** True if every call through {@link entry} acts on this very directory (Linux /proc). */
  readonly raceFree: boolean;
  /** True if entries are addressed through the directory's identity rather than its path. */
  readonly byIdentity: boolean;
  /** Path that addresses the entry `name` of this directory. */
  entry(name: string): string;
  /** Path through which the entry `name` is opened (see {@link openSpec}). */
  openPath(name: string): string;
  /** Throws {@link RaceError} if the directory is no longer where it was (path-based levels). */
  verify(): void;
  /** Opens a subdirectory without following a link; undefined if it does not exist. */
  child(name: string): DirRef | undefined;
  /**
   * Keeps the directory where it is until the pin is released (Windows); a no-op where entries
   * are already addressed through the directory's identity or no pin can be created.
   */
  pin(): Pin;
  close(): void;
}

/** A held pin; `name` is the pin file's entry in the directory, if one was created. */
export interface Pin {
  readonly name: string | undefined;
  release(): void;
}

const NO_PIN: Pin = { name: undefined, release() {} };

// libuv's Windows open flags (uv/win.h): UV_FS_O_TEMPORARY is _O_TEMPORARY (the file is deleted when
// its handle closes, wherever it is by then) and UV_FS_O_EXLOCK opens with share mode 0 (nobody
// else can open, rename or delete the file meanwhile). Node.js passes numeric flags through.
const UV_FS_O_TEMPORARY = 0x40;
const UV_FS_O_EXLOCK = 0x10000000;
const PIN_PATTERN = /^\.fsguard-pin-[0-9a-f]{16}\.tmp$/;

/**
 * Extra open flags of an in-place modification (spec 8). On Windows nobody may remove or rename
 * the opened name before its link count is read, or a hard link removed right after the open would
 * make the count read 1 while the write goes into a file outside the roots. libuv offers no share
 * mode that denies only deletion, so this denies all sharing: other programs cannot even read the
 * file while it is open (they get EBUSY). Elsewhere it adds nothing.
 */
export const IN_PLACE = IS_WINDOWS ? UV_FS_O_EXLOCK : 0;

/** Whether `name` is the name of a pin file (which disappears by itself). */
export function isPinName(name: string): boolean {
  return PIN_PATTERN.test(name);
}

/** Pins several directories (each identity once); releases in reverse order. */
export function pinAll(dirs: readonly DirRef[]): Pin {
  const held: Pin[] = [];
  const seen: DirRef[] = [];
  try {
    for (const dir of dirs) {
      if (seen.some((other) => sameIdentity(other, dir))) {
        continue;
      }
      seen.push(dir);
      held.push(dir.pin());
    }
  } catch (error) {
    held.reverse().forEach((pin) => pin.release());
    throw error;
  }
  return {
    name: undefined,
    release() {
      held.reverse().forEach((pin) => pin.release());
    },
  };
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * rmdir that waits for released pin files: a file deleted on close can linger in its directory
 * while a scanner still has it open, and the directory then reports ENOTEMPTY for a moment.
 */
export function removeDir(path: string): void {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.rmdirSync(path);
      return;
    } catch (error) {
      const code = errnoOf(error);
      if (!IS_WINDOWS || attempt >= 50 || (code !== 'ENOTEMPTY' && code !== 'EBUSY' && code !== 'EPERM')) {
        throw error;
      }
      let names: string[];
      try {
        names = fs.readdirSync(path);
      } catch {
        throw error;
      }
      if (names.length === 0 ? code === 'EPERM' : !names.every(isPinName)) {
        throw error;
      }
      sleepSync(20);
    }
  }
}

function joinName(dir: string, name: string): string {
  const sep = IS_WINDOWS ? '\\' : '/';
  return dir.endsWith(sep) ? dir + name : dir + sep + name;
}

/** macOS rejects O_NOFOLLOW together with O_NOFOLLOW_ANY (EINVAL); the latter implies the former. */
function noFollowFlags(any: boolean): number {
  const flag = any ? oNoFollowAny() : 0;
  return flag !== 0 ? flag : O_NOFOLLOW;
}

function openDirFd(path: string, noFollow: boolean, noFollowAny = false): number | undefined {
  try {
    return fs.openSync(path, C.O_RDONLY | O_DIRECTORY | (noFollow ? noFollowFlags(noFollowAny) : 0));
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
  readonly byIdentity = true;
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

  /** The `/proc/self/fd` path of the directory's descriptor. */
  get procPath(): string {
    return this.base;
  }

  entry(name: string): string {
    return `${this.base}/${name}`;
  }

  openPath(name: string): string {
    return this.entry(name);
  }

  verify(): void {}

  pin(): Pin {
    return NO_PIN;
  }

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

/**
 * macOS: namespace calls address entries through volfs; opens use the canonical path with
 * O_NOFOLLOW_ANY and are compared with the volfs entry (see the header).
 */
class VolDir implements DirRef {
  readonly raceFree = false;
  readonly byIdentity = true;

  constructor(
    readonly path: string,
    readonly dev: bigint,
    readonly ino: bigint,
  ) {}

  entry(name: string): string {
    return `/.vol/${this.dev}/${this.ino}/${name}`;
  }

  openPath(name: string): string {
    return joinName(this.path, name);
  }

  /** The canonical path must still lead, without any link, to this directory. */
  verify(): void {
    let fd: number;
    try {
      fd = fs.openSync(this.path, C.O_RDONLY | O_DIRECTORY | oNoFollowAny());
    } catch (error) {
      const code = errnoOf(error);
      if (code === 'ELOOP' || code === 'ENOENT' || code === 'ENOTDIR') {
        throw new RaceError(`${this.path} changed`);
      }
      throw error;
    }
    try {
      if (!sameIdentity(fs.fstatSync(fd, { bigint: true }), this)) {
        throw new RaceError(`${this.path} is no longer the checked directory`);
      }
    } finally {
      fs.closeSync(fd);
    }
  }

  pin(): Pin {
    return NO_PIN;
  }

  child(name: string): DirRef | undefined {
    const path = joinName(this.path, name);
    const fd = openDirFd(path, true, true);
    if (fd === undefined) {
      return undefined;
    }
    try {
      const st = fs.fstatSync(fd, { bigint: true });
      const via = lstatOrUndefined(this.entry(name));
      if (via === undefined || !sameIdentity(via, st)) {
        throw new RaceError(`${path} is not the entry of the checked directory`);
      }
      return new VolDir(path, st.dev, st.ino);
    } finally {
      fs.closeSync(fd);
    }
  }

  close(): void {}
}

/** Windows and fallbacks: a directory addressed by its canonical path and re-verified. */
class PathDir implements DirRef {
  readonly raceFree = false;
  readonly byIdentity = false;

  constructor(
    readonly path: string,
    readonly dev: bigint,
    readonly ino: bigint,
    private readonly chain: readonly Anchor[],
    private readonly pins = true,
  ) {}

  entry(name: string): string {
    return joinName(this.path, name);
  }

  openPath(name: string): string {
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

  /**
   * Windows: creates `.fsguard-pin-<random>.tmp` in the directory, opened delete-on-close and
   * unshared, and checks that it is reachable through the verified chain. While it is open NTFS
   * refuses to rename the directory or any ancestor, nobody can move the pin away, and the
   * directory cannot be removed, so paths below it keep naming the checked directory. A pin that
   * landed elsewhere (the directory was swapped while it was created) vanishes when it is closed.
   * Where no pin can be created (no create right, read-only volume) or none may be (the parent of
   * a file root), the caller's verification before and after each call remains.
   */
  pin(): Pin {
    if (!IS_WINDOWS) {
      return NO_PIN;
    }
    this.verify();
    if (!this.pins) {
      // Nothing is created next to a file root; the verification around each call remains.
      return NO_PIN;
    }
    for (let attempt = 0; attempt < 5; attempt++) {
      const name = `.fsguard-pin-${randomBytes(8).toString('hex')}.tmp`;
      let fd: number;
      try {
        fd = fs.openSync(this.entry(name), C.O_CREAT | C.O_EXCL | C.O_RDWR | UV_FS_O_TEMPORARY | UV_FS_O_EXLOCK, 0o600);
      } catch (error) {
        const code = errnoOf(error);
        if (code === 'EEXIST') {
          continue;
        }
        if (code === 'ENOENT' || code === 'ENOTDIR') {
          throw new RaceError(`${this.path} disappeared`);
        }
        return NO_PIN;
      }
      try {
        const st = fs.fstatSync(fd, { bigint: true });
        this.verify();
        const now = lstatOrUndefined(this.entry(name));
        if (now === undefined || !sameIdentity(now, st)) {
          throw new RaceError(`${this.path} was replaced while it was pinned`);
        }
      } catch (error) {
        closeQuietly(fd);
        throw error;
      }
      let held = true;
      return {
        name,
        release() {
          if (held) {
            held = false;
            closeQuietly(fd);
          }
        },
      };
    }
    return NO_PIN;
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
    const dir = new PathDir(path, st.dev, st.ino, [...this.chain, { path: this.path, dev: this.dev, ino: this.ino }], this.pins);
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
    dir.verify();
  } else {
    const st = lstatOrUndefined(anchor.path);
    if (st === undefined) {
      throw new RaceError(`${anchor.path} no longer exists`);
    }
    dir = new PathDir(anchor.path, st.dev, st.ino, [], anchor.pins !== false);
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
  const extra = O_NONBLOCK | noFollowFlags(!dir.raceFree && IS_MAC);
  return { path: dir.openPath(name), flags: flags | extra };
}

/**
 * Checks an opened descriptor against the entry it was meant to open. Race-free references
 * already guarantee it; otherwise the identity of the handle must equal the entry of the checked
 * directory, and the directory must not have moved, both before and after the comparison.
 */
export function verifyOpened(dir: DirRef, name: string, stat: Stat): void {
  if (dir.raceFree) {
    return;
  }
  dir.verify();
  const now = lstatOrUndefined(dir.entry(name));
  if (now === undefined || now.isSymbolicLink() || !sameIdentity(now, stat)) {
    throw new RaceError(`${dir.entry(name)} changed while it was opened`);
  }
  dir.verify();
}

/**
 * Checks that the name an in-place modification opened still names the opened file (spec 8,
 * "Hard links on POSIX"): a process may hard-link an outside file into the directory and remove
 * the link right after the open, leaving the handle with a link count of 1. On Linux the
 * directory's lock is taken by removing a name that does not exist, which waits for a removal in
 * progress until it has dropped the name, and then the descriptor's `/proc` path must still name an
 * entry of the directory that was not removed. On macOS the name is looked up again and must be the
 * opened file with a link count of 1 (Node.js has no `fcntl(F_GETPATH)`).
 */
export function checkOpenedName(dir: DirRef, name: string, fd: number): void {
  if (IS_MAC && !dir.raceFree) {
    // After the link count on the handle: the name must still be the file's only name. Without
    // fcntl, Node.js cannot ask which name the handle has; one link under the opened name leaves
    // no name outside the roots.
    const now = lstatOrUndefined(dir.entry(name));
    const opened = fs.fstatSync(fd, { bigint: true });
    if (now === undefined || now.isSymbolicLink() || !sameIdentity(now, opened) || now.nlink !== 1n) {
      throw new RaceError(`${joinName(dir.path, name)} was removed, moved or linked while it was opened`);
    }
    return;
  }
  if (!IS_LINUX || !(dir instanceof ProcDir)) {
    return;
  }
  const parent = dir.procPath;
  let removed = true;
  try {
    fs.unlinkSync(`${parent}/.fsguard-lock-${randomBytes(16).toString('hex')}`);
  } catch (error) {
    if (errnoOf(error) !== 'ENOENT') {
      throw new RaceError(`cannot lock ${dir.path}: ${(error as Error).message}`);
    }
    removed = false;
  }
  if (removed) {
    throw new RaceError(`a lock name existed in ${dir.path}`);
  }
  let base: Buffer;
  try {
    base = fs.readlinkSync(parent, { encoding: 'buffer' });
  } catch (error) {
    // /proc was there when the directory was opened (ProcDir); renaming the directory's ancestors
    // can push its path past PATH_MAX (ENAMETOOLONG). Fails closed.
    throw new RaceError(`cannot read the path of ${dir.path}: ${(error as Error).message}`);
  }
  const prefix = base.length === 1 && base[0] === 0x2f ? base : Buffer.concat([base, Buffer.from('/')]);
  let actual: Buffer;
  try {
    actual = fs.readlinkSync(`/proc/self/fd/${fd}`, { encoding: 'buffer' });
  } catch (error) {
    throw new RaceError(`cannot read the path of ${joinName(dir.path, name)}: ${(error as Error).message}`);
  }
  // The component itself is not compared: a case-insensitive directory may report another
  // spelling. A removed name carries the suffix " (deleted)".
  const component = actual.subarray(prefix.length);
  const opened = Buffer.from(name, 'utf8');
  const gone = component.toString('latin1').endsWith(' (deleted)') && !component.equals(opened);
  if (!actual.subarray(0, prefix.length).equals(prefix) || component.length === 0 || component.includes(0x2f) || gone) {
    throw new RaceError(`${joinName(dir.path, name)} was removed or moved while it was opened`);
  }
}

/** Opens the entry `name` of `dir` synchronously and verifies the handle (spec 8). */
export function openEntrySync(dir: DirRef, name: string, flags: number, mode = 0o666): Opened {
  if (!dir.raceFree) {
    dir.verify();
  }
  // A new file must be created in the checked directory, not behind a swapped-in junction.
  const pin = (flags & C.O_CREAT) !== 0 ? dir.pin() : NO_PIN;
  try {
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
  } finally {
    pin.release();
  }
}

/** Removes an entry this guard just created and that turned out to be in the wrong place. */
export function discardCreated(dir: DirRef, name: string, identity: { dev: bigint; ino: bigint }, isDir: boolean): void {
  let pin = NO_PIN;
  try {
    pin = dir.pin();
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
  } finally {
    pin.release();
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
