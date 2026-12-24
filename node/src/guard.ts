import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as os from 'node:os';
import * as nodePath from 'node:path';
import { randomBytes } from 'node:crypto';
import { FsGuardError, describeCode, fromSystemError, type DecisionCode, type ErrorCode, type Op } from './errors.js';
import { checkOptions, OPTION_KEYS } from './options.js';
import {
  IN_PLACE,
  IS_LINUX,
  IS_WINDOWS,
  RaceError,
  checkOpenedName,
  discardCreated,
  errnoOf,
  kindOf,
  lstatOrUndefined,
  openDir,
  openEntrySync,
  openSpec,
  pinAll,
  readMountPoints,
  redirects,
  removeDir,
  sameIdentity,
  verifyOpened,
  type Anchor,
  type DirRef,
  type EntryKind,
  type Pin,
  type Stat,
} from './fsx.js';
import { checkWindowsComponent, formatPath, joinPath, parseTrusted, safeJoin, type ParsedPath } from './paths.js';
import { compilePattern, foldParts, isMarkerName, patternDenies, type DenyPattern } from './patterns.js';
import { parsePerms, sortPerms, type Perm, type PermsInput } from './perms.js';
import { MARKER_ID, parsePolicy } from './policy.js';
import { PathRejected, Resolver, canonicalize, comps, foldedComps, type Resolved, type RootEntry } from './resolver.js';

/** Name of the ownership marker file (spec 10.2). */
export const MARKER_NAME = '.fsguard-owned';

const C = fs.constants;
const DEFAULT_MAX_DELETE_FILES = 10_000;
const DEFAULT_MAX_DELETE_BYTES = 1024 * 1024 * 1024;
const DEFAULT_MARKER_ID = 'fsguard';
const COPY_CHUNK = 1024 * 1024;
const NULL_DEVICE = IS_WINDOWS ? '\\\\.\\NUL' : '/dev/null';

export type { EntryKind } from './fsx.js';

/** One entry returned by {@link Guard.listDir}. */
export interface DirEntry {
  /** The name stored in the directory. */
  name: string;
  /** The `path` argument exactly as passed, joined with `name`. */
  path: string;
  kind: EntryKind;
}

/** Result of {@link Guard.metadata}; a final link is not followed. */
export interface Metadata {
  kind: EntryKind;
  /** Size in bytes for regular files, 0 for everything else. */
  size: number;
  modified: Date;
  readonly: boolean;
}

/** What {@link Guard.deleteTree} deleted (or would delete in dry-run mode). */
export interface DeleteStats {
  /** Non-directory entries: files, links and others. */
  files: number;
  dirs: number;
  /** Total size of the regular files. */
  bytes: number;
}

/** Options of a root; see the specification, section 2. */
export interface RootOptions {
  /** Unique name used in errors, events and {@link Guard.removeRoot}. Defaults to the canonical path. */
  name?: string;
  /** Glob patterns relative to the root that are never touched. */
  deny?: readonly string[];
  /** Upper bound for the total size of regular files below a directory root. */
  quotaBytes?: number;
  /** Create the directory and its missing parents when registering. */
  create?: boolean;
  /** Keep `<name>.bak` before `write` overwrites a file. */
  backup?: boolean;
  /** Allow the root to be a file-system root (`/`, `C:\`). */
  allowFilesystemRoot?: boolean;
}

/** Guard-wide options. */
export interface GuardOptions {
  /** Check and report operations without changing the file system. */
  dryRun?: boolean;
  /** `deleteTree` deletes only directories containing a valid ownership marker. */
  requireMarker?: boolean;
  /** Id written into ownership markers (spec 10.2): 1 to 64 characters from `A–Z a–z 0–9 . _ -`. */
  markerId?: string;
  /** Circuit breaker for `deleteTree`: most non-directory entries per call (default 10 000). */
  maxDeleteFiles?: number;
  /** Circuit breaker for `deleteTree`: most bytes per call (default 1 GiB). */
  maxDeleteBytes?: number;
  /** Deny patterns added to every root. */
  deny?: readonly string[];
}

/** Options of {@link Guard.write}. */
export interface WriteOptions {
  /** Write to a temporary sibling and rename it over the target (default true). */
  atomic?: boolean;
  /** Replace an existing file (default true). */
  overwrite?: boolean;
  /** Create missing parent directories, each requiring `create` (default false). */
  createParents?: boolean;
  /** Keep `<name>.bak` of the previous content (default: the root's setting). */
  backup?: boolean;
  /** Flush data to disk before renaming (default true). */
  fsync?: boolean;
}

/** Options of {@link Guard.append}. */
export interface AppendOptions {
  /** Create a missing file (default true). */
  create?: boolean;
}

/** Options of {@link Guard.createDir}. */
export interface CreateDirOptions {
  parents?: boolean;
  existOk?: boolean;
  /** Write the ownership marker into the new directory. */
  marker?: boolean;
}

/** Options of {@link Guard.copy} and {@link Guard.rename}. */
export interface OverwriteOptions {
  overwrite?: boolean;
}

/** Options of {@link Guard.deleteFile} and {@link Guard.deleteDir}. */
export interface DeleteOptions {
  /** Delete for real even when a trash directory is configured. */
  permanent?: boolean;
}

/** Options of {@link Guard.deleteTree}. */
export interface DeleteTreeOptions extends DeleteOptions {
  maxFiles?: number;
  maxBytes?: number;
  requireMarker?: boolean;
  /** Delete the children and keep the directory. */
  contentsOnly?: boolean;
  /** Return zeros instead of failing when the path does not exist. */
  missingOk?: boolean;
}

/** Stream modes of {@link Guard.open}; `b` is accepted and ignored. */
export type OpenMode = 'r' | 'w' | 'a' | 'x' | 'r+' | 'rb' | 'wb' | 'ab' | 'xb' | 'r+b' | 'rb+';
type BaseMode = 'r' | 'w' | 'a' | 'x' | 'r+';

/** Operation names accepted by {@link Guard.explain} and {@link Guard.check}. */
export type ExplainOp =
  | 'read'
  | 'write'
  | 'append'
  | 'create_dir'
  | 'list_dir'
  | 'metadata'
  | 'exists'
  | 'copy'
  | 'rename'
  | 'delete_file'
  | 'delete_dir'
  | 'delete_tree'
  | 'open:r'
  | 'open:w'
  | 'open:a'
  | 'open:x'
  | 'open:r+'
  | 'temp_file'
  | 'temp_dir';

/** Result of {@link Guard.explain}. */
export interface Decision {
  allowed: boolean;
  code: DecisionCode;
  op: ExplainOp;
  /** Resolved path; the normalized path if it was rejected before resolution or is denied by a pattern. */
  path: string;
  target: string | undefined;
  /** Name of the governing root, if any. */
  root: string | undefined;
  required: Perm[];
  granted: Perm[];
  message: string;
}

/** Passed to the audit hook once per operation, after the decision and before the file system is touched. */
export interface GuardEvent {
  op: Op;
  path: string;
  target: string | undefined;
  allowed: boolean;
  code: DecisionCode;
  root: string | undefined;
  dryRun: boolean;
}

/**
 * Audit hook. Throwing vetoes the operation (the error propagates), and so does returning exactly
 * `false` (code `vetoed`). A hook that returns a promise is awaited by the promise API; the
 * synchronous API cannot wait for it and fails with `vetoed` without touching the file system.
 */
export type EventHook = (event: GuardEvent) => unknown;

/** A scoped grant; revoking (or disposing) unregisters its root. */
export interface Grant {
  readonly name: string;
  revoke(): void;
  [Symbol.dispose](): void;
}

/** Result of {@link Guard.applyKernelSandbox}. */
export interface SandboxReport {
  applied: boolean;
  abi: number;
  reason: string;
}

/** Description of a registered root. */
export interface RootInfo {
  name: string;
  path: string;
  isFile: boolean;
  perms: Perm[];
  deny: string[];
  quotaBytes: number | undefined;
  backup: boolean;
}

/** One root in {@link GuardDescription}. */
export interface RootDescription {
  name: string;
  /** Canonical path. */
  path: string;
  kind: 'dir' | 'file';
  perms: Perm[];
  /** The root's own deny patterns (the guard's global ones are in {@link GuardDescription.deny}). */
  deny: string[];
  quotaBytes: number | undefined;
  backup: boolean;
  /** Registered by {@link Guard.grant}. */
  grant: boolean;
  /** The guard's own temp root (spec 10.6). */
  temp: boolean;
}

/** The configuration of a guard (spec 2, `describe()`). */
export interface GuardDescription {
  roots: RootDescription[];
  dryRun: boolean;
  markerId: string;
  requireMarker: boolean;
  maxDeleteFiles: number;
  maxDeleteBytes: number;
  /** Canonical path of the trash directory, if one is set. */
  trashDir: string | undefined;
  /** Whether the temp root is enabled. */
  temp: boolean;
  /** Deny patterns added to every root. */
  deny: string[];
}

// ------------------------------------------------------------------------------------------------
// Internal types

/** Checks of spec 4.5 steps 3 to 10 for one path. */
interface SideCheck {
  /** A content operation: a link or special file in the last component is refused. */
  content: boolean;
  /** `write`, `append` or `copy` would replace the existing entry. */
  replaces: boolean;
  perms: Perm[];
  /** The operation would delete, rename or replace C if it is a directory root. */
  protectSelf: boolean;
  /** The operation would delete or move the directory C with everything below it. */
  protectTree: boolean;
  /** In-place modification of an existing file (hard-link check). */
  inPlace: boolean;
  /** Bytes added below each quota root, or undefined for no quota check. */
  quota?: ((root: RootEntry) => number) | undefined;
  /** Further deny checks (rename and trash walks). */
  extraDenied?: (() => boolean) | undefined;
  /** The trash directory must not lie inside the entry. */
  trashInside?: boolean | undefined;
}

type Role = 'source' | 'target' | 'backup' | 'trash';

/** Outcome of a decision (spec 4.5). */
interface Evaluation {
  op: Op;
  code: DecisionCode;
  source: Resolved | undefined;
  sourceN: string;
  target: Resolved | undefined;
  targetN: string | undefined;
  failing: Role;
  /** Normalized spelling of the path that failed (for the message). */
  failingN: string | undefined;
  /** The failing path is reported in its normalized spelling (rejected early or denied). */
  failingDenied: boolean;
  root: RootEntry | undefined;
  required: Perm[];
  detail?: string | undefined;
}

interface Sides {
  source?: Resolved;
  target?: Resolved;
}

class Denial extends Error {
  constructor(
    readonly code: ErrorCode,
    readonly role: Role,
    readonly resolved: Resolved | undefined,
    readonly n: string | undefined,
    readonly required: Perm[] = [],
    readonly detail?: string,
  ) {
    super(code);
  }
}

/** Where a delete moves its entry to (spec 10.5). */
interface TrashPlan {
  trash: Resolved;
  name: string;
}

/** One entry found by a tree walk. */
interface TreeEntry {
  /** Components below the top of the tree. */
  rel: string[];
  kind: EntryKind;
  size: number;
}

/** What a tree walk found. */
interface TreeScan {
  entries: TreeEntry[];
  stats: DeleteStats;
}

/** A tree walk failed: the code of the entry that stopped it. */
class TreeStop extends Error {
  constructor(
    readonly code: ErrorCode,
    readonly detail: string,
  ) {
    super(detail);
  }
}

/** A prepared write: the verified parent directory and what to do there. */
interface WritePlan {
  r: Resolved;
  dir: DirRef;
  name: string;
  replace: boolean;
  inPlace: boolean;
  fsync: boolean;
  /** Mode of the replaced file, kept by an atomic replacement. */
  mode: number | undefined;
}

function hex(bytes: number): string {
  return randomBytes(bytes).toString('hex');
}

function toBuffer(data: string | Uint8Array): Buffer {
  if (typeof data === 'string') {
    return Buffer.from(data, 'utf8');
  }
  return Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function normalizeMode(mode: OpenMode): BaseMode {
  const base = typeof mode === 'string' ? mode.replace('b', '') : '';
  if (base === 'r' || base === 'w' || base === 'a' || base === 'x' || base === 'r+') {
    return base;
  }
  throw new TypeError(`fsguard: unknown open mode ${JSON.stringify(mode)}`);
}

function writeAllSync(fd: number, buffer: Buffer): void {
  let offset = 0;
  while (offset < buffer.length) {
    offset += fs.writeSync(fd, buffer, offset, buffer.length - offset);
  }
}

function readAllSync(fd: number): Buffer {
  const chunks: Buffer[] = [];
  for (;;) {
    const chunk = Buffer.allocUnsafe(COPY_CHUNK);
    const read = fs.readSync(fd, chunk, 0, chunk.length, null);
    if (read === 0) {
      return Buffer.concat(chunks);
    }
    chunks.push(chunk.subarray(0, read));
  }
}

function copyFdSync(source: number, destination: number): void {
  const chunk = Buffer.allocUnsafe(COPY_CHUNK);
  for (;;) {
    const read = fs.readSync(source, chunk, 0, chunk.length, null);
    if (read === 0) {
      return;
    }
    writeAllSync(destination, chunk.subarray(0, read));
  }
}

function readFd(fd: number, buffer: Buffer): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.read(fd, buffer, 0, buffer.length, null, (error, read) => (error ? reject(error) : resolve(read)));
  });
}

function writeFd(fd: number, buffer: Buffer, offset: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.write(fd, buffer, offset, buffer.length - offset, null, (error, written) => (error ? reject(error) : resolve(written)));
  });
}

async function writeAllAsync(fd: number, buffer: Buffer): Promise<void> {
  let offset = 0;
  while (offset < buffer.length) {
    offset += await writeFd(fd, buffer, offset);
  }
}

async function readAllAsync(fd: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for (;;) {
    const chunk = Buffer.allocUnsafe(COPY_CHUNK);
    const read = await readFd(fd, chunk);
    if (read === 0) {
      return Buffer.concat(chunks);
    }
    chunks.push(chunk.subarray(0, read));
  }
}

async function copyFdAsync(source: number, destination: number): Promise<void> {
  const chunk = Buffer.allocUnsafe(COPY_CHUNK);
  for (;;) {
    const read = await readFd(source, chunk);
    if (read === 0) {
      return;
    }
    await writeAllAsync(destination, chunk.subarray(0, read));
  }
}

function fdCall(fd: number, call: 'fsync' | 'close'): Promise<void> {
  return new Promise((resolve, reject) => fs[call](fd, (error) => (error ? reject(error) : resolve())));
}

function closeQuietly(fd: number): void {
  try {
    fs.closeSync(fd);
  } catch {
    // The descriptor is gone either way.
  }
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (typeof value === 'object' || typeof value === 'function') && value !== null && typeof (value as { then?: unknown }).then === 'function';
}

function trashStamp(): string {
  return `${new Date().toISOString().slice(0, 19).replace(/[-:]/g, '')}Z`;
}

/** Ordinal comparison: UTF-16 code units on Windows, code points (the UTF-8 byte order) elsewhere. */
/**
 * Windows: how often and how long the guard's own in-place opens wait while another program has
 * the file open. Those opens deny all sharing (IN_PLACE), so any other handle, even a reader's,
 * makes them fail with EBUSY; a short bounded retry absorbs brief readers such as scanners.
 */
const BUSY_RETRIES = 5;
const BUSY_WAIT_MS = 10;
const BUSY_SLEEPER = new Int32Array(new SharedArrayBuffer(4));

function isBusy(error: unknown, attempt: number): boolean {
  return IS_WINDOWS && attempt < BUSY_RETRIES && errnoOf(error) === 'EBUSY';
}

function retryBusySync<T>(open: () => T): T {
  for (let attempt = 0; ; attempt++) {
    try {
      return open();
    } catch (error) {
      if (!isBusy(error, attempt)) {
        throw error;
      }
      Atomics.wait(BUSY_SLEEPER, 0, 0, BUSY_WAIT_MS);
    }
  }
}

/**
 * Opens an entry for an in-place modification. A file the decision saw missing is created
 * exclusively; if the name exists by then, something appeared after the check (spec 8), and the
 * guard never falls back to opening it.
 */
function openExclusive(dir: DirRef, name: string, flags: number, create: boolean, createMode: number): { fd: number; stat: Stat } {
  try {
    return openEntrySync(dir, name, flags, createMode);
  } catch (error) {
    if (create && errnoOf(error) === 'EEXIST') {
      throw new RaceError(`${dir.entry(name)} appeared after the check`);
    }
    throw error;
  }
}

/** Longest name a trash entry may have, in UTF-16 units (Windows) or UTF-8 bytes (POSIX). */
const NAME_LIMIT = 255;

/**
 * The name of an entry in the trash (spec 10.5): `prefix` plus `name`, shortened if needed so that
 * it stays one valid component. The extension (from the last dot that is not the first character,
 * at most 16 units) is kept, and the rest is cut without splitting a character.
 */
export function trashName(prefix: string, name: string, windows = IS_WINDOWS): string {
  const units = (text: string): number => (windows ? text.length : Buffer.byteLength(text, 'utf8'));
  if (units(prefix) + units(name) <= NAME_LIMIT) {
    return prefix + name;
  }
  const dot = name.lastIndexOf('.');
  let extension = dot > 0 ? name.slice(dot) : '';
  if (units(extension) > 16) {
    extension = '';
  }
  const stem = extension === '' ? name : name.slice(0, dot);
  const budget = NAME_LIMIT - units(prefix) - units(extension);
  let cut = '';
  let used = 0;
  // Iterating a string yields code points; an unpaired surrogate comes as one character.
  for (const character of stem) {
    const size = units(character);
    if (used + size > budget) {
      break;
    }
    cut += character;
    used += size;
  }
  return prefix + cut + extension;
}

function nameCompare(a: string, b: string): number {
  if (IS_WINDOWS) {
    return a < b ? -1 : a > b ? 1 : 0;
  }
  const ca = [...a];
  const cb = [...b];
  for (let i = 0; i < Math.min(ca.length, cb.length); i++) {
    const x = (ca[i] as string).codePointAt(0) as number;
    const y = (cb[i] as string).codePointAt(0) as number;
    if (x !== y) {
      return x - y;
    }
  }
  return ca.length - cb.length;
}

/**
 * Name of the temporary sibling of an atomic write (spec 6.2), `.<name>.fsguard-<random>.tmp`, with
 * `<name>` shortened so the whole component stays within the 255-unit limit of the file system.
 */
function tempName(name: string): string {
  const suffix = `.fsguard-${hex(6)}.tmp`;
  const budget = 255 - 1 - suffix.length;
  const units = (text: string): number => (IS_WINDOWS ? text.length : Buffer.byteLength(text, 'utf8'));
  let kept = name;
  if (units(kept) > budget) {
    const chars = [...name];
    while (chars.length > 0 && units(chars.join('')) > budget) {
      chars.pop();
    }
    kept = chars.join('');
  }
  return `.${kept}${suffix}`;
}

function listNames(dir: DirRef): string[] {
  return fs.readdirSync(dir.byIdentity ? dir.entry('.') : dir.path);
}

/** The kind of a directory entry; Windows mount points and similar redirections count as links. */
function entryKind(dir: DirRef, name: string, st: Stat): EntryKind {
  const kind = kindOf(st);
  if (IS_WINDOWS && kind === 'dir' && redirects(dir.entry(name), joinPath(dir.path, name))) {
    return 'link';
  }
  return kind;
}

function sizeOf(r: Resolved): number {
  return r.kind === 'file' && r.stat !== undefined ? Number(r.stat.size) : 0;
}

/** Every entry below a directory, without following links (quota scans, rename and trash walks). */
function scanTree(top: string): TreeScan {
  const entries: TreeEntry[] = [];
  const stats: DeleteStats = { files: 0, dirs: 1, bytes: 0 };
  const walk = (path: string, rel: string[]): void => {
    let names: string[];
    try {
      names = fs.readdirSync(path);
    } catch {
      return;
    }
    for (const name of names) {
      const child = joinPath(path, name);
      const st = lstatOrUndefined(child);
      if (st === undefined) {
        continue;
      }
      let kind = kindOf(st);
      if (IS_WINDOWS && kind === 'dir' && redirects(child, child)) {
        kind = 'link';
      }
      const size = kind === 'file' ? Number(st.size) : 0;
      entries.push({ rel: [...rel, name], kind, size });
      if (kind === 'dir') {
        stats.dirs += 1;
        walk(child, [...rel, name]);
      } else {
        stats.files += 1;
        stats.bytes += size;
      }
    }
  };
  walk(top, []);
  return { entries, stats };
}

function scanUsage(dir: string): number {
  return scanTree(dir).stats.bytes;
}

function syncDir(dir: DirRef): void {
  if (IS_WINDOWS) {
    return;
  }
  let fd: number | undefined;
  try {
    fd = fs.openSync(dir.byIdentity ? dir.entry('.') : dir.path, C.O_RDONLY);
    fs.fsyncSync(fd);
  } catch {
    // Some file systems refuse fsync on directories; the data itself is already flushed.
  } finally {
    if (fd !== undefined) {
      closeQuietly(fd);
    }
  }
}

/** Removes a non-directory entry (a Windows directory link is removed as a link). */
function unlinkEntry(dir: DirRef, name: string, kind: EntryKind): void {
  try {
    fs.unlinkSync(dir.entry(name));
  } catch (error) {
    const code = errnoOf(error);
    if (IS_WINDOWS && kind === 'link' && (code === 'EPERM' || code === 'EISDIR' || code === 'EACCES' || code === 'UNKNOWN')) {
      // Junctions and volume mount points: libuv's unlink refuses them; RemoveDirectory removes
      // the reparse point and never the contents it points to.
      fs.rmdirSync(dir.entry(name));
      return;
    }
    throw error;
  }
}

/**
 * Renames a regular file without replacing a destination that appeared after the check: a hard
 * link fails with EEXIST instead. Returns false if the destination exists.
 */
function renameNoReplace(from: string, to: string): boolean {
  try {
    fs.linkSync(from, to);
  } catch (error) {
    if (errnoOf(error) === 'EEXIST') {
      return false;
    }
    // No hard links on this file system: rename after the existence check the caller made.
    fs.renameSync(from, to);
    return true;
  }
  try {
    fs.unlinkSync(from);
  } catch (error) {
    // Undo the second name so the entry is not left in two places.
    try {
      fs.unlinkSync(to);
    } catch {
      // Nothing more can be done.
    }
    throw error;
  }
  return true;
}

const DISPOSE: typeof Symbol.dispose = Symbol.dispose ?? (Symbol.for('nodejs.dispose') as typeof Symbol.dispose);

const guardsWithTemp = new Set<Guard>();
let exitHookInstalled = false;

function installExitHook(): void {
  if (exitHookInstalled) {
    return;
  }
  exitHookInstalled = true;
  process.once('exit', () => {
    for (const guard of guardsWithTemp) {
      try {
        guard.close();
      } catch {
        // Best effort: the process is exiting.
      }
    }
  });
}

let grantCounter = 0;

// ------------------------------------------------------------------------------------------------

/**
 * A deny-by-default file-system guard. Register roots with {@link addRoot}, then perform every
 * file operation through the guard. See `spec/SPEC.md` for the exact behaviour and the README for
 * the guarantees per platform (spec 8).
 */
export class Guard {
  /** Check and report operations without changing the file system. */
  dryRun: boolean;
  /** `deleteTree` deletes only directories containing a valid ownership marker. */
  requireMarker: boolean;
  /** Circuit breaker for `deleteTree` (non-directory entries per call). */
  maxDeleteFiles: number;
  /** Circuit breaker for `deleteTree` (bytes of regular files per call). */
  maxDeleteBytes: number;

  private readonly markerIdValue: string;
  private roots: readonly RootEntry[] = [];
  private readonly globalDenySources: readonly string[];
  private readonly globalDeny: readonly DenyPattern[];
  private hook: EventHook | undefined;
  private trashInput: string | undefined;
  private tempPath: string | undefined;

  constructor(options: GuardOptions = {}) {
    const invalid = (detail: string): never => {
      throw new FsGuardError('invalid-policy', 'load_policy', '<options>', { detail });
    };
    checkOptions('load_policy', '<options>', options, OPTION_KEYS.guard);
    this.dryRun = options.dryRun ?? false;
    this.requireMarker = options.requireMarker ?? false;
    this.maxDeleteFiles = options.maxDeleteFiles ?? DEFAULT_MAX_DELETE_FILES;
    this.maxDeleteBytes = options.maxDeleteBytes ?? DEFAULT_MAX_DELETE_BYTES;
    for (const [key, value] of [
      ['maxDeleteFiles', this.maxDeleteFiles],
      ['maxDeleteBytes', this.maxDeleteBytes],
    ] as const) {
      if (!Number.isSafeInteger(value) || value < 0) {
        invalid(`${key} must be a non-negative integer`);
      }
    }
    const markerId = options.markerId ?? DEFAULT_MARKER_ID;
    if (typeof markerId !== 'string' || !MARKER_ID.test(markerId)) {
      invalid('markerId must be 1 to 64 characters from A-Z a-z 0-9 . _ -');
    }
    this.markerIdValue = markerId;
    this.globalDenySources = [...(options.deny ?? [])];
    let compiled: DenyPattern[] = [];
    try {
      compiled = this.globalDenySources.map(compilePattern);
    } catch (error) {
      invalid((error as Error).message);
    }
    this.globalDeny = compiled;
  }

  /** The id written into ownership markers (spec 10.2). */
  get markerId(): string {
    return this.markerIdValue;
  }

  // ---------------------------------------------------------------- policy

  /**
   * Builds a guard from a policy document (JSON text, UTF-8 bytes or an object) validated against
   * `spec/policy.schema.json` (spec 10.7). Without a policy file, root paths must be absolute.
   */
  static fromPolicy(policy: unknown, vars: Readonly<Record<string, string>> = {}): Guard {
    return Guard.fromParsedPolicy(policy, vars, undefined);
  }

  /** Reads a policy file; relative root paths are resolved against the file's directory. */
  static fromPolicyFile(file: string, vars: Readonly<Record<string, string>> = {}): Guard {
    let bytes: Buffer;
    let base: string;
    try {
      base = nodePath.dirname(nodePath.resolve(file));
      // The policy file is the trusted bootstrap of the guard, so it is read directly.
      bytes = fs.readFileSync(file);
    } catch (error) {
      throw new FsGuardError('invalid-policy', 'load_policy', String(file), {
        detail: `cannot read the policy file (${errnoOf(error) ?? 'error'})`,
        cause: error,
      });
    }
    return Guard.fromParsedPolicy(bytes, vars, base);
  }

  private static fromParsedPolicy(policy: unknown, vars: Readonly<Record<string, string>>, baseDir: string | undefined): Guard {
    let guard: Guard | undefined;
    try {
      const parsed = parsePolicy(policy, vars, baseDir);
      guard = new Guard({
        dryRun: parsed.dryRun ?? false,
        requireMarker: parsed.requireMarker ?? false,
        maxDeleteFiles: parsed.maxDeleteFiles ?? DEFAULT_MAX_DELETE_FILES,
        maxDeleteBytes: parsed.maxDeleteBytes ?? DEFAULT_MAX_DELETE_BYTES,
        deny: parsed.deny,
        ...(parsed.markerId === undefined ? {} : { markerId: parsed.markerId }),
      });
      for (const root of parsed.roots) {
        guard.addRoot(root.path, [...root.perms], {
          ...(root.name === undefined ? {} : { name: root.name }),
          deny: root.deny,
          ...(root.quotaBytes === undefined ? {} : { quotaBytes: root.quotaBytes }),
          create: root.create,
          backup: root.backup,
          allowFilesystemRoot: root.allowFilesystemRoot,
        });
      }
      if (parsed.trashDir !== undefined) {
        guard.setTrashDir(parsed.trashDir);
      }
      if (parsed.temp) {
        guard.enableTemp();
      }
      return guard;
    } catch (error) {
      try {
        guard?.close();
      } catch {
        // The original error is the one to report.
      }
      if (error instanceof FsGuardError && error.code === 'invalid-policy' && error.op === 'load_policy') {
        throw error;
      }
      // Nothing but invalid-policy may come out of loading a policy (spec 7).
      const detail = error instanceof Error ? error.message : String(error);
      throw new FsGuardError('invalid-policy', 'load_policy', error instanceof FsGuardError ? error.path : '<policy>', {
        detail: `invalid policy: ${detail}`,
        cause: error,
      });
    }
  }

  // ---------------------------------------------------------------- roots

  private resolver(): Resolver {
    const roots = this.roots;
    return new Resolver(
      roots,
      roots.some((root) => IS_LINUX && root.parsed.parts[0] === 'proc'),
    );
  }

  /**
   * Registers a root (spec 2). `perms` defaults to read-only; grant only what the program needs.
   * Returns the root's name.
   */
  addRoot(path: string, perms: PermsInput = 'read-only', options: RootOptions = {}): string {
    return this.register('add_root', path, perms, options, { grant: false, temp: false });
  }

  private register(op: Op, path: string, perms: PermsInput, options: RootOptions, flags: { grant: boolean; temp: boolean }): string {
    const input = String(path);
    const fail = (detail: string, cause?: unknown): never => {
      throw new FsGuardError('invalid-policy', op, input, { detail, cause });
    };
    checkOptions(op, input, options, OPTION_KEYS.root);
    // Everything that needs no file-system access is checked before anything is created (spec 2).
    let permSet: Set<Perm> = new Set();
    let ownDeny: DenyPattern[] = [];
    try {
      permSet = parsePerms(perms);
      ownDeny = (options.deny ?? []).map(compilePattern);
    } catch (error) {
      fail((error as Error).message);
    }
    if (options.quotaBytes !== undefined && (!Number.isSafeInteger(options.quotaBytes) || options.quotaBytes < 0)) {
      fail('quotaBytes must be a non-negative integer');
    }
    if (options.name !== undefined && (typeof options.name !== 'string' || options.name === '')) {
      fail('root names must be non-empty strings');
    }
    if (options.name !== undefined && this.roots.some((root) => root.name === options.name)) {
      fail(`a root named ${JSON.stringify(options.name)} is already registered`);
    }
    const resolver = this.resolver();
    let planned: Resolved | undefined;
    try {
      planned = resolver.resolve(input);
    } catch (error) {
      if (error instanceof PathRejected) {
        if (error.code === 'io-error') {
          fail(error.message, error);
        }
        throw new FsGuardError(error.code, op, error.nText ?? input);
      }
      throw error;
    }
    const p = planned as Resolved;
    const existing = p.kind !== undefined;
    let target = p.c;
    if (existing) {
      try {
        target = parseTrusted(canonicalize(p.nText));
      } catch (error) {
        fail(`the root cannot be resolved (${errnoOf(error) ?? 'error'})`, error);
      }
    }
    if (target.parts.length === 0 && !options.allowFilesystemRoot) {
      fail('a file-system root needs allowFilesystemRoot (a variable in the path may be empty)');
    }
    const targetText = formatPath(target);
    if (options.name === undefined && this.roots.some((root) => root.name === targetText)) {
      fail(`a root named ${JSON.stringify(targetText)} is already registered`);
    }
    // A nested root or grant must not unmask what an enclosing root denies, and an enclosing root
    // must not be registered over a root its patterns would deny (spec 2).
    const inside = existing ? resolver.resolve(targetText) : p;
    if (resolver.deniedParts(comps(inside.c), inside.containing)) {
      throw new FsGuardError('denied-by-pattern', op, p.nText, { detail: 'the root lies in an area an existing root denies' });
    }
    const targetFolded = foldedComps(target);
    const newPatterns = [...ownDeny, ...this.globalDeny];
    for (const other of this.roots) {
      if (other.folded.length > targetFolded.length && targetFolded.every((part, i) => other.folded[i] === part)) {
        const rel = foldParts(comps(other.parsed).slice(targetFolded.length));
        if (newPatterns.some((pattern) => patternDenies(pattern, rel))) {
          throw new FsGuardError('denied-by-pattern', op, p.nText, { detail: `the root's patterns deny the existing root ${other.name}` });
        }
      }
    }
    const created: string[] = [];
    if (!existing) {
      if (!options.create) {
        fail('the root does not exist');
      }
      if (this.dryRun) {
        fail('a dry run does not create roots');
      }
      try {
        this.createRootDirs(p.n, created);
      } catch (error) {
        this.removeCreated(created);
        fail(`cannot create the root (${errnoOf(error) ?? (error as Error).message})`, error);
      }
    }
    try {
      const entry = this.makeEntry(op, input, p.nText, permSet, ownDeny, options, flags);
      this.roots = [...this.roots, entry];
      return entry.name;
    } catch (error) {
      this.removeCreated(created);
      if (error instanceof FsGuardError) {
        throw error;
      }
      return fail(`the root cannot be resolved (${errnoOf(error) ?? 'error'})`, error);
    }
  }

  private makeEntry(op: Op, input: string, nText: string, permSet: Set<Perm>, ownDeny: DenyPattern[], options: RootOptions, flags: { grant: boolean; temp: boolean }): RootEntry {
    const fail = (detail: string): never => {
      throw new FsGuardError('invalid-policy', op, input, { detail });
    };
    const canonical = parseTrusted(canonicalize(nText));
    const canonicalText = formatPath(canonical);
    const stat = fs.statSync(canonicalText, { bigint: true });
    if (!stat.isFile() && !stat.isDirectory()) {
      fail('a root must be a directory or a regular file');
    }
    const isFile = stat.isFile();
    if (isFile && (options.quotaBytes !== undefined || options.backup)) {
      fail('quotas and backups need a directory root');
    }
    if (canonical.parts.length === 0 && !options.allowFilesystemRoot) {
      fail('a file-system root needs allowFilesystemRoot');
    }
    let parentDev = 0n;
    let parentIno = 0n;
    let storedName: string | undefined;
    if (isFile) {
      const parentText = formatPath({ prefix: canonical.prefix, parts: canonical.parts.slice(0, -1) });
      const parentStat = fs.lstatSync(parentText, { bigint: true });
      parentDev = parentStat.dev;
      parentIno = parentStat.ino;
      storedName = canonical.parts[canonical.parts.length - 1];
    }
    const duplicate = this.roots.find((root) =>
      isFile ? root.isFile && root.parentDev === parentDev && root.parentIno === parentIno && root.storedName === storedName : !root.isFile && sameIdentity(root, stat),
    );
    if (duplicate !== undefined) {
      fail(`${canonicalText} is already registered as ${duplicate.name}`);
    }
    const name = options.name ?? canonicalText;
    if (this.roots.some((root) => root.name === name)) {
      fail(`a root named ${JSON.stringify(name)} is already registered`);
    }
    return {
      name,
      canonical: canonicalText,
      parsed: canonical,
      folded: foldedComps(canonical),
      isFile,
      dev: stat.dev,
      ino: stat.ino,
      parentDev,
      parentIno,
      storedName,
      perms: permSet,
      ownDeny: [...(options.deny ?? [])],
      deny: [...ownDeny, ...this.globalDeny],
      quotaBytes: options.quotaBytes,
      backup: options.backup ?? false,
      grant: flags.grant,
      temp: flags.temp,
      usage: undefined,
    };
  }

  /** mkdir -p for a root with `create`, recording what it created (removed again on failure). */
  private createRootDirs(n: ParsedPath, created: string[]): void {
    let depth = n.parts.length;
    while (depth > 0 && lstatOrUndefined(formatPath({ prefix: n.prefix, parts: n.parts.slice(0, depth) })) === undefined) {
      depth -= 1;
    }
    for (let i = depth + 1; i <= n.parts.length; i++) {
      const dir = formatPath({ prefix: n.prefix, parts: n.parts.slice(0, i) });
      fs.mkdirSync(dir);
      created.push(dir);
    }
  }

  private removeCreated(created: string[]): void {
    for (const dir of [...created].reverse()) {
      try {
        fs.rmdirSync(dir);
      } catch {
        // Best effort; something else may have put files there.
      }
    }
    created.length = 0;
  }

  /** Unregisters a root by name. The temp root cannot be removed (use {@link close}). */
  removeRoot(name: string): void {
    const root = this.roots.find((entry) => entry.name === name);
    if (root === undefined) {
      throw new FsGuardError('invalid-policy', 'remove_root', String(name), { detail: 'no root with this name' });
    }
    if (root.temp) {
      throw new FsGuardError('invalid-policy', 'remove_root', String(name), { detail: 'the temp root is removed by close()' });
    }
    this.roots = this.roots.filter((entry) => entry !== root);
  }

  /** The registered roots. */
  listRoots(): RootInfo[] {
    return this.roots.map((root) => ({
      name: root.name,
      path: root.canonical,
      isFile: root.isFile,
      perms: sortPerms(root.perms),
      deny: [...root.ownDeny],
      quotaBytes: root.quotaBytes,
      backup: root.backup,
    }));
  }

  /**
   * The current configuration (spec 2): roots in registration order and the guard options. It
   * touches nothing and reports no event; the test helper `fsguard/testing` builds on it.
   */
  describe(): GuardDescription {
    let trashDir: string | undefined;
    if (this.trashInput !== undefined) {
      try {
        trashDir = this.resolver().resolve(this.trashInput).cText;
      } catch {
        trashDir = this.trashInput;
      }
    }
    return {
      roots: this.roots.map((root) => ({
        name: root.name,
        path: root.canonical,
        kind: root.isFile ? 'file' : 'dir',
        perms: sortPerms(root.perms),
        deny: [...root.ownDeny],
        quotaBytes: root.quotaBytes,
        backup: root.backup,
        grant: root.grant,
        temp: root.temp,
      })),
      dryRun: this.dryRun,
      markerId: this.markerIdValue,
      requireMarker: this.requireMarker,
      maxDeleteFiles: this.maxDeleteFiles,
      maxDeleteBytes: this.maxDeleteBytes,
      trashDir,
      temp: this.tempPath !== undefined,
      deny: [...this.globalDenySources],
    };
  }

  /**
   * Registers a root (typically a single file the user picked) and returns a handle that
   * unregisters it on `revoke()`, when disposed (`using grant = guard.grant(...)`) or on
   * {@link close}. It is never revoked by the garbage collector (spec 10.1).
   */
  grant(path: string, perms: PermsInput = 'read-only'): Grant {
    grantCounter += 1;
    const name = this.register('grant', path, perms, { name: `grant-${grantCounter}-${hex(4)}` }, { grant: true, temp: false });
    let active = true;
    const revoke = (): void => {
      if (!active) {
        return;
      }
      active = false;
      this.roots = this.roots.filter((root) => root.name !== name);
    };
    return { name, revoke, [DISPOSE]: revoke } as Grant;
  }

  /**
   * Sets (or with `undefined` clears) the trash directory: deletes then move entries there unless
   * `permanent` is requested (spec 10.5). It must lie inside a directory root that grants
   * `create`; it is checked again on every use.
   */
  setTrashDir(path: string | undefined): void {
    if (path === undefined) {
      this.trashInput = undefined;
      return;
    }
    const fail = (detail: string): never => {
      throw new FsGuardError('invalid-policy', 'load_policy', String(path), { detail });
    };
    const resolver = this.resolver();
    let resolved: Resolved | undefined;
    try {
      resolved = resolver.resolve(path);
    } catch {
      fail('the trash directory is not a valid path');
    }
    const r = resolved as Resolved;
    const governing = r.containing[r.containing.length - 1];
    if (governing === undefined || governing.isFile) {
      return fail('the trash directory must lie inside a directory root');
    }
    if (!governing.perms.has('create') || resolver.denied(r)) {
      fail('the root of the trash directory must grant create and must not deny it');
    }
    if (r.kind !== undefined && r.kind !== 'dir') {
      fail('the trash directory is not a directory');
    }
    this.trashInput = r.nText;
  }

  /** Installs the audit hook (replacing a previous one); `undefined` removes it. */
  onEvent(hook: EventHook | undefined): void {
    this.hook = hook;
  }

  /** Rescans the usage of a root with a quota, to notice changes made by other programs. */
  refreshUsage(name: string): number {
    const root = this.roots.find((entry) => entry.name === name);
    if (root === undefined) {
      throw new FsGuardError('invalid-policy', 'load_policy', String(name), { detail: 'no root with this name' });
    }
    root.usage = scanUsage(root.canonical);
    return root.usage;
  }

  /**
   * Node.js cannot apply a kernel sandbox to itself without a native addon. Start the process with
   * the flags from {@link nodePermissionFlags} instead. With `required: true` (as in Python and
   * C#, spec 11) the call fails with `unsupported` instead of returning `applied: false`.
   */
  applyKernelSandbox(options: { restrictReads?: boolean; required?: boolean } = {}): SandboxReport {
    checkOptions('kernel_sandbox', '', options, OPTION_KEYS.kernelSandbox);
    const reason =
      'Node.js cannot use Landlock or other kernel sandboxes without a native addon; ' +
      "start the process with Node's permission model (nodePermissionFlags()) instead";
    if (options.required === true) {
      throw new FsGuardError('unsupported', 'kernel_sandbox', '', { detail: reason });
    }
    return {
      applied: false,
      abi: 0,
      reason,
    };
  }

  /**
   * Derives command-line flags for Node's own permission model from the registered roots: `read`
   * maps to `--allow-fs-read`, any writing permission to `--allow-fs-write`. They are as coarse as
   * Landlock: nested read-only roots, deny patterns and quotas stay the guard's job, and Node's
   * permission model checks path strings, so it is no defence against links. Add the directories
   * the program itself is loaded from to `extraRead`.
   */
  nodePermissionFlags(options: { extraRead?: readonly string[]; extraWrite?: readonly string[] } = {}): string[] {
    checkOptions('kernel_sandbox', '', options, OPTION_KEYS.permissionFlags);
    const read: string[] = [];
    const write: string[] = [];
    for (const root of this.roots) {
      if (root.perms.has('read')) {
        read.push(root.canonical);
      }
      if (['create', 'modify', 'delete', 'rename'].some((perm) => root.perms.has(perm as Perm))) {
        write.push(root.canonical);
      }
    }
    read.push(...(options.extraRead ?? []));
    write.push(...(options.extraWrite ?? []));
    return ['--permission', ...read.map((p) => `--allow-fs-read=${p}`), ...write.map((p) => `--allow-fs-write=${p}`)];
  }

  // ---------------------------------------------------------------- explain, check, canonical

  /** Reports whether an operation would be allowed and why, without changing anything (spec 6.7). */
  explain(op: ExplainOp, path: string, target?: string): Decision {
    const evaluation = this.evaluateExplain(op, path, target);
    const failingSide = evaluation.failing === 'target' ? evaluation.target : evaluation.source;
    const root = evaluation.root ?? failingSide?.containing[failingSide.containing.length - 1];
    return {
      allowed: evaluation.code === 'allowed',
      code: evaluation.code,
      op,
      path: this.reported(evaluation, 'source') ?? String(path),
      target: this.reported(evaluation, 'target'),
      root: root?.name,
      required: sortPerms(evaluation.required),
      granted: root === undefined ? [] : sortPerms(root.perms),
      message: evaluation.detail ?? describeCode(evaluation.code),
    };
  }

  /**
   * Throws the error {@link explain} describes. Use it for paths that must be handed to code
   * outside the guard; the gap between check and use is then the caller's responsibility.
   */
  check(op: ExplainOp, path: string, target?: string): void {
    const evaluation = this.evaluateExplain(op, path, target);
    if (evaluation.code !== 'allowed') {
      throw this.errorOf(evaluation);
    }
  }

  /**
   * The resolved path of spec 4.3 (DOS form on Windows): links in intermediate components
   * followed, 8.3 names expanded, existing components in their stored spelling, the last component
   * not followed. Needs no permission and reports no event; fails like the decision up to
   * `denied-by-pattern` (spec 6.7).
   */
  canonicalSync(path: string): string {
    const resolver = this.resolver();
    let resolved: Resolved;
    try {
      resolved = resolver.resolve(path);
    } catch (error) {
      if (error instanceof PathRejected) {
        throw new FsGuardError(error.code, 'canonical', error.nText ?? String(path), error.code === 'io-error' ? { detail: error.message } : {});
      }
      throw error;
    }
    if (resolved.containing.length === 0) {
      throw new FsGuardError('outside-roots', 'canonical', resolved.nText);
    }
    if (resolver.denied(resolved)) {
      throw new FsGuardError('denied-by-pattern', 'canonical', resolved.nText);
    }
    return resolved.cText;
  }

  /** Promise form of {@link canonicalSync}. */
  async canonical(path: string): Promise<string> {
    return this.canonicalSync(path);
  }

  /** Joins untrusted relative names below a root (spec 6.6). */
  join(rootName: string, ...parts: string[]): string {
    const root = this.roots.find((entry) => entry.name === rootName);
    if (root === undefined) {
      throw new FsGuardError('invalid-policy', 'safe_join', String(rootName), { detail: 'no root with this name' });
    }
    return safeJoin(root.canonical, ...parts);
  }

  // ---------------------------------------------------------------- decision

  private governing(resolved: Resolved): RootEntry | undefined {
    return resolved.containing[resolved.containing.length - 1];
  }

  /** Resolves one argument; throws a {@link Denial} for errors before or during resolution. */
  private resolveSide(resolver: Resolver, input: string, role: Role): Resolved {
    try {
      return resolver.resolve(input);
    } catch (error) {
      if (error instanceof PathRejected) {
        throw new Denial(error.code, role, undefined, error.nText ?? String(input), [], error.code === 'io-error' ? error.message : undefined);
      }
      throw error;
    }
  }

  /** Steps 3 to 10 of spec 4.5 for one path. */
  private checkSide(resolver: Resolver, r: Resolved, check: SideCheck, role: Role): void {
    const deny = (code: ErrorCode, detail?: string): never => {
      throw new Denial(code, role, r, r.nText, check.perms, detail);
    };
    const governing = this.governing(r);
    if (governing === undefined) {
      return deny('outside-roots');
    }
    if (resolver.denied(r) || (check.extraDenied !== undefined && check.extraDenied())) {
      deny('denied-by-pattern');
    }
    if (check.protectSelf && resolver.isDirRoot(r)) {
      deny('root-protected', 'a registered root cannot be deleted, moved or replaced');
    }
    if (check.protectTree && r.kind === 'dir' && resolver.rootBelow(r)) {
      deny('root-protected', 'the directory contains a registered root');
    }
    if (check.trashInside && this.trashInsideOf(resolver, r)) {
      deny('root-protected', 'the trash directory lies inside the entry being deleted');
    }
    if (r.kind === 'link' && (check.content || check.replaces)) {
      deny('link-in-path');
    }
    if (r.kind === 'other' && (check.content || check.replaces)) {
      deny('special-file');
    }
    for (const perm of check.perms) {
      if (!governing.perms.has(perm)) {
        deny('permission-missing', `the governing root does not grant ${perm} (root ${governing.name})`);
      }
    }
    if (check.inPlace && r.kind === 'file' && r.stat !== undefined && r.stat.nlink > 1n) {
      deny('hard-link');
    }
    if (check.quota !== undefined) {
      for (const root of r.containing) {
        if (root.quotaBytes === undefined) {
          continue;
        }
        if (this.usageOf(root) + check.quota(root) > root.quotaBytes) {
          deny('quota-exceeded', `the quota of ${root.name} (${root.quotaBytes} bytes) would be exceeded`);
        }
      }
    }
  }

  private trashInsideOf(resolver: Resolver, r: Resolved): boolean {
    if (this.trashInput === undefined) {
      return false;
    }
    let trash: Resolved;
    try {
      trash = resolver.resolve(this.trashInput);
    } catch {
      return false;
    }
    const outer = foldedComps(r.c);
    const inner = foldedComps(trash.c);
    return inner.length >= outer.length && outer.every((part, i) => inner[i] === part);
  }

  /** Runs a decision; denials become a failing evaluation. */
  private evaluate(op: Op, sourceInput: string, targetInput: string | undefined, decide: (resolver: Resolver, sides: Sides) => Perm[]): Evaluation {
    const resolver = this.resolver();
    const sides: Sides = {};
    const normalized = (input: string | undefined): string | undefined => {
      if (input === undefined) {
        return undefined;
      }
      try {
        return formatPath(resolver.normalize(input));
      } catch (error) {
        return error instanceof PathRejected && error.nText !== undefined ? error.nText : String(input);
      }
    };
    const base = { op, sourceN: normalized(sourceInput) ?? String(sourceInput), targetN: normalized(targetInput) };
    try {
      const required = decide(resolver, sides);
      return {
        ...base,
        code: 'allowed',
        source: sides.source,
        target: sides.target,
        failing: 'source',
        failingN: undefined,
        failingDenied: false,
        root: sides.source === undefined ? undefined : this.governing(sides.source),
        required,
      };
    } catch (error) {
      if (error instanceof Denial) {
        const side = error.resolved;
        return {
          ...base,
          code: error.code,
          source: sides.source,
          target: sides.target,
          failing: error.role,
          failingN: error.n,
          failingDenied: side === undefined || error.code === 'denied-by-pattern',
          root: side === undefined ? undefined : this.governing(side),
          required: error.required,
          detail: error.detail,
        };
      }
      throw error;
    }
  }

  /** The path reported for a side: C, or N when it was rejected before resolution or is denied. */
  private reported(evaluation: Evaluation, role: 'source' | 'target'): string | undefined {
    const side = role === 'source' ? evaluation.source : evaluation.target;
    const n = role === 'source' ? evaluation.sourceN : evaluation.targetN;
    if (side === undefined) {
      return n;
    }
    if (evaluation.code !== 'allowed' && evaluation.failing === role && evaluation.failingDenied) {
      return n;
    }
    return side.cText;
  }

  private errorOf(evaluation: Evaluation): FsGuardError {
    const code = evaluation.code as ErrorCode;
    const failing = evaluation.failing === 'source' ? undefined : evaluation.failingN;
    return new FsGuardError(code, evaluation.op, evaluation.sourceN, {
      target: evaluation.targetN,
      failing,
      detail: evaluation.detail === undefined ? undefined : `${describeCode(code)}: ${evaluation.detail}`,
    });
  }

  private eventOf(evaluation: Evaluation): GuardEvent {
    return {
      op: evaluation.op,
      path: this.reported(evaluation, 'source') ?? evaluation.sourceN,
      target: this.reported(evaluation, 'target'),
      allowed: evaluation.code === 'allowed',
      code: evaluation.code,
      root: evaluation.root?.name,
      dryRun: this.dryRun,
    };
  }

  private vetoed(evaluation: Evaluation, detail: string): FsGuardError {
    return new FsGuardError('vetoed', evaluation.op, evaluation.sourceN, { target: evaluation.targetN, detail });
  }

  /** Reports the decision to the hook (synchronous API) and throws if it is a denial (spec 9.1). */
  private gate(evaluation: Evaluation): void {
    const hook = this.hook;
    if (hook !== undefined) {
      const result = hook(this.eventOf(evaluation));
      if (isThenable(result)) {
        // The synchronous API cannot wait; it must not ignore the hook either.
        Promise.resolve(result).then(undefined, () => undefined);
        throw this.vetoed(evaluation, 'an asynchronous hook cannot approve a synchronous operation; use the promise API');
      }
      if (result === false) {
        throw this.vetoed(evaluation, 'the audit hook returned false');
      }
    }
    if (evaluation.code !== 'allowed') {
      throw this.errorOf(evaluation);
    }
  }

  /** Reports the decision to the hook (promise API), awaiting an asynchronous hook. */
  private async gateAsync(evaluation: Evaluation): Promise<void> {
    const hook = this.hook;
    if (hook !== undefined) {
      let result = hook(this.eventOf(evaluation));
      if (isThenable(result)) {
        result = await result;
      }
      if (result === false) {
        throw this.vetoed(evaluation, 'the audit hook returned false');
      }
    }
    if (evaluation.code !== 'allowed') {
      throw this.errorOf(evaluation);
    }
  }

  private usageOf(root: RootEntry): number {
    if (root.usage === undefined) {
      root.usage = scanUsage(root.canonical);
    }
    return root.usage;
  }

  private addUsage(r: Resolved, delta: (root: RootEntry) => number): void {
    for (const root of r.containing) {
      if (root.quotaBytes !== undefined && root.usage !== undefined) {
        root.usage = Math.max(0, root.usage + delta(root));
      }
    }
  }

  private invalidateUsage(r: Resolved | undefined): void {
    for (const root of r?.containing ?? []) {
      root.usage = undefined;
    }
  }

  private wantsBackup(r: Resolved, option: boolean | undefined): boolean {
    return option ?? this.governing(r)?.backup ?? false;
  }

  /** Checks of the trash target for a delete of `source` (spec 10.5). */
  private checkTrash(resolver: Resolver, source: Resolved, tree: TreeScan | undefined): TrashPlan {
    const trash = this.resolveSide(resolver, this.trashInput as string, 'trash');
    const name = trashName(`${trashStamp()}-${hex(3)}-`, source.c.parts[source.c.parts.length - 1] ?? 'root');
    const target = [...comps(trash.c), name];
    const bytes = tree?.stats.bytes ?? sizeOf(source);
    this.checkSide(
      resolver,
      trash,
      {
        content: false,
        replaces: false,
        perms: ['create'],
        protectSelf: false,
        protectTree: false,
        inPlace: false,
        quota: (root) => (source.containing.includes(root) ? 0 : bytes),
        extraDenied: () =>
          resolver.deniedParts(target, trash.containing) ||
          (tree?.entries ?? []).some((entry) => resolver.deniedParts([...target, ...entry.rel], trash.containing)),
      },
      'trash',
    );
    if (trash.kind !== undefined && trash.kind !== 'dir') {
      throw new Denial('not-a-directory', 'trash', trash, trash.nText, ['create'], 'the trash directory is not a directory');
    }
    return { trash, name };
  }

  private evaluateExplain(op: ExplainOp, path: string, target: string | undefined): Evaluation {
    switch (op) {
      case 'read':
      case 'list_dir':
      case 'metadata':
      case 'exists':
        return this.evaluateSimple(op, path);
      case 'write':
        return this.evaluateWrite(path, {}, undefined).evaluation;
      case 'append':
        return this.evaluateAppend(path, undefined);
      case 'create_dir':
        return this.evaluateCreateDir(path);
      case 'copy':
        return this.evaluateCopy(path, target ?? '', {}, true);
      case 'rename':
        return this.evaluateRename(path, target ?? '', {}, true);
      case 'delete_file':
      case 'delete_dir':
      case 'delete_tree':
        return this.evaluateDelete(op, path, {}).evaluation;
      case 'open:r':
      case 'open:w':
      case 'open:a':
      case 'open:x':
      case 'open:r+':
        return this.evaluateOpen(path, op.slice(5) as BaseMode);
      case 'temp_file':
      case 'temp_dir':
        return this.evaluateTemp(op, path);
      default:
        throw new TypeError(`fsguard: unknown operation ${JSON.stringify(op)}`);
    }
  }

  // ---------------------------------------------------------------- decisions per operation

  private evaluateSimple(op: 'read' | 'list_dir' | 'metadata' | 'exists', path: string): Evaluation {
    const content = op === 'read' || op === 'list_dir';
    return this.evaluate(op, path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      this.checkSide(resolver, r, { content, replaces: false, perms: ['read'], protectSelf: false, protectTree: false, inPlace: false }, 'source');
      return ['read'];
    });
  }

  /** `size` undefined: explain, which checks quotas with a delta of 0. */
  private evaluateWrite(path: string, options: WriteOptions, size: number | undefined): { evaluation: Evaluation; backup: Resolved | undefined } {
    let backup: Resolved | undefined;
    const evaluation = this.evaluate('write', path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      const replaces = r.kind !== undefined && (options.overwrite ?? true);
      const inPlace = options.atomic === false || this.governing(r)?.isFile === true;
      // A backup turns the old content into a new file, so it needs read (spec 10.3).
      const makesBackup = replaces && r.kind === 'file' && this.wantsBackup(r, options.backup);
      const perms: Perm[] = replaces ? (makesBackup ? ['read', 'modify'] : ['modify']) : ['create'];
      const old = replaces ? sizeOf(r) : 0;
      this.checkSide(
        resolver,
        r,
        {
          content: replaces,
          replaces,
          perms,
          protectSelf: false,
          protectTree: false,
          inPlace: replaces && inPlace,
          quota: size === undefined ? () => 0 : () => size - old,
        },
        'source',
      );
      if (makesBackup) {
        const b = this.resolveSide(resolver, `${r.nText}.bak`, 'backup');
        const bexists = b.kind !== undefined;
        this.checkSide(
          resolver,
          b,
          {
            content: false,
            replaces: bexists,
            perms: bexists ? ['modify'] : ['create'],
            protectSelf: false,
            protectTree: false,
            // A backup onto a file root is written in place (spec 10.3).
            inPlace: bexists && this.governing(b)?.isFile === true,
            quota: size === undefined ? () => 0 : (root) => (r.containing.includes(root) ? size - old : 0) + old - sizeOf(b),
          },
          'backup',
        );
        if (b.kind === 'dir') {
          throw new Denial('is-a-directory', 'backup', b, b.nText, perms);
        }
        backup = b;
      }
      return perms;
    });
    return { evaluation, backup };
  }

  private evaluateAppend(path: string, size: number | undefined): Evaluation {
    return this.evaluate('append', path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      const exists = r.kind !== undefined;
      const perms: Perm[] = exists ? ['modify'] : ['create'];
      this.checkSide(
        resolver,
        r,
        { content: exists, replaces: exists, perms, protectSelf: false, protectTree: false, inPlace: exists, quota: () => size ?? 0 },
        'source',
      );
      return perms;
    });
  }

  private evaluateCreateDir(path: string): Evaluation {
    return this.evaluate('create_dir', path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      this.checkSide(resolver, r, { content: false, replaces: false, perms: ['create'], protectSelf: false, protectTree: false, inPlace: false }, 'source');
      return ['create'];
    });
  }

  private evaluateCopy(path: string, target: string, options: OverwriteOptions, explain = false): Evaluation {
    return this.evaluate('copy', path, target, (resolver, sides) => {
      const s = (sides.source = this.resolveSide(resolver, path, 'source'));
      this.checkSide(resolver, s, { content: true, replaces: false, perms: ['read'], protectSelf: false, protectTree: false, inPlace: false }, 'source');
      const d = (sides.target = this.resolveSide(resolver, target, 'target'));
      const replaces = d.kind !== undefined && (options.overwrite ?? false);
      const perms: Perm[] = replaces ? ['modify'] : ['create'];
      const size = sizeOf(s);
      this.checkSide(
        resolver,
        d,
        {
          content: false,
          replaces,
          perms,
          protectSelf: false,
          protectTree: false,
          // A copy onto a file root is written in place (spec 6.3).
          inPlace: replaces && this.governing(d)?.isFile === true,
          quota: explain ? () => 0 : () => size - (replaces ? sizeOf(d) : 0),
        },
        'target',
      );
      return ['read', ...perms];
    });
  }

  private evaluateRename(path: string, target: string, options: OverwriteOptions, explain = false): Evaluation {
    return this.evaluate('rename', path, target, (resolver, sides) => {
      const s = (sides.source = this.resolveSide(resolver, path, 'source'));
      // Entries below a directory source, for the deny walk of spec 6.3.
      let subtree: TreeScan | undefined;
      const walk = (): TreeScan => {
        if (subtree === undefined) {
          subtree = s.kind === 'dir' ? scanTree(s.cText) : { entries: [], stats: { files: 0, dirs: 0, bytes: sizeOf(s) } };
        }
        return subtree;
      };
      const deniedBelow = (top: string[], containing: readonly RootEntry[]): boolean =>
        s.kind === 'dir' &&
        containing.some((root) => root.deny.length > 0) &&
        walk().entries.some((entry) => !isMarkerName(entry.rel[entry.rel.length - 1] as string) && resolver.deniedParts([...top, ...entry.rel], containing));
      this.checkSide(
        resolver,
        s,
        {
          content: false,
          replaces: false,
          perms: ['rename'],
          protectSelf: true,
          protectTree: true,
          inPlace: false,
          extraDenied: () => deniedBelow(comps(s.c), s.containing),
        },
        'source',
      );
      const d = (sides.target = this.resolveSide(resolver, target, 'target'));
      const replaces = d.kind !== undefined && (options.overwrite ?? false);
      const perms: Perm[] = replaces ? ['modify'] : ['create'];
      this.checkSide(
        resolver,
        d,
        {
          content: false,
          replaces: false,
          perms,
          protectSelf: true,
          protectTree: false,
          inPlace: false,
          quota: explain ? () => 0 : (root) => (s.containing.includes(root) ? 0 : walk().stats.bytes) - (replaces ? sizeOf(d) : 0),
          extraDenied: () => deniedBelow(comps(d.c), d.containing),
        },
        'target',
      );
      return ['rename', ...perms];
    });
  }

  private evaluateDelete(
    op: 'delete_file' | 'delete_dir' | 'delete_tree',
    path: string,
    options: DeleteTreeOptions,
  ): { evaluation: Evaluation; trash: TrashPlan | undefined } {
    let trash: TrashPlan | undefined;
    const evaluation = this.evaluate(op, path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      const toTrash = this.trashInput !== undefined && !(options.permanent ?? false);
      const perms: Perm[] = toTrash ? ['delete', 'read'] : ['delete'];
      const contentsOnly = op === 'delete_tree' && (options.contentsOnly ?? false);
      this.checkSide(
        resolver,
        r,
        {
          content: false,
          replaces: false,
          perms,
          protectSelf: op !== 'delete_file' && !contentsOnly,
          protectTree: op !== 'delete_file',
          inPlace: false,
          trashInside: toTrash && op !== 'delete_file',
        },
        'source',
      );
      if (toTrash && r.kind !== undefined && !(contentsOnly && r.kind === 'dir')) {
        // The trash target's deny patterns apply to every entry at its new place.
        const tree = op === 'delete_tree' && r.kind === 'dir' ? scanTree(r.cText) : undefined;
        trash = this.checkTrash(resolver, r, tree);
      }
      return perms;
    });
    return { evaluation, trash };
  }

  private evaluateOpen(path: string, mode: BaseMode): Evaluation {
    return this.evaluate('open', path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      const exists = r.kind !== undefined;
      let perms: Perm[];
      switch (mode) {
        case 'r':
          perms = ['read'];
          break;
        case 'r+':
          perms = ['read', 'modify'];
          break;
        case 'x':
          perms = ['create'];
          break;
        default:
          perms = exists ? ['modify'] : ['create'];
      }
      const writing = mode !== 'r';
      this.checkSide(
        resolver,
        r,
        {
          content: true,
          replaces: false,
          perms,
          protectSelf: false,
          protectTree: false,
          inPlace: writing && mode !== 'x',
          quota: writing ? () => 0 : undefined,
        },
        'source',
      );
      return perms;
    });
  }

  private evaluateTemp(op: 'temp_file' | 'temp_dir', path: string): Evaluation {
    return this.evaluate(op, path, undefined, (resolver, sides) => {
      const r = (sides.source = this.resolveSide(resolver, path, 'source'));
      const governing = this.governing(r);
      if (governing !== undefined && !governing.temp) {
        throw new Denial('outside-roots', 'source', r, r.nText, ['create'], 'temporary entries are created in the temp root only');
      }
      this.checkSide(resolver, r, { content: false, replaces: false, perms: ['create'], protectSelf: false, protectTree: false, inPlace: false }, 'source');
      return ['create'];
    });
  }

  // ---------------------------------------------------------------- acting on the decision

  /** The deepest known directory (a directory root or a file root's parent) that `dirComps` starts with. */
  private anchorFor(r: Resolved, dirComps: readonly string[]): { anchor: Anchor; rest: string[] } {
    let best: { anchor: Anchor; rest: string[]; depth: number } | undefined;
    for (const root of r.containing) {
      const rc = comps(root.parsed);
      const base = root.isFile ? rc.slice(0, -1) : rc;
      if (base.length > dirComps.length || !base.every((part, i) => dirComps[i] === part)) {
        continue;
      }
      if (best !== undefined && best.depth >= base.length) {
        continue;
      }
      const anchor: Anchor = root.isFile
        ? { path: formatPath({ prefix: root.parsed.prefix, parts: root.parsed.parts.slice(0, -1) }), dev: root.parentDev, ino: root.parentIno, pins: false }
        : { path: root.canonical, dev: root.dev, ino: root.ino };
      best = { anchor, rest: dirComps.slice(base.length), depth: base.length };
    }
    if (best === undefined) {
      throw new RaceError(`no registered directory leads to ${r.cText}`);
    }
    return best;
  }

  /** Opens the parent directory of C (or C itself with `self`) through its root, without following links. */
  private openParent(r: Resolved, self = false): { dir: DirRef; missing: string[] } {
    const all = comps(r.c);
    const dirComps = self ? all : all.slice(0, -1);
    const { anchor, rest } = this.anchorFor(r, dirComps);
    const { dir, reached } = openDir(anchor, rest);
    return { dir, missing: rest.slice(reached) };
  }

  /** Like {@link openParent}, but every directory up to C must exist. */
  private openExisting(evaluation: Evaluation, r: Resolved, self = false): DirRef {
    const { dir, missing } = this.openParent(r, self);
    if (missing.length > 0) {
      dir.close();
      this.fail(evaluation, 'not-found');
    }
    return dir;
  }

  private leafName(r: Resolved): string {
    return r.c.parts[r.c.parts.length - 1] as string;
  }

  /** Maps a failure while acting to an FsGuardError of the operation. */
  private actError(evaluation: Evaluation, error: unknown): FsGuardError {
    if (error instanceof FsGuardError) {
      return error;
    }
    const options = { target: evaluation.targetN, cause: error };
    if (error instanceof RaceError) {
      return new FsGuardError('race-detected', evaluation.op, evaluation.sourceN, { ...options, detail: `the file system changed between check and use (${error.message})` });
    }
    if (error instanceof TreeStop) {
      return new FsGuardError(error.code, evaluation.op, evaluation.sourceN, { target: evaluation.targetN, detail: error.detail });
    }
    const errno = errnoOf(error);
    if (errno === 'ENXIO' || errno === 'EOPNOTSUPP' || errno === 'ENODEV') {
      return new FsGuardError('special-file', evaluation.op, evaluation.sourceN, options);
    }
    if (errno === 'ELOOP' || errno === 'EMLINK' || errno === 'EFTYPE') {
      // The decision saw no link here, so one appeared meanwhile.
      return new FsGuardError('race-detected', evaluation.op, evaluation.sourceN, { ...options, detail: 'a link appeared between check and use' });
    }
    return fromSystemError(error, evaluation.op, evaluation.sourceN, { target: evaluation.targetN });
  }

  private fail(evaluation: Evaluation, code: ErrorCode, detail?: string): never {
    throw new FsGuardError(code, evaluation.op, evaluation.sourceN, { target: evaluation.targetN, ...(detail === undefined ? {} : { detail }) });
  }

  /** Checks an opened handle (spec 8): type, link count for in-place changes, identity. */
  private checkHandle(evaluation: Evaluation, stat: Stat, expected: Stat | undefined, inPlace: boolean): void {
    if (stat.isDirectory()) {
      this.fail(evaluation, 'is-a-directory');
    }
    if (!stat.isFile()) {
      this.fail(evaluation, 'special-file');
    }
    if (inPlace && stat.nlink > 1n) {
      this.fail(evaluation, 'hard-link');
    }
    if (expected !== undefined && !sameIdentity(stat, expected)) {
      throw new RaceError('the opened file is not the checked one');
    }
  }

  /** Opens C for reading through its verified parent. */
  private openForRead(evaluation: Evaluation, r: Resolved): number {
    if (r.kind === undefined) {
      this.fail(evaluation, 'not-found');
    }
    if (r.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    const dir = this.openExisting(evaluation, r);
    try {
      const opened = openEntrySync(dir, this.leafName(r), C.O_RDONLY);
      try {
        this.checkHandle(evaluation, opened.stat, r.stat, false);
      } catch (error) {
        closeQuietly(opened.fd);
        throw error;
      }
      return opened.fd;
    } finally {
      dir.close();
    }
  }

  // ---------------------------------------------------------------- reading

  /** Reads a whole file. */
  readSync(path: string): Buffer {
    const evaluation = this.evaluateSimple('read', path);
    this.gate(evaluation);
    try {
      const fd = this.openForRead(evaluation, evaluation.source as Resolved);
      try {
        return readAllSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Reads a whole file. */
  async read(path: string): Promise<Buffer> {
    const evaluation = this.evaluateSimple('read', path);
    await this.gateAsync(evaluation);
    try {
      const fd = this.openForRead(evaluation, evaluation.source as Resolved);
      try {
        return await readAllAsync(fd);
      } finally {
        await fdCall(fd, 'close');
      }
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Reads a whole file as text (UTF-8 by default). */
  readTextSync(path: string, encoding: BufferEncoding = 'utf8'): string {
    return this.readSync(path).toString(encoding);
  }

  /** Reads a whole file as text (UTF-8 by default). */
  async readText(path: string, encoding: BufferEncoding = 'utf8'): Promise<string> {
    return (await this.read(path)).toString(encoding);
  }

  private doListDir(evaluation: Evaluation, input: string): DirEntry[] {
    const r = evaluation.source as Resolved;
    if (r.kind === undefined) {
      this.fail(evaluation, 'not-found');
    }
    if (r.kind !== 'dir') {
      this.fail(evaluation, 'not-a-directory');
    }
    const resolver = this.resolver();
    const dir = this.openExisting(evaluation, r, true);
    try {
      if (r.stat !== undefined && !sameIdentity(dir, r.stat)) {
        throw new RaceError('the directory changed between check and use');
      }
      const names = listNames(dir);
      dir.verify();
      const cparts = comps(r.c);
      const prefix = (IS_WINDOWS ? /[\\/]$/ : /\/$/).test(input) ? input : input + (IS_WINDOWS ? '\\' : '/');
      const entries: DirEntry[] = [];
      for (const name of names) {
        if (isMarkerName(name) || resolver.deniedParts([...cparts, name], r.containing)) {
          continue;
        }
        const st = lstatOrUndefined(dir.entry(name));
        if (st === undefined) {
          continue;
        }
        entries.push({ name, path: prefix + name, kind: entryKind(dir, name, st) });
      }
      return entries.sort((a, b) => nameCompare(a.name, b.name));
    } finally {
      dir.close();
    }
  }

  /** Lists a directory, sorted by name, without denied entries and the ownership marker. */
  listDirSync(path: string): DirEntry[] {
    const evaluation = this.evaluateSimple('list_dir', path);
    this.gate(evaluation);
    try {
      return this.doListDir(evaluation, String(path));
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Lists a directory, sorted by name, without denied entries and the ownership marker. */
  async listDir(path: string): Promise<DirEntry[]> {
    const evaluation = this.evaluateSimple('list_dir', path);
    await this.gateAsync(evaluation);
    try {
      return this.doListDir(evaluation, String(path));
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  private doMetadata(evaluation: Evaluation): Metadata {
    const r = evaluation.source as Resolved;
    if (r.stat === undefined || r.kind === undefined) {
      return this.fail(evaluation, 'not-found');
    }
    return {
      kind: r.kind,
      size: r.kind === 'file' ? Number(r.stat.size) : 0,
      modified: new Date(Number(r.stat.mtimeMs)),
      readonly: (Number(r.stat.mode) & 0o200) === 0,
    };
  }

  /** Metadata of an entry; a final link is not followed. */
  metadataSync(path: string): Metadata {
    const evaluation = this.evaluateSimple('metadata', path);
    this.gate(evaluation);
    return this.doMetadata(evaluation);
  }

  /** Metadata of an entry; a final link is not followed. */
  async metadata(path: string): Promise<Metadata> {
    const evaluation = this.evaluateSimple('metadata', path);
    await this.gateAsync(evaluation);
    return this.doMetadata(evaluation);
  }

  /** Whether an entry exists (a dangling link exists). A path outside the roots is an error. */
  existsSync(path: string): boolean {
    const evaluation = this.evaluateSimple('exists', path);
    this.gate(evaluation);
    return (evaluation.source as Resolved).kind !== undefined;
  }

  /** Whether an entry exists (a dangling link exists). A path outside the roots is an error. */
  async exists(path: string): Promise<boolean> {
    const evaluation = this.evaluateSimple('exists', path);
    await this.gateAsync(evaluation);
    return (evaluation.source as Resolved).kind !== undefined;
  }

  // ---------------------------------------------------------------- writing

  /** Creates missing directories below `dir`, each opened without following links. */
  private createMissing(dir: DirRef, missing: readonly string[]): DirRef {
    let current = dir;
    for (const name of missing) {
      let next: DirRef | undefined;
      const pin = current.pin();
      try {
        try {
          fs.mkdirSync(current.entry(name));
        } catch (error) {
          if (errnoOf(error) !== 'EEXIST') {
            throw error;
          }
        }
        next = current.child(name);
      } finally {
        pin.release();
        current.close();
      }
      if (next === undefined) {
        throw new RaceError(`${joinPath(dir.path, name)} disappeared after it was created`);
      }
      current = next;
    }
    return current;
  }

  /** Opens the parent of C for a write, creating missing parents if allowed. */
  private writableParent(evaluation: Evaluation, r: Resolved, createParents: boolean): DirRef {
    const { dir, missing } = this.openParent(r);
    if (missing.length === 0) {
      return dir;
    }
    const first = missing[0] as string;
    if (lstatOrUndefined(dir.entry(first)) !== undefined) {
      // A missing parent whose name is taken is a dangling link: never create through it.
      dir.close();
      this.fail(evaluation, 'link-in-path', `${joinPath(dir.path, first)} is a link that leads nowhere`);
    }
    if (!createParents) {
      dir.close();
      this.fail(evaluation, 'not-found', 'the parent directory does not exist');
    }
    return this.createMissing(dir, missing);
  }

  /** Creates the temporary sibling of an atomic replacement. */
  private createTemp(dir: DirRef, name: string, mode: number | undefined): { temp: string; fd: number; stat: Stat } {
    const temp = tempName(name);
    const opened = openEntrySync(dir, temp, C.O_WRONLY | C.O_CREAT | C.O_EXCL, mode === undefined ? 0o666 : 0o600);
    try {
      if (mode !== undefined && !IS_WINDOWS) {
        fs.fchmodSync(opened.fd, mode & 0o777);
      }
    } catch (error) {
      closeQuietly(opened.fd);
      discardCreated(dir, temp, opened.stat, false);
      throw error;
    }
    return { temp, fd: opened.fd, stat: opened.stat };
  }

  /**
   * Atomic replacement (spec 6.2): a temporary sibling with the data, flushed, then renamed over
   * the target. `mode` is the mode the result gets (POSIX); undefined means a new file.
   */
  private atomicReplaceSync(evaluation: Evaluation, dir: DirRef, name: string, fill: (fd: number) => void, mode: number | undefined, replace: boolean, fsync: boolean, expected: Stat | undefined): void {
    const t = this.createTemp(dir, name, mode);
    let open = true;
    let committed = false;
    try {
      fill(t.fd);
      if (fsync) {
        fs.fsyncSync(t.fd);
      }
      open = false;
      fs.closeSync(t.fd);
      this.commit(evaluation, dir, t.temp, name, replace, expected, t.stat);
      committed = true;
    } finally {
      if (!committed) {
        if (open) {
          closeQuietly(t.fd);
        }
        discardCreated(dir, t.temp, t.stat, false);
      }
    }
    if (fsync) {
      syncDir(dir);
    }
  }

  /** Promise form of {@link atomicReplaceSync}. */
  private async atomicReplace(evaluation: Evaluation, dir: DirRef, name: string, fill: (fd: number) => Promise<void>, mode: number | undefined, replace: boolean, fsync: boolean, expected: Stat | undefined): Promise<void> {
    const t = this.createTemp(dir, name, mode);
    let open = true;
    let committed = false;
    try {
      await fill(t.fd);
      if (fsync) {
        await fdCall(t.fd, 'fsync');
      }
      open = false;
      await fdCall(t.fd, 'close');
      this.commit(evaluation, dir, t.temp, name, replace, expected, t.stat);
      committed = true;
    } finally {
      if (!committed) {
        if (open) {
          closeQuietly(t.fd);
        }
        discardCreated(dir, t.temp, t.stat, false);
      }
    }
    if (fsync) {
      syncDir(dir);
    }
  }

  /**
   * Renames the finished temporary file over the target. A target that did not exist is never
   * replaced (a hard link fails if it appeared meanwhile); an existing one must still be the
   * regular file that was checked.
   */
  private commit(evaluation: Evaluation, dir: DirRef, temp: string, name: string, replace: boolean, expected: Stat | undefined, tempStat: Stat): void {
    const pin = dir.pin();
    try {
      this.commitPinned(evaluation, dir, temp, name, replace, expected, tempStat);
    } finally {
      pin.release();
    }
  }

  private commitPinned(evaluation: Evaluation, dir: DirRef, temp: string, name: string, replace: boolean, expected: Stat | undefined, tempStat: Stat): void {
    dir.verify();
    const tempNow = lstatOrUndefined(dir.entry(temp));
    if (tempNow === undefined || !sameIdentity(tempNow, tempStat)) {
      throw new RaceError('the temporary file was replaced');
    }
    const current = lstatOrUndefined(dir.entry(name));
    if (replace && current !== undefined) {
      if (current.isSymbolicLink()) {
        throw new RaceError('the target became a link');
      }
      if (current.isDirectory()) {
        this.fail(evaluation, 'is-a-directory');
      }
      if (!current.isFile()) {
        this.fail(evaluation, 'special-file');
      }
      if (expected !== undefined && !sameIdentity(current, expected)) {
        throw new RaceError('the target changed between check and use');
      }
      fs.renameSync(dir.entry(temp), dir.entry(name));
    } else if (replace) {
      fs.renameSync(dir.entry(temp), dir.entry(name));
    } else {
      if (current !== undefined || !renameNoReplace(dir.entry(temp), dir.entry(name))) {
        this.fail(evaluation, 'already-exists');
      }
    }
    dir.verify();
  }

  /**
   * Opens an existing file for an in-place change, or creates it with `createMode`, and checks the
   * handle. On Windows the file is opened unshared until it is closed (see IN_PLACE).
   */
  private openInPlace(evaluation: Evaluation, dir: DirRef, name: string, flags: number, expected: Stat | undefined, create: boolean, createMode = 0o666): { fd: number; stat: Stat } {
    const opened = retryBusySync(() => openExclusive(dir, name, flags | IN_PLACE | (create ? C.O_CREAT | C.O_EXCL : 0), create, createMode));
    try {
      if (!create) {
        this.checkHandle(evaluation, opened.stat, expected, true);
        checkOpenedName(dir, name, opened.fd);
      }
      return opened;
    } catch (error) {
      closeQuietly(opened.fd);
      throw error;
    }
  }

  /**
   * Copies the current target to `<target>.bak`: atomically with the original's mode, or in place
   * when the backup's governing root is a file root, which has no siblings (spec 10.3).
   */
  private makeBackup(evaluation: Evaluation, r: Resolved, dir: DirRef, backup: Resolved): void {
    const source = openEntrySync(dir, this.leafName(r), C.O_RDONLY);
    try {
      this.checkHandle(evaluation, source.stat, r.stat, false);
      const bdir = this.openExisting(evaluation, backup);
      try {
        if (this.governing(backup)?.isFile === true) {
          this.fillInPlaceSync(evaluation, bdir, this.leafName(backup), backup, (fd) => copyFdSync(source.fd, fd), Number(source.stat.mode), false);
        } else {
          this.atomicReplaceSync(evaluation, bdir, this.leafName(backup), (fd) => copyFdSync(source.fd, fd), Number(source.stat.mode), backup.kind !== undefined, false, backup.stat);
        }
      } finally {
        bdir.close();
      }
    } finally {
      closeQuietly(source.fd);
    }
  }

  /**
   * Writes the whole content of a file root in place (spec 6.2): an existing file is opened
   * without truncation (unshared on Windows), its link count and identity are checked on the
   * handle, then it is truncated and filled; it keeps its mode. A missing one is created
   * exclusively with 0600 and gets `mode` before the first byte, so it is never more readable than
   * its source, not even for a moment (spec 6.2, 6.3, 10.3).
   */
  private fillInPlaceSync(evaluation: Evaluation, dir: DirRef, name: string, r: Resolved, fill: (fd: number) => void, mode: number, fsync: boolean): void {
    const create = r.kind === undefined;
    const opened = this.openInPlace(evaluation, dir, name, C.O_WRONLY, r.stat, create, 0o600);
    try {
      if (create) {
        if (!IS_WINDOWS) {
          fs.fchmodSync(opened.fd, mode & 0o777);
        }
      } else {
        fs.ftruncateSync(opened.fd, 0);
      }
      fill(opened.fd);
      if (fsync) {
        fs.fsyncSync(opened.fd);
      }
    } finally {
      fs.closeSync(opened.fd);
    }
  }

  /** Promise form of {@link fillInPlaceSync}. */
  private async fillInPlace(evaluation: Evaluation, dir: DirRef, name: string, r: Resolved, fill: (fd: number) => Promise<void>, mode: number, fsync: boolean): Promise<void> {
    const create = r.kind === undefined;
    const opened = this.openInPlace(evaluation, dir, name, C.O_WRONLY, r.stat, create, 0o600);
    try {
      if (create) {
        if (!IS_WINDOWS) {
          fs.fchmodSync(opened.fd, mode & 0o777);
        }
      } else {
        fs.ftruncateSync(opened.fd, 0);
      }
      await fill(opened.fd);
      if (fsync) {
        await fdCall(opened.fd, 'fsync');
      }
    } finally {
      await fdCall(opened.fd, 'close');
    }
  }

  /** Step 11 checks of a write, the verified parent directory and the backup. */
  private prepareWrite(evaluation: Evaluation, backup: Resolved | undefined, options: WriteOptions): WritePlan {
    const r = evaluation.source as Resolved;
    if (r.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    if (r.kind !== undefined && !(options.overwrite ?? true)) {
      this.fail(evaluation, 'already-exists');
    }
    const replace = r.kind !== undefined;
    const dir = this.writableParent(evaluation, r, options.createParents ?? false);
    try {
      if (backup !== undefined) {
        this.makeBackup(evaluation, r, dir, backup);
      }
    } catch (error) {
      dir.close();
      throw error;
    }
    return {
      r,
      dir,
      name: this.leafName(r),
      replace,
      inPlace: options.atomic === false || this.governing(r)?.isFile === true,
      fsync: options.fsync ?? true,
      mode: replace && r.stat !== undefined ? Number(r.stat.mode) : undefined,
    };
  }

  private afterWrite(plan: WritePlan, backup: Resolved | undefined, size: number): void {
    const old = sizeOf(plan.r);
    this.addUsage(plan.r, () => size - old);
    if (backup !== undefined) {
      this.addUsage(backup, () => old - sizeOf(backup));
    }
  }

  /** Writes a file, atomically by default (spec 6.2). */
  writeSync(path: string, data: string | Uint8Array, options: WriteOptions = {}): void {
    checkOptions('write', String(path), options, OPTION_KEYS.write);
    const buffer = toBuffer(data);
    const { evaluation, backup } = this.evaluateWrite(path, options, buffer.length);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      const plan = this.prepareWrite(evaluation, backup, options);
      try {
        if (plan.inPlace) {
          const opened = this.openInPlace(evaluation, plan.dir, plan.name, C.O_WRONLY, plan.r.stat, !plan.replace);
          try {
            if (plan.replace) {
              fs.ftruncateSync(opened.fd, 0);
            }
            writeAllSync(opened.fd, buffer);
            if (plan.fsync) {
              fs.fsyncSync(opened.fd);
            }
          } finally {
            fs.closeSync(opened.fd);
          }
        } else {
          this.atomicReplaceSync(evaluation, plan.dir, plan.name, (fd) => writeAllSync(fd, buffer), plan.mode, plan.replace, plan.fsync, plan.r.stat);
        }
      } finally {
        plan.dir.close();
      }
      this.afterWrite(plan, backup, buffer.length);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Writes a file, atomically by default (spec 6.2). */
  async write(path: string, data: string | Uint8Array, options: WriteOptions = {}): Promise<void> {
    checkOptions('write', String(path), options, OPTION_KEYS.write);
    const buffer = toBuffer(data);
    const { evaluation, backup } = this.evaluateWrite(path, options, buffer.length);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      const plan = this.prepareWrite(evaluation, backup, options);
      try {
        if (plan.inPlace) {
          const opened = this.openInPlace(evaluation, plan.dir, plan.name, C.O_WRONLY, plan.r.stat, !plan.replace);
          try {
            if (plan.replace) {
              fs.ftruncateSync(opened.fd, 0);
            }
            await writeAllAsync(opened.fd, buffer);
            if (plan.fsync) {
              await fdCall(opened.fd, 'fsync');
            }
          } finally {
            await fdCall(opened.fd, 'close');
          }
        } else {
          await this.atomicReplace(evaluation, plan.dir, plan.name, (fd) => writeAllAsync(fd, buffer), plan.mode, plan.replace, plan.fsync, plan.r.stat);
        }
      } finally {
        plan.dir.close();
      }
      this.afterWrite(plan, backup, buffer.length);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Step 11 checks of an append, then the opened file. */
  private openForAppend(evaluation: Evaluation, options: AppendOptions): { r: Resolved; fd: number } {
    const r = evaluation.source as Resolved;
    if (r.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    if (r.kind === undefined && !(options.create ?? true)) {
      this.fail(evaluation, 'not-found');
    }
    const dir = this.writableParent(evaluation, r, false);
    try {
      return { r, fd: this.openInPlace(evaluation, dir, this.leafName(r), C.O_WRONLY | C.O_APPEND, r.stat, r.kind === undefined).fd };
    } finally {
      dir.close();
    }
  }

  /** Appends to a file, creating it unless `create` is false. */
  appendSync(path: string, data: string | Uint8Array, options: AppendOptions = {}): void {
    checkOptions('append', String(path), options, OPTION_KEYS.append);
    const buffer = toBuffer(data);
    const evaluation = this.evaluateAppend(path, buffer.length);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      const { r, fd } = this.openForAppend(evaluation, options);
      try {
        writeAllSync(fd, buffer);
      } finally {
        fs.closeSync(fd);
      }
      this.addUsage(r, () => buffer.length);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Appends to a file, creating it unless `create` is false. */
  async append(path: string, data: string | Uint8Array, options: AppendOptions = {}): Promise<void> {
    checkOptions('append', String(path), options, OPTION_KEYS.append);
    const buffer = toBuffer(data);
    const evaluation = this.evaluateAppend(path, buffer.length);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      const { r, fd } = this.openForAppend(evaluation, options);
      try {
        await writeAllAsync(fd, buffer);
      } finally {
        await fdCall(fd, 'close');
      }
      this.addUsage(r, () => buffer.length);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  private doCreateDir(evaluation: Evaluation, options: CreateDirOptions): void {
    const r = evaluation.source as Resolved;
    const existOk = options.existOk ?? false;
    if (r.kind !== undefined) {
      if (r.kind === 'dir' && existOk) {
        return;
      }
      this.fail(evaluation, 'already-exists');
    }
    const dir = this.writableParent(evaluation, r, options.parents ?? false);
    let created: DirRef | undefined;
    const pin = dir.pin();
    try {
      const name = this.leafName(r);
      try {
        fs.mkdirSync(dir.entry(name));
      } catch (error) {
        if (errnoOf(error) === 'EEXIST') {
          const st = lstatOrUndefined(dir.entry(name));
          if (st !== undefined && st.isDirectory() && !st.isSymbolicLink() && existOk) {
            return;
          }
          this.fail(evaluation, 'already-exists');
        }
        throw error;
      }
      created = dir.child(name);
      pin.release();
      if (created === undefined) {
        throw new RaceError('the new directory disappeared');
      }
      if (options.marker) {
        this.writeMarker(created);
      }
    } finally {
      pin.release();
      created?.close();
      dir.close();
    }
  }

  private markerContent(): Buffer {
    return Buffer.from(`fsguard-owned:${this.markerIdValue}\n`, 'utf8');
  }

  private writeMarker(dir: DirRef): void {
    const opened = openEntrySync(dir, MARKER_NAME, C.O_WRONLY | C.O_CREAT | C.O_EXCL, 0o666);
    try {
      writeAllSync(opened.fd, this.markerContent());
    } finally {
      fs.closeSync(opened.fd);
    }
  }

  /** True if `dir` holds a valid marker of this guard (spec 10.2): regular file, one link, exact name and content. */
  private hasValidMarker(dir: DirRef, names: readonly string[]): boolean {
    if (!names.includes(MARKER_NAME)) {
      return false;
    }
    const expected = this.markerContent();
    let opened: { fd: number; stat: Stat } | undefined;
    try {
      opened = openEntrySync(dir, MARKER_NAME, C.O_RDONLY);
      if (!opened.stat.isFile() || opened.stat.nlink !== 1n || Number(opened.stat.size) !== expected.length) {
        return false;
      }
      return readAllSync(opened.fd).equals(expected);
    } catch {
      return false;
    } finally {
      if (opened !== undefined) {
        closeQuietly(opened.fd);
      }
    }
  }

  /** Creates a directory (spec 6.2). */
  createDirSync(path: string, options: CreateDirOptions = {}): void {
    checkOptions('create_dir', String(path), options, OPTION_KEYS.createDir);
    const evaluation = this.evaluateCreateDir(path);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doCreateDir(evaluation, options);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Creates a directory (spec 6.2). */
  async createDir(path: string, options: CreateDirOptions = {}): Promise<void> {
    checkOptions('create_dir', String(path), options, OPTION_KEYS.createDir);
    const evaluation = this.evaluateCreateDir(path);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doCreateDir(evaluation, options);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  // ---------------------------------------------------------------- copy and rename

  /** Step 11 checks of a copy, then the opened source and the destination's directory. */
  private prepareCopy(evaluation: Evaluation, options: OverwriteOptions): { s: Resolved; d: Resolved; replace: boolean; fd: number; mode: number; dir: DirRef } {
    const s = evaluation.source as Resolved;
    const d = evaluation.target as Resolved;
    if (s.kind === undefined) {
      this.fail(evaluation, 'not-found');
    }
    if (s.kind === 'dir' || d.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    if (d.kind !== undefined && !(options.overwrite ?? false)) {
      this.fail(evaluation, 'already-exists');
    }
    if (!d.parentExists) {
      this.fail(evaluation, 'not-found', 'the destination directory does not exist');
    }
    const fd = this.openForRead(evaluation, s);
    try {
      const mode = Number(fs.fstatSync(fd, { bigint: true }).mode);
      const dir = this.openExisting(evaluation, d);
      return { s, d, replace: d.kind !== undefined, fd, mode, dir };
    } catch (error) {
      closeQuietly(fd);
      throw error;
    }
  }

  /**
   * Copies a regular file (spec 6.3): atomically with the source's mode, or in place when the
   * destination's governing root is a file root.
   */
  copySync(source: string, target: string, options: OverwriteOptions = {}): void {
    checkOptions('copy', String(source), options, OPTION_KEYS.overwrite);
    const evaluation = this.evaluateCopy(source, target, options);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      const c = this.prepareCopy(evaluation, options);
      try {
        if (this.governing(c.d)?.isFile === true) {
          this.fillInPlaceSync(evaluation, c.dir, this.leafName(c.d), c.d, (out) => copyFdSync(c.fd, out), c.mode, true);
        } else {
          this.atomicReplaceSync(evaluation, c.dir, this.leafName(c.d), (out) => copyFdSync(c.fd, out), c.mode, c.replace, true, c.d.stat);
        }
      } finally {
        c.dir.close();
        fs.closeSync(c.fd);
      }
      const size = sizeOf(c.s);
      this.addUsage(c.d, () => size - (c.replace ? sizeOf(c.d) : 0));
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /**
   * Copies a regular file (spec 6.3): atomically with the source's mode, or in place when the
   * destination's governing root is a file root.
   */
  async copy(source: string, target: string, options: OverwriteOptions = {}): Promise<void> {
    checkOptions('copy', String(source), options, OPTION_KEYS.overwrite);
    const evaluation = this.evaluateCopy(source, target, options);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      const c = this.prepareCopy(evaluation, options);
      try {
        if (this.governing(c.d)?.isFile === true) {
          await this.fillInPlace(evaluation, c.dir, this.leafName(c.d), c.d, (out) => copyFdAsync(c.fd, out), c.mode, true);
        } else {
          await this.atomicReplace(evaluation, c.dir, this.leafName(c.d), (out) => copyFdAsync(c.fd, out), c.mode, c.replace, true, c.d.stat);
        }
      } finally {
        c.dir.close();
        await fdCall(c.fd, 'close');
      }
      const size = sizeOf(c.s);
      this.addUsage(c.d, () => size - (c.replace ? sizeOf(c.d) : 0));
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  private doRename(evaluation: Evaluation, options: OverwriteOptions): void {
    const s = evaluation.source as Resolved;
    const d = evaluation.target as Resolved;
    if (s.kind === undefined) {
      this.fail(evaluation, 'not-found');
    }
    if (d.kind !== undefined && !(options.overwrite ?? false)) {
      this.fail(evaluation, 'already-exists');
    }
    if (d.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    if (d.kind !== undefined && s.kind === 'dir') {
      this.fail(evaluation, 'not-a-directory');
    }
    if (!d.parentExists) {
      this.fail(evaluation, 'not-found', 'the destination directory does not exist');
    }
    const sdir = this.openExisting(evaluation, s);
    try {
      const ddir = this.openExisting(evaluation, d);
      try {
        this.moveEntry(evaluation, sdir, this.leafName(s), s.stat, ddir, this.leafName(d), d.kind === undefined ? undefined : d.stat);
      } finally {
        ddir.close();
      }
    } finally {
      sdir.close();
    }
    if (s.kind === 'dir') {
      this.invalidateUsage(s);
      this.invalidateUsage(d);
    } else {
      const size = sizeOf(s);
      this.addUsage(s, (root) => (d.containing.includes(root) ? 0 : -size));
      this.addUsage(d, (root) => (s.containing.includes(root) ? 0 : size) - (d.kind !== undefined ? sizeOf(d) : 0));
    }
  }

  /**
   * Moves an entry between verified directories. The source must still be the checked entry; a
   * destination that did not exist is not replaced if it appears meanwhile.
   */
  private moveEntry(evaluation: Evaluation, sdir: DirRef, sname: string, sstat: Stat | undefined, ddir: DirRef, dname: string, dstat: Stat | undefined): void {
    const pin = pinAll([sdir, ddir]);
    try {
      this.moveEntryPinned(evaluation, sdir, sname, sstat, ddir, dname, dstat);
    } finally {
      pin.release();
    }
  }

  private moveEntryPinned(evaluation: Evaluation, sdir: DirRef, sname: string, sstat: Stat | undefined, ddir: DirRef, dname: string, dstat: Stat | undefined): void {
    sdir.verify();
    ddir.verify();
    const now = lstatOrUndefined(sdir.entry(sname));
    if (now === undefined) {
      this.fail(evaluation, 'not-found');
    }
    if (sstat !== undefined && !sameIdentity(now, sstat)) {
      throw new RaceError('the source changed between check and use');
    }
    const dnow = lstatOrUndefined(ddir.entry(dname));
    if (dstat === undefined && dnow !== undefined) {
      this.fail(evaluation, 'already-exists');
    }
    if (dstat !== undefined && (dnow === undefined || !sameIdentity(dnow, dstat))) {
      throw new RaceError('the destination changed between check and use');
    }
    // Hard links are only used for regular files: link(2) follows a symbolic link on some systems.
    if (dstat === undefined && now.isFile()) {
      if (!renameNoReplace(sdir.entry(sname), ddir.entry(dname))) {
        this.fail(evaluation, 'already-exists');
      }
    } else {
      fs.renameSync(sdir.entry(sname), ddir.entry(dname));
    }
    sdir.verify();
    ddir.verify();
  }

  /** Moves or renames a file, link or directory (spec 6.3). */
  renameSync(source: string, target: string, options: OverwriteOptions = {}): void {
    checkOptions('rename', String(source), options, OPTION_KEYS.overwrite);
    const evaluation = this.evaluateRename(source, target, options);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doRename(evaluation, options);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Moves or renames a file, link or directory (spec 6.3). */
  async rename(source: string, target: string, options: OverwriteOptions = {}): Promise<void> {
    checkOptions('rename', String(source), options, OPTION_KEYS.overwrite);
    const evaluation = this.evaluateRename(source, target, options);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doRename(evaluation, options);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  // ---------------------------------------------------------------- deleting

  private deletePrecheck(evaluation: Evaluation, op: 'delete_file' | 'delete_dir'): Resolved {
    const r = evaluation.source as Resolved;
    if (r.kind === undefined) {
      this.fail(evaluation, 'not-found');
    }
    if (op === 'delete_file' && r.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    if (op === 'delete_dir' && r.kind !== 'dir') {
      this.fail(evaluation, 'not-a-directory');
    }
    return r;
  }

  /** Moves an entry into the trash (spec 10.5), creating the trash directory on first use. */
  private moveToTrash(evaluation: Evaluation, r: Resolved, plan: TrashPlan): void {
    const { dir, missing } = this.openParent(plan.trash, true);
    const trashDir = missing.length === 0 ? dir : this.createMissing(dir, missing);
    try {
      const sdir = this.openExisting(evaluation, r);
      try {
        this.moveEntry(evaluation, sdir, this.leafName(r), r.stat, trashDir, plan.name, undefined);
      } finally {
        sdir.close();
      }
    } finally {
      trashDir.close();
    }
    if (r.kind === 'dir') {
      this.invalidateUsage(r);
      this.invalidateUsage(plan.trash);
    } else {
      const size = sizeOf(r);
      this.addUsage(r, (root) => (plan.trash.containing.includes(root) ? 0 : -size));
      this.addUsage(plan.trash, (root) => (r.containing.includes(root) ? 0 : size));
    }
  }

  /** Removes the entry C, which must still be the checked one. */
  private removeChecked(evaluation: Evaluation, r: Resolved, isDir: boolean): void {
    const dir = this.openExisting(evaluation, r);
    const pin = dir.pin();
    try {
      dir.verify();
      const name = this.leafName(r);
      const now = lstatOrUndefined(dir.entry(name));
      if (now === undefined) {
        this.fail(evaluation, 'not-found');
      }
      if (r.stat !== undefined && !sameIdentity(now, r.stat)) {
        throw new RaceError('the entry changed between check and use');
      }
      if (isDir) {
        try {
          removeDir(dir.entry(name));
        } catch (error) {
          const code = errnoOf(error);
          if (code === 'ENOTEMPTY' || code === 'EEXIST') {
            this.fail(evaluation, 'directory-not-empty');
          }
          throw error;
        }
      } else {
        unlinkEntry(dir, name, r.kind as EntryKind);
      }
      dir.verify();
    } finally {
      pin.release();
      dir.close();
    }
  }

  private doDeleteFile(evaluation: Evaluation, trash: TrashPlan | undefined): void {
    const r = this.deletePrecheck(evaluation, 'delete_file');
    if (trash !== undefined) {
      this.moveToTrash(evaluation, r, trash);
      return;
    }
    this.removeChecked(evaluation, r, false);
    this.addUsage(r, () => -sizeOf(r));
  }

  /** Deletes a file, link or special file (spec 6.4). */
  deleteFileSync(path: string, options: DeleteOptions = {}): void {
    checkOptions('delete_file', String(path), options, OPTION_KEYS.delete);
    const { evaluation, trash } = this.evaluateDelete('delete_file', path, options);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doDeleteFile(evaluation, trash);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Deletes a file, link or special file (spec 6.4). */
  async deleteFile(path: string, options: DeleteOptions = {}): Promise<void> {
    checkOptions('delete_file', String(path), options, OPTION_KEYS.delete);
    const { evaluation, trash } = this.evaluateDelete('delete_file', path, options);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doDeleteFile(evaluation, trash);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  private doDeleteDir(evaluation: Evaluation, trash: TrashPlan | undefined): void {
    const r = this.deletePrecheck(evaluation, 'delete_dir');
    const self = this.openExisting(evaluation, r, true);
    try {
      if (r.stat !== undefined && !sameIdentity(self, r.stat)) {
        throw new RaceError('the directory changed between check and use');
      }
      const names = listNames(self);
      // A valid ownership marker alone counts as empty (spec 10.2).
      const onlyMarker = names.length === 1 && this.hasValidMarker(self, names);
      if (names.length > 0 && !onlyMarker) {
        this.fail(evaluation, 'directory-not-empty');
      }
      if (onlyMarker && trash === undefined) {
        const pin = self.pin();
        try {
          self.verify();
          fs.unlinkSync(self.entry(MARKER_NAME));
        } finally {
          pin.release();
        }
      }
    } finally {
      self.close();
    }
    if (trash !== undefined) {
      this.moveToTrash(evaluation, r, trash);
      return;
    }
    this.removeChecked(evaluation, r, true);
  }

  /** Deletes an empty directory; a valid ownership marker alone counts as empty (spec 6.4). */
  deleteDirSync(path: string, options: DeleteOptions = {}): void {
    checkOptions('delete_dir', String(path), options, OPTION_KEYS.delete);
    const { evaluation, trash } = this.evaluateDelete('delete_dir', path, options);
    this.gate(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doDeleteDir(evaluation, trash);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Deletes an empty directory; a valid ownership marker alone counts as empty (spec 6.4). */
  async deleteDir(path: string, options: DeleteOptions = {}): Promise<void> {
    checkOptions('delete_dir', String(path), options, OPTION_KEYS.delete);
    const { evaluation, trash } = this.evaluateDelete('delete_dir', path, options);
    await this.gateAsync(evaluation);
    if (this.dryRun) {
      return;
    }
    try {
      this.doDeleteDir(evaluation, trash);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /**
   * Phase 1 of delete_tree (spec 6.4): walks the tree without following links and checks every
   * entry; throws {@link TreeStop} at the first problem. Nothing is changed.
   */
  private treePhase1(resolver: Resolver, r: Resolved, top: DirRef, options: { contentsOnly: boolean; maxFiles: number; maxBytes: number }): DeleteStats {
    const mounts = readMountPoints();
    const stats: DeleteStats = { files: 0, dirs: options.contentsOnly ? 0 : 1, bytes: 0 };
    const topParts = comps(r.c);
    const limit = (): void => {
      if (stats.files > options.maxFiles || stats.bytes > options.maxBytes) {
        throw new TreeStop('delete-limit-exceeded', `more than ${options.maxFiles} files or ${options.maxBytes} bytes`);
      }
    };
    const walk = (dir: DirRef, rel: string[]): void => {
      const names = listNames(dir);
      const validMarker = this.hasValidMarker(dir, names);
      for (const name of names) {
        const childRel = [...rel, name];
        const st = lstatOrUndefined(dir.entry(name));
        if (st === undefined) {
          continue;
        }
        const display = joinPath(r.cText, ...childRel);
        if (isMarkerName(name)) {
          if (!(name === MARKER_NAME && validMarker)) {
            throw new TreeStop('denied-by-pattern', `${display} is named like the ownership marker but is not a valid marker`);
          }
        } else if (resolver.deniedParts([...topParts, ...childRel], r.containing)) {
          throw new TreeStop('denied-by-pattern', `${display} matches a deny pattern`);
        }
        const kind = entryKind(dir, name, st);
        if (kind === 'dir') {
          if (resolver.dirRootWithIdentity(st) !== undefined) {
            throw new TreeStop('root-protected', `${display} is a registered root`);
          }
          if (st.dev !== dir.dev || (mounts !== undefined && mounts.has(display))) {
            throw new TreeStop('cross-device', `${display} is on another device or a mount point`);
          }
          stats.dirs += 1;
          const child = dir.child(name);
          if (child === undefined) {
            continue;
          }
          try {
            walk(child, childRel);
          } finally {
            child.close();
          }
        } else {
          if (resolver.fileRootAt(dir, name) !== undefined) {
            throw new TreeStop('root-protected', `${display} is a registered root`);
          }
          stats.files += 1;
          if (kind === 'file') {
            stats.bytes += Number(st.size);
          }
          limit();
        }
      }
    };
    walk(top, []);
    limit();
    return stats;
  }

  /** Phase 2: deletes bottom-up through verified directories, checking entries that appeared. */
  private treePhase2(resolver: Resolver, r: Resolved, top: DirRef): void {
    const topParts = comps(r.c);
    const remove = (dir: DirRef, rel: string[]): void => {
      const pin = dir.pin();
      try {
        removePinned(dir, rel, pin);
      } finally {
        pin.release();
      }
    };
    const removePinned = (dir: DirRef, rel: string[], pin: Pin): void => {
      const names = listNames(dir).filter((name) => name !== pin.name);
      const validMarker = this.hasValidMarker(dir, names);
      for (const name of names) {
        const childRel = [...rel, name];
        const st = lstatOrUndefined(dir.entry(name));
        if (st === undefined) {
          continue;
        }
        const denied = isMarkerName(name) ? !(name === MARKER_NAME && validMarker) : resolver.deniedParts([...topParts, ...childRel], r.containing);
        if (denied) {
          throw new TreeStop('denied-by-pattern', 'an entry that appeared during the delete matches a deny pattern');
        }
        const kind = entryKind(dir, name, st);
        if (kind === 'dir') {
          if (resolver.dirRootWithIdentity(st) !== undefined || st.dev !== dir.dev) {
            throw new TreeStop('root-protected', 'a registered root or a mount appeared in the tree');
          }
          const child = dir.child(name);
          if (child === undefined) {
            continue;
          }
          try {
            remove(child, childRel);
          } finally {
            child.close();
          }
          dir.verify();
          removeDir(dir.entry(name));
        } else {
          if (resolver.fileRootAt(dir, name) !== undefined) {
            throw new TreeStop('root-protected', 'a registered root appeared in the tree');
          }
          dir.verify();
          unlinkEntry(dir, name, kind);
        }
      }
      dir.verify();
    };
    remove(top, []);
  }

  private doDeleteTree(evaluation: Evaluation, options: DeleteTreeOptions, trash: TrashPlan | undefined): DeleteStats {
    const r = evaluation.source as Resolved;
    const contentsOnly = options.contentsOnly ?? false;
    const requireMarker = options.requireMarker ?? this.requireMarker;
    const maxFiles = options.maxFiles ?? this.maxDeleteFiles;
    const maxBytes = options.maxBytes ?? this.maxDeleteBytes;
    if (r.kind === undefined) {
      if (options.missingOk) {
        return { files: 0, dirs: 0, bytes: 0 };
      }
      return this.fail(evaluation, 'not-found');
    }
    if (r.kind !== 'dir') {
      if (requireMarker) {
        this.fail(evaluation, 'marker-missing', 'only a directory can carry the ownership marker');
      }
      if (contentsOnly) {
        this.fail(evaluation, 'not-a-directory');
      }
      const size = sizeOf(r);
      if (maxFiles < 1 || size > maxBytes) {
        this.fail(evaluation, 'delete-limit-exceeded');
      }
      if (!this.dryRun) {
        this.doDeleteFile(evaluation, trash);
      }
      return { files: 1, dirs: 0, bytes: size };
    }
    const resolver = this.resolver();
    const mounts = readMountPoints();
    if (!contentsOnly && mounts !== undefined && mounts.has(r.cText)) {
      this.fail(evaluation, 'cross-device', `${r.cText} is a mount point`);
    }
    const toTrash = this.trashInput !== undefined && !(options.permanent ?? false);
    const top = this.openExisting(evaluation, r, true);
    let stats: DeleteStats;
    try {
      if (r.stat !== undefined && !sameIdentity(top, r.stat)) {
        throw new RaceError('the directory changed between check and use');
      }
      if (requireMarker && !this.hasValidMarker(top, listNames(top))) {
        this.fail(evaluation, 'marker-missing');
      }
      stats = this.treePhase1(resolver, r, top, { contentsOnly, maxFiles, maxBytes });
      if (this.dryRun) {
        return stats;
      }
      if (toTrash && contentsOnly) {
        // Each child goes into the trash on its own, checked like a delete of its own.
        for (const name of listNames(top)) {
          this.trashChild(evaluation, resolver, r, name);
        }
        return stats;
      }
      if (!toTrash) {
        this.treePhase2(resolver, r, top);
        this.invalidateUsage(r);
      }
    } finally {
      top.close();
    }
    if (trash !== undefined) {
      this.moveToTrash(evaluation, r, trash);
    } else if (!contentsOnly) {
      this.removeChecked(evaluation, r, true);
    }
    return stats;
  }

  /** delete_tree with contents_only into the trash: every child is checked and moved on its own. */
  private trashChild(evaluation: Evaluation, resolver: Resolver, top: Resolved, name: string): void {
    let child: Resolved;
    let plan: TrashPlan;
    try {
      child = this.resolveSide(resolver, joinPath(top.cText, name), 'source');
      plan = this.checkTrash(resolver, child, child.kind === 'dir' ? scanTree(child.cText) : undefined);
    } catch (error) {
      if (error instanceof Denial) {
        this.fail(evaluation, error.code, error.detail);
      }
      throw error;
    }
    this.moveToTrash(evaluation, child, plan);
  }

  /**
   * Deletes recursively in two phases (spec 6.4): every entry is checked first, nothing is
   * deleted if anything is denied, a root or mount point lies in the tree, or a limit is hit.
   */
  deleteTreeSync(path: string, options: DeleteTreeOptions = {}): DeleteStats {
    checkOptions('delete_tree', String(path), options, OPTION_KEYS.deleteTree);
    const { evaluation, trash } = this.evaluateDelete('delete_tree', path, options);
    this.gate(evaluation);
    try {
      return this.doDeleteTree(evaluation, options, trash);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /**
   * Deletes recursively in two phases (spec 6.4): every entry is checked first, nothing is
   * deleted if anything is denied, a root or mount point lies in the tree, or a limit is hit.
   */
  async deleteTree(path: string, options: DeleteTreeOptions = {}): Promise<DeleteStats> {
    checkOptions('delete_tree', String(path), options, OPTION_KEYS.deleteTree);
    const { evaluation, trash } = this.evaluateDelete('delete_tree', path, options);
    await this.gateAsync(evaluation);
    try {
      return this.doDeleteTree(evaluation, options, trash);
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  // ---------------------------------------------------------------- streams

  private openPrecheck(evaluation: Evaluation, mode: BaseMode): Resolved {
    const r = evaluation.source as Resolved;
    if (r.kind === 'dir') {
      this.fail(evaluation, 'is-a-directory');
    }
    if (r.kind === undefined && (mode === 'r' || mode === 'r+')) {
      this.fail(evaluation, 'not-found');
    }
    if (r.kind !== undefined && mode === 'x') {
      this.fail(evaluation, 'already-exists');
    }
    return r;
  }

  /** Open flags of a mode; every writing mode is an in-place modification (IN_PLACE). */
  private openFlags(mode: BaseMode, create: boolean): number {
    const extra = IN_PLACE | (create ? C.O_CREAT | C.O_EXCL : 0);
    switch (mode) {
      case 'r':
        return C.O_RDONLY;
      case 'r+':
        return C.O_RDWR | IN_PLACE;
      case 'a':
        return C.O_WRONLY | C.O_APPEND | extra;
      default:
        return C.O_WRONLY | extra;
    }
  }

  /**
   * Opens a file and returns its descriptor (spec 6.5). The caller closes it.
   *
   * On Windows a writing mode (`w`, `a`, `r+`, `x`) opens the file unshared: until it is closed, no
   * other program can read, write, delete or rename it (they get EBUSY), and this guard's own
   * operations that open, delete or rename it fail with `io-error`. libuv cannot deny only deletion,
   * which is what keeps a hard link from being removed before its link count is read (spec 8).
   */
  openSync(path: string, mode: OpenMode = 'r'): number {
    const base = normalizeMode(mode);
    const evaluation = this.evaluateOpen(path, base);
    this.gate(evaluation);
    if (this.dryRun && base !== 'r') {
      return fs.openSync(NULL_DEVICE, 'r+');
    }
    try {
      const r = this.openPrecheck(evaluation, base);
      const create = r.kind === undefined;
      const dir = this.writableParent(evaluation, r, false);
      try {
        const flags = this.openFlags(base, create);
        const opened = base === 'r' ? openEntrySync(dir, this.leafName(r), flags, 0o666) : retryBusySync(() => openExclusive(dir, this.leafName(r), flags, create, 0o666));
        try {
          if (!create) {
            this.checkHandle(evaluation, opened.stat, r.stat, base !== 'r');
            if (base !== 'r') {
              checkOpenedName(dir, this.leafName(r), opened.fd);
            }
          }
          if (base === 'w' && !create) {
            fs.ftruncateSync(opened.fd, 0);
          }
        } catch (error) {
          closeQuietly(opened.fd);
          throw error;
        }
        if (base !== 'r') {
          this.invalidateUsage(r);
        }
        return opened.fd;
      } finally {
        dir.close();
      }
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /**
   * Opens a file and returns a `FileHandle` (spec 6.5). The caller closes it.
   *
   * On Windows a writing mode (`w`, `a`, `r+`, `x`) opens the file unshared: until it is closed, no
   * other program can read, write, delete or rename it (they get EBUSY), and this guard's own
   * operations that open, delete or rename it fail with `io-error`. libuv cannot deny only deletion,
   * which is what keeps a hard link from being removed before its link count is read (spec 8).
   */
  async open(path: string, mode: OpenMode = 'r'): Promise<fsp.FileHandle> {
    const base = normalizeMode(mode);
    const evaluation = this.evaluateOpen(path, base);
    await this.gateAsync(evaluation);
    if (this.dryRun && base !== 'r') {
      return fsp.open(NULL_DEVICE, 'r+');
    }
    try {
      const r = this.openPrecheck(evaluation, base);
      const create = r.kind === undefined;
      const dir = this.writableParent(evaluation, r, false);
      try {
        dir.verify();
        const name = this.leafName(r);
        const spec = openSpec(dir, name, this.openFlags(base, create));
        let handle: fsp.FileHandle | undefined;
        for (let attempt = 0; handle === undefined; attempt++) {
          // A new file must be created in the checked directory (see openEntrySync).
          const pin = create ? dir.pin() : undefined;
          try {
            handle = await fsp.open(spec.path, spec.flags, 0o666);
          } catch (error) {
            if (create && errnoOf(error) === 'EEXIST') {
              throw new RaceError(`${dir.entry(name)} appeared after the check`);
            }
            if (base === 'r' || !isBusy(error, attempt)) {
              throw error;
            }
          } finally {
            pin?.release();
          }
          if (handle === undefined) {
            await new Promise((resolve) => setTimeout(resolve, BUSY_WAIT_MS));
          }
        }
        try {
          const stat = await handle.stat({ bigint: true });
          verifyOpened(dir, name, stat);
          if (!create) {
            this.checkHandle(evaluation, stat, r.stat, base !== 'r');
            if (base !== 'r') {
              checkOpenedName(dir, name, handle.fd);
            }
          }
          if (base === 'w' && !create) {
            await handle.truncate(0);
          }
        } catch (error) {
          await handle.close().catch(() => undefined);
          throw error;
        }
        if (base !== 'r') {
          this.invalidateUsage(r);
        }
        return handle;
      } finally {
        dir.close();
      }
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  // ---------------------------------------------------------------- temp

  /**
   * Creates a private temp root `fsguard-<random>` in the system temp directory (mode 0700),
   * registered read-write as `temp`, and returns its path. Calling it again returns the same path.
   */
  enableTemp(): string {
    return this.enableTempUnder(os.tmpdir());
  }

  /** {@link enableTemp} in another parent directory; used by the test helper's mirror guard (spec 13.2). */
  private enableTempUnder(parent: string): string {
    if (this.tempPath !== undefined) {
      return this.tempPath;
    }
    if (this.roots.some((root) => root.name === 'temp')) {
      throw new FsGuardError('invalid-policy', 'add_root', 'temp', { detail: 'a root named "temp" already exists' });
    }
    const dir = fs.mkdtempSync(nodePath.join(parent, 'fsguard-'));
    try {
      if (!IS_WINDOWS) {
        fs.chmodSync(dir, 0o700);
      }
      this.register('add_root', dir, 'read-write', { name: 'temp' }, { grant: false, temp: true });
    } catch (error) {
      fs.rmdirSync(dir);
      throw error;
    }
    const root = this.roots.find((entry) => entry.temp) as RootEntry;
    this.tempPath = root.canonical;
    guardsWithTemp.add(this);
    installExitHook();
    return this.tempPath;
  }

  /** A prefix or suffix is validated like one safe_join component without separators (spec 10.6). */
  private checkAffix(op: Op, value: unknown, what: string): string {
    if (typeof value !== 'string') {
      throw new FsGuardError('invalid-path', op, String(value), { detail: `the ${what} must be a string` });
    }
    if (value === '') {
      return value;
    }
    const fail = (code: ErrorCode): never => {
      throw new FsGuardError(code, op, value, { detail: `invalid ${what} ${JSON.stringify(value)}` });
    };
    if (value.includes('\0') || /[\\/]/.test(value) || Buffer.byteLength(value, 'utf8') > 200) {
      fail('invalid-path');
    }
    if (value === '..') {
      fail('parent-reference');
    }
    const code = checkWindowsComponent(value);
    if (code !== null) {
      fail(code);
    }
    return value;
  }

  private planTemp(op: 'temp_file' | 'temp_dir', prefix: unknown, suffix: unknown): Evaluation {
    const p = this.checkAffix(op, prefix, 'prefix');
    const s = this.checkAffix(op, suffix, 'suffix');
    const temp = this.enableTemp();
    return this.evaluateTemp(op, joinPath(temp, `${p}${hex(8)}${s}`));
  }

  private doTemp(evaluation: Evaluation, op: 'temp_file' | 'temp_dir'): string {
    const r = evaluation.source as Resolved;
    try {
      const dir = this.openExisting(evaluation, r);
      try {
        const name = this.leafName(r);
        if (op === 'temp_file') {
          const opened = openEntrySync(dir, name, C.O_WRONLY | C.O_CREAT | C.O_EXCL, 0o600);
          try {
            if (!IS_WINDOWS) {
              fs.fchmodSync(opened.fd, 0o600);
            }
          } finally {
            fs.closeSync(opened.fd);
          }
        } else {
          const pin = dir.pin();
          try {
            fs.mkdirSync(dir.entry(name), 0o700);
            const created = dir.child(name);
            if (created === undefined) {
              throw new RaceError('the new directory disappeared');
            }
            created.close();
          } finally {
            pin.release();
          }
          if (!IS_WINDOWS) {
            fs.chmodSync(dir.entry(name), 0o700);
          }
        }
      } finally {
        dir.close();
      }
      return r.cText;
    } catch (error) {
      throw this.actError(evaluation, error);
    }
  }

  /** Creates an empty file (mode 0600) in the temp root and returns its path. */
  tempFileSync(prefix = '', suffix = ''): string {
    const evaluation = this.planTemp('temp_file', prefix, suffix);
    this.gate(evaluation);
    return this.doTemp(evaluation, 'temp_file');
  }

  /** Creates an empty file (mode 0600) in the temp root and returns its path. */
  async tempFile(prefix = '', suffix = ''): Promise<string> {
    const evaluation = this.planTemp('temp_file', prefix, suffix);
    await this.gateAsync(evaluation);
    return this.doTemp(evaluation, 'temp_file');
  }

  /** Creates a directory (mode 0700) in the temp root and returns its path. */
  tempDirSync(prefix = ''): string {
    const evaluation = this.planTemp('temp_dir', prefix, '');
    this.gate(evaluation);
    return this.doTemp(evaluation, 'temp_dir');
  }

  /** Creates a directory (mode 0700) in the temp root and returns its path. */
  async tempDir(prefix = ''): Promise<string> {
    const evaluation = this.planTemp('temp_dir', prefix, '');
    await this.gateAsync(evaluation);
    return this.doTemp(evaluation, 'temp_dir');
  }

  /**
   * Deletes the temp root, unregisters it and revokes every grant (spec 10.1, 10.6). Other roots
   * stay registered.
   */
  close(): void {
    const tempRoot = this.roots.find((root) => root.temp);
    this.roots = this.roots.filter((root) => !root.temp && !root.grant);
    this.tempPath = undefined;
    guardsWithTemp.delete(this);
    if (tempRoot !== undefined) {
      removeOwnTree(tempRoot);
    }
  }
}

/** Removes the guard's own temp root without following links. */
function removeOwnTree(root: RootEntry): void {
  let top: DirRef;
  try {
    top = openDir({ path: root.canonical, dev: root.dev, ino: root.ino }, []).dir;
  } catch {
    return;
  }
  const remove = (dir: DirRef): void => {
    let names: string[];
    try {
      names = listNames(dir);
    } catch {
      return;
    }
    for (const name of names) {
      const st = lstatOrUndefined(dir.entry(name));
      if (st === undefined) {
        continue;
      }
      try {
        const kind = entryKind(dir, name, st);
        if (kind === 'dir') {
          const child = dir.child(name);
          if (child !== undefined) {
            try {
              remove(child);
            } finally {
              child.close();
            }
          }
          removeDir(dir.entry(name));
        } else {
          unlinkEntry(dir, name, kind);
        }
      } catch {
        // Best effort: keep going with the other entries.
      }
    }
  };
  try {
    remove(top);
  } finally {
    top.close();
  }
  try {
    removeDir(root.canonical);
  } catch {
    // Something else holds an entry; leave the directory.
  }
}
