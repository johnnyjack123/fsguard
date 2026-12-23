import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as os from 'node:os';
import * as nodePath from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  FsGuardError,
  describeCode,
  fromSystemError,
  type DecisionCode,
  type ErrorCode,
  type Op,
} from './errors.js';
import {
  IS_LINUX,
  IS_WINDOWS,
  baseName,
  formatPath,
  joinPath,
  keyWithin,
  parentOf,
  parseInput,
  pathKey,
  relativeParts,
  safeJoin,
} from './paths.js';
import { compilePattern, patternDenies, type DenyPattern } from './patterns.js';
import { ALL_PERMS, parsePerms, sortPerms, type Perm, type PermsInput } from './perms.js';
import { parsePolicy } from './policy.js';

/** Name of the ownership marker file (spec 10.2). */
export const MARKER_NAME = '.fsguard-owned';

const C = fs.constants;
// Windows has no O_NOFOLLOW; there the handle is verified after opening instead.
const O_NOFOLLOW = C.O_NOFOLLOW ?? 0;
const DEFAULT_MAX_DELETE_FILES = 10_000;
const DEFAULT_MAX_DELETE_BYTES = 1024 * 1024 * 1024;
const COPY_CHUNK = 1024 * 1024;

/** Kind of a directory entry. */
export type EntryKind = 'file' | 'dir' | 'link' | 'other';

/** One entry returned by {@link Guard.listDir}. */
export interface DirEntry {
  name: string;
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
}

/** Guard-wide options. */
export interface GuardOptions {
  /** Check and report operations without changing the file system. */
  dryRun?: boolean;
  /** `deleteTree` deletes only directories containing the ownership marker. */
  requireMarker?: boolean;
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
  /** Resolved path (or the input if it could not be resolved). */
  path: string;
  target: string | undefined;
  /** Name of the root that decided, if any. */
  root: string | undefined;
  required: Perm[];
  granted: Perm[];
  message: string;
}

/** Passed to the audit hook once per operation, before the file system is touched. */
export interface GuardEvent {
  op: Op;
  path: string;
  target: string | undefined;
  allowed: boolean;
  code: DecisionCode;
  root: string | undefined;
  dryRun: boolean;
}

/** Audit hook; throwing vetoes the operation. */
export type EventHook = (event: GuardEvent) => void;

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

interface RootEntry {
  name: string;
  canonical: string;
  key: string;
  isFile: boolean;
  perms: Set<Perm>;
  denySources: string[];
  deny: DenyPattern[];
  quotaBytes: number | undefined;
  backup: boolean;
  usage: number | undefined;
}

interface Side {
  input: string;
  path: string;
  root: RootEntry | undefined;
  rel: string[];
  stat: fs.BigIntStats | undefined;
}

interface Request {
  op: Op;
  mode?: BaseMode;
  path: string;
  target?: string | undefined;
  overwrite?: boolean;
  atomic?: boolean;
  contentsOnly?: boolean;
  permanent?: boolean;
  bytes?: number;
}

interface Evaluation {
  code: DecisionCode;
  source: Side;
  target: Side | undefined;
  failing: Side;
  required: Perm[];
  granted: Perm[];
}

type Role = 'source' | 'target';

function hex(bytes: number): string {
  return randomBytes(bytes).toString('hex');
}

function errnoOf(error: unknown): string | undefined {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === 'string' ? code : undefined;
}

function lstatOrUndefined(path: string): fs.BigIntStats | undefined {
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

function existsFollowing(path: string): boolean {
  try {
    fs.statSync(path);
    return true;
  } catch {
    return false;
  }
}

function kindOf(stat: fs.BigIntStats | fs.Stats): EntryKind {
  if (stat.isSymbolicLink()) {
    return 'link';
  }
  if (stat.isDirectory()) {
    return 'dir';
  }
  return stat.isFile() ? 'file' : 'other';
}

function sameFile(a: fs.BigIntStats, b: fs.BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

function isRealDir(stat: fs.BigIntStats | undefined): boolean {
  return stat !== undefined && !stat.isSymbolicLink() && stat.isDirectory();
}

function toBuffer(data: string | Uint8Array): Buffer {
  if (typeof data === 'string') {
    return Buffer.from(data, 'utf8');
  }
  return Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function normalizeMode(mode: OpenMode): BaseMode {
  const base = mode.replace('b', '');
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

function writeFd(fd: number, buffer: Buffer, offset: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.write(fd, buffer, offset, buffer.length - offset, null, (error, written) =>
      error ? reject(error) : resolve(written),
    );
  });
}

async function writeAllFd(fd: number, buffer: Buffer): Promise<void> {
  let offset = 0;
  while (offset < buffer.length) {
    offset += await writeFd(fd, buffer, offset);
  }
}

function fdCall(call: (done: (error: NodeJS.ErrnoException | null) => void) => void): Promise<void> {
  return new Promise((resolve, reject) => call((error) => (error ? reject(error) : resolve())));
}

// Copies from a verified handle into a verified descriptor without re-opening either by path.
async function copyHandleToFd(source: fsp.FileHandle, destination: number): Promise<void> {
  const chunk = Buffer.allocUnsafe(COPY_CHUNK);
  for (;;) {
    const { bytesRead } = await source.read(chunk, 0, chunk.length, null);
    if (bytesRead === 0) {
      return;
    }
    await writeAllFd(destination, chunk.subarray(0, bytesRead));
  }
}

function fsyncDirectory(dir: string): void {
  if (IS_WINDOWS) {
    return;
  }
  let fd: number | undefined;
  try {
    fd = fs.openSync(dir, C.O_RDONLY);
    fs.fsyncSync(fd);
  } catch {
    // Some file systems refuse fsync on directories; the data itself is already flushed.
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
  }
}

function trashStamp(): string {
  return `${new Date().toISOString().slice(0, 19).replace(/[-:]/g, '')}Z`;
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

/**
 * A deny-by-default file-system guard. Register roots with {@link addRoot}, then perform every
 * file operation through the guard. See `spec/SPEC.md` for the exact behaviour.
 *
 * Node.js has no `openat` or handle-based deletes, so the guard checks the resolved path, opens
 * without following a final link where the platform allows it, and verifies the opened handle;
 * see the README for the guarantees per platform.
 */
export class Guard {
  /** Check and report operations without changing the file system. */
  dryRun: boolean;
  /** `deleteTree` deletes only directories containing the ownership marker. */
  requireMarker: boolean;
  /** Circuit breaker for `deleteTree` (non-directory entries per call). */
  maxDeleteFiles: number;
  /** Circuit breaker for `deleteTree` (bytes of regular files per call). */
  maxDeleteBytes: number;

  private roots: RootEntry[] = [];
  private readonly globalDeny: DenyPattern[];
  private hook: EventHook | undefined;
  private trashInput: string | undefined;
  private tempPath: string | undefined;
  private tempOwned = false;

  constructor(options: GuardOptions = {}) {
    this.dryRun = options.dryRun ?? false;
    this.requireMarker = options.requireMarker ?? false;
    this.maxDeleteFiles = options.maxDeleteFiles ?? DEFAULT_MAX_DELETE_FILES;
    this.maxDeleteBytes = options.maxDeleteBytes ?? DEFAULT_MAX_DELETE_BYTES;
    try {
      this.globalDeny = (options.deny ?? []).map(compilePattern);
    } catch (error) {
      throw new FsGuardError('invalid-policy', 'load_policy', '<options>', { detail: (error as Error).message });
    }
  }

  // ---------------------------------------------------------------- policy

  /**
   * Builds a guard from a policy document (object or JSON text), validated against
   * `spec/policy.schema.json`. Relative root paths are resolved against `baseDir` (default: the
   * current directory).
   */
  static fromPolicy(
    policy: unknown,
    vars: Readonly<Record<string, string>> = {},
    baseDir: string = process.cwd(),
  ): Guard {
    const parsed = parsePolicy(policy, vars, baseDir);
    const guard = new Guard({
      dryRun: parsed.dryRun ?? false,
      requireMarker: parsed.requireMarker ?? false,
      maxDeleteFiles: parsed.maxDeleteFiles ?? DEFAULT_MAX_DELETE_FILES,
      maxDeleteBytes: parsed.maxDeleteBytes ?? DEFAULT_MAX_DELETE_BYTES,
      deny: parsed.deny,
    });
    try {
      for (const root of parsed.roots) {
        guard.addRoot(root.path, [...root.perms], {
          ...(root.name === undefined ? {} : { name: root.name }),
          deny: root.deny,
          ...(root.quotaBytes === undefined ? {} : { quotaBytes: root.quotaBytes }),
          create: root.create,
          backup: root.backup,
        });
      }
      if (parsed.trashDir !== undefined) {
        guard.setTrashDir(parsed.trashDir);
      }
      if (parsed.temp) {
        guard.enableTemp();
      }
    } catch (error) {
      guard.close();
      if (error instanceof FsGuardError && error.code !== 'invalid-policy') {
        throw new FsGuardError('invalid-policy', 'load_policy', error.path, { detail: error.message, cause: error });
      }
      throw error;
    }
    return guard;
  }

  /** Reads a policy file; relative root paths are resolved against the file's directory. */
  static fromPolicyFile(file: string, vars: Readonly<Record<string, string>> = {}): Guard {
    let text: string;
    try {
      // The policy file is the trusted bootstrap of the guard, so it is read directly.
      text = fs.readFileSync(file, 'utf8');
    } catch (error) {
      throw new FsGuardError('invalid-policy', 'load_policy', file, {
        detail: `cannot read the policy file (${errnoOf(error) ?? 'error'})`,
        cause: error,
      });
    }
    return Guard.fromPolicy(text, vars, nodePath.dirname(nodePath.resolve(file)));
  }

  /**
   * Registers a root. `perms` defaults to read-only; grant only what the program needs.
   * Returns the root's name.
   */
  addRoot(path: string, perms: PermsInput = 'read-only', options: RootOptions = {}): string {
    const fail = (detail: string, cause?: unknown): never => {
      throw new FsGuardError('invalid-policy', 'add_root', String(path), { detail, cause });
    };
    let permSet: Set<Perm>;
    let deny: DenyPattern[];
    try {
      permSet = parsePerms(perms);
      deny = (options.deny ?? []).map(compilePattern);
    } catch (error) {
      return fail((error as Error).message);
    }
    const parsed = parseInput(path);
    if (!parsed.ok) {
      return fail(`invalid root path (${parsed.code})`);
    }
    const normalized = formatPath(parsed.path);
    if (options.create) {
      try {
        fs.mkdirSync(normalized, { recursive: true });
      } catch (error) {
        fail(`cannot create the root (${errnoOf(error) ?? 'error'})`, error);
      }
    }
    let canonical: string;
    let isFile: boolean;
    try {
      canonical = fs.realpathSync.native(normalized);
      const stat = fs.statSync(canonical);
      if (!stat.isFile() && !stat.isDirectory()) {
        return fail('a root must be a directory or a regular file');
      }
      isFile = stat.isFile();
    } catch (error) {
      return fail(`the root does not exist or cannot be resolved (${errnoOf(error) ?? 'error'})`, error);
    }
    const name = options.name ?? canonical;
    if (typeof name !== 'string' || name === '') {
      return fail('root names must be non-empty strings');
    }
    const key = pathKey(canonical);
    if (this.roots.some((root) => root.name === name)) {
      return fail(`a root named ${JSON.stringify(name)} is already registered`);
    }
    if (this.roots.some((root) => root.key === key)) {
      return fail(`${canonical} is already registered`);
    }
    if (options.quotaBytes !== undefined && (!Number.isSafeInteger(options.quotaBytes) || options.quotaBytes < 0)) {
      return fail('quotaBytes must be a non-negative integer');
    }
    if (isFile && (options.quotaBytes !== undefined || options.backup)) {
      return fail('quotas and backups need a directory root');
    }
    this.roots.push({
      name,
      canonical,
      key,
      isFile,
      perms: permSet,
      denySources: [...(options.deny ?? [])],
      deny,
      quotaBytes: options.quotaBytes,
      backup: options.backup ?? false,
      usage: undefined,
    });
    return name;
  }

  /** Unregisters a root by name. */
  removeRoot(name: string): void {
    const index = this.roots.findIndex((root) => root.name === name);
    if (index < 0) {
      throw new FsGuardError('invalid-policy', 'remove_root', String(name), { detail: 'no root with this name' });
    }
    const [removed] = this.roots.splice(index, 1);
    if (removed !== undefined && this.tempPath !== undefined && removed.key === pathKey(this.tempPath)) {
      this.tempPath = undefined;
      this.tempOwned = false;
      guardsWithTemp.delete(this);
    }
  }

  /** The registered roots. */
  listRoots(): RootInfo[] {
    return this.roots.map((root) => ({
      name: root.name,
      path: root.canonical,
      isFile: root.isFile,
      perms: sortPerms(root.perms),
      deny: [...root.denySources],
      quotaBytes: root.quotaBytes,
      backup: root.backup,
    }));
  }

  /**
   * Registers a temporary root (typically a single file the user picked) and returns a handle that
   * unregisters it on `revoke()` or when disposed (`using grant = guard.grant(...)`).
   */
  grant(path: string, perms: PermsInput = 'read-only'): Grant {
    grantCounter += 1;
    const name = this.addRoot(path, perms, { name: `grant-${grantCounter}-${hex(4)}` });
    let active = true;
    const revoke = (): void => {
      if (!active) {
        return;
      }
      active = false;
      if (this.roots.some((root) => root.name === name)) {
        this.removeRoot(name);
      }
    };
    return { name, revoke, [DISPOSE]: revoke } as Grant;
  }

  /**
   * Sets (or with `undefined` clears) the trash directory: deletes then move entries there unless
   * `permanent` is requested. It must lie inside a root that grants `create`.
   */
  setTrashDir(path: string | undefined): void {
    if (path === undefined) {
      this.trashInput = undefined;
      return;
    }
    const resolved = this.tryResolve(path);
    if (typeof resolved === 'string' || resolved.root === undefined || resolved.root.isFile) {
      throw new FsGuardError('invalid-policy', 'load_policy', path, {
        detail: 'the trash directory must lie inside a directory root',
      });
    }
    if (!resolved.root.perms.has('create') || this.isDenied(resolved.root, resolved.rel)) {
      throw new FsGuardError('invalid-policy', 'load_policy', path, {
        detail: 'the root of the trash directory must grant create',
      });
    }
    this.trashInput = resolved.path;
  }

  /** Installs the audit hook (replacing a previous one); `undefined` removes it. */
  onEvent(hook: EventHook | undefined): void {
    this.hook = hook;
  }

  /** Rescans the usage of a root with a quota, to notice changes made by other programs. */
  refreshUsage(name: string): number {
    const root = this.roots.find((entry) => entry.name === name);
    if (root === undefined) {
      throw new FsGuardError('invalid-policy', 'load_policy', name, { detail: 'no root with this name' });
    }
    root.usage = this.scanUsage(root.canonical);
    return root.usage;
  }

  /**
   * Node.js cannot apply a kernel sandbox to itself without a native addon. Start the process with
   * the flags from {@link nodePermissionFlags} instead.
   */
  applyKernelSandbox(_options: { restrictReads?: boolean } = {}): SandboxReport {
    return {
      applied: false,
      abi: 0,
      reason:
        'Node.js cannot use Landlock or other kernel sandboxes without a native addon; ' +
        "start the process with Node's permission model (nodePermissionFlags()) instead",
    };
  }

  /**
   * Derives command-line flags for Node's own permission model from the registered roots: `read`
   * maps to `--allow-fs-read`, any writing permission to `--allow-fs-write`. Add the directories
   * the program itself is loaded from to `extraRead`. Each path gets its own flag (Node 22 and
   * later; Node 20 expects comma-separated lists).
   */
  nodePermissionFlags(options: { extraRead?: readonly string[]; extraWrite?: readonly string[] } = {}): string[] {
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
    return [
      '--permission',
      ...read.map((path) => `--allow-fs-read=${path}`),
      ...write.map((path) => `--allow-fs-write=${path}`),
    ];
  }

  // ---------------------------------------------------------------- explain

  /** Reports whether an operation would be allowed and why, without changing anything. */
  explain(op: ExplainOp, path: string, target?: string): Decision {
    const request = this.explainRequest(op, path, target);
    const evaluation = this.evaluate(request);
    return this.toDecision(op, evaluation);
  }

  /**
   * Throws the error {@link explain} describes. Use it for paths that must be handed to code
   * outside the guard; the gap between check and use is then the caller's responsibility.
   */
  check(op: ExplainOp, path: string, target?: string): void {
    const request = this.explainRequest(op, path, target);
    const evaluation = this.evaluate(request);
    if (evaluation.code !== 'allowed') {
      throw this.errorFor(request, evaluation);
    }
  }

  /** Joins untrusted relative names below a root (spec 6.6). */
  join(rootName: string, ...parts: string[]): string {
    const root = this.roots.find((entry) => entry.name === rootName);
    if (root === undefined) {
      throw new FsGuardError('invalid-policy', 'safe_join', rootName, { detail: 'no root with this name' });
    }
    return safeJoin(root.canonical, ...parts);
  }

  // ---------------------------------------------------------------- reading

  /** Reads a whole file. */
  readSync(path: string): Buffer {
    const side = this.prepareRead('read', path);
    const fd = this.openVerifiedSync('read', side.path, C.O_RDONLY, side.stat);
    try {
      return fs.readFileSync(fd);
    } catch (error) {
      throw fromSystemError(error, 'read', side.path);
    } finally {
      fs.closeSync(fd);
    }
  }

  /** Reads a whole file. */
  async read(path: string): Promise<Buffer> {
    const side = this.prepareRead('read', path);
    const handle = await this.openVerified('read', side.path, C.O_RDONLY, side.stat);
    try {
      return await handle.readFile();
    } catch (error) {
      throw fromSystemError(error, 'read', side.path);
    } finally {
      await handle.close();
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

  /** Lists a directory, sorted by name, without denied entries and the ownership marker. */
  listDirSync(path: string): DirEntry[] {
    const evaluation = this.decide({ op: 'list_dir', path });
    const side = evaluation.source;
    if (side.stat === undefined) {
      throw new FsGuardError('not-found', 'list_dir', side.path);
    }
    if (!side.stat.isDirectory()) {
      throw new FsGuardError('not-a-directory', 'list_dir', side.path);
    }
    this.verifyParent('list_dir', side.path);
    let names: string[];
    try {
      names = fs.readdirSync(side.path);
    } catch (error) {
      throw fromSystemError(error, 'list_dir', side.path);
    }
    const after = lstatOrUndefined(side.path);
    if (after === undefined || !isRealDir(after) || !sameFile(after, side.stat)) {
      throw new FsGuardError('race-detected', 'list_dir', side.path);
    }
    const entries: DirEntry[] = [];
    for (const name of names) {
      if (name === MARKER_NAME) {
        continue;
      }
      const entryPath = joinPath(side.path, name);
      if (this.pathDenied(entryPath)) {
        continue;
      }
      const stat = lstatOrUndefined(entryPath);
      if (stat === undefined) {
        continue;
      }
      entries.push({ name, path: entryPath, kind: kindOf(stat) });
    }
    return entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  /** Lists a directory, sorted by name, without denied entries and the ownership marker. */
  async listDir(path: string): Promise<DirEntry[]> {
    return this.listDirSync(path);
  }

  /** Metadata of an entry; a final link is not followed. */
  metadataSync(path: string): Metadata {
    const side = this.decide({ op: 'metadata', path }).source;
    const stat = side.stat;
    if (stat === undefined) {
      throw new FsGuardError('not-found', 'metadata', side.path);
    }
    const kind = kindOf(stat);
    return {
      kind,
      size: kind === 'file' ? Number(stat.size) : 0,
      modified: stat.mtime,
      readonly: (Number(stat.mode) & 0o200) === 0,
    };
  }

  /** Metadata of an entry; a final link is not followed. */
  async metadata(path: string): Promise<Metadata> {
    return this.metadataSync(path);
  }

  /** Whether an entry exists (a dangling link exists). A path outside the roots is an error. */
  existsSync(path: string): boolean {
    return this.decide({ op: 'exists', path }).source.stat !== undefined;
  }

  /** Whether an entry exists (a dangling link exists). A path outside the roots is an error. */
  async exists(path: string): Promise<boolean> {
    return this.existsSync(path);
  }

  // ---------------------------------------------------------------- writing

  /** Writes a file, atomically by default (spec 6.2). */
  writeSync(path: string, data: string | Uint8Array, options: WriteOptions = {}): void {
    const plan = this.prepareWrite(path, data, options);
    if (plan === undefined) {
      return;
    }
    const { side, buffer, inPlace, fsync } = plan;
    const before = side.stat;
    if (inPlace) {
      const fd = this.openVerifiedSync('write', side.path, before ? C.O_WRONLY : C.O_WRONLY | C.O_CREAT | C.O_EXCL, before);
      try {
        if (before) {
          fs.ftruncateSync(fd, 0);
        }
        writeAllSync(fd, buffer);
        if (fsync) {
          fs.fsyncSync(fd);
        }
      } catch (error) {
        throw fromSystemError(error, 'write', side.path);
      } finally {
        fs.closeSync(fd);
      }
    } else {
      const temp = this.createTempSiblingSync('write', side.path);
      try {
        if (before && !IS_WINDOWS) {
          fs.fchmodSync(temp.fd, Number(before.mode & 0o7777n));
        }
        writeAllSync(temp.fd, buffer);
        if (fsync) {
          fs.fsyncSync(temp.fd);
        }
      } catch (error) {
        fs.closeSync(temp.fd);
        this.discardTemp(temp.path);
        throw fromSystemError(error, 'write', side.path);
      }
      fs.closeSync(temp.fd);
      this.commitTemp('write', temp.path, side.path, options.overwrite ?? true, fsync);
    }
    this.addUsage(side.root, plan.delta);
  }

  /** Writes a file, atomically by default (spec 6.2). */
  async write(path: string, data: string | Uint8Array, options: WriteOptions = {}): Promise<void> {
    const plan = this.prepareWrite(path, data, options);
    if (plan === undefined) {
      return;
    }
    const { side, buffer, inPlace, fsync } = plan;
    const before = side.stat;
    if (inPlace) {
      const handle = await this.openVerified('write', side.path, before ? C.O_WRONLY : C.O_WRONLY | C.O_CREAT | C.O_EXCL, before);
      try {
        if (before) {
          await handle.truncate(0);
        }
        await handle.writeFile(buffer);
        if (fsync) {
          await handle.sync();
        }
      } catch (error) {
        throw fromSystemError(error, 'write', side.path);
      } finally {
        await handle.close();
      }
    } else {
      const temp = this.createTempSiblingSync('write', side.path);
      try {
        if (before && !IS_WINDOWS) {
          const mode = Number(before.mode & 0o7777n);
          await fdCall((done) => fs.fchmod(temp.fd, mode, done));
        }
        await writeAllFd(temp.fd, buffer);
        if (fsync) {
          await fdCall((done) => fs.fsync(temp.fd, done));
        }
      } catch (error) {
        fs.closeSync(temp.fd);
        this.discardTemp(temp.path);
        throw fromSystemError(error, 'write', side.path);
      }
      await fdCall((done) => fs.close(temp.fd, done));
      this.commitTemp('write', temp.path, side.path, options.overwrite ?? true, fsync);
    }
    this.addUsage(side.root, plan.delta);
  }

  /** Appends to a file, creating it unless `create` is false. */
  appendSync(path: string, data: string | Uint8Array, options: AppendOptions = {}): void {
    const plan = this.prepareAppend(path, data, options);
    if (plan === undefined) {
      return;
    }
    const { side, buffer } = plan;
    const flags = C.O_WRONLY | C.O_APPEND | (side.stat ? 0 : C.O_CREAT | C.O_EXCL);
    const fd = this.openVerifiedSync('append', side.path, flags, side.stat);
    try {
      writeAllSync(fd, buffer);
    } catch (error) {
      throw fromSystemError(error, 'append', side.path);
    } finally {
      fs.closeSync(fd);
    }
    this.addUsage(side.root, buffer.length);
  }

  /** Appends to a file, creating it unless `create` is false. */
  async append(path: string, data: string | Uint8Array, options: AppendOptions = {}): Promise<void> {
    const plan = this.prepareAppend(path, data, options);
    if (plan === undefined) {
      return;
    }
    const { side, buffer } = plan;
    const flags = C.O_WRONLY | C.O_APPEND | (side.stat ? 0 : C.O_CREAT | C.O_EXCL);
    const handle = await this.openVerified('append', side.path, flags, side.stat);
    try {
      await handle.writeFile(buffer);
    } catch (error) {
      throw fromSystemError(error, 'append', side.path);
    } finally {
      await handle.close();
    }
    this.addUsage(side.root, buffer.length);
  }

  /** Creates a directory (spec 6.2). */
  createDirSync(path: string, options: CreateDirOptions = {}): void {
    const side = this.decide({ op: 'create_dir', path }).source;
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return;
    }
    if (side.stat !== undefined) {
      if (options.existOk && isRealDir(side.stat)) {
        return;
      }
      throw new FsGuardError('already-exists', 'create_dir', side.path);
    }
    this.ensureParentDirs('create_dir', side.path, options.parents ?? false);
    this.makeDirVerified('create_dir', side.path, options.existOk ?? false);
    if (options.marker) {
      this.writeMarker(side.path);
    }
  }

  /** Creates a directory (spec 6.2). */
  async createDir(path: string, options: CreateDirOptions = {}): Promise<void> {
    this.createDirSync(path, options);
  }

  // ---------------------------------------------------------------- copy and rename

  /** Copies a regular file; the destination is written atomically. */
  copySync(source: string, target: string, options: OverwriteOptions = {}): void {
    const plan = this.prepareCopy(source, target, options);
    if (plan === undefined) {
      return;
    }
    const { from, to, fsync } = plan;
    const sourceFd = this.openVerifiedSync('copy', from.path, C.O_RDONLY, from.stat);
    try {
      if (to.root?.isFile) {
        const fd = this.openVerifiedSync('copy', to.path, to.stat ? C.O_WRONLY : C.O_WRONLY | C.O_CREAT | C.O_EXCL, to.stat);
        try {
          if (to.stat) {
            fs.ftruncateSync(fd, 0);
          }
          copyFdSync(sourceFd, fd);
          fs.fsyncSync(fd);
        } catch (error) {
          throw fromSystemError(error, 'copy', from.path, { target: to.path });
        } finally {
          fs.closeSync(fd);
        }
      } else {
        const temp = this.createTempSiblingSync('copy', to.path);
        try {
          if (!IS_WINDOWS && from.stat) {
            fs.fchmodSync(temp.fd, Number(from.stat.mode & 0o7777n));
          }
          copyFdSync(sourceFd, temp.fd);
          if (fsync) {
            fs.fsyncSync(temp.fd);
          }
        } catch (error) {
          fs.closeSync(temp.fd);
          this.discardTemp(temp.path);
          throw fromSystemError(error, 'copy', from.path, { target: to.path });
        }
        fs.closeSync(temp.fd);
        this.commitTemp('copy', temp.path, to.path, options.overwrite ?? false, fsync);
      }
    } finally {
      fs.closeSync(sourceFd);
    }
    this.addUsage(to.root, plan.delta);
  }

  /** Copies a regular file; the destination is written atomically. */
  async copy(source: string, target: string, options: OverwriteOptions = {}): Promise<void> {
    const plan = this.prepareCopy(source, target, options);
    if (plan === undefined) {
      return;
    }
    const { from, to, fsync } = plan;
    const sourceHandle = await this.openVerified('copy', from.path, C.O_RDONLY, from.stat);
    try {
      if (to.root?.isFile) {
        const handle = await this.openVerified('copy', to.path, to.stat ? C.O_WRONLY : C.O_WRONLY | C.O_CREAT | C.O_EXCL, to.stat);
        try {
          if (to.stat) {
            await handle.truncate(0);
          }
          await copyHandleToFd(sourceHandle, handle.fd);
          await handle.sync();
        } catch (error) {
          throw fromSystemError(error, 'copy', from.path, { target: to.path });
        } finally {
          await handle.close();
        }
      } else {
        const temp = this.createTempSiblingSync('copy', to.path);
        try {
          if (!IS_WINDOWS && from.stat) {
            const mode = Number(from.stat.mode & 0o7777n);
            await fdCall((done) => fs.fchmod(temp.fd, mode, done));
          }
          await copyHandleToFd(sourceHandle, temp.fd);
          if (fsync) {
            await fdCall((done) => fs.fsync(temp.fd, done));
          }
        } catch (error) {
          fs.closeSync(temp.fd);
          this.discardTemp(temp.path);
          throw fromSystemError(error, 'copy', from.path, { target: to.path });
        }
        await fdCall((done) => fs.close(temp.fd, done));
        this.commitTemp('copy', temp.path, to.path, options.overwrite ?? false, fsync);
      }
    } finally {
      await sourceHandle.close();
    }
    this.addUsage(to.root, plan.delta);
  }

  /** Moves or renames a file, link or directory; never copies across volumes. */
  renameSync(source: string, target: string, options: OverwriteOptions = {}): void {
    const overwrite = options.overwrite ?? false;
    const evaluation = this.decide({ op: 'rename', path: source, target, overwrite });
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return;
    }
    const from = evaluation.source;
    const to = evaluation.target as Side;
    const fail = (code: ErrorCode, failing: string): never => {
      throw new FsGuardError(code, 'rename', from.path, { target: to.path, failing });
    };
    if (from.stat === undefined) {
      return fail('not-found', from.path);
    }
    const caseRename = to.stat !== undefined && sameFile(to.stat, from.stat);
    if (to.stat !== undefined && !caseRename) {
      if (!overwrite) {
        fail('already-exists', to.path);
      }
      if (isRealDir(to.stat)) {
        fail('is-a-directory', to.path);
      }
      if (isRealDir(from.stat)) {
        fail('already-exists', to.path);
      }
    }
    this.requireParentDir('rename', to.path, { target: from.path });
    this.verifyParent('rename', from.path);
    this.verifyParent('rename', to.path);
    const now = lstatOrUndefined(from.path);
    if (now === undefined || !sameFile(now, from.stat)) {
      fail('race-detected', from.path);
    }
    if (!overwrite && !caseRename && lstatOrUndefined(to.path) !== undefined) {
      fail('already-exists', to.path);
    }
    const crossRoot = from.root !== to.root;
    const movedBytes = crossRoot ? this.entryBytes(from) : 0;
    try {
      fs.renameSync(from.path, to.path);
    } catch (error) {
      throw fromSystemError(error, 'rename', from.path, { target: to.path, failing: to.path });
    }
    const after = lstatOrUndefined(to.path);
    if (after === undefined || !sameFile(after, from.stat)) {
      fail('race-detected', to.path);
    }
    if (crossRoot) {
      this.addUsage(from.root, -movedBytes);
      const replaced = to.stat && to.stat.isFile() && !caseRename ? Number(to.stat.size) : 0;
      this.addUsage(to.root, movedBytes - replaced);
    } else if (to.stat?.isFile() && !caseRename) {
      this.addUsage(to.root, -Number(to.stat.size));
    }
  }

  /** Moves or renames a file, link or directory; never copies across volumes. */
  async rename(source: string, target: string, options: OverwriteOptions = {}): Promise<void> {
    this.renameSync(source, target, options);
  }

  // ---------------------------------------------------------------- deleting

  /** Deletes a file or link (also a directory link, as a link). */
  deleteFileSync(path: string, options: DeleteOptions = {}): void {
    const side = this.decide({ op: 'delete_file', path }).source;
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return;
    }
    const stat = side.stat;
    if (stat === undefined) {
      throw new FsGuardError('not-found', 'delete_file', side.path);
    }
    if (isRealDir(stat)) {
      throw new FsGuardError('is-a-directory', 'delete_file', side.path);
    }
    if (this.trashActive(side, options.permanent)) {
      this.moveToTrash('delete_file', side);
      return;
    }
    this.unlinkVerified('delete_file', side.path, stat);
    if (stat.isFile()) {
      this.addUsage(side.root, -Number(stat.size));
    }
  }

  /** Deletes a file or link (also a directory link, as a link). */
  async deleteFile(path: string, options: DeleteOptions = {}): Promise<void> {
    this.deleteFileSync(path, options);
  }

  /** Deletes an empty directory; one holding only the ownership marker counts as empty. */
  deleteDirSync(path: string, options: DeleteOptions = {}): void {
    const side = this.decide({ op: 'delete_dir', path, permanent: options.permanent ?? false }).source;
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return;
    }
    const stat = side.stat;
    if (stat === undefined) {
      throw new FsGuardError('not-found', 'delete_dir', side.path);
    }
    if (!isRealDir(stat)) {
      throw new FsGuardError('not-a-directory', 'delete_dir', side.path);
    }
    let names: string[];
    try {
      names = fs.readdirSync(side.path);
    } catch (error) {
      throw fromSystemError(error, 'delete_dir', side.path);
    }
    if (names.some((name) => name !== MARKER_NAME)) {
      throw new FsGuardError('directory-not-empty', 'delete_dir', side.path);
    }
    if (this.trashActive(side, options.permanent)) {
      this.moveToTrash('delete_dir', side);
      return;
    }
    this.verifyParent('delete_dir', side.path);
    const now = lstatOrUndefined(side.path);
    if (now === undefined || !sameFile(now, stat)) {
      throw new FsGuardError('race-detected', 'delete_dir', side.path);
    }
    try {
      if (names.includes(MARKER_NAME)) {
        fs.unlinkSync(joinPath(side.path, MARKER_NAME));
      }
      fs.rmdirSync(side.path);
    } catch (error) {
      throw fromSystemError(error, 'delete_dir', side.path);
    }
  }

  /** Deletes an empty directory; one holding only the ownership marker counts as empty. */
  async deleteDir(path: string, options: DeleteOptions = {}): Promise<void> {
    this.deleteDirSync(path, options);
  }

  /**
   * Deletes recursively without following links, in two phases: every entry is checked and
   * counted first, and nothing is deleted if any entry is denied or a limit is exceeded.
   */
  deleteTreeSync(path: string, options: DeleteTreeOptions = {}): DeleteStats {
    const contentsOnly = options.contentsOnly ?? false;
    const limits = {
      maxFiles: options.maxFiles ?? this.maxDeleteFiles,
      maxBytes: options.maxBytes ?? this.maxDeleteBytes,
    };
    const request: Request = { op: 'delete_tree', path, contentsOnly, permanent: options.permanent ?? false };
    let evaluation = this.evaluate(request);
    let stats: DeleteStats = { files: 0, dirs: 0, bytes: 0 };
    let scanError: FsGuardError | undefined;
    const side = evaluation.source;
    if (evaluation.code === 'allowed' && side.stat !== undefined) {
      try {
        if (isRealDir(side.stat) && (options.requireMarker ?? this.requireMarker)) {
          const marker = lstatOrUndefined(joinPath(side.path, MARKER_NAME));
          if (marker === undefined || !marker.isFile() || marker.isSymbolicLink()) {
            throw new FsGuardError('marker-missing', 'delete_tree', side.path);
          }
        }
        stats = this.scanTree(side, contentsOnly, limits);
      } catch (error) {
        if (!(error instanceof FsGuardError)) {
          throw error;
        }
        scanError = error;
        evaluation = { ...evaluation, code: error.code };
      }
    }
    this.emit(request, evaluation);
    if (scanError !== undefined) {
      throw scanError;
    }
    if (evaluation.code !== 'allowed') {
      throw this.errorFor(request, evaluation);
    }
    if (side.stat === undefined) {
      if (options.missingOk) {
        return stats;
      }
      throw new FsGuardError('not-found', 'delete_tree', side.path);
    }
    if (this.dryRun) {
      return stats;
    }
    if (this.trashActive(side, options.permanent)) {
      if (contentsOnly && isRealDir(side.stat)) {
        for (const name of fs.readdirSync(side.path)) {
          const child = this.tryResolve(joinPath(side.path, name), 'delete_tree');
          if (typeof child !== 'string' && child.stat !== undefined) {
            this.moveToTrash('delete_tree', child);
          }
        }
      } else {
        this.moveToTrash('delete_tree', side);
      }
      return stats;
    }
    this.removeTree(side, contentsOnly, limits);
    this.invalidateUsage(side.path);
    return stats;
  }

  /**
   * Deletes recursively without following links, in two phases: every entry is checked and
   * counted first, and nothing is deleted if any entry is denied or a limit is exceeded.
   */
  async deleteTree(path: string, options: DeleteTreeOptions = {}): Promise<DeleteStats> {
    return this.deleteTreeSync(path, options);
  }

  // ---------------------------------------------------------------- streams

  /**
   * Opens a file descriptor through the guard (spec 6.5). Modes `r`, `w`, `a`, `x`, `r+`. In
   * dry-run mode writing modes open the null device.
   */
  openSync(path: string, mode: OpenMode = 'r'): number {
    const plan = this.prepareOpen(path, mode);
    if (plan.devNull) {
      return fs.openSync(os.devNull, 'r+');
    }
    const fd = this.openVerifiedSync('open', plan.side.path, plan.flags, plan.side.stat);
    if (plan.truncate) {
      try {
        fs.ftruncateSync(fd, 0);
      } catch (error) {
        fs.closeSync(fd);
        throw fromSystemError(error, 'open', plan.side.path);
      }
    }
    return fd;
  }

  /** Opens a `FileHandle` through the guard (spec 6.5). */
  async open(path: string, mode: OpenMode = 'r'): Promise<fsp.FileHandle> {
    const plan = this.prepareOpen(path, mode);
    if (plan.devNull) {
      return fsp.open(os.devNull, 'r+');
    }
    const handle = await this.openVerified('open', plan.side.path, plan.flags, plan.side.stat);
    if (plan.truncate) {
      try {
        await handle.truncate(0);
      } catch (error) {
        await handle.close();
        throw fromSystemError(error, 'open', plan.side.path);
      }
    }
    return handle;
  }

  // ---------------------------------------------------------------- temp

  /**
   * Creates a private temp root `fsguard-<random>` in the system temp directory, registered
   * read-write as `temp`, and returns its path. Calling it again returns the same path.
   */
  enableTemp(): string {
    if (this.tempPath !== undefined) {
      return this.tempPath;
    }
    const dir = fs.mkdtempSync(nodePath.join(os.tmpdir(), 'fsguard-'));
    try {
      this.addRoot(dir, 'read-write', { name: 'temp' });
    } catch (error) {
      fs.rmdirSync(dir);
      throw error;
    }
    const root = this.roots.find((entry) => entry.name === 'temp') as RootEntry;
    this.tempPath = root.canonical;
    this.tempOwned = true;
    guardsWithTemp.add(this);
    installExitHook();
    return this.tempPath;
  }

  /** Creates an empty file in the temp root and returns its path. */
  tempFileSync(prefix = '', suffix = ''): string {
    const path = safeJoin(this.enableTemp(), `${prefix}${hex(8)}${suffix}`);
    const side = this.decide({ op: 'temp_file', path }).source;
    const fd = this.openVerifiedSync('temp_file', side.path, C.O_WRONLY | C.O_CREAT | C.O_EXCL, undefined);
    fs.closeSync(fd);
    return side.path;
  }

  /** Creates an empty file in the temp root and returns its path. */
  async tempFile(prefix = '', suffix = ''): Promise<string> {
    return this.tempFileSync(prefix, suffix);
  }

  /** Creates a directory in the temp root and returns its path. */
  tempDirSync(prefix = ''): string {
    const path = safeJoin(this.enableTemp(), `${prefix}${hex(8)}`);
    const side = this.decide({ op: 'temp_dir', path }).source;
    this.makeDirVerified('temp_dir', side.path, false);
    return side.path;
  }

  /** Creates a directory in the temp root and returns its path. */
  async tempDir(prefix = ''): Promise<string> {
    return this.tempDirSync(prefix);
  }

  /** Deletes the temp root created by {@link enableTemp} and unregisters it. */
  close(): void {
    const tempPath = this.tempPath;
    if (tempPath === undefined) {
      return;
    }
    const owned = this.tempOwned;
    const root = this.roots.find((entry) => entry.key === pathKey(tempPath));
    if (root !== undefined) {
      this.removeRoot(root.name);
    }
    this.tempPath = undefined;
    this.tempOwned = false;
    guardsWithTemp.delete(this);
    if (owned) {
      removeTreeUnchecked(tempPath);
    }
  }

  [DISPOSE](): void {
    this.close();
  }

  // ================================================================ internals

  private explainRequest(op: ExplainOp, path: string, target?: string): Request {
    if (op.startsWith('open:')) {
      return { op: 'open', mode: normalizeMode(op.slice(5) as OpenMode), path };
    }
    const known: readonly string[] = [
      'read',
      'write',
      'append',
      'create_dir',
      'list_dir',
      'metadata',
      'exists',
      'copy',
      'rename',
      'delete_file',
      'delete_dir',
      'delete_tree',
      'temp_file',
      'temp_dir',
    ];
    if (!known.includes(op)) {
      throw new TypeError(`fsguard: unknown operation ${JSON.stringify(op)}`);
    }
    const request: Request = { op: op as Op, path };
    if (op === 'copy' || op === 'rename') {
      if (target === undefined) {
        throw new TypeError(`fsguard: ${op} needs a target`);
      }
      request.target = target;
      request.overwrite = false;
    }
    if (op === 'write') {
      request.overwrite = true;
      request.atomic = true;
    }
    return request;
  }

  private toDecision(op: ExplainOp, evaluation: Evaluation): Decision {
    const failing = evaluation.failing;
    const allowed = evaluation.code === 'allowed';
    return {
      allowed,
      code: evaluation.code,
      op,
      path: evaluation.source.path,
      target: evaluation.target?.path,
      root: failing.root?.name,
      required: evaluation.required,
      granted: evaluation.granted,
      message: allowed
        ? `${op} ${evaluation.source.path}: allowed by root ${failing.root?.name ?? '?'}`
        : `${op} ${failing.path}: ${describeCode(evaluation.code)}`,
    };
  }

  private errorFor(request: Request, evaluation: Evaluation): FsGuardError {
    return new FsGuardError(evaluation.code as ErrorCode, request.op, evaluation.source.path, {
      target: evaluation.target?.path ?? request.target,
      failing: evaluation.failing.path,
    });
  }

  private emit(request: Request, evaluation: Evaluation): void {
    if (this.hook === undefined) {
      return;
    }
    this.hook({
      op: request.op,
      path: evaluation.source.path,
      target: evaluation.target?.path ?? request.target,
      allowed: evaluation.code === 'allowed',
      code: evaluation.code,
      root: evaluation.failing.root?.name ?? evaluation.source.root?.name,
      dryRun: this.dryRun,
    });
  }

  // Runs the decision pipeline, reports it to the hook and throws if denied.
  private decide(request: Request): Evaluation {
    const evaluation = this.evaluate(request);
    this.emit(request, evaluation);
    if (evaluation.code !== 'allowed') {
      throw this.errorFor(request, evaluation);
    }
    return evaluation;
  }

  private evaluate(request: Request): Evaluation {
    const source = this.tryResolve(request.path, request.op);
    if (typeof source === 'string') {
      const side: Side = { input: request.path, path: request.path, root: undefined, rel: [], stat: undefined };
      return { code: source, source: side, target: undefined, failing: side, required: [], granted: [] };
    }
    const sourceCheck = this.checkSide(request, 'source', source, undefined);
    if (sourceCheck.code !== 'allowed' || request.target === undefined) {
      return { ...sourceCheck, source, target: undefined, failing: source };
    }
    const target = this.tryResolve(request.target, request.op);
    if (typeof target === 'string') {
      const side: Side = { input: request.target, path: request.target, root: undefined, rel: [], stat: undefined };
      return { code: target, source, target: side, failing: side, required: [], granted: [] };
    }
    const targetCheck = this.checkSide(request, 'target', target, source);
    return { ...targetCheck, source, target, failing: targetCheck.code === 'allowed' ? source : target };
  }

  // Spec 4.1 to 4.4: shape, normalization, resolution and root matching. Returns an error code for
  // paths that are rejected before a root can be determined.
  private tryResolve(input: string, op: Op = 'metadata'): Side | ErrorCode {
    const parsed = parseInput(input);
    if (!parsed.ok) {
      return parsed.code;
    }
    const normalized = formatPath(parsed.path);
    if (this.isProcPath(normalized)) {
      return 'proc-path';
    }
    const { prefix, parts } = parsed.path;
    let resolved: string;
    try {
      if (parts.length === 0) {
        resolved = fs.realpathSync.native(normalized);
      } else {
        const parentParts = parts.slice(0, -1);
        let depth = parentParts.length;
        while (depth > 0 && !existsFollowing(formatPath({ prefix, parts: parentParts.slice(0, depth) }))) {
          depth -= 1;
        }
        const ancestor = fs.realpathSync.native(formatPath({ prefix, parts: parentParts.slice(0, depth) }));
        resolved = joinPath(ancestor, ...parentParts.slice(depth), parts[parts.length - 1] as string);
      }
    } catch (error) {
      throw fromSystemError(error, op, normalized);
    }
    if (this.isProcPath(resolved)) {
      return 'proc-path';
    }
    let stat: fs.BigIntStats | undefined;
    try {
      stat = lstatOrUndefined(resolved);
      if (stat !== undefined && parts.length > 0) {
        resolved = storedLeafName(resolved, stat);
      }
    } catch (error) {
      throw fromSystemError(error, op, resolved);
    }
    const root = this.rootFor(resolved);
    return {
      input,
      path: resolved,
      root,
      rel: root === undefined ? [] : relativeParts(root.canonical, resolved),
      stat,
    };
  }

  private isProcPath(path: string): boolean {
    if (!IS_LINUX || !(path === '/proc' || path.startsWith('/proc/'))) {
      return false;
    }
    return !this.roots.some((root) => root.canonical === '/proc' || root.canonical.startsWith('/proc/'));
  }

  private rootFor(path: string): RootEntry | undefined {
    const key = pathKey(path);
    let best: RootEntry | undefined;
    for (const root of this.roots) {
      const inside = root.isFile ? key === root.key : keyWithin(root.key, key);
      if (inside && (best === undefined || root.key.length > best.key.length)) {
        best = root;
      }
    }
    return best;
  }

  private isDenied(root: RootEntry, rel: readonly string[]): boolean {
    if (rel.length === 0) {
      return false;
    }
    return root.deny.some((p) => patternDenies(p, rel)) || this.globalDeny.some((p) => patternDenies(p, rel));
  }

  private pathDenied(path: string): boolean {
    const root = this.rootFor(path);
    return root !== undefined && this.isDenied(root, relativeParts(root.canonical, path));
  }

  private hasDirRootBelow(path: string): boolean {
    const key = pathKey(path);
    return this.roots.some((root) => !root.isFile && root.key !== key && keyWithin(key, root.key));
  }

  // Spec 4.5 steps 3 to 9 for one side of a request.
  private checkSide(
    request: Request,
    role: Role,
    side: Side,
    source: Side | undefined,
  ): { code: DecisionCode; required: Perm[]; granted: Perm[] } {
    const root = side.root;
    if (root === undefined) {
      return { code: 'outside-roots', required: [], granted: [] };
    }
    const granted = sortPerms(root.perms);
    const result = (code: DecisionCode, required: Perm[] = []) => ({ code, required, granted });
    if (this.isDenied(root, side.rel)) {
      return result('denied-by-pattern');
    }
    const isRootItself = side.rel.length === 0 && !root.isFile;
    const { op } = request;
    if (
      ((op === 'delete_dir' || op === 'rename') && isRootItself) ||
      (op === 'delete_tree' && ((isRootItself && !request.contentsOnly) || this.hasDirRootBelow(side.path))) ||
      ((op === 'delete_dir' || op === 'delete_tree') && this.wouldTrashItself(side, request.permanent)) ||
      (op === 'rename' && role === 'source' && this.hasDirRootBelow(side.path))
    ) {
      return result('root-protected');
    }
    const stat = side.stat;
    const exists = stat !== undefined;
    const overwrite = request.overwrite ?? false;
    const replaces = exists && overwrite;
    if (stat?.isSymbolicLink()) {
      const contentUse =
        op === 'read' ||
        op === 'list_dir' ||
        op === 'open' ||
        op === 'append' ||
        (op === 'copy' && (role === 'source' || replaces)) ||
        (op === 'write' && replaces);
      if (contentUse) {
        return result('link-in-path');
      }
    }
    const required = this.requiredPerms(request, role, exists);
    if (required.some((perm) => !root.perms.has(perm))) {
      return result('permission-missing', required);
    }
    if (stat !== undefined && stat.isFile() && stat.nlink > 1n && this.isInPlace(request, role, root)) {
      return result('hard-link', required);
    }
    const delta = this.quotaDelta(request, role, side, source);
    if (delta !== undefined && root.quotaBytes !== undefined && !root.isFile) {
      if (this.usageOf(root) + delta > root.quotaBytes) {
        return result('quota-exceeded', required);
      }
    }
    return result('allowed', required);
  }

  private requiredPerms(request: Request, role: Role, exists: boolean): Perm[] {
    const replaces = exists && (request.overwrite ?? false);
    switch (request.op) {
      case 'read':
      case 'list_dir':
      case 'metadata':
      case 'exists':
        return ['read'];
      case 'write':
        return replaces ? ['modify'] : ['create'];
      case 'append':
        return exists ? ['modify'] : ['create'];
      case 'create_dir':
      case 'temp_file':
      case 'temp_dir':
        return ['create'];
      case 'copy':
        return role === 'source' ? ['read'] : replaces ? ['modify'] : ['create'];
      case 'rename':
        return role === 'source' ? ['rename'] : replaces ? ['modify'] : ['create'];
      case 'delete_file':
      case 'delete_dir':
      case 'delete_tree':
        return ['delete'];
      case 'open':
        switch (request.mode) {
          case 'r':
            return ['read'];
          case 'r+':
            return ['read', 'modify'];
          case 'x':
            return ['create'];
          default:
            return exists ? ['modify'] : ['create'];
        }
      default:
        return [...ALL_PERMS];
    }
  }

  private isInPlace(request: Request, role: Role, root: RootEntry): boolean {
    switch (request.op) {
      case 'append':
        return true;
      case 'write':
        return (request.overwrite ?? false) && (request.atomic === false || root.isFile);
      case 'open':
        return request.mode === 'w' || request.mode === 'a' || request.mode === 'r+';
      case 'copy':
        return role === 'target' && (request.overwrite ?? false) && root.isFile;
      default:
        return false;
    }
  }

  // Bytes the operation adds to the root of `side`, or undefined if quotas do not apply.
  private quotaDelta(request: Request, role: Role, side: Side, source: Side | undefined): number | undefined {
    const replaced = side.stat?.isFile() && (request.overwrite ?? false) ? Number(side.stat.size) : 0;
    switch (request.op) {
      case 'write':
        return (request.bytes ?? 0) - replaced;
      case 'append':
        return request.bytes ?? 0;
      case 'open':
        return request.mode === 'r' ? undefined : 0;
      case 'copy':
        if (role !== 'target') {
          return undefined;
        }
        return (source?.stat?.isFile() ? Number(source.stat.size) : 0) - replaced;
      case 'rename':
        if (role !== 'target' || source === undefined) {
          return undefined;
        }
        if (source.root === side.root) {
          return 0;
        }
        if (side.root?.quotaBytes === undefined) {
          return 0;
        }
        return this.entryBytes(source) - replaced;
      default:
        return undefined;
    }
  }

  private usageOf(root: RootEntry): number {
    if (root.usage === undefined) {
      root.usage = this.scanUsage(root.canonical);
    }
    return root.usage;
  }

  private scanUsage(dir: string): number {
    let total = 0;
    const stack = [dir];
    while (stack.length > 0) {
      const current = stack.pop() as string;
      let names: string[];
      try {
        names = fs.readdirSync(current);
      } catch {
        continue;
      }
      for (const name of names) {
        const child = joinPath(current, name);
        let stat: fs.BigIntStats | undefined;
        try {
          stat = lstatOrUndefined(child);
        } catch {
          continue;
        }
        if (stat === undefined) {
          continue;
        }
        if (isRealDir(stat)) {
          stack.push(child);
        } else if (stat.isFile()) {
          total += Number(stat.size);
        }
      }
    }
    return total;
  }

  private entryBytes(side: Side): number {
    const stat = side.stat;
    if (stat === undefined) {
      return 0;
    }
    if (isRealDir(stat)) {
      return this.scanUsage(side.path);
    }
    return stat.isFile() ? Number(stat.size) : 0;
  }

  private addUsage(root: RootEntry | undefined, delta: number): void {
    if (root !== undefined && root.usage !== undefined) {
      root.usage += delta;
    }
  }

  private invalidateUsage(path: string): void {
    const key = pathKey(path);
    for (const root of this.roots) {
      if (keyWithin(root.key, key) || keyWithin(key, root.key)) {
        root.usage = undefined;
      }
    }
  }

  // ---------------------------------------------------------------- preparation

  private prepareRead(op: Op, path: string): Side {
    const side = this.decide({ op, path }).source;
    if (side.stat === undefined) {
      throw new FsGuardError('not-found', op, side.path);
    }
    if (side.stat.isDirectory()) {
      throw new FsGuardError('is-a-directory', op, side.path);
    }
    return side;
  }

  private prepareWrite(
    path: string,
    data: string | Uint8Array,
    options: WriteOptions,
  ): { side: Side; buffer: Buffer; inPlace: boolean; fsync: boolean; delta: number } | undefined {
    const buffer = toBuffer(data);
    const overwrite = options.overwrite ?? true;
    const atomic = options.atomic ?? true;
    const evaluation = this.decide({ op: 'write', path, overwrite, atomic, bytes: buffer.length });
    const side = evaluation.source;
    const root = side.root as RootEntry;
    const stat = side.stat;
    // An argument error, independent of the file system, so a dry run reports it too.
    const backup = options.backup ?? root.backup;
    if (backup && root.isFile) {
      throw new FsGuardError('unsupported', 'write', side.path, { detail: 'backups need a directory root' });
    }
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return undefined;
    }
    if (stat !== undefined) {
      if (stat.isDirectory()) {
        throw new FsGuardError('is-a-directory', 'write', side.path);
      }
      if (!overwrite) {
        throw new FsGuardError('already-exists', 'write', side.path);
      }
    }
    this.ensureParentDirs('write', side.path, options.createParents ?? false);
    if (backup && stat?.isFile()) {
      this.backupFile(side);
    }
    const replaced = stat?.isFile() ? Number(stat.size) : 0;
    return {
      side,
      buffer,
      inPlace: !atomic || root.isFile,
      fsync: options.fsync ?? true,
      delta: buffer.length - replaced,
    };
  }

  private prepareAppend(
    path: string,
    data: string | Uint8Array,
    options: AppendOptions,
  ): { side: Side; buffer: Buffer } | undefined {
    const buffer = toBuffer(data);
    const side = this.decide({ op: 'append', path, bytes: buffer.length }).source;
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return undefined;
    }
    if (side.stat?.isDirectory()) {
      throw new FsGuardError('is-a-directory', 'append', side.path);
    }
    if (side.stat === undefined && options.create === false) {
      throw new FsGuardError('not-found', 'append', side.path);
    }
    if (side.stat === undefined) {
      this.requireParentDir('append', side.path);
    }
    return { side, buffer };
  }

  private prepareCopy(
    source: string,
    target: string,
    options: OverwriteOptions,
  ): { from: Side; to: Side; fsync: boolean; delta: number } | undefined {
    const overwrite = options.overwrite ?? false;
    const evaluation = this.decide({ op: 'copy', path: source, target, overwrite });
    // Spec 9.2: a dry run reports success once the decision allows it.
    if (this.dryRun) {
      return undefined;
    }
    const from = evaluation.source;
    const to = evaluation.target as Side;
    const fail = (code: ErrorCode, failing: string, detail?: string): never => {
      throw new FsGuardError(code, 'copy', from.path, { target: to.path, failing, detail });
    };
    if (from.stat === undefined) {
      return fail('not-found', from.path);
    }
    if (from.stat.isDirectory()) {
      return fail('is-a-directory', from.path);
    }
    if (!from.stat.isFile()) {
      return fail('io-error', from.path, 'not a regular file');
    }
    if (to.stat !== undefined) {
      if (!overwrite) {
        fail('already-exists', to.path);
      }
      if (to.stat.isDirectory()) {
        fail('is-a-directory', to.path);
      }
    }
    this.requireParentDir('copy', to.path, { target: from.path });
    const replaced = to.stat?.isFile() ? Number(to.stat.size) : 0;
    return { from, to, fsync: true, delta: Number(from.stat.size) - replaced };
  }

  private prepareOpen(
    path: string,
    mode: OpenMode,
  ): { side: Side; flags: number; truncate: boolean; devNull: boolean } {
    const base = normalizeMode(mode);
    const side = this.decide({ op: 'open', mode: base, path }).source;
    // Spec 9.2: writing modes report success once the decision allows them.
    if (this.dryRun && base !== 'r') {
      return { side, flags: 0, truncate: false, devNull: true };
    }
    const stat = side.stat;
    if (stat?.isDirectory()) {
      throw new FsGuardError('is-a-directory', 'open', side.path);
    }
    if ((base === 'r' || base === 'r+') && stat === undefined) {
      throw new FsGuardError('not-found', 'open', side.path);
    }
    if (base === 'x' && stat !== undefined) {
      throw new FsGuardError('already-exists', 'open', side.path);
    }
    if (stat === undefined) {
      this.requireParentDir('open', side.path);
    }
    const create = C.O_CREAT | C.O_EXCL;
    switch (base) {
      case 'r':
        return { side, flags: C.O_RDONLY, truncate: false, devNull: false };
      case 'r+':
        return { side, flags: C.O_RDWR, truncate: false, devNull: false };
      case 'x':
        return { side, flags: C.O_WRONLY | create, truncate: false, devNull: false };
      case 'a':
        return { side, flags: C.O_WRONLY | C.O_APPEND | (stat ? 0 : create), truncate: false, devNull: false };
      default:
        // Truncation happens after the handle is verified, never through an unverified open.
        return { side, flags: C.O_WRONLY | (stat ? 0 : create), truncate: stat !== undefined, devNull: false };
    }
  }

  // ---------------------------------------------------------------- verified I/O

  // Detects a parent directory that was replaced by a link after the decision.
  private verifyParent(op: Op, path: string): void {
    const parent = parentOf(path);
    let real: string;
    try {
      real = fs.realpathSync.native(parent);
    } catch (error) {
      throw fromSystemError(error, op, path);
    }
    if (pathKey(real) !== pathKey(parent)) {
      throw new FsGuardError('race-detected', op, path, { detail: `${parent} now resolves to ${real}` });
    }
  }

  private verifyHandle(op: Op, path: string, opened: fs.BigIntStats, before: fs.BigIntStats | undefined): void {
    const now = lstatOrUndefined(path);
    if (now === undefined || now.isSymbolicLink() || !sameFile(now, opened) || (before && !sameFile(before, opened))) {
      throw new FsGuardError('race-detected', op, path, { detail: 'the opened file is not the checked one' });
    }
    this.verifyParent(op, path);
  }

  private openVerifiedSync(op: Op, path: string, flags: number, before: fs.BigIntStats | undefined): number {
    this.verifyParent(op, path);
    let fd: number;
    try {
      fd = fs.openSync(path, flags | O_NOFOLLOW, 0o666);
    } catch (error) {
      throw fromSystemError(error, op, path);
    }
    try {
      this.verifyHandle(op, path, fs.fstatSync(fd, { bigint: true }), before);
    } catch (error) {
      fs.closeSync(fd);
      throw error;
    }
    return fd;
  }

  private async openVerified(
    op: Op,
    path: string,
    flags: number,
    before: fs.BigIntStats | undefined,
  ): Promise<fsp.FileHandle> {
    this.verifyParent(op, path);
    let handle: fsp.FileHandle;
    try {
      handle = await fsp.open(path, flags | O_NOFOLLOW, 0o666);
    } catch (error) {
      throw fromSystemError(error, op, path);
    }
    try {
      this.verifyHandle(op, path, await handle.stat({ bigint: true }), before);
    } catch (error) {
      await handle.close();
      throw error;
    }
    return handle;
  }

  private createTempSiblingSync(op: Op, target: string): { fd: number; path: string } {
    const path = joinPath(parentOf(target), `.${baseName(target)}.fsguard-${hex(6)}.tmp`);
    const fd = this.openVerifiedSync(op, path, C.O_WRONLY | C.O_CREAT | C.O_EXCL, undefined);
    return { fd, path };
  }

  private discardTemp(path: string): void {
    try {
      fs.unlinkSync(path);
    } catch {
      // The temporary file is ours; if it is already gone there is nothing to clean up.
    }
  }

  private commitTemp(op: Op, temp: string, target: string, overwrite: boolean, fsync: boolean): void {
    try {
      this.verifyParent(op, target);
      if (!overwrite && lstatOrUndefined(target) !== undefined) {
        throw new FsGuardError('already-exists', op, target);
      }
      fs.renameSync(temp, target);
    } catch (error) {
      this.discardTemp(temp);
      throw fromSystemError(error, op, target);
    }
    if (fsync) {
      fsyncDirectory(parentOf(target));
    }
  }

  private backupFile(side: Side): void {
    const backupPath = `${side.path}.bak`;
    const source = this.openVerifiedSync('write', side.path, C.O_RDONLY, side.stat);
    try {
      const temp = this.createTempSiblingSync('write', backupPath);
      try {
        copyFdSync(source, temp.fd);
        fs.fsyncSync(temp.fd);
      } catch (error) {
        fs.closeSync(temp.fd);
        this.discardTemp(temp.path);
        throw fromSystemError(error, 'write', backupPath);
      }
      fs.closeSync(temp.fd);
      this.commitTemp('write', temp.path, backupPath, true, true);
    } finally {
      fs.closeSync(source);
    }
    // Backups are not tracked incrementally; the next quota check rescans.
    if (side.root !== undefined) {
      side.root.usage = undefined;
    }
  }

  private unlinkVerified(op: Op, path: string, before: fs.BigIntStats): void {
    this.verifyParent(op, path);
    const now = lstatOrUndefined(path);
    if (now === undefined || !sameFile(now, before)) {
      throw new FsGuardError('race-detected', op, path);
    }
    try {
      fs.unlinkSync(path);
    } catch (error) {
      throw fromSystemError(error, op, path);
    }
  }

  private makeDirVerified(op: Op, path: string, existOk: boolean): void {
    this.verifyParent(op, path);
    try {
      fs.mkdirSync(path);
    } catch (error) {
      if (existOk && errnoOf(error) === 'EEXIST' && isRealDir(lstatOrUndefined(path))) {
        return;
      }
      throw fromSystemError(error, op, path);
    }
    const stat = lstatOrUndefined(path);
    let real: string | undefined;
    try {
      real = fs.realpathSync.native(path);
    } catch {
      real = undefined;
    }
    if (!isRealDir(stat) || real === undefined || pathKey(real) !== pathKey(path)) {
      throw new FsGuardError('race-detected', op, path, { detail: 'the new directory is not where it was checked' });
    }
  }

  // The parent was resolved without links; a link there now means the file system changed.
  private requireParentDir(op: Op, path: string, options: { target?: string } = {}): void {
    const parent = parentOf(path);
    const stat = lstatOrUndefined(parent);
    const fail = (code: ErrorCode): never => {
      throw new FsGuardError(code, op, options.target === undefined ? path : options.target, {
        ...(options.target === undefined ? {} : { target: path }),
        failing: code === 'not-found' ? path : parent,
      });
    };
    if (stat === undefined) {
      fail('not-found');
    } else if (stat.isSymbolicLink()) {
      fail('race-detected');
    } else if (!stat.isDirectory()) {
      fail('not-a-directory');
    }
  }

  // Creates the missing parents of `path`, each checked like create_dir, or fails with not-found.
  private ensureParentDirs(op: Op, path: string, create: boolean): void {
    const missing: string[] = [];
    let current = parentOf(path);
    for (;;) {
      const stat = lstatOrUndefined(current);
      if (isRealDir(stat)) {
        break;
      }
      if (stat?.isSymbolicLink()) {
        throw new FsGuardError('race-detected', op, path, { failing: current });
      }
      if (stat !== undefined) {
        throw new FsGuardError('not-a-directory', op, path, { failing: current });
      }
      missing.unshift(current);
      const next = parentOf(current);
      if (next === current) {
        break;
      }
      current = next;
    }
    if (missing.length === 0) {
      return;
    }
    if (!create) {
      throw new FsGuardError('not-found', op, path, { failing: missing[missing.length - 1] });
    }
    for (const dir of missing) {
      const evaluation = this.evaluate({ op: 'create_dir', path: dir });
      if (evaluation.code !== 'allowed') {
        throw new FsGuardError(evaluation.code as ErrorCode, op, path, { failing: dir });
      }
      this.makeDirVerified(op, evaluation.source.path, true);
    }
  }

  private writeMarker(dir: string): void {
    const fd = this.openVerifiedSync('create_dir', joinPath(dir, MARKER_NAME), C.O_WRONLY | C.O_CREAT | C.O_EXCL, undefined);
    fs.closeSync(fd);
  }

  // ---------------------------------------------------------------- trees and trash

  private checkTreeEntry(path: string): void {
    const root = this.rootFor(path);
    if (root === undefined) {
      throw new FsGuardError('outside-roots', 'delete_tree', path);
    }
    const rel = relativeParts(root.canonical, path);
    if (this.isDenied(root, rel)) {
      throw new FsGuardError('denied-by-pattern', 'delete_tree', path);
    }
    if (rel.length === 0 && !root.isFile) {
      throw new FsGuardError('root-protected', 'delete_tree', path);
    }
    if (!root.perms.has('delete')) {
      throw new FsGuardError('permission-missing', 'delete_tree', path);
    }
  }

  private scanTree(side: Side, contentsOnly: boolean, limits: { maxFiles: number; maxBytes: number }): DeleteStats {
    const stats: DeleteStats = { files: 0, dirs: 0, bytes: 0 };
    const stat = side.stat as fs.BigIntStats;
    const exceed = () => {
      if (stats.files > limits.maxFiles || stats.bytes > limits.maxBytes) {
        throw new FsGuardError('delete-limit-exceeded', 'delete_tree', side.path, {
          detail: `more than ${limits.maxFiles} files or ${limits.maxBytes} bytes; raise maxFiles/maxBytes if this is intended`,
        });
      }
    };
    if (!isRealDir(stat)) {
      stats.files = 1;
      stats.bytes = stat.isFile() ? Number(stat.size) : 0;
      exceed();
      return stats;
    }
    if (!contentsOnly) {
      stats.dirs = 1;
    }
    const stack = [side.path];
    while (stack.length > 0) {
      const dir = stack.pop() as string;
      let names: string[];
      try {
        names = fs.readdirSync(dir);
      } catch (error) {
        throw fromSystemError(error, 'delete_tree', dir);
      }
      for (const name of names) {
        const child = joinPath(dir, name);
        const childStat = lstatOrUndefined(child);
        if (childStat === undefined) {
          continue;
        }
        this.checkTreeEntry(child);
        if (isRealDir(childStat)) {
          stats.dirs += 1;
          stack.push(child);
        } else {
          stats.files += 1;
          if (childStat.isFile()) {
            stats.bytes += Number(childStat.size);
          }
        }
        exceed();
      }
    }
    return stats;
  }

  private removeTree(side: Side, contentsOnly: boolean, limits: { maxFiles: number; maxBytes: number }): void {
    const stat = side.stat as fs.BigIntStats;
    if (!isRealDir(stat)) {
      this.unlinkVerified('delete_tree', side.path, stat);
      return;
    }
    this.verifyParent('delete_tree', side.path);
    const counted = { files: 0, bytes: 0 };
    const removeContents = (dir: string, expected: fs.BigIntStats): void => {
      const now = lstatOrUndefined(dir);
      if (now === undefined || !isRealDir(now) || !sameFile(now, expected)) {
        throw new FsGuardError('race-detected', 'delete_tree', dir);
      }
      let names: string[];
      try {
        names = fs.readdirSync(dir);
      } catch (error) {
        throw fromSystemError(error, 'delete_tree', dir);
      }
      for (const name of names) {
        const child = joinPath(dir, name);
        const childStat = lstatOrUndefined(child);
        if (childStat === undefined) {
          continue;
        }
        this.checkTreeEntry(child);
        if (isRealDir(childStat)) {
          removeContents(child, childStat);
          try {
            fs.rmdirSync(child);
          } catch (error) {
            throw fromSystemError(error, 'delete_tree', child);
          }
          continue;
        }
        counted.files += 1;
        counted.bytes += childStat.isFile() ? Number(childStat.size) : 0;
        if (counted.files > limits.maxFiles || counted.bytes > limits.maxBytes) {
          throw new FsGuardError('delete-limit-exceeded', 'delete_tree', child, {
            detail: 'entries appeared while deleting; stopped at the limit',
          });
        }
        const parentNow = lstatOrUndefined(dir);
        if (parentNow === undefined || !sameFile(parentNow, expected)) {
          throw new FsGuardError('race-detected', 'delete_tree', dir);
        }
        try {
          fs.unlinkSync(child);
        } catch (error) {
          throw fromSystemError(error, 'delete_tree', child);
        }
      }
    };
    removeContents(side.path, stat);
    if (!contentsOnly) {
      try {
        fs.rmdirSync(side.path);
      } catch (error) {
        throw fromSystemError(error, 'delete_tree', side.path);
      }
    }
  }

  // Spec 10.5: the trash cannot receive a tree that contains it (or itself).
  private wouldTrashItself(side: Side, permanent: boolean | undefined): boolean {
    return this.trashInput !== undefined && !permanent && keyWithin(pathKey(side.path), pathKey(this.trashInput));
  }

  private trashActive(side: Side, permanent: boolean | undefined): boolean {
    if (this.trashInput === undefined || permanent) {
      return false;
    }
    // Entries already in the trash are deleted for real.
    return !keyWithin(pathKey(this.trashInput), pathKey(side.path));
  }

  private moveToTrash(op: Op, side: Side): void {
    const trash = this.trashInput as string;
    if (!isRealDir(lstatOrUndefined(trash))) {
      this.ensureParentDirs(op, joinPath(trash, 'x'), true);
    }
    const destination = joinPath(trash, `${trashStamp()}-${hex(3)}-${baseName(side.path)}`);
    const target = this.tryResolve(destination, op);
    if (typeof target === 'string') {
      throw new FsGuardError(target, op, side.path, { target: destination, failing: destination });
    }
    const check = this.checkSide({ op: 'create_dir', path: destination }, 'target', target, side);
    if (check.code !== 'allowed') {
      throw new FsGuardError(check.code as ErrorCode, op, side.path, { target: destination, failing: destination });
    }
    this.verifyParent(op, side.path);
    this.verifyParent(op, destination);
    const now = lstatOrUndefined(side.path);
    if (now === undefined || side.stat === undefined || !sameFile(now, side.stat)) {
      throw new FsGuardError('race-detected', op, side.path);
    }
    try {
      fs.renameSync(side.path, destination);
    } catch (error) {
      throw fromSystemError(error, op, side.path, { target: destination });
    }
    if (side.root !== target.root) {
      this.invalidateUsage(side.path);
      this.invalidateUsage(destination);
    }
  }
}

// On Windows and macOS the last component may be an 8.3 short name or differ in letter case from
// the stored name; deny patterns and root matching must see the stored name. A link is not
// followed: its own name is looked up in the parent directory.
function storedLeafName(path: string, stat: fs.BigIntStats): string {
  if (!IS_WINDOWS && process.platform !== 'darwin') {
    return path;
  }
  const parent = parentOf(path);
  if (!stat.isSymbolicLink()) {
    const real = fs.realpathSync.native(path);
    if (pathKey(parentOf(real)) !== pathKey(parent)) {
      throw new FsGuardError('race-detected', 'metadata', path, { detail: `${path} now resolves to ${real}` });
    }
    return joinPath(parent, baseName(real));
  }
  const names = fs.readdirSync(parent);
  if (names.includes(baseName(path))) {
    return path;
  }
  for (const name of names) {
    const candidate = lstatOrUndefined(joinPath(parent, name));
    if (candidate !== undefined && sameFile(candidate, stat)) {
      return joinPath(parent, name);
    }
  }
  return path;
}

// Deletes the guard-owned temp root: never follows links, no policy (it is the guard's own).
function removeTreeUnchecked(dir: string): void {
  const stat = lstatOrUndefined(dir);
  if (stat === undefined) {
    return;
  }
  if (!isRealDir(stat)) {
    fs.unlinkSync(dir);
    return;
  }
  for (const name of fs.readdirSync(dir)) {
    removeTreeUnchecked(joinPath(dir, name));
  }
  fs.rmdirSync(dir);
}
