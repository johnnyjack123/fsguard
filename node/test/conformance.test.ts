// Runs the shared conformance vectors against the Node.js guard by the runner rules of
// conformance/README.md. Every vector runs once through the synchronous and once through the
// asynchronous API in fresh sandboxes; it passes only if both pass. One line per vector,
//   FSGUARD-CONFORMANCE <STATUS> node <platform> <id>[ <reason>]
// goes to stdout, which the test runner shows in the log also for passing tests.
//
// Environment: FSGUARD_CONFORMANCE_STRICT=1 fails instead of skipping when a capability that
// capabilities.json expects on this platform is missing; FSGUARD_CONFORMANCE_FILTER=<regex> runs
// only matching vector ids (and then skips the count check).
import { test } from 'node:test';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import {
  FsGuardError,
  Guard,
  safeJoin,
  type Decision,
  type DeleteStats,
  type DirEntry,
  type ExplainOp,
  type Grant,
  type GuardEvent,
  type OpenMode,
  type PermsInput,
} from '../src/index.js';
import {
  afterKind,
  isObject,
  isStringArray,
  loadSuite,
  setupKind,
  validateVector,
  type Json,
  type JsonObject,
  type LoadedVector,
  type Platform,
} from './conformance-suite.js';
import { checkConfinement } from '../src/testing/index.js';
import { findRepoRoot, removeTree } from './helpers.js';

const LANGUAGE = 'node';
const IS_WINDOWS = process.platform === 'win32';
const PLATFORM: Platform = IS_WINDOWS ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';
const STRICT = process.env.FSGUARD_CONFORMANCE_STRICT === '1';
const FILTER = process.env.FSGUARD_CONFORMANCE_FILTER ? new RegExp(process.env.FSGUARD_CONFORMANCE_FILTER) : undefined;

const repoRoot = findRepoRoot(path.dirname(fileURLToPath(import.meta.url)));
const suite = loadSuite(path.join(repoRoot, 'conformance'), LANGUAGE, PLATFORM);

/** A vector failed: the message is the reason in the status line. */
class VectorFailure extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VectorFailure';
  }
}

function fail(message: string): never {
  throw new VectorFailure(message);
}

function check(condition: boolean, message: string): asserts condition {
  if (!condition) {
    fail(message);
  }
}

function show(value: unknown): string {
  return value === undefined ? 'nothing' : JSON.stringify(value);
}

function describeError(error: unknown): string {
  if (error instanceof FsGuardError) {
    return `${error.code} (${error.message})`;
  }
  if (error instanceof Error) {
    return `${error.name}: ${error.message}`;
  }
  return String(error);
}

// ------------------------------------------------------------------------------------------------
// Capabilities

function detectCapabilities(): Set<string> {
  const caps = new Set<string>();
  const probe = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-probe-'));
  try {
    const file = path.join(probe, 'f.txt');
    const dir = path.join(probe, 'd');
    fs.writeFileSync(file, 'x');
    fs.mkdirSync(dir);
    try {
      fs.symlinkSync(file, path.join(probe, 'sf'), 'file');
      fs.symlinkSync(dir, path.join(probe, 'sd'), 'dir');
      caps.add('symlink');
    } catch {
      // Without developer mode Windows refuses symbolic links.
    }
    if (IS_WINDOWS) {
      try {
        fs.symlinkSync(dir, path.join(probe, 'j'), 'junction');
        caps.add('junction');
      } catch {
        // Junctions need NTFS.
      }
      fs.mkdirSync(path.join(probe, 'LongDirectoryName'));
      if (fs.existsSync(path.join(probe, 'LONGDI~1'))) {
        caps.add('shortnames');
      }
    } else {
      fs.chmodSync(file, 0o640);
      if ((fs.statSync(file).mode & 0o777) === 0o640) {
        caps.add('posix-modes');
      }
    }
    try {
      fs.linkSync(file, path.join(probe, 'h.txt'));
      caps.add('hardlink');
    } catch {
      // Some file systems have no hard links.
    }
    fs.writeFileSync(path.join(probe, 'CaseProbe'), '');
    caps.add(fs.existsSync(path.join(probe, 'caseprobe')) ? 'case-insensitive-fs' : 'case-sensitive-fs');
  } finally {
    removeTree(probe);
  }
  if (process.env.FSGUARD_CONFORMANCE_EMPTY === '') {
    caps.add('env-empty');
  }
  return caps;
}

/** Whether `name` matches `pattern`: `?` is one code point, `*` any run, the rest literal. */
function likeName(name: string, pattern: string): boolean {
  const n = [...name];
  const p = [...pattern];
  const memo = new Map<string, boolean>();
  const at = (i: number, j: number): boolean => {
    const key = `${i},${j}`;
    const known = memo.get(key);
    if (known !== undefined) {
      return known;
    }
    let result: boolean;
    if (j === p.length) {
      result = i === n.length;
    } else if (p[j] === '*') {
      result = at(i, j + 1) || (i < n.length && at(i + 1, j));
    } else {
      result = i < n.length && (p[j] === '?' || p[j] === n[i]) && at(i + 1, j + 1);
    }
    memo.set(key, result);
    return result;
  };
  return at(0, 0);
}

const capabilities = detectCapabilities();

// ------------------------------------------------------------------------------------------------
// Variables

interface Vars {
  S: string;
  S_REAL: string;
}

const VARIABLE = /\$\{(S|S_REAL)\}/g;

function expand(text: string, vars: Vars, jsonEscape: boolean): string {
  return text.replace(VARIABLE, (_match, name: keyof Vars) =>
    jsonEscape ? vars[name].replace(/\\/g, '\\\\').replace(/"/g, '\\"') : vars[name],
  );
}

function expandDeep(value: Json, vars: Vars): Json {
  if (typeof value === 'string') {
    return expand(value, vars, false);
  }
  if (Array.isArray(value)) {
    return value.map((item) => expandDeep(item, vars));
  }
  if (isObject(value)) {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, expandDeep(item, vars)]));
  }
  return value;
}

/** Replaces the variables in a step; `policy_text` gets them JSON-escaped because it is parsed later. */
function expandStep(step: JsonObject, vars: Vars): JsonObject {
  return Object.fromEntries(
    Object.entries(step).map(([key, value]) => [
      key,
      key === 'policy_text' && typeof value === 'string' ? expand(value, vars, true) : expandDeep(value, vars),
    ]),
  );
}

// ------------------------------------------------------------------------------------------------
// Sandbox setup and checks (plain file APIs, not through the guard)

function sandboxPath(sandbox: string, rel: string): string {
  return path.join(sandbox, ...rel.split('/'));
}

function applySetup(sandbox: string, entry: JsonObject): void {
  const kind = setupKind(entry) as string;
  const at = sandboxPath(sandbox, entry[kind] as string);
  if (kind === 'dir') {
    fs.mkdirSync(at, { recursive: true });
    return;
  }
  if (kind === 'chmod') {
    check(!IS_WINDOWS, 'chmod setup is POSIX-only');
    fs.chmodSync(at, parseInt(entry.mode as string, 8));
    return;
  }
  fs.mkdirSync(path.dirname(at), { recursive: true });
  if (kind === 'file') {
    fs.writeFileSync(at, typeof entry.content === 'string' ? entry.content : '');
    if (entry.readonly === true) {
      // Sets the read-only attribute on Windows and mode 0444 on POSIX.
      fs.chmodSync(at, 0o444);
    }
    return;
  }
  const target = sandboxPath(sandbox, entry.target as string);
  if (kind === 'hardlink') {
    fs.linkSync(target, at);
  } else if (kind === 'junction') {
    fs.symlinkSync(target, at, 'junction');
  } else {
    fs.symlinkSync(target, at, entry.dir === true ? 'dir' : 'file');
  }
}

function octal(mode: number): string {
  return mode.toString(8).padStart(3, '0');
}

function checkAfter(sandbox: string, entry: JsonObject): void {
  const kind = afterKind(entry) as string;
  const rel = entry[kind] as string;
  const at = sandboxPath(sandbox, rel);
  const stat = fs.lstatSync(at, { throwIfNoEntry: false });
  switch (kind) {
    case 'exists':
      check(stat !== undefined, `after: ${rel} should exist`);
      return;
    case 'missing':
      check(stat === undefined, `after: ${rel} should be missing`);
      return;
    case 'content': {
      check(stat !== undefined, `after: ${rel} does not exist`);
      check(stat.isFile(), `after: ${rel} is not a regular file`);
      const content = fs.readFileSync(at, 'utf8');
      check(content === entry.equals, `after: content of ${rel} is ${show(content)}, expected ${show(entry.equals)}`);
      return;
    }
    case 'count': {
      check(stat !== undefined, `after: ${rel} does not exist`);
      check(stat.isDirectory(), `after: ${rel} is not a directory`);
      const count = fs.readdirSync(at).length;
      check(count === entry.equals, `after: ${rel} has ${count} entries, expected ${show(entry.equals)}`);
      return;
    }
    case 'names': {
      check(stat !== undefined, `after: ${rel} does not exist`);
      check(stat.isDirectory(), `after: ${rel} is not a directory`);
      const names = fs.readdirSync(at);
      check(names.length > 0, `after: ${rel} is empty`);
      for (const name of names) {
        check(likeName(name, entry.like as string), `after: ${rel}/${show(name)} does not match ${show(entry.like)}`);
      }
      return;
    }
    case 'mode': {
      check(!IS_WINDOWS, 'after: mode checks are POSIX-only');
      check(stat !== undefined, `after: ${rel} does not exist`);
      const mode = stat.mode & 0o777;
      check(mode === parseInt(entry.equals as string, 8), `after: mode of ${rel} is ${octal(mode)}, expected ${String(entry.equals)}`);
      return;
    }
    default:
      fail(`after: unsupported entry ${JSON.stringify(entry)}`);
  }
}

/** Gives directories back their permissions (a vector may chmod them), then deletes the sandbox. */
function cleanupSandbox(dir: string): void {
  if (!IS_WINDOWS) {
    const restore = (at: string): void => {
      const stat = fs.lstatSync(at);
      if (stat.isDirectory()) {
        fs.chmodSync(at, 0o700);
        for (const name of fs.readdirSync(at)) {
          restore(path.join(at, name));
        }
      }
    };
    restore(dir);
  }
  removeTree(dir);
}

// ------------------------------------------------------------------------------------------------
// The two API flavours

type Options = Record<string, unknown>;

/** The synchronous or the asynchronous methods of the guard. */
interface Api {
  read(guard: Guard, p: string): Promise<string>;
  write(guard: Guard, p: string, content: string, options: Options): Promise<void>;
  append(guard: Guard, p: string, content: string, options: Options): Promise<void>;
  createDir(guard: Guard, p: string, options: Options): Promise<void>;
  listDir(guard: Guard, p: string): Promise<DirEntry[]>;
  metadata(guard: Guard, p: string): Promise<{ kind: string; size: number }>;
  exists(guard: Guard, p: string): Promise<boolean>;
  copy(guard: Guard, p: string, t: string, options: Options): Promise<void>;
  rename(guard: Guard, p: string, t: string, options: Options): Promise<void>;
  deleteFile(guard: Guard, p: string, options: Options): Promise<void>;
  deleteDir(guard: Guard, p: string, options: Options): Promise<void>;
  deleteTree(guard: Guard, p: string, options: Options): Promise<DeleteStats>;
  open(guard: Guard, p: string, mode: OpenMode, content: string | undefined): Promise<string | undefined>;
  canonical(guard: Guard, p: string): Promise<string>;
}

const syncApi: Api = {
  canonical: async (g, p) => g.canonicalSync(p),
  read: async (g, p) => g.readTextSync(p),
  write: async (g, p, c, o) => g.writeSync(p, c, o),
  append: async (g, p, c, o) => g.appendSync(p, c, o),
  createDir: async (g, p, o) => g.createDirSync(p, o),
  listDir: async (g, p) => g.listDirSync(p),
  metadata: async (g, p) => g.metadataSync(p),
  exists: async (g, p) => g.existsSync(p),
  copy: async (g, p, t, o) => g.copySync(p, t, o),
  rename: async (g, p, t, o) => g.renameSync(p, t, o),
  deleteFile: async (g, p, o) => g.deleteFileSync(p, o),
  deleteDir: async (g, p, o) => g.deleteDirSync(p, o),
  deleteTree: async (g, p, o) => g.deleteTreeSync(p, o),
  open: async (g, p, mode, content) => {
    const fd = g.openSync(p, mode);
    try {
      if (content !== undefined) {
        fs.writeSync(fd, content);
        return undefined;
      }
      return fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  },
};

const asyncApi: Api = {
  canonical: (g, p) => g.canonical(p),
  read: (g, p) => g.readText(p),
  write: (g, p, c, o) => g.write(p, c, o),
  append: (g, p, c, o) => g.append(p, c, o),
  createDir: (g, p, o) => g.createDir(p, o),
  listDir: (g, p) => g.listDir(p),
  metadata: (g, p) => g.metadata(p),
  exists: (g, p) => g.exists(p),
  copy: (g, p, t, o) => g.copy(p, t, o),
  rename: (g, p, t, o) => g.rename(p, t, o),
  deleteFile: (g, p, o) => g.deleteFile(p, o),
  deleteDir: (g, p, o) => g.deleteDir(p, o),
  deleteTree: (g, p, o) => g.deleteTree(p, o),
  open: async (g, p, mode, content) => {
    const handle = await g.open(p, mode);
    try {
      if (content !== undefined) {
        await handle.write(content);
        return undefined;
      }
      return await handle.readFile('utf8');
    } finally {
      await handle.close();
    }
  },
};

const FLAVOURS: [string, Api][] = [
  ['sync', syncApi],
  ['async', asyncApi],
];

// ------------------------------------------------------------------------------------------------
// Steps

/** Thrown by the recording hook for vetoed operations; reported as the code `vetoed`. */
class VetoError extends Error {
  constructor(op: string) {
    super(`conformance hook vetoed ${op}`);
    this.name = 'VetoError';
  }
}

interface Context {
  guard: Guard;
  sandbox: string;
  vars: Vars;
  grants: Map<string, Grant>;
  events: GuardEvent[];
  hook: JsonObject | undefined;
}

function installHook(ctx: Context): void {
  if (ctx.hook === undefined) {
    return;
  }
  const veto = isStringArray(ctx.hook.veto) ? ctx.hook.veto : [];
  ctx.guard.onEvent((event) => {
    ctx.events.push(event);
    if (veto.includes(event.op)) {
      throw new VetoError(event.op);
    }
  });
}

function camelOptions(options: Json | undefined): Options {
  if (!isObject(options)) {
    return {};
  }
  return Object.fromEntries(
    Object.entries(options).map(([key, value]) => [key.replace(/_([a-z])/g, (_m, ch: string) => ch.toUpperCase()), value]),
  );
}

/** `expect` success fields an operation produced. */
type Result = Record<string, Json>;

function loadPolicy(ctx: Context, step: JsonObject): void {
  const text = typeof step.policy_text === 'string' ? step.policy_text : JSON.stringify(step.policy);
  const vars: Record<string, string> = {};
  if (isObject(step.vars)) {
    for (const [name, value] of Object.entries(step.vars)) {
      vars[name] = value as string;
    }
  }
  vars.S ??= ctx.sandbox;
  const next = Guard.fromPolicy(text, vars);
  ctx.guard.close();
  ctx.guard = next;
  installHook(ctx);
}

async function performStep(api: Api, ctx: Context, step: JsonObject): Promise<Result> {
  const op = step.op as string;
  const p = step.path as string;
  const t = step.target as string;
  const content = typeof step.content === 'string' ? step.content : undefined;
  const options = camelOptions(step.options);
  const g = ctx.guard;
  switch (op) {
    case 'read':
      return { content: await api.read(g, p) };
    case 'write':
      await api.write(g, p, content ?? '', options);
      return {};
    case 'append':
      await api.append(g, p, content ?? '', options);
      return {};
    case 'create_dir':
      await api.createDir(g, p, options);
      return {};
    case 'list_dir': {
      const entries = await api.listDir(g, p);
      return { entries: entries.map((entry) => entry.name), paths: entries.map((entry) => entry.path) };
    }
    case 'metadata': {
      const meta = await api.metadata(g, p);
      return { kind: meta.kind, size: meta.size };
    }
    case 'exists':
      return { value: await api.exists(g, p) };
    case 'copy':
      await api.copy(g, p, t, options);
      return {};
    case 'rename':
      await api.rename(g, p, t, options);
      return {};
    case 'delete_file':
      await api.deleteFile(g, p, options);
      return {};
    case 'delete_dir':
      await api.deleteDir(g, p, options);
      return {};
    case 'delete_tree': {
      const stats = await api.deleteTree(g, p, options);
      return { stats: { files: stats.files, dirs: stats.dirs, bytes: stats.bytes } };
    }
    case 'open': {
      const read = await api.open(g, p, step.mode as OpenMode, content);
      return read === undefined ? {} : { content: read };
    }
    case 'safe_join':
      return { path: safeJoin(step.base as string, ...(step.parts as string[])) };
    case 'add_root': {
      const root = step.root as JsonObject;
      g.addRoot(root.path as string, (root.perms ?? 'read-only') as PermsInput, {
        ...(typeof root.name === 'string' ? { name: root.name } : {}),
        ...(isStringArray(root.deny) ? { deny: root.deny } : {}),
        ...(typeof root.quota_bytes === 'number' ? { quotaBytes: root.quota_bytes } : {}),
        ...(typeof root.create === 'boolean' ? { create: root.create } : {}),
        ...(typeof root.backup === 'boolean' ? { backup: root.backup } : {}),
        ...(typeof root.allow_filesystem_root === 'boolean' ? { allowFilesystemRoot: root.allow_filesystem_root } : {}),
      });
      return {};
    }
    case 'remove_root':
      g.removeRoot(step.name as string);
      return {};
    case 'load_policy':
      loadPolicy(ctx, step);
      return {};
    case 'grant':
      ctx.grants.set(step.as as string, g.grant(p, (step.perms ?? 'read-only') as PermsInput));
      return {};
    case 'revoke': {
      const grant = ctx.grants.get(step.grant as string);
      check(grant !== undefined, `revoke: no grant named ${String(step.grant)}`);
      grant.revoke();
      ctx.grants.delete(step.grant as string);
      return {};
    }
    case 'canonical':
      return { path: await api.canonical(g, p) };
    case 'confinement': {
      const report = await checkConfinement(g);
      for (const result of report.results) {
        if (result.status === 'fail') {
          console.log(`  confinement ${result.status}: ${result.id} ${result.instance}: ${result.reason ?? ''}`);
        }
      }
      return { failed: report.summary.failed };
    }
    default:
      fail(`unsupported vector feature: op ${op}`);
  }
}

function normSlashes(value: Json | undefined): Json | undefined {
  if (!IS_WINDOWS) {
    return value;
  }
  if (typeof value === 'string') {
    return value.replace(/\\/g, '/');
  }
  return Array.isArray(value) ? value.map((item) => (typeof item === 'string' ? item.replace(/\\/g, '/') : item)) : value;
}

function endsWithPath(actual: string | undefined, suffix: string): boolean {
  if (actual === undefined) {
    return false;
  }
  const norm = (value: string) => (IS_WINDOWS ? value.replace(/\\/g, '/').toLowerCase() : value);
  return norm(actual).endsWith(`/${norm(suffix)}`);
}

function checkEvents(recorded: GuardEvent[], expected: JsonObject[], label: string): void {
  const summary = () => JSON.stringify(recorded.map((e) => [e.op, e.code, e.path, e.target]));
  check(recorded.length === expected.length, `${label}: ${recorded.length} events, expected ${expected.length}: ${summary()}`);
  for (const [i, want] of expected.entries()) {
    const got = recorded[i] as GuardEvent;
    const fields: [string, unknown][] = [
      ['op', got.op],
      ['allowed', got.allowed],
      ['code', got.code],
      ['root', got.root],
      ['dry_run', got.dryRun],
    ];
    for (const [key, actual] of fields) {
      // JSON has no undefined: an event without a root matches "root": null.
      if (key in want) {
        check((actual ?? null) === want[key], `${label}: event ${i} ${key} is ${show(actual)}, expected ${show(want[key])}: ${summary()}`);
      }
    }
    for (const [key, actual] of [
      ['path_end', got.path],
      ['target_end', got.target],
    ] as const) {
      const suffix = want[key];
      if (typeof suffix === 'string') {
        check(endsWithPath(actual, suffix), `${label}: event ${i} ${key} ${suffix} does not match ${show(actual)}`);
      }
    }
  }
}

/** The error code an operation failed with, or undefined for errors that are not fsguard's. */
function errorCode(error: unknown): string | undefined {
  if (error instanceof VetoError) {
    return 'vetoed';
  }
  return error instanceof FsGuardError ? error.code : undefined;
}

async function runStep(api: Api, ctx: Context, raw: JsonObject, index: number): Promise<void> {
  const step = expandStep(raw, ctx.vars);
  const op = step.op as string;
  const expect = step.expect as JsonObject;
  const label = `step ${index} (${op}${typeof raw.for === 'string' ? ` ${raw.for}` : ''}${typeof raw.path === 'string' ? ` ${raw.path}` : ''})`;

  if (op === 'explain') {
    let decision: Decision;
    try {
      decision = ctx.guard.explain(step.for as ExplainOp, step.path as string, step.target as string | undefined);
    } catch (error) {
      fail(`${label}: explain failed: ${describeError(error)}`);
    }
    if ('code' in expect) {
      check(decision.code === expect.code, `${label}: code is ${decision.code}, expected ${show(expect.code)}`);
    }
    if ('allowed' in expect) {
      check(decision.allowed === expect.allowed, `${label}: allowed is ${decision.allowed}, expected ${show(expect.allowed)}`);
    }
    return;
  }
  if (op === 'events') {
    check(ctx.hook !== undefined, `${label}: the vector has no hook`);
    check(!('error' in expect) && !('error_any' in expect), `${label}: expected an error, but events cannot fail`);
    const recorded = ctx.events.splice(0);
    if (Array.isArray(expect.events)) {
      checkEvents(recorded, expect.events as JsonObject[], label);
    }
    return;
  }

  let result: Result | undefined;
  let error: unknown;
  try {
    result = await performStep(api, ctx, step);
  } catch (caught) {
    if (caught instanceof VectorFailure) {
      throw caught;
    }
    error = caught;
  }
  const code = errorCode(error);
  if ('error' in expect || 'error_any' in expect) {
    const accepted = typeof expect.error === 'string' ? [expect.error] : isStringArray(expect.error) ? expect.error : [];
    const wanted = expect.error_any === true ? 'any fsguard error' : `error ${accepted.join(' or ')}`;
    check(error !== undefined, `${label}: expected ${wanted}, got success`);
    check(code !== undefined, `${label}: expected ${wanted}, got ${describeError(error)}`);
    check(expect.error_any === true || accepted.includes(code), `${label}: expected ${wanted}, got ${describeError(error)}`);
    return;
  }
  check(error === undefined, `${label}: expected success, got ${describeError(error)}`);
  const values = result as Result;
  for (const [key, want] of Object.entries(expect)) {
    if (key === 'ok') {
      continue;
    }
    const isPath = key === 'path' || key === 'paths';
    const got = isPath ? normSlashes(values[key]) : values[key];
    const expected = isPath ? normSlashes(want) : want;
    check(isDeepStrictEqual(got, expected), `${label}: ${key} is ${show(values[key])}, expected ${show(want)}`);
  }
}

async function runVector(vector: JsonObject, api: Api): Promise<void> {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-conf-'));
  const vars: Vars = { S: sandbox, S_REAL: fs.realpathSync.native(sandbox) };
  const hook = isObject(vector.hook) ? vector.hook : undefined;
  const ctx: Context = { guard: new Guard(), sandbox, vars, grants: new Map(), events: [], hook };
  let failure: unknown;
  try {
    for (const [index, entry] of (vector.setup as JsonObject[] | undefined)?.entries() ?? []) {
      try {
        applySetup(sandbox, entry);
      } catch (error) {
        fail(error instanceof VectorFailure ? error.message : `setup ${index}: ${describeError(error)}`);
      }
    }
    if (isObject(vector.policy)) {
      let guard: Guard;
      try {
        guard = Guard.fromPolicy(JSON.stringify(expandDeep(vector.policy, vars)), { S: sandbox });
      } catch (error) {
        fail(`policy: ${describeError(error)}`);
      }
      ctx.guard.close();
      ctx.guard = guard;
    }
    installHook(ctx);
    for (const [index, step] of (vector.steps as JsonObject[]).entries()) {
      await runStep(api, ctx, step, index);
    }
    for (const entry of (vector.after as JsonObject[] | undefined) ?? []) {
      checkAfter(sandbox, entry);
    }
  } catch (error) {
    failure = error;
  }
  try {
    ctx.guard.close();
  } catch (error) {
    failure ??= error;
  }
  try {
    cleanupSandbox(sandbox);
  } catch (error) {
    failure ??= new VectorFailure(`cleanup: ${describeError(error)}`);
  }
  if (failure !== undefined) {
    throw new VectorFailure(scrub(reasonOf(failure), vars));
  }
}

/**
 * Writes the sandbox paths in a reason as `${S_REAL}` and `${S}` (also JSON-escaped and with `/`),
 * so that reasons are stable between runs and equal failures of both flavours can be merged.
 */
function scrub(reason: string, vars: Vars): string {
  let text = reason;
  // ${S_REAL} first: on macOS ${S} (/var/…) is a substring of ${S_REAL} (/private/var/…).
  const names: [string, string][] =
    vars.S === vars.S_REAL
      ? [['${S}', vars.S]]
      : [
          ['${S_REAL}', vars.S_REAL],
          ['${S}', vars.S],
        ];
  for (const [name, value] of names) {
    for (const spelling of new Set([value, value.replace(/\\/g, '\\\\'), value.replace(/\\/g, '/')])) {
      text = text.split(spelling).join(name);
    }
  }
  return text;
}

// ------------------------------------------------------------------------------------------------
// Outcome of a vector (runner rules 2, 3 and 5)

type Status = 'PASS' | 'FAIL' | 'XFAIL' | 'XPASS' | 'SKIP';

function reasonOf(error: unknown): string {
  return error instanceof VectorFailure ? error.message : describeError(error);
}

/** Runs both flavours; returns the failure reason, or undefined if both passed. */
async function runFlavours(vector: JsonObject): Promise<string | undefined> {
  const failures: [string, string][] = [];
  for (const [flavour, api] of FLAVOURS) {
    try {
      await runVector(vector, api);
    } catch (error) {
      failures.push([flavour, reasonOf(error)]);
    }
  }
  if (failures.length === 0) {
    return undefined;
  }
  if (failures.length === FLAVOURS.length && failures.every(([, reason]) => reason === failures[0]?.[1])) {
    return failures[0]?.[1];
  }
  return failures.map(([flavour, reason]) => `[${flavour}] ${reason}`).join('; ');
}

async function outcome(vector: LoadedVector): Promise<[Status, string?]> {
  const raw = vector.raw;
  const requires = isStringArray(raw.requires) ? raw.requires : [];
  const unknown = requires.filter((cap) => !suite.capabilityNames.has(cap));
  if (unknown.length > 0) {
    return ['FAIL', `unknown capability ${unknown.join(', ')}`];
  }
  let failure: string | undefined;
  const problems = validateVector(raw);
  if (problems.length > 0) {
    failure = `unsupported vector feature: ${problems[0]}${problems.length > 1 ? ` (and ${problems.length - 1} more)` : ''}`;
  } else {
    if (isStringArray(raw.platforms) && !raw.platforms.includes(PLATFORM)) {
      return ['SKIP', `only on ${raw.platforms.join(', ')}`];
    }
    const missing = requires.filter((cap) => !capabilities.has(cap));
    const expected = missing.filter((cap) => suite.expectedCapabilities.has(cap));
    if (STRICT && expected.length > 0) {
      return ['FAIL', `capability ${expected.join(', ')} is expected on ${PLATFORM} (capabilities.json) but unavailable`];
    }
    if (missing.length > 0) {
      return ['SKIP', `requires ${missing.join(', ')}`];
    }
    failure = await runFlavours(raw);
  }
  const listed = suite.expectedFailures.has(vector.id);
  if (failure === undefined) {
    return listed ? ['XPASS', 'passed although listed in expected-failures.json'] : ['PASS'];
  }
  return [listed ? 'XFAIL' : 'FAIL', failure];
}

function statusLine(status: Status, id: string, reason: string | undefined): string {
  let text = reason === undefined ? '' : reason.replace(/\s+/g, ' ').trim();
  if (text.length > 600) {
    text = `${text.slice(0, 600)}...`;
  }
  return `FSGUARD-CONFORMANCE ${status} ${LANGUAGE} ${PLATFORM} ${id}${text === '' ? '' : ` ${text}`}`;
}

// ------------------------------------------------------------------------------------------------
// Tests: the suite check, one test per vector, then the count check (rules 1, 4 and 6). Tests of
// one file run in order, so the last test sees every result.

const tally: Record<Status, number> = { PASS: 0, FAIL: 0, XFAIL: 0, XPASS: 0, SKIP: 0 };

test('conformance suite matches suite.json, capabilities.json and expected-failures.json', () => {
  for (const problem of suite.problems) {
    console.log(`fsguard conformance: ${problem}`);
  }
  if (suite.problems.length > 0) {
    throw new Error(suite.problems.join('\n'));
  }
});

for (const vector of suite.vectors) {
  if (FILTER !== undefined && !FILTER.test(vector.id)) {
    continue;
  }
  test(`conformance ${vector.id}`, async (t) => {
    let status: Status;
    let reason: string | undefined;
    try {
      [status, reason] = await outcome(vector);
    } catch (error) {
      [status, reason] = ['FAIL', `runner error: ${describeError(error)}`];
    }
    tally[status] += 1;
    console.log(statusLine(status, vector.id, reason));
    if (status === 'SKIP') {
      t.skip(reason);
    } else if (status === 'FAIL' || status === 'XPASS') {
      throw new Error(`${status}: ${reason ?? ''}`);
    }
  });
}

test('conformance summary: every vector was run or skipped', () => {
  const run = tally.PASS + tally.FAIL + tally.XFAIL + tally.XPASS;
  console.log(
    `fsguard conformance (${LANGUAGE}, ${PLATFORM}${STRICT ? ', strict' : ''}): ${tally.PASS} passed, ${tally.FAIL} failed, ` +
      `${tally.XFAIL} expected failures, ${tally.XPASS} unexpected passes, ${tally.SKIP} skipped; ` +
      `capabilities: ${[...capabilities].sort().join(', ')}`,
  );
  if (FILTER !== undefined) {
    console.log('fsguard conformance: FSGUARD_CONFORMANCE_FILTER is set, the count check is skipped');
    return;
  }
  if (run + tally.SKIP !== suite.total) {
    throw new Error(`${run} vectors run and ${tally.SKIP} skipped, but suite.json has ${String(suite.total)}`);
  }
});
