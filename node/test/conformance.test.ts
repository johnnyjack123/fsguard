// Runs the shared conformance vectors (conformance/README.md) against the Node.js guard, once
// through the synchronous and once through the asynchronous API.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FsGuardError, Guard, safeJoin, type DeleteStats, type Grant, type GuardEvent } from '../src/index.js';
import { findRepoRoot, removeTree } from './helpers.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

interface Vector {
  id: string;
  description?: string;
  platforms?: string[];
  requires?: string[];
  setup?: JsonObject[];
  policy?: JsonObject;
  steps: JsonObject[];
  after?: JsonObject[];
  hook?: { veto?: string[] };
}

const IS_WINDOWS = process.platform === 'win32';
const PLATFORM = IS_WINDOWS ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';

const repoRoot = findRepoRoot(path.dirname(fileURLToPath(import.meta.url)));
const vectorsDir = path.join(repoRoot, 'conformance', 'vectors');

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
  return caps;
}

const capabilities = detectCapabilities();

function substitute<T extends Json | undefined>(value: T, sandbox: string): T {
  if (typeof value === 'string') {
    return value.split('${S}').join(sandbox) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => substitute(item, sandbox)) as T;
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, substitute(v, sandbox)])) as T;
  }
  return value;
}

function camelOptions(options: Json | undefined): Record<string, unknown> {
  if (options === undefined || options === null || typeof options !== 'object' || Array.isArray(options)) {
    return {};
  }
  return Object.fromEntries(
    Object.entries(options).map(([key, value]) => [key.replace(/_([a-z])/g, (_m, ch: string) => ch.toUpperCase()), value]),
  );
}

function sandboxPath(sandbox: string, rel: string): string {
  return path.join(sandbox, ...rel.split('/'));
}

function applySetup(sandbox: string, entry: JsonObject): void {
  if (typeof entry.dir === 'string') {
    fs.mkdirSync(sandboxPath(sandbox, entry.dir), { recursive: true });
    return;
  }
  if (typeof entry.file === 'string') {
    const file = sandboxPath(sandbox, entry.file);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof entry.content === 'string' ? entry.content : '');
    if (entry.readonly === true) {
      // Sets the read-only attribute on Windows and mode 0444 on POSIX.
      fs.chmodSync(file, 0o444);
    }
    return;
  }
  const linkKey = ['symlink', 'junction', 'hardlink'].find((key) => typeof entry[key] === 'string');
  if (linkKey === undefined || typeof entry.target !== 'string') {
    throw new Error(`unknown setup entry ${JSON.stringify(entry)}`);
  }
  const link = sandboxPath(sandbox, entry[linkKey] as string);
  const target = sandboxPath(sandbox, entry.target);
  fs.mkdirSync(path.dirname(link), { recursive: true });
  if (linkKey === 'hardlink') {
    fs.linkSync(target, link);
  } else if (linkKey === 'junction') {
    fs.symlinkSync(target, link, 'junction');
  } else {
    fs.symlinkSync(target, link, entry.dir === true ? 'dir' : 'file');
  }
}

function checkAfter(sandbox: string, entry: JsonObject): void {
  const lstat = (rel: string) => fs.lstatSync(sandboxPath(sandbox, rel), { throwIfNoEntry: false });
  if (typeof entry.exists === 'string') {
    assert.ok(lstat(entry.exists) !== undefined, `after: ${entry.exists} should exist`);
  } else if (typeof entry.missing === 'string') {
    assert.ok(lstat(entry.missing) === undefined, `after: ${entry.missing} should be missing`);
  } else if (typeof entry.content === 'string') {
    assert.equal(fs.readFileSync(sandboxPath(sandbox, entry.content), 'utf8'), entry.equals, `after: content of ${entry.content}`);
  } else if (typeof entry.count === 'string') {
    assert.equal(fs.readdirSync(sandboxPath(sandbox, entry.count)).length, entry.equals, `after: entries in ${entry.count}`);
  } else {
    throw new Error(`unknown after entry ${JSON.stringify(entry)}`);
  }
}

type StepValue = {
  content?: string | undefined;
  value?: boolean;
  entries?: string[];
  kind?: string;
  size?: number;
  stats?: DeleteStats;
  path?: string;
};

// One API flavour: the synchronous or the asynchronous methods of the guard.
interface Api {
  read(guard: Guard, p: string): Promise<string>;
  write(guard: Guard, p: string, content: string, options: Record<string, unknown>): Promise<void>;
  append(guard: Guard, p: string, content: string, options: Record<string, unknown>): Promise<void>;
  createDir(guard: Guard, p: string, options: Record<string, unknown>): Promise<void>;
  listDir(guard: Guard, p: string): Promise<string[]>;
  metadata(guard: Guard, p: string): Promise<{ kind: string; size: number }>;
  exists(guard: Guard, p: string): Promise<boolean>;
  copy(guard: Guard, p: string, t: string, options: Record<string, unknown>): Promise<void>;
  rename(guard: Guard, p: string, t: string, options: Record<string, unknown>): Promise<void>;
  deleteFile(guard: Guard, p: string, options: Record<string, unknown>): Promise<void>;
  deleteDir(guard: Guard, p: string, options: Record<string, unknown>): Promise<void>;
  deleteTree(guard: Guard, p: string, options: Record<string, unknown>): Promise<DeleteStats>;
  open(guard: Guard, p: string, mode: string, content: string | undefined): Promise<string | undefined>;
}

const syncApi: Api = {
  read: async (g, p) => g.readTextSync(p),
  write: async (g, p, c, o) => g.writeSync(p, c, o),
  append: async (g, p, c, o) => g.appendSync(p, c, o),
  createDir: async (g, p, o) => g.createDirSync(p, o),
  listDir: async (g, p) => g.listDirSync(p).map((entry) => entry.name),
  metadata: async (g, p) => g.metadataSync(p),
  exists: async (g, p) => g.existsSync(p),
  copy: async (g, p, t, o) => g.copySync(p, t, o),
  rename: async (g, p, t, o) => g.renameSync(p, t, o),
  deleteFile: async (g, p, o) => g.deleteFileSync(p, o),
  deleteDir: async (g, p, o) => g.deleteDirSync(p, o),
  deleteTree: async (g, p, o) => g.deleteTreeSync(p, o),
  open: async (g, p, mode, content) => {
    const fd = g.openSync(p, mode as 'r');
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
  read: (g, p) => g.readText(p),
  write: (g, p, c, o) => g.write(p, c, o),
  append: (g, p, c, o) => g.append(p, c, o),
  createDir: (g, p, o) => g.createDir(p, o),
  listDir: async (g, p) => (await g.listDir(p)).map((entry) => entry.name),
  metadata: (g, p) => g.metadata(p),
  exists: (g, p) => g.exists(p),
  copy: (g, p, t, o) => g.copy(p, t, o),
  rename: (g, p, t, o) => g.rename(p, t, o),
  deleteFile: (g, p, o) => g.deleteFile(p, o),
  deleteDir: (g, p, o) => g.deleteDir(p, o),
  deleteTree: (g, p, o) => g.deleteTree(p, o),
  open: async (g, p, mode, content) => {
    const handle = await g.open(p, mode as 'r');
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
  grants: Map<string, Grant>;
  events: GuardEvent[];
  hook: { veto?: string[] } | undefined;
}

async function performStep(api: Api, ctx: Context, step: JsonObject): Promise<StepValue> {
  const p = step.path as string;
  const t = step.target as string;
  const content = typeof step.content === 'string' ? step.content : undefined;
  const options = camelOptions(step.options);
  const g = ctx.guard;
  switch (step.op) {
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
    case 'list_dir':
      return { entries: await api.listDir(g, p) };
    case 'metadata':
      return await api.metadata(g, p);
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
    case 'delete_tree':
      return { stats: await api.deleteTree(g, p, options) };
    case 'open':
      return { content: await api.open(g, p, step.mode as string, content) };
    case 'safe_join':
      return { path: safeJoin(step.base as string, ...(step.parts as string[])) };
    case 'add_root': {
      const root = step.root as JsonObject;
      g.addRoot(root.path as string, (root.perms ?? 'read-only') as 'read-only', {
        ...(typeof root.name === 'string' ? { name: root.name } : {}),
        ...(Array.isArray(root.deny) ? { deny: root.deny as string[] } : {}),
        ...(typeof root.quota_bytes === 'number' ? { quotaBytes: root.quota_bytes } : {}),
        ...(typeof root.create === 'boolean' ? { create: root.create } : {}),
        ...(typeof root.backup === 'boolean' ? { backup: root.backup } : {}),
      });
      return {};
    }
    case 'remove_root':
      g.removeRoot(step.name as string);
      return {};
    case 'load_policy': {
      const next = Guard.fromPolicy(step.policy, { S: ctx.sandbox });
      ctx.guard.close();
      ctx.guard = next;
      installHook(ctx);
      return {};
    }
    case 'grant':
      ctx.grants.set(step.as as string, g.grant(p, (step.perms ?? 'read-only') as 'read-only'));
      return {};
    case 'revoke': {
      const grant = ctx.grants.get(step.grant as string);
      assert.ok(grant !== undefined, `unknown grant ${String(step.grant)}`);
      grant.revoke();
      ctx.grants.delete(step.grant as string);
      return {};
    }
    default:
      throw new Error(`unknown op ${String(step.op)}`);
  }
}

function slashes(value: string): string {
  return IS_WINDOWS ? value.replace(/\\/g, '/') : value;
}

function installHook(ctx: Context): void {
  const veto = ctx.hook?.veto ?? [];
  if (ctx.hook === undefined) {
    return;
  }
  ctx.guard.onEvent((event) => {
    ctx.events.push(event);
    if (veto.includes(event.op)) {
      throw new VetoError(event.op);
    }
  });
}

function endsWithPath(actual: string | undefined, suffix: string): boolean {
  if (actual === undefined) {
    return false;
  }
  const norm = (value: string) => (IS_WINDOWS ? value.replace(/\\/g, '/').toLowerCase() : value);
  return norm(actual).endsWith(`/${norm(suffix)}`);
}

function checkEvents(ctx: Context, expected: JsonObject[], label: string): void {
  const recorded = ctx.events.splice(0);
  const describe = () => JSON.stringify(recorded.map((e) => [e.op, e.code, e.path, e.target]));
  assert.equal(recorded.length, expected.length, `${label}: event count, got ${describe()}`);
  for (const [i, want] of expected.entries()) {
    const got = recorded[i] as GuardEvent;
    const at = `${label}: event ${i} ${describe()}`;
    const fields: [string, unknown][] = [
      ['op', got.op],
      ['allowed', got.allowed],
      ['code', got.code],
      ['root', got.root],
      ['dry_run', got.dryRun],
    ];
    for (const [key, actual] of fields) {
      if (want[key] !== undefined) {
        assert.equal(actual, want[key], `${at}: ${key}`);
      }
    }
    for (const [key, actual] of [
      ['path_end', got.path],
      ['target_end', got.target],
    ] as const) {
      const suffix = want[key];
      if (typeof suffix === 'string') {
        assert.ok(endsWithPath(actual, suffix), `${at}: ${key} ${suffix}`);
      }
    }
  }
}

async function runStep(api: Api, ctx: Context, rawStep: JsonObject, index: number): Promise<void> {
  // Policies inside load_policy steps keep ${S} for the variable mechanism of fromPolicy.
  const policy = rawStep.policy;
  const step: JsonObject = { ...substitute(rawStep, ctx.sandbox), ...(policy === undefined ? {} : { policy }) };
  const expect = step.expect as JsonObject;
  const label = `step ${index} (${String(step.op)}${step.for ? ` ${String(step.for)}` : ''} ${String(step.path ?? '')})`;
  if (step.op === 'explain') {
    const decision = ctx.guard.explain(step.for as 'read', step.path as string, step.target as string | undefined);
    assert.equal(decision.code, expect.code, `${label}: code`);
    assert.equal(decision.allowed, expect.allowed, `${label}: allowed`);
    return;
  }
  if (step.op === 'events') {
    checkEvents(ctx, expect.events as JsonObject[], label);
    return;
  }
  let value: StepValue | undefined;
  let error: unknown;
  try {
    value = await performStep(api, ctx, step);
  } catch (caught) {
    error = caught;
  }
  if (typeof expect.error === 'string') {
    if (error instanceof VetoError) {
      assert.equal('vetoed', expect.error, `${label}: ${error.message}`);
      return;
    }
    assert.ok(error instanceof FsGuardError, `${label}: expected error ${expect.error}, got ${error === undefined ? 'success' : String(error)}`);
    assert.equal(error.code, expect.error, `${label}: ${error.message}`);
    return;
  }
  if (error !== undefined) {
    assert.fail(`${label}: expected success, got ${String(error)}`);
  }
  const result = value as StepValue;
  if (expect.content !== undefined) {
    assert.equal(result.content, expect.content, `${label}: content`);
  }
  if (expect.value !== undefined) {
    assert.equal(result.value, expect.value, `${label}: value`);
  }
  if (expect.entries !== undefined) {
    assert.deepEqual(result.entries, expect.entries, `${label}: entries`);
  }
  if (expect.kind !== undefined) {
    assert.equal(result.kind, expect.kind, `${label}: kind`);
  }
  if (expect.size !== undefined) {
    assert.equal(result.size, expect.size, `${label}: size`);
  }
  if (expect.stats !== undefined) {
    assert.deepEqual(result.stats, expect.stats, `${label}: stats`);
  }
  if (expect.path !== undefined) {
    assert.equal(slashes(result.path ?? ''), slashes(expect.path as string), `${label}: path`);
  }
}

async function runVector(vector: Vector, api: Api): Promise<void> {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-conf-'));
  const ctx: Context = { guard: new Guard(), sandbox, grants: new Map(), events: [], hook: vector.hook };
  try {
    for (const entry of vector.setup ?? []) {
      applySetup(sandbox, entry);
    }
    if (vector.policy !== undefined) {
      ctx.guard = Guard.fromPolicy(vector.policy, { S: sandbox });
    }
    installHook(ctx);
    for (const [index, step] of vector.steps.entries()) {
      await runStep(api, ctx, step, index);
    }
    for (const entry of vector.after ?? []) {
      checkAfter(sandbox, entry);
    }
  } finally {
    ctx.guard.close();
    removeTree(sandbox);
  }
}

function skipReason(vector: Vector): string | undefined {
  if (vector.platforms !== undefined && !vector.platforms.includes(PLATFORM)) {
    return `only on ${vector.platforms.join(', ')}`;
  }
  const missing = (vector.requires ?? []).filter((cap) => !capabilities.has(cap));
  return missing.length > 0 ? `requires ${missing.join(', ')}` : undefined;
}

const files = fs
  .readdirSync(vectorsDir)
  .filter((name) => name.endsWith('.json'))
  .sort();

for (const file of files) {
  const { vectors } = JSON.parse(fs.readFileSync(path.join(vectorsDir, file), 'utf8')) as { vectors: Vector[] };
  for (const vector of vectors) {
    const skip = skipReason(vector);
    for (const [flavour, api] of [
      ['sync', syncApi],
      ['async', asyncApi],
    ] as const) {
      test(`conformance ${vector.id} [${flavour}]`, skip === undefined ? {} : { skip }, () => runVector(vector, api));
    }
  }
}
