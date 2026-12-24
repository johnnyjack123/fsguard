// Loads the conformance suite and checks it the way conformance/README.md requires of every
// runner: the vector files against suite.json (rule 1), the strict vector format (rule 2, the same
// check as `lint_vector` in tools/conformance.py), capabilities.json (rule 3) and
// expected-failures.json (rule 5).
import * as fs from 'node:fs';
import * as path from 'node:path';

/** A parsed JSON value. */
export type Json = null | boolean | number | string | Json[] | JsonObject;

/** A parsed JSON object. */
export interface JsonObject {
  [key: string]: Json;
}

/** Platform names used in vectors and status lines. */
export const PLATFORMS = ['windows', 'linux', 'macos'] as const;

/** One of {@link PLATFORMS}. */
export type Platform = (typeof PLATFORMS)[number];

/** One vector with the file it came from. */
export interface LoadedVector {
  id: string;
  file: string;
  raw: JsonObject;
}

/** Everything a runner needs from `conformance/`. */
export interface Suite {
  vectors: LoadedVector[];
  /** Suite-level failures: rule 1 (files and counts), duplicate ids, bad expected failures. */
  problems: string[];
  /** The total of suite.json, if it could be read. */
  total: number | undefined;
  /** Capability names defined in capabilities.json. */
  capabilityNames: Set<string>;
  /** Capabilities that CI runners of the current platform must have. */
  expectedCapabilities: Set<string>;
  /** Vector ids listed in expected-failures.json for this language and platform. */
  expectedFailures: Set<string>;
}

/** Narrows a JSON value to an object. */
export function isObject(value: Json | undefined): value is JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Narrows a JSON value to an array of strings. */
export function isStringArray(value: Json | undefined): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function readJson(file: string): Json {
  return JSON.parse(fs.readFileSync(file, 'utf8')) as Json;
}

/** Loads the vectors and the suite's metadata files; problems are collected, not thrown. */
export function loadSuite(confDir: string, language: string, platform: Platform): Suite {
  const problems: string[] = [];
  const vectors: LoadedVector[] = [];
  const vectorsDir = path.join(confDir, 'vectors');

  let listed: Map<string, number> | undefined;
  let total: number | undefined;
  try {
    const suite = readJson(path.join(confDir, 'suite.json'));
    const files = isObject(suite) ? suite.files : undefined;
    if (!isObject(suite) || !isObject(files) || typeof suite.total !== 'number') {
      problems.push('suite.json must have an object "files" and a number "total"');
    } else {
      listed = new Map();
      for (const [name, count] of Object.entries(files)) {
        if (typeof count !== 'number') {
          problems.push(`suite.json: the count of ${name} is not a number`);
        } else {
          listed.set(name, count);
        }
      }
      total = suite.total;
      const sum = [...listed.values()].reduce((a, b) => a + b, 0);
      if (sum !== total) {
        problems.push(`suite.json: total ${total} differs from the sum of the file counts (${sum})`);
      }
    }
  } catch (error) {
    problems.push(`cannot read suite.json: ${(error as Error).message}`);
  }

  const onDisk = fs
    .readdirSync(vectorsDir)
    .filter((name) => name.endsWith('.json'))
    .sort();
  if (listed !== undefined) {
    for (const name of listed.keys()) {
      if (!onDisk.includes(name)) {
        problems.push(`vectors/${name} is listed in suite.json but missing`);
      }
    }
  }
  const seen = new Map<string, string>();
  for (const name of onDisk) {
    let data: Json;
    try {
      data = readJson(path.join(vectorsDir, name));
    } catch (error) {
      problems.push(`cannot read vectors/${name}: ${(error as Error).message}`);
      continue;
    }
    const list = isObject(data) ? data.vectors : undefined;
    if (!isObject(data) || !Array.isArray(list) || Object.keys(data).length !== 1) {
      problems.push(`vectors/${name}: the top level must be {"vectors": [...]}`);
      if (!Array.isArray(list)) {
        continue;
      }
    }
    const want = listed?.get(name);
    if (listed !== undefined && want === undefined) {
      problems.push(`vectors/${name} is not listed in suite.json`);
    } else if (want !== undefined && want !== list.length) {
      problems.push(`vectors/${name} has ${list.length} vectors, suite.json says ${want}`);
    }
    for (const [index, raw] of list.entries()) {
      if (!isObject(raw) || typeof raw.id !== 'string' || raw.id === '') {
        problems.push(`vectors/${name}: vector ${index} has no id`);
        continue;
      }
      const other = seen.get(raw.id);
      if (other !== undefined) {
        problems.push(`vectors/${name}: duplicate id ${raw.id} (also in ${other})`);
      }
      seen.set(raw.id, name);
      vectors.push({ id: raw.id, file: name, raw });
    }
  }

  const capabilityNames = new Set<string>();
  const expectedCapabilities = new Set<string>();
  try {
    const caps = readJson(path.join(confDir, 'capabilities.json'));
    const names = isObject(caps) ? caps.capabilities : undefined;
    const expected = isObject(caps) && isObject(caps.expected) ? caps.expected[platform] : undefined;
    if (!isObject(names) || !isStringArray(expected)) {
      problems.push(`capabilities.json needs "capabilities" and a list "expected.${platform}"`);
    } else {
      for (const name of Object.keys(names)) {
        capabilityNames.add(name);
      }
      for (const name of expected) {
        if (!capabilityNames.has(name)) {
          problems.push(`capabilities.json: unknown capability ${name} in expected.${platform}`);
        }
        expectedCapabilities.add(name);
      }
    }
  } catch (error) {
    problems.push(`cannot read capabilities.json: ${(error as Error).message}`);
  }

  const expectedFailures = new Set<string>();
  try {
    const xfail = readJson(path.join(confDir, 'expected-failures.json'));
    const entries = isObject(xfail) ? xfail[language] : undefined;
    if (!isObject(xfail) || (entries !== undefined && !isObject(entries))) {
      problems.push(`expected-failures.json needs an object "${language}"`);
    } else if (entries !== undefined) {
      for (const [id, platforms] of Object.entries(entries)) {
        if (!seen.has(id)) {
          problems.push(`expected-failures.json: ${language}: unknown vector id ${id}`);
        }
        if (!isStringArray(platforms) || platforms.some((p) => !(PLATFORMS as readonly string[]).includes(p))) {
          problems.push(`expected-failures.json: ${language}: ${id}: platforms must be a list of ${PLATFORMS.join(', ')}`);
        } else if (platforms.includes(platform)) {
          expectedFailures.add(id);
        }
      }
    }
  } catch (error) {
    problems.push(`cannot read expected-failures.json: ${(error as Error).message}`);
  }

  return { vectors, problems, total, capabilityNames, expectedCapabilities, expectedFailures };
}

// ------------------------------------------------------------------------------------------------
// Strict format check (runner rule 2). Everything conformance/README.md does not define is
// rejected, so that a vector can never pass because the runner ignored part of it.

const TOP_KEYS = ['id', 'description', 'platforms', 'requires', 'setup', 'policy', 'hook', 'steps', 'after'];

/** Setup kinds in the order in which their key decides the kind (`dir` is also a symlink field). */
const SETUP_KINDS: [string, string[]][] = [
  ['symlink', ['symlink', 'target', 'dir']],
  ['junction', ['junction', 'target']],
  ['hardlink', ['hardlink', 'target']],
  ['chmod', ['chmod', 'mode']],
  ['file', ['file', 'content', 'readonly']],
  ['dir', ['dir']],
];

const AFTER_KINDS: [string, string[]][] = [
  ['exists', ['exists']],
  ['missing', ['missing']],
  ['content', ['content', 'equals']],
  ['count', ['count', 'equals']],
  ['mode', ['mode', 'equals']],
  ['names', ['names', 'like']],
];

const COMMON_STEP = ['op', 'path', 'expect'];

/** Fields a step may have besides {@link COMMON_STEP}, per operation. */
const OPS: Record<string, string[]> = {
  read: [],
  write: ['content', 'options'],
  append: ['content', 'options'],
  create_dir: ['options'],
  list_dir: [],
  metadata: [],
  exists: [],
  copy: ['target', 'options'],
  rename: ['target', 'options'],
  delete_file: ['options'],
  delete_dir: ['options'],
  delete_tree: ['options'],
  open: ['mode', 'content'],
  explain: ['for', 'target'],
  canonical: [],
  safe_join: ['base', 'parts'],
  add_root: ['root'],
  remove_root: ['name'],
  load_policy: ['policy', 'policy_text', 'vars'],
  grant: ['perms', 'as'],
  revoke: ['grant'],
  events: [],
  confinement: [],
};

const SUCCESS_FIELDS: Record<string, string[]> = {
  read: ['content'],
  list_dir: ['entries', 'paths'],
  metadata: ['kind', 'size'],
  exists: ['value'],
  delete_tree: ['stats'],
  open: ['content'],
  canonical: ['path'],
  safe_join: ['path'],
  events: ['events'],
  confinement: ['failed'],
};

/** The spec's snake_case option names this runner maps to the Node.js API, per operation. */
const OPTIONS: Record<string, string[]> = {
  write: ['atomic', 'overwrite', 'create_parents', 'backup', 'fsync'],
  append: ['create'],
  create_dir: ['parents', 'exist_ok', 'marker'],
  copy: ['overwrite'],
  rename: ['overwrite'],
  delete_file: ['permanent'],
  delete_dir: ['permanent'],
  delete_tree: ['max_files', 'max_bytes', 'require_marker', 'contents_only', 'missing_ok', 'permanent'],
};

/** The fields of a policy root (spec section 2), usable in `add_root`. */
const ROOT_KEYS = ['path', 'perms', 'name', 'deny', 'quota_bytes', 'create', 'backup', 'allow_filesystem_root'];
const EVENT_KEYS = ['op', 'allowed', 'code', 'root', 'dry_run', 'path_end', 'target_end'];
const STATS_KEYS = ['files', 'dirs', 'bytes'];
const OCTAL = /^[0-7]{3,4}$/;

/** The kind of a setup entry, decided as in tools/conformance.py. */
export function setupKind(entry: JsonObject): string | undefined {
  return SETUP_KINDS.find(([kind]) => kind in entry)?.[0];
}

/** The kind of an `after` entry. */
export function afterKind(entry: JsonObject): string | undefined {
  return AFTER_KINDS.find(([kind]) => kind in entry)?.[0];
}

function unknownKeys(object: JsonObject, allowed: readonly string[]): string[] {
  return Object.keys(object).filter((key) => !allowed.includes(key));
}

function isPerms(value: Json | undefined): boolean {
  return typeof value === 'string' || isStringArray(value);
}

function checkExpect(op: string, expect: Json | undefined, bad: (message: string) => void): void {
  if (!isObject(expect) || Object.keys(expect).length === 0) {
    bad('missing expect');
    return;
  }
  if (op === 'explain') {
    if (unknownKeys(expect, ['allowed', 'code']).length > 0) {
      bad(`explain expects only allowed/code, got ${Object.keys(expect).join(', ')}`);
    }
    if ('allowed' in expect && typeof expect.allowed !== 'boolean') {
      bad('explain: allowed must be a boolean');
    }
    if ('code' in expect && typeof expect.code !== 'string') {
      bad('explain: code must be a string');
    }
    return;
  }
  if ('ok' in expect) {
    const extra = unknownKeys(expect, ['ok', ...(SUCCESS_FIELDS[op] ?? [])]);
    if (expect.ok !== true || extra.length > 0) {
      bad(`unsupported success fields for ${op}: ${extra.join(', ') || 'ok must be true'}`);
    }
    for (const key of ['entries', 'paths']) {
      if (key in expect && !isStringArray(expect[key])) {
        bad(`${key} must be a list of strings`);
      }
    }
    for (const key of ['content', 'kind', 'path']) {
      if (key in expect && typeof expect[key] !== 'string') {
        bad(`${key} must be a string`);
      }
    }
    for (const key of ['size', 'failed']) {
      if (key in expect && typeof expect[key] !== 'number') {
        bad(`${key} must be a number`);
      }
    }
    if ('value' in expect && typeof expect.value !== 'boolean') {
      bad('value must be a boolean');
    }
    if ('stats' in expect) {
      const stats = expect.stats;
      if (!isObject(stats) || unknownKeys(stats, STATS_KEYS).length > 0) {
        bad(`stats may only have ${STATS_KEYS.join(', ')}`);
      }
    }
    if ('events' in expect) {
      const events = expect.events;
      if (!Array.isArray(events)) {
        bad('events must be a list');
      } else {
        for (const event of events) {
          if (!isObject(event)) {
            bad('every expected event must be an object');
          } else if (unknownKeys(event, EVENT_KEYS).length > 0) {
            bad(`unknown event keys ${unknownKeys(event, EVENT_KEYS).join(', ')}`);
          }
        }
      }
    }
    return;
  }
  if ('error' in expect) {
    const codes = expect.error;
    const valid = typeof codes === 'string' || (isStringArray(codes) && codes.length > 0);
    if (Object.keys(expect).length !== 1 || !valid) {
      bad('malformed error expectation');
    }
    return;
  }
  if (Object.keys(expect).length !== 1 || expect.error_any !== true) {
    bad(`malformed expect ${JSON.stringify(expect)}`);
  }
}

function checkStep(step: Json, bad: (message: string) => void): void {
  if (!isObject(step)) {
    bad('a step must be an object');
    return;
  }
  const op = step.op;
  const fields = typeof op === 'string' ? OPS[op] : undefined;
  if (typeof op !== 'string' || fields === undefined) {
    bad(`unknown op ${JSON.stringify(op)}`);
    return;
  }
  for (const key of unknownKeys(step, [...COMMON_STEP, ...fields])) {
    bad(`unknown field ${key} for ${op}`);
  }
  for (const key of ['path', 'target', 'content', 'mode', 'for', 'base', 'name', 'as', 'grant', 'policy_text']) {
    if (key in step && typeof step[key] !== 'string') {
      bad(`${key} must be a string`);
    }
  }
  if ('parts' in step && !isStringArray(step.parts)) {
    bad('parts must be a list of strings');
  }
  if ('perms' in step && !isPerms(step.perms)) {
    bad('perms must be a string or a list of strings');
  }
  if ('options' in step) {
    const options = step.options;
    if (!isObject(options)) {
      bad('options must be an object');
    } else {
      for (const key of unknownKeys(options, OPTIONS[op] ?? [])) {
        bad(`unknown option ${key} for ${op}`);
      }
    }
  }
  if ('root' in step) {
    const root = step.root;
    if (!isObject(root) || typeof root.path !== 'string') {
      bad('root must be an object with a path');
    } else {
      for (const key of unknownKeys(root, ROOT_KEYS)) {
        bad(`unknown root key ${key}`);
      }
    }
  }
  if (op === 'load_policy') {
    if ('policy' in step === 'policy_text' in step) {
      bad('load_policy needs exactly one of policy, policy_text');
    }
    if ('policy' in step && !isObject(step.policy)) {
      bad('policy must be an object');
    }
    if ('vars' in step) {
      const vars = step.vars;
      if (!isObject(vars) || !Object.values(vars).every((value) => typeof value === 'string')) {
        bad('vars must map names to strings');
      }
    }
  }
  checkExpect(op, step.expect, bad);
}

/**
 * Returns every format problem of a vector (empty if it only uses what conformance/README.md
 * defines). Unknown capability names are not reported here: rule 3 fails them unconditionally.
 */
export function validateVector(vector: JsonObject): string[] {
  const problems: string[] = [];
  let where = '';
  const bad = (message: string) => problems.push(where + message);

  for (const key of unknownKeys(vector, TOP_KEYS)) {
    bad(`unknown top-level key ${key}`);
  }
  if ('description' in vector && typeof vector.description !== 'string') {
    bad('description must be a string');
  }
  const platforms = vector.platforms;
  if (platforms !== undefined) {
    if (!isStringArray(platforms)) {
      bad('platforms must be a list of strings');
    } else {
      for (const name of platforms) {
        if (!(PLATFORMS as readonly string[]).includes(name)) {
          bad(`unknown platform ${name}`);
        }
      }
    }
  }
  const requires = vector.requires;
  if (requires !== undefined && !isStringArray(requires)) {
    bad('requires must be a list of strings');
  }
  const needsModes = isStringArray(requires) && requires.includes('posix-modes');

  const setup = vector.setup ?? [];
  if (!Array.isArray(setup)) {
    bad('setup must be a list');
  } else {
    for (const [index, entry] of setup.entries()) {
      where = `setup ${index}: `;
      const kind = isObject(entry) ? setupKind(entry) : undefined;
      const fields = SETUP_KINDS.find(([name]) => name === kind)?.[1];
      if (!isObject(entry) || kind === undefined || fields === undefined || unknownKeys(entry, fields).length > 0) {
        bad(`unsupported setup entry ${JSON.stringify(entry)}`);
        continue;
      }
      for (const key of [kind, 'target', 'content']) {
        if (key in entry && typeof entry[key] !== 'string') {
          bad(`${key} must be a string`);
        }
      }
      if (kind === 'symlink' && 'dir' in entry && typeof entry.dir !== 'boolean') {
        bad('dir must be a boolean');
      }
      if ('readonly' in entry && typeof entry.readonly !== 'boolean') {
        bad('readonly must be a boolean');
      }
      if (kind !== 'dir' && kind !== 'file' && kind !== 'chmod' && typeof entry.target !== 'string') {
        bad(`${kind} needs a target`);
      }
      if (kind === 'chmod') {
        if (typeof entry.mode !== 'string' || !OCTAL.test(entry.mode)) {
          bad('chmod needs an octal mode string');
        }
        if (!needsModes) {
          bad('chmod setup needs requires: posix-modes');
        }
      }
    }
  }
  where = '';

  if ('policy' in vector && !isObject(vector.policy)) {
    bad('policy must be an object');
  }
  if ('hook' in vector) {
    const hook = vector.hook;
    if (!isObject(hook) || unknownKeys(hook, ['veto']).length > 0 || ('veto' in hook && !isStringArray(hook.veto))) {
      bad('unsupported hook');
    }
  }

  const steps = vector.steps;
  if (!Array.isArray(steps) || steps.length === 0) {
    bad('missing steps');
  } else {
    for (const [index, step] of steps.entries()) {
      where = `step ${index}: `;
      checkStep(step, bad);
    }
  }
  where = '';

  const after = vector.after ?? [];
  if (!Array.isArray(after)) {
    bad('after must be a list');
  } else {
    for (const [index, entry] of after.entries()) {
      where = `after ${index}: `;
      const kind = isObject(entry) ? afterKind(entry) : undefined;
      const fields = AFTER_KINDS.find(([name]) => name === kind)?.[1];
      if (!isObject(entry) || kind === undefined || fields === undefined || Object.keys(entry).length !== fields.length || unknownKeys(entry, fields).length > 0) {
        bad(`unsupported after entry ${JSON.stringify(entry)}`);
        continue;
      }
      if (typeof entry[kind] !== 'string') {
        bad(`${kind} must be a string`);
      }
      if (kind === 'content' && typeof entry.equals !== 'string') {
        bad('content needs a string in equals');
      }
      if (kind === 'names' && typeof entry.like !== 'string') {
        bad('names needs a string pattern in like');
      }
      if (kind === 'count' && !Number.isInteger(entry.equals)) {
        bad('count needs an integer in equals');
      }
      if (kind === 'mode') {
        if (typeof entry.equals !== 'string' || !OCTAL.test(entry.equals)) {
          bad('mode needs an octal string in equals');
        }
        if (!needsModes) {
          bad('mode check needs requires: posix-modes');
        }
      }
    }
  }
  return problems;
}
