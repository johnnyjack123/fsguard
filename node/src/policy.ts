import * as nodePath from 'node:path';
import { FsGuardError } from './errors.js';
import { checkJsonValue, decodeStrictUtf8, JsonError, parseStrictJson, type JsonValue } from './json.js';
import { closestKey } from './options.js';
import { IS_WINDOWS, isAbsolute } from './paths.js';
import { patternProblem } from './patterns.js';
import { parsePerms, type Perm } from './perms.js';

/** One root of a policy document after validation and variable expansion. */
export interface PolicyRoot {
  path: string;
  name: string | undefined;
  perms: Set<Perm>;
  deny: string[];
  quotaBytes: number | undefined;
  create: boolean;
  backup: boolean;
  allowFilesystemRoot: boolean;
}

/** A validated policy document (spec 10.7). */
export interface ParsedPolicy {
  roots: PolicyRoot[];
  deny: string[];
  maxDeleteFiles: number | undefined;
  maxDeleteBytes: number | undefined;
  requireMarker: boolean | undefined;
  markerId: string | undefined;
  dryRun: boolean | undefined;
  trashDir: string | undefined;
  temp: boolean;
}

/** Marker ids: 1 to 64 characters from `A–Z a–z 0–9 . _ -` (spec 10.2). */
export const MARKER_ID = /^[A-Za-z0-9._-]{1,64}$/;

const TOP_KEYS = new Set([
  '$schema',
  'version',
  'roots',
  'deny',
  'max_delete_files',
  'max_delete_bytes',
  'require_marker',
  'marker_id',
  'dry_run',
  'trash_dir',
  'temp',
]);
const ROOT_KEYS = new Set(['path', 'name', 'perms', 'deny', 'quota_bytes', 'create', 'backup', 'allow_filesystem_root']);

/**
 * Every variable must be a string, used or not: an options object passed in their place, such as
 * `{ dryRun: true }`, would otherwise be ignored (spec, Appendix A). Settings belong in the policy
 * document.
 */
function checkVariables(vars: unknown): void {
  if (vars === undefined) {
    return;
  }
  if (vars === null || typeof vars !== 'object' || Array.isArray(vars)) {
    invalid('the variables must be an object of strings');
  }
  for (const [name, value] of Object.entries(vars)) {
    if (typeof value !== 'string') {
      const key = closestKey(name, [...TOP_KEYS]);
      const hint = key === undefined ? '' : ` (did you mean the policy key ${JSON.stringify(key)}?)`;
      invalid(`variable ${JSON.stringify(name)} is not a string; settings belong in the policy document${hint}`);
    }
  }
}

function invalid(detail: string): never {
  throw new FsGuardError('invalid-policy', 'load_policy', '<policy>', { detail: `invalid policy: ${detail}` });
}

type JsonObject = { [key: string]: JsonValue };

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function has(object: JsonObject, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function nonEmptyEnv(name: string): string | undefined {
  const value = process.env[name];
  return value === undefined || value === '' ? undefined : value;
}

function home(): string | undefined {
  return nonEmptyEnv(IS_WINDOWS ? 'USERPROFILE' : 'HOME');
}

function tempDir(): string {
  if (IS_WINDOWS) {
    // GetTempPathW: TMP, then TEMP, then USERPROFILE, then the Windows directory.
    const value = nonEmptyEnv('TMP') ?? nonEmptyEnv('TEMP') ?? nonEmptyEnv('USERPROFILE') ?? nonEmptyEnv('SystemRoot');
    return value ?? 'C:\\Windows';
  }
  return nonEmptyEnv('TMPDIR') ?? '/tmp';
}

function builtinVariable(name: string): string | undefined {
  switch (name) {
    case 'HOME':
      return home();
    case 'TEMP':
      return tempDir();
    case 'CWD':
      return process.cwd();
    default:
      break;
  }
  if (IS_WINDOWS) {
    return name === 'APPDATA' || name === 'LOCALAPPDATA' || name === 'PROGRAMDATA' ? nonEmptyEnv(name) : undefined;
  }
  const xdg: Record<string, string[]> = {
    XDG_CONFIG_HOME: ['.config'],
    XDG_DATA_HOME: ['.local', 'share'],
    XDG_CACHE_HOME: ['.cache'],
    XDG_STATE_HOME: ['.local', 'state'],
  };
  const fallback = xdg[name];
  if (fallback === undefined) {
    return undefined;
  }
  const value = nonEmptyEnv(name);
  if (value !== undefined && value.startsWith('/')) {
    return value;
  }
  const base = home();
  return base === undefined ? undefined : nodePath.posix.join(base, ...fallback);
}

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function checkValue(reference: string, value: string): string {
  if (value === '') {
    invalid(`${reference} is empty`);
  }
  if (value.includes('\0')) {
    invalid(`${reference} contains NUL`);
  }
  if (value.split(/[\\/]/).includes('..')) {
    invalid(`${reference} contains a ".." component`);
  }
  return value;
}

/**
 * Expands `${NAME}` and `${env:NAME}` (spec 10.7). Unknown, unset and empty variables, values with
 * NUL or a `..` component, and malformed references are `invalid-policy` errors. Values are
 * inserted literally and not expanded again; a `$` not followed by `{` is an ordinary character.
 */
export function expandVariables(value: string, vars: Readonly<Record<string, string>>): string {
  let out = '';
  let i = 0;
  while (i < value.length) {
    const start = value.indexOf('${', i);
    if (start < 0) {
      out += value.slice(i);
      break;
    }
    out += value.slice(i, start);
    const end = value.indexOf('}', start + 2);
    if (end < 0) {
      invalid(`"\${" without a closing "}" in ${JSON.stringify(value)}`);
    }
    const name = value.slice(start + 2, end);
    const reference = `\${${name}}`;
    if (name.startsWith('env:')) {
      const envName = name.slice(4);
      if (!NAME.test(envName)) {
        invalid(`invalid variable name in ${reference}`);
      }
      const fromEnv = process.env[envName];
      if (fromEnv === undefined) {
        invalid(`environment variable ${envName} is not set`);
      }
      out += checkValue(reference, fromEnv);
    } else {
      if (!NAME.test(name)) {
        invalid(`invalid variable name in ${reference}`);
      }
      let resolved: string | undefined;
      if (Object.prototype.hasOwnProperty.call(vars, name)) {
        const supplied: unknown = vars[name];
        if (typeof supplied !== 'string') {
          invalid(`variable ${reference} must be a string`);
        }
        resolved = supplied;
      } else {
        resolved = builtinVariable(name);
        if (resolved === undefined) {
          invalid(`unknown or unset variable ${reference}`);
        }
      }
      out += checkValue(reference, resolved);
    }
    i = end + 1;
  }
  return out;
}

function patternList(value: JsonValue, what: string): string[] {
  if (!Array.isArray(value)) {
    invalid(`${what} must be a list of patterns`);
  }
  return value.map((item) => {
    const problem = patternProblem(item);
    if (problem !== undefined) {
      invalid(`${what}: ${problem}`);
    }
    return item as string;
  });
}

function count(value: JsonValue, what: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    invalid(`${what} must be a non-negative integer`);
  }
  return value;
}

function flag(value: JsonValue, what: string): boolean {
  if (typeof value !== 'boolean') {
    invalid(`${what} must be true or false`);
  }
  return value;
}

function resolvePath(value: JsonValue | undefined, what: string, vars: Readonly<Record<string, string>>, baseDir: string | undefined): string {
  if (typeof value !== 'string' || value === '') {
    invalid(`${what} must be a non-empty string`);
  }
  const expanded = expandVariables(value, vars);
  if (expanded === '') {
    invalid(`${what} is empty after expanding variables`);
  }
  // A rooted path without a drive (\foo) is left to the path rules, which reject it.
  if (isAbsolute(expanded)) {
    return expanded;
  }
  if (baseDir === undefined) {
    invalid(`${what} ${JSON.stringify(expanded)} is relative; only a policy file may contain relative paths`);
  }
  return nodePath.join(baseDir, expanded);
}

/** Parses the text or value of a policy document strictly (spec 10.7, "JSON"). */
function parseDocument(document: unknown): JsonValue {
  try {
    if (typeof document === 'string') {
      return parseStrictJson(document);
    }
    if (document instanceof Uint8Array) {
      return parseStrictJson(decodeStrictUtf8(document));
    }
    return checkJsonValue(document);
  } catch (error) {
    if (error instanceof JsonError) {
      invalid(error.message);
    }
    throw error;
  }
}

/**
 * Validates a policy document (text, UTF-8 bytes or an already parsed value) against
 * `spec/policy.schema.json` and the rules of spec 10.7. Relative paths are resolved against
 * `baseDir`, the directory of the policy file; without one they are invalid.
 */
export function parsePolicy(document: unknown, vars: Readonly<Record<string, string>>, baseDir: string | undefined): ParsedPolicy {
  checkVariables(vars);
  const doc = parseDocument(document);
  if (!isObject(doc)) {
    invalid('the document must be a JSON object');
  }
  for (const key of Object.keys(doc)) {
    if (!TOP_KEYS.has(key)) {
      invalid(`unknown key ${JSON.stringify(key)}`);
    }
  }
  if (has(doc, '$schema') && typeof doc.$schema !== 'string') {
    invalid('$schema must be a string');
  }
  if (!has(doc, 'version') || doc.version !== 1) {
    invalid('version must be the integer 1');
  }
  if (!has(doc, 'roots') || !Array.isArray(doc.roots)) {
    invalid('roots must be a list');
  }
  const names = new Set<string>();
  const roots: PolicyRoot[] = doc.roots.map((root: JsonValue, index: number) => {
    const where = `roots[${index}]`;
    if (!isObject(root)) {
      invalid(`${where} must be an object`);
    }
    for (const key of Object.keys(root)) {
      if (!ROOT_KEYS.has(key)) {
        invalid(`unknown key ${JSON.stringify(key)} in ${where}`);
      }
    }
    if (!has(root, 'path')) {
      invalid(`${where} has no path`);
    }
    let name: string | undefined;
    if (has(root, 'name')) {
      if (typeof root.name !== 'string' || root.name === '') {
        invalid(`${where}.name must be a non-empty string`);
      }
      if (names.has(root.name)) {
        invalid(`duplicate root name ${JSON.stringify(root.name)}`);
      }
      names.add(root.name);
      name = root.name;
    }
    let perms: Set<Perm>;
    try {
      perms = parsePerms(has(root, 'perms') ? root.perms : 'read-only');
    } catch (error) {
      invalid(`${where}.perms: ${(error as Error).message}`);
    }
    return {
      path: resolvePath(root.path, `${where}.path`, vars, baseDir),
      name,
      perms,
      deny: has(root, 'deny') ? patternList(root.deny as JsonValue, `${where}.deny`) : [],
      quotaBytes: has(root, 'quota_bytes') ? count(root.quota_bytes as JsonValue, `${where}.quota_bytes`) : undefined,
      create: has(root, 'create') ? flag(root.create as JsonValue, `${where}.create`) : false,
      backup: has(root, 'backup') ? flag(root.backup as JsonValue, `${where}.backup`) : false,
      allowFilesystemRoot: has(root, 'allow_filesystem_root')
        ? flag(root.allow_filesystem_root as JsonValue, `${where}.allow_filesystem_root`)
        : false,
    };
  });
  let markerId: string | undefined;
  if (has(doc, 'marker_id')) {
    if (typeof doc.marker_id !== 'string' || !MARKER_ID.test(doc.marker_id)) {
      invalid('marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -');
    }
    markerId = doc.marker_id;
  }
  return {
    roots,
    deny: has(doc, 'deny') ? patternList(doc.deny as JsonValue, 'deny') : [],
    maxDeleteFiles: has(doc, 'max_delete_files') ? count(doc.max_delete_files as JsonValue, 'max_delete_files') : undefined,
    maxDeleteBytes: has(doc, 'max_delete_bytes') ? count(doc.max_delete_bytes as JsonValue, 'max_delete_bytes') : undefined,
    requireMarker: has(doc, 'require_marker') ? flag(doc.require_marker as JsonValue, 'require_marker') : undefined,
    markerId,
    dryRun: has(doc, 'dry_run') ? flag(doc.dry_run as JsonValue, 'dry_run') : undefined,
    trashDir: has(doc, 'trash_dir') ? resolvePath(doc.trash_dir, 'trash_dir', vars, baseDir) : undefined,
    temp: has(doc, 'temp') ? flag(doc.temp as JsonValue, 'temp') : false,
  };
}
