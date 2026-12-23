import * as os from 'node:os';
import * as nodePath from 'node:path';
import { FsGuardError } from './errors.js';
import { IS_WINDOWS, isAbsolute } from './paths.js';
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
}

/** A validated policy document (spec 10.7). */
export interface ParsedPolicy {
  roots: PolicyRoot[];
  deny: string[];
  maxDeleteFiles: number | undefined;
  maxDeleteBytes: number | undefined;
  requireMarker: boolean | undefined;
  dryRun: boolean | undefined;
  trashDir: string | undefined;
  temp: boolean;
}

const TOP_KEYS = new Set([
  '$schema',
  'version',
  'roots',
  'deny',
  'max_delete_files',
  'max_delete_bytes',
  'require_marker',
  'dry_run',
  'trash_dir',
  'temp',
]);
const ROOT_KEYS = new Set(['path', 'name', 'perms', 'deny', 'quota_bytes', 'create', 'backup']);

function invalid(detail: string): never {
  throw new FsGuardError('invalid-policy', 'load_policy', '<policy>', { detail: `invalid policy: ${detail}` });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function builtinVariable(name: string): string | undefined {
  const env = process.env;
  const home = os.homedir();
  switch (name) {
    case 'HOME':
      return home;
    case 'TEMP':
      return os.tmpdir();
    case 'CWD':
      return process.cwd();
    default:
      break;
  }
  if (IS_WINDOWS) {
    if (name === 'APPDATA' || name === 'LOCALAPPDATA' || name === 'PROGRAMDATA') {
      return env[name] || undefined;
    }
    return undefined;
  }
  const xdg: Record<string, string> = {
    XDG_CONFIG_HOME: nodePath.join(home, '.config'),
    XDG_DATA_HOME: nodePath.join(home, '.local', 'share'),
    XDG_CACHE_HOME: nodePath.join(home, '.cache'),
    XDG_STATE_HOME: nodePath.join(home, '.local', 'state'),
  };
  const fallback = xdg[name];
  if (fallback !== undefined) {
    return env[name] || fallback;
  }
  return undefined;
}

/** Expands `${NAME}` and `${env:NAME}` (spec 10.7); unknown or unset variables are errors. */
export function expandVariables(value: string, vars: Readonly<Record<string, string>>): string {
  return value.replace(/\$\{([^}]*)\}/g, (_match, name: string) => {
    if (Object.prototype.hasOwnProperty.call(vars, name)) {
      const supplied = vars[name];
      if (typeof supplied !== 'string') {
        invalid(`variable \${${name}} must be a string`);
      }
      return supplied;
    }
    if (name.startsWith('env:')) {
      const fromEnv = process.env[name.slice(4)];
      if (fromEnv === undefined || fromEnv === '') {
        invalid(`environment variable ${name.slice(4)} is not set`);
      }
      return fromEnv;
    }
    const builtin = builtinVariable(name);
    if (builtin === undefined) {
      invalid(`unknown variable \${${name}}`);
    }
    return builtin;
  });
}

function stringList(value: unknown, what: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item === '')) {
    invalid(`${what} must be a list of non-empty strings`);
  }
  return value as string[];
}

function count(value: unknown, what: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    invalid(`${what} must be a non-negative integer`);
  }
  return value;
}

function flag(value: unknown, what: string): boolean {
  if (typeof value !== 'boolean') {
    invalid(`${what} must be true or false`);
  }
  return value;
}

function resolvePath(value: unknown, what: string, vars: Readonly<Record<string, string>>, baseDir: string): string {
  if (typeof value !== 'string' || value === '') {
    invalid(`${what} must be a non-empty string`);
  }
  const expanded = expandVariables(value, vars);
  return isAbsolute(expanded) ? expanded : nodePath.join(baseDir, expanded);
}

/** Validates a policy document against the schema in `spec/policy.schema.json`. */
export function parsePolicy(document: unknown, vars: Readonly<Record<string, string>>, baseDir: string): ParsedPolicy {
  let doc = document;
  if (typeof doc === 'string') {
    try {
      doc = JSON.parse(doc) as unknown;
    } catch (error) {
      invalid(`not valid JSON (${(error as Error).message})`);
    }
  }
  if (!isObject(doc)) {
    invalid('the document must be a JSON object');
  }
  for (const key of Object.keys(doc)) {
    if (!TOP_KEYS.has(key)) {
      invalid(`unknown key ${JSON.stringify(key)}`);
    }
  }
  if (doc.$schema !== undefined && typeof doc.$schema !== 'string') {
    invalid('$schema must be a string');
  }
  if (doc.version !== 1) {
    invalid('version must be 1');
  }
  if (!Array.isArray(doc.roots)) {
    invalid('roots must be a list');
  }
  const roots: PolicyRoot[] = doc.roots.map((root: unknown, index: number) => {
    const where = `roots[${index}]`;
    if (!isObject(root)) {
      invalid(`${where} must be an object`);
    }
    for (const key of Object.keys(root)) {
      if (!ROOT_KEYS.has(key)) {
        invalid(`unknown key ${JSON.stringify(key)} in ${where}`);
      }
    }
    if (root.name !== undefined && (typeof root.name !== 'string' || root.name === '')) {
      invalid(`${where}.name must be a non-empty string`);
    }
    let perms: Set<Perm>;
    try {
      perms = parsePerms(root.perms ?? 'read-only');
    } catch (error) {
      invalid(`${where}.perms: ${(error as Error).message}`);
    }
    return {
      path: resolvePath(root.path, `${where}.path`, vars, baseDir),
      name: root.name as string | undefined,
      perms,
      deny: root.deny === undefined ? [] : stringList(root.deny, `${where}.deny`),
      quotaBytes: root.quota_bytes === undefined ? undefined : count(root.quota_bytes, `${where}.quota_bytes`),
      create: root.create === undefined ? false : flag(root.create, `${where}.create`),
      backup: root.backup === undefined ? false : flag(root.backup, `${where}.backup`),
    };
  });
  return {
    roots,
    deny: doc.deny === undefined ? [] : stringList(doc.deny, 'deny'),
    maxDeleteFiles: doc.max_delete_files === undefined ? undefined : count(doc.max_delete_files, 'max_delete_files'),
    maxDeleteBytes: doc.max_delete_bytes === undefined ? undefined : count(doc.max_delete_bytes, 'max_delete_bytes'),
    requireMarker: doc.require_marker === undefined ? undefined : flag(doc.require_marker, 'require_marker'),
    dryRun: doc.dry_run === undefined ? undefined : flag(doc.dry_run, 'dry_run'),
    trashDir: doc.trash_dir === undefined ? undefined : resolvePath(doc.trash_dir, 'trash_dir', vars, baseDir),
    temp: doc.temp === undefined ? false : flag(doc.temp, 'temp'),
  };
}
