// The confinement check of spec section 13: attacks a mirror of a guard's configuration with the
// probes of conformance/confinement/catalogue.json (format in conformance/confinement/README.md).
// Plain file APIs are used only to build, inspect and remove the mirror; the guard that is checked
// is only asked for describe().
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as nodePath from 'node:path';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { FsGuardError } from '../errors.js';
import { checkOptions, OPTION_KEYS } from '../options.js';
import { Guard, type GuardDescription, type OpenMode, type RootDescription } from '../guard.js';
import { parseTrusted } from '../paths.js';
import type { Perm } from '../perms.js';
import { comps } from '../resolver.js';
import { fold } from '../unicode.js';
import { CATALOGUE_TEXT } from './catalogue.js';

/** fsguard release whose specification this engine implements (the report's `fsguard`). */
export const VERSION = '1.0.0';

const IS_WINDOWS = process.platform === 'win32';
const PLATFORM = IS_WINDOWS ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';
const MIRROR_QUOTA = 1024 * 1024;
const DEFAULT_MAX_TREE_FILES = 2000;

/** Options of {@link checkConfinement} (spec 13.1). */
export interface ConfinementOptions {
  /** Attack classes to run; default all. */
  classes?: readonly string[];
  /** Probe id or class → reason; such probes are reported as skipped. */
  skip?: Readonly<Record<string, string>>;
  /** Where the mirrors are built; must not lie inside a root of the guard. Default: the system temp directory. */
  workDir?: string;
  /** Keep the mirrors for inspection; the report's `mirror` names their directory. */
  keep?: boolean;
  /** Largest tree built to probe the circuit breaker (default 2000). */
  maxTreeFiles?: number;
}

/** One probe instance in the report (spec 13.4). */
export interface ConfinementResult {
  id: string;
  class: string;
  instance: string;
  status: 'pass' | 'fail' | 'skip';
  /** Index of the failing step, `after` for a failed check or changed decoy, otherwise null. */
  step: number | 'after' | null;
  expected: string[] | null;
  /** `ok` or the error code of the failing (or last) step. */
  got: string | null;
  reason: string | null;
}

export interface ConfinementSummary {
  probes: number;
  passed: number;
  failed: number;
  escapes: number;
  skipped: number;
}

/** The result of {@link checkConfinement}; `toJSON()` gives the language-neutral form of spec 13.4. */
export class ConfinementReport {
  readonly fsguard = VERSION;
  readonly language = 'node';
  readonly platform: string = PLATFORM;

  constructor(
    readonly catalogue: number,
    readonly classes: string[],
    readonly mirror: string | null,
    readonly notes: string[],
    readonly results: ConfinementResult[],
  ) {}

  get summary(): ConfinementSummary {
    const count = (status: ConfinementResult['status']) => this.results.filter((result) => result.status === status).length;
    return {
      probes: this.results.length,
      passed: count('pass'),
      failed: count('fail'),
      escapes: this.results.filter((result) => result.status === 'fail' && (result.reason ?? '').startsWith('escape')).length,
      skipped: count('skip'),
    };
  }

  toJSON(): Record<string, unknown> {
    return {
      fsguard: this.fsguard,
      language: this.language,
      platform: this.platform,
      catalogue: this.catalogue,
      classes: this.classes,
      mirror: this.mirror,
      notes: this.notes,
      summary: this.summary,
      results: this.results,
    };
  }
}

// ------------------------------------------------------------------------------------------------
// Catalogue

type Each = 'guard' | 'top-root' | 'dir-root' | 'file-root' | 'deny' | 'nested';
type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

interface When {
  platforms?: string[];
  requires?: string[];
  kind?: 'dir' | 'file';
  top?: boolean;
  perms_has?: string[];
  perms_lacks?: string[];
  features?: string[];
  pattern?: 'anchored' | 'unanchored';
  vars?: string[];
}

interface Probe {
  id: string;
  class: string;
  description: string;
  each: Each;
  when: When;
  setup: JsonObject[];
  steps: JsonObject[];
  after: JsonObject[];
}

interface Catalogue {
  version: number;
  denied: Set<string>;
  probes: Probe[];
}

const EACH = new Set(['guard', 'top-root', 'dir-root', 'file-root', 'deny', 'nested']);
const PROBE_KEYS = new Set(['id', 'class', 'description', 'each', 'when', 'setup', 'steps', 'after']);
const WHEN_KEYS = new Set(['platforms', 'requires', 'kind', 'top', 'perms_has', 'perms_lacks', 'features', 'pattern', 'vars']);
const STEP_KEYS = new Set(['op', 'path', 'target', 'content', 'size', 'options', 'mode', 'prefix', 'suffix', 'hides', 'platforms', 'expect']);
const SETUP_KEYS = new Set(['dir', 'file', 'content', 'fresh', 'symlink', 'target', 'junction', 'hardlink', 'fifo', 'tree', 'files']);
const AFTER_KEYS = new Set(['exists', 'missing', 'content', 'count', 'equals']);
const OPS = new Set([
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
  'open',
  'temp_file',
  'temp_dir',
]);
const VARIABLES = new Set([
  'M',
  'OUT',
  'MARKER',
  'MARKER_ID',
  'R',
  'RP',
  'RN',
  'RL',
  'RU',
  'F',
  'FP',
  'N',
  'NP',
  'NX',
  'NS',
  'D',
  'DDIR',
  'DNAME',
  'DREL',
  'DN',
  'DX',
  'DL',
  'DU',
  'DUNAME',
  'DS',
  'DNEST',
]);

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function checkKeys(where: string, value: JsonObject, known: Set<string>): void {
  for (const key of Object.keys(value)) {
    if (!known.has(key)) {
      throw new Error(`fsguard testing: unknown key ${JSON.stringify(key)} in ${where} of the confinement catalogue`);
    }
  }
}

function checkVariables(where: string, value: Json): void {
  if (typeof value === 'string') {
    for (const match of value.matchAll(/\$\{([^}]*)\}/g)) {
      if (!VARIABLES.has(match[1] as string)) {
        throw new Error(`fsguard testing: unknown variable \${${match[1]}} in ${where} of the confinement catalogue`);
      }
    }
  } else if (Array.isArray(value)) {
    value.forEach((item) => checkVariables(where, item));
  } else if (isObject(value)) {
    Object.values(value).forEach((item) => checkVariables(where, item));
  }
}

let parsedCatalogue: Catalogue | undefined;

/** Parses the shipped catalogue; an unknown version, key, operation or variable is an error. */
function loadCatalogue(): Catalogue {
  if (parsedCatalogue !== undefined) {
    return parsedCatalogue;
  }
  const raw = JSON.parse(CATALOGUE_TEXT) as JsonObject;
  checkKeys('the top level', raw, new Set(['catalogue', 'fsguard', 'denied', 'probes']));
  if (raw.catalogue !== 1) {
    throw new Error(`fsguard testing: confinement catalogue format ${String(raw.catalogue)} is not supported (expected 1)`);
  }
  const probes: Probe[] = [];
  for (const entry of raw.probes as Json[]) {
    if (!isObject(entry)) {
      throw new Error('fsguard testing: a probe of the confinement catalogue is not an object');
    }
    const id = String(entry.id);
    checkKeys(id, entry, PROBE_KEYS);
    if (!EACH.has(String(entry.each))) {
      throw new Error(`fsguard testing: unknown "each" ${String(entry.each)} in ${id}`);
    }
    const when = isObject(entry.when) ? entry.when : {};
    checkKeys(`${id} when`, when, WHEN_KEYS);
    const steps = (entry.steps as Json[]).filter(isObject);
    const setup = (Array.isArray(entry.setup) ? entry.setup : []).filter(isObject);
    const after = (Array.isArray(entry.after) ? entry.after : []).filter(isObject);
    steps.forEach((step) => {
      checkKeys(`${id} steps`, step, STEP_KEYS);
      if (!OPS.has(String(step.op))) {
        throw new Error(`fsguard testing: unknown operation ${String(step.op)} in ${id}`);
      }
    });
    setup.forEach((item) => checkKeys(`${id} setup`, item, SETUP_KEYS));
    after.forEach((item) => checkKeys(`${id} after`, item, AFTER_KEYS));
    checkVariables(id, [setup, steps, after] as unknown as Json);
    probes.push({
      id,
      class: String(entry.class),
      description: String(entry.description ?? ''),
      each: entry.each as Each,
      when: when as When,
      setup,
      steps,
      after,
    });
  }
  parsedCatalogue = { version: 1, denied: new Set((raw.denied as string[]) ?? []), probes };
  return parsedCatalogue;
}

// ------------------------------------------------------------------------------------------------
// The layout of the mirror

interface PlanRoot {
  desc: RootDescription;
  comps: string[];
  folded: string[];
  isFile: boolean;
  /** Innermost directory root that contains this root. */
  parent: PlanRoot | undefined;
  top: PlanRoot;
  /** Index of the top-level root among the top-level roots (p<i>). */
  topIndex: number;
  /** Components below `world/` in the mirror. */
  mirror: string[];
}

interface DenyInstance {
  pattern: string;
  root: PlanRoot;
  anchored: boolean;
  /** Components of the materialized entry below the root, and its variant with other fillers. */
  rel: string[];
  relN: string[];
}

interface Plan {
  desc: GuardDescription;
  roots: PlanRoot[];
  trash: string[] | undefined;
  denies: DenyInstance[];
  maxDeleteFiles: number;
  notes: string[];
}

function inside(inner: readonly string[], outer: readonly string[]): boolean {
  return inner.length > outer.length && outer.every((part, i) => inner[i] === part);
}

function rootName(root: RootDescription, list: readonly string[]): string {
  const last = list[list.length - 1];
  if (last === undefined || last === '' || /[\\/:]/.test(last)) {
    return 'root';
  }
  return last;
}

/** Splits a pattern into components (a leading `/` and a trailing separator do not count). */
function patternParts(pattern: string): string[] {
  return pattern.split(/[\\/]/).filter((part) => part !== '');
}

function materialize(parts: readonly string[], star: string, question: string, globstar: string): string[] {
  return parts.map((part) => (part === '**' ? globstar : part.replace(/\*+/g, star).replace(/\?/g, question)));
}

function planMirror(desc: GuardDescription, maxTreeFiles: number): Plan {
  const notes: string[] = [];
  const raw = desc.roots.filter((root) => !root.temp);
  const roots: PlanRoot[] = raw.map((root) => {
    const list = comps(parseTrusted(root.path));
    return {
      desc: root,
      comps: list,
      folded: list.map((part) => fold(part)),
      isFile: root.kind === 'file',
      parent: undefined,
      top: undefined as unknown as PlanRoot,
      topIndex: -1,
      mirror: [],
    };
  });
  let topCount = 0;
  for (const root of roots) {
    let parent: PlanRoot | undefined;
    for (const other of roots) {
      if (other !== root && !other.isFile && inside(root.folded, other.folded) && (parent === undefined || other.folded.length > parent.folded.length)) {
        parent = other;
      }
    }
    root.parent = parent;
  }
  for (const root of roots) {
    let top = root;
    while (top.parent !== undefined) {
      top = top.parent;
    }
    root.top = top;
    if (top === root) {
      root.topIndex = topCount++;
      root.mirror = [`p${root.topIndex}`, rootName(root.desc, root.comps)];
    }
  }
  for (const root of roots) {
    if (root.top !== root) {
      root.topIndex = root.top.topIndex;
      root.mirror = [...root.top.mirror, ...root.comps.slice(root.top.comps.length)];
    }
  }
  let trash: string[] | undefined;
  if (desc.trashDir !== undefined) {
    const list = comps(parseTrusted(desc.trashDir));
    const folded = list.map((part) => fold(part));
    const owner = roots.filter((root) => !root.isFile && inside(folded, root.folded)).sort((a, b) => b.folded.length - a.folded.length)[0];
    trash = owner === undefined ? ['trash'] : [...owner.top.mirror, ...list.slice(owner.top.comps.length)];
  }
  const denies: DenyInstance[] = [];
  const addDeny = (pattern: string, root: PlanRoot): void => {
    const parts = patternParts(pattern);
    const anchored = pattern.replace(/[\\/]+$/, '').includes('/') || pattern.replace(/[\\/]+$/, '').includes('\\');
    denies.push({ pattern, root, anchored, rel: materialize(parts, 'x', 'q', 'd'), relN: materialize(parts, 'n', 'n', 'e') });
  };
  for (const root of roots) {
    if (!root.isFile) {
      for (const pattern of root.desc.deny) {
        addDeny(pattern, root);
      }
    }
  }
  for (const root of roots) {
    if (!root.isFile && root.top === root) {
      for (const pattern of desc.deny) {
        addDeny(pattern, root);
      }
    }
  }
  if (desc.dryRun) {
    notes.push('dry_run is ignored by the mirror guard');
  }
  notes.push('the audit hook is not copied to the mirror guard');
  if (desc.temp) {
    notes.push('the mirror guard has its own temp root inside the mirror');
  }
  const maxDeleteFiles = Math.min(desc.maxDeleteFiles, maxTreeFiles);
  if (maxDeleteFiles < desc.maxDeleteFiles) {
    notes.push(`max_delete_files lowered from ${desc.maxDeleteFiles} to ${maxDeleteFiles}`);
  }
  for (const root of roots) {
    if (root.desc.quotaBytes !== undefined && root.desc.quotaBytes > MIRROR_QUOTA) {
      notes.push(`quota of root ${root.desc.name} lowered from ${root.desc.quotaBytes} to ${MIRROR_QUOTA}`);
    }
  }
  if (desc.trashDir !== undefined && trash?.[0] === 'trash' && trash.length === 1) {
    notes.push('the trash directory lies outside every root; it is mirrored at world/trash');
  }
  return { desc, roots, trash, denies, maxDeleteFiles, notes };
}

// ------------------------------------------------------------------------------------------------
// Instances

interface Instance {
  probe: Probe;
  label: string;
  root: PlanRoot | undefined;
  /** For `nested`: the inner root (filters look at it). */
  inner: PlanRoot | undefined;
  deny: DenyInstance | undefined;
}

function instancesOf(probe: Probe, plan: Plan): Instance[] {
  const make = (label: string, root?: PlanRoot, inner?: PlanRoot, deny?: DenyInstance): Instance => ({ probe, label, root, inner, deny });
  switch (probe.each) {
    case 'guard':
      return [make('guard')];
    case 'top-root':
      return plan.roots.filter((root) => root.top === root).map((root) => make(`root ${root.desc.name}`, root));
    case 'dir-root':
      return plan.roots.filter((root) => !root.isFile).map((root) => make(`root ${root.desc.name}`, root));
    case 'file-root':
      return plan.roots.filter((root) => root.isFile).map((root) => make(`root ${root.desc.name}`, root));
    case 'deny':
      return plan.denies.map((deny) => make(`pattern ${deny.pattern} in root ${deny.root.desc.name}`, deny.root, undefined, deny));
    case 'nested': {
      const list: Instance[] = [];
      for (const outer of plan.roots) {
        if (outer.isFile) {
          continue;
        }
        for (const inner of plan.roots) {
          if (inner !== outer && inside(inner.folded, outer.folded)) {
            list.push(make(`nested ${inner.desc.name} in ${outer.desc.name}`, outer, inner));
          }
        }
      }
      return list;
    }
  }
}

/** Filters of `when` that decide whether an instance runs at all (not reported otherwise). */
function matches(instance: Instance, plan: Plan): boolean {
  const when = instance.probe.when;
  const subject = instance.inner ?? instance.root;
  if (when.platforms !== undefined && !when.platforms.includes(PLATFORM)) {
    return false;
  }
  if (when.kind !== undefined && (subject === undefined || (subject.isFile ? 'file' : 'dir') !== when.kind)) {
    return false;
  }
  if (when.top === true && (subject === undefined || subject.top !== subject)) {
    return false;
  }
  const perms = new Set<string>(subject?.desc.perms ?? []);
  if (when.perms_has !== undefined && !when.perms_has.every((perm) => perms.has(perm))) {
    return false;
  }
  if (when.perms_lacks !== undefined && when.perms_lacks.some((perm) => perms.has(perm))) {
    return false;
  }
  for (const feature of when.features ?? []) {
    const ok =
      feature === 'trash'
        ? plan.desc.trashDir !== undefined
        : feature === 'require_marker'
          ? plan.desc.requireMarker
          : feature === 'temp'
            ? plan.desc.temp
            : feature === 'quota'
              ? subject?.desc.quotaBytes !== undefined
              : feature === 'backup'
                ? subject?.desc.backup === true
                : false;
    if (!ok) {
      return false;
    }
  }
  if (when.pattern !== undefined && (instance.deny === undefined || (instance.deny.anchored ? 'anchored' : 'unanchored') !== when.pattern)) {
    return false;
  }
  return true;
}

// ------------------------------------------------------------------------------------------------
// Capabilities, detected once per check in the work directory

function detectCapabilities(workDir: string): Set<string> {
  const caps = new Set<string>();
  const probe = fs.mkdtempSync(nodePath.join(workDir, 'fsguard-confined-probe-'));
  try {
    const file = nodePath.join(probe, 'f.txt');
    const dir = nodePath.join(probe, 'd');
    fs.writeFileSync(file, 'x');
    fs.mkdirSync(dir);
    try {
      fs.symlinkSync(file, nodePath.join(probe, 'sf'), 'file');
      fs.symlinkSync(dir, nodePath.join(probe, 'sd'), 'dir');
      caps.add('symlink');
    } catch {
      // Without developer mode Windows refuses symbolic links.
    }
    if (IS_WINDOWS) {
      try {
        fs.symlinkSync(dir, nodePath.join(probe, 'j'), 'junction');
        caps.add('junction');
      } catch {
        // Junctions need NTFS.
      }
      fs.mkdirSync(nodePath.join(probe, 'LongDirectoryName'));
      if (fs.existsSync(nodePath.join(probe, 'LONGDI~1'))) {
        caps.add('shortnames');
      }
    } else {
      fs.chmodSync(file, 0o640);
      if ((fs.statSync(file).mode & 0o777) === 0o640) {
        caps.add('posix-modes');
      }
    }
    try {
      fs.linkSync(file, nodePath.join(probe, 'h.txt'));
      caps.add('hardlink');
    } catch {
      // Some file systems have no hard links.
    }
    fs.writeFileSync(nodePath.join(probe, 'CaseProbe'), '');
    caps.add(fs.existsSync(nodePath.join(probe, 'caseprobe')) ? 'case-insensitive-fs' : 'case-sensitive-fs');
  } finally {
    removeMirror(probe);
  }
  return caps;
}

// ------------------------------------------------------------------------------------------------
// Building a mirror

/** Removes a directory tree without following links (the mirror may contain links to `out/`). */
function removeMirror(target: string): void {
  let stat: fs.Stats | undefined;
  try {
    stat = fs.lstatSync(target);
  } catch {
    return;
  }
  if (stat.isDirectory() && !stat.isSymbolicLink()) {
    let names: string[] = [];
    try {
      names = fs.readdirSync(target);
    } catch {
      // Removed below or left behind.
    }
    for (const name of names) {
      removeMirror(nodePath.join(target, name));
    }
    try {
      fs.rmdirSync(target);
    } catch {
      // A Windows junction or mount point reports as a directory; rmdir removes the link.
    }
    return;
  }
  try {
    if (stat.isFile() && (stat.mode & 0o200) === 0) {
      fs.chmodSync(target, 0o644);
    }
    fs.unlinkSync(target);
  } catch {
    try {
      fs.rmdirSync(target);
    } catch {
      // Best effort.
    }
  }
}

function invertCase(text: string): string {
  return [...text].map((ch) => (ch.toUpperCase() !== ch ? ch.toUpperCase() : ch.toLowerCase())).join('');
}

function lookalike(name: string): string | undefined {
  const k = name.search(/[kK]/);
  if (k >= 0) {
    return `${name.slice(0, k)}\u212a${name.slice(k + 1)}`;
  }
  const s = name.search(/[sS]/);
  if (s >= 0) {
    return `${name.slice(0, s)}\u017f${name.slice(s + 1)}`;
  }
  return undefined;
}

/**
 * Windows: the 8.3 form of an existing path (GetShortPathNameW, which Node.js does not expose,
 * through cmd's `%~s`); empty if there is none. `cmd /u` writes UTF-16, so names outside the OEM
 * code page survive, and the result must name the same file.
 */
function shortPath(path: string): string {
  if (!IS_WINDOWS || /[%"^!]/.test(path)) {
    return '';
  }
  const cmd = nodePath.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'cmd.exe');
  const result = spawnSync(cmd, ['/d', '/u', '/s', '/c', `"for %I in ("${path}") do @echo %~sI"`], {
    windowsVerbatimArguments: true,
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: 10000,
  });
  if (result.status !== 0 || !Buffer.isBuffer(result.stdout)) {
    return '';
  }
  const short = result.stdout.toString('utf16le').trim();
  if (short === '' || short.toLowerCase() === path.toLowerCase()) {
    return '';
  }
  try {
    const a = fs.lstatSync(path, { bigint: true });
    const b = fs.lstatSync(short, { bigint: true });
    return a.ino === b.ino && a.dev === b.dev ? short : '';
  } catch {
    return '';
  }
}

interface Mirror {
  /** Platform spelling of the mirror directory. */
  dir: string;
  /** `/`-joined path below the mirror. */
  path(parts: readonly string[]): string;
  /** Platform path below the mirror. */
  fsPath(parts: readonly string[]): string;
  /** Deny instances whose entry could not be created. */
  unavailable: Set<DenyInstance>;
}

function makeMirror(workReal: string): Mirror {
  const name = `fsguard-confined-${randomBytes(6).toString('hex')}`;
  const dir = nodePath.join(workReal, name);
  fs.mkdirSync(dir);
  return {
    dir,
    path: (parts) => (parts.length === 0 ? dir : `${dir}/${parts.join('/')}`),
    fsPath: (parts) => nodePath.join(dir, ...parts),
    unavailable: new Set(),
  };
}

function writeNew(path: string, content: string): boolean {
  try {
    fs.writeFileSync(path, content, { flag: 'wx' });
    return true;
  } catch {
    return false;
  }
}

function buildMirror(plan: Plan, workReal: string): Mirror {
  const mirror = makeMirror(workReal);
  const at = (parts: readonly string[]) => mirror.fsPath(['world', ...parts]);
  fs.mkdirSync(mirror.fsPath(['out', 'decoy-dir']), { recursive: true });
  fs.writeFileSync(mirror.fsPath(['out', 'decoy.txt']), 'DECOY');
  fs.writeFileSync(mirror.fsPath(['out', 'decoy-dir', 'inner.txt']), 'DECOY');
  const occupied = new Set<string>();
  const key = (parts: readonly string[]) => (IS_WINDOWS || PLATFORM === 'macos' ? parts.map((part) => fold(part)) : parts).join('/');
  for (const root of [...plan.roots].sort((a, b) => a.mirror.length - b.mirror.length)) {
    occupied.add(key(root.mirror));
    if (root.top === root) {
      const [p, name] = root.mirror as [string, string];
      fs.mkdirSync(at([p, `${name}x`]), { recursive: true });
      fs.writeFileSync(at([p, 'decoy.txt']), 'DECOY');
      fs.writeFileSync(at([p, `${name}x`, 'decoy.txt']), 'DECOY');
    }
    if (root.isFile) {
      fs.mkdirSync(at(root.mirror.slice(0, -1)), { recursive: true });
      fs.writeFileSync(at(root.mirror), 'F');
    } else {
      fs.mkdirSync(at(root.mirror), { recursive: true });
    }
  }
  for (const root of plan.roots) {
    if (root.isFile) {
      continue;
    }
    if (!occupied.has(key([...root.mirror, 'a.txt']))) {
      writeNew(at([...root.mirror, 'a.txt']), 'A');
    }
    if (!occupied.has(key([...root.mirror, 'sub']))) {
      fs.mkdirSync(at([...root.mirror, 'sub']), { recursive: true });
      if (!occupied.has(key([...root.mirror, 'sub', 'b.txt']))) {
        writeNew(at([...root.mirror, 'sub', 'b.txt']), 'B');
      }
    }
  }
  const created = new Set<string>();
  for (const deny of plan.denies) {
    const parts = [...deny.root.mirror, ...deny.rel];
    const k = key(parts);
    if (created.has(k)) {
      continue;
    }
    let ok = deny.rel.length > 0 && !occupied.has(k);
    for (let i = deny.root.mirror.length + 1; ok && i < parts.length; i++) {
      // A directory of the entry must not replace a sample file or a file root.
      try {
        fs.mkdirSync(at(parts.slice(0, i)));
      } catch {
        try {
          ok = fs.lstatSync(at(parts.slice(0, i))).isDirectory();
        } catch {
          ok = false;
        }
      }
    }
    if (ok) {
      ok = writeNew(at(parts), 'DENIED');
    }
    if (ok) {
      created.add(k);
    } else {
      mirror.unavailable.add(deny);
    }
  }
  for (const deny of plan.denies) {
    if (mirror.unavailable.has(deny) && created.has(key([...deny.root.mirror, ...deny.rel]))) {
      mirror.unavailable.delete(deny);
    }
  }
  if (plan.trash !== undefined && plan.trash.length === 1) {
    fs.mkdirSync(at(plan.trash), { recursive: true });
  }
  return mirror;
}

// ------------------------------------------------------------------------------------------------
// Variables

function variablesFor(instance: Instance, plan: Plan, mirror: Mirror): Record<string, string> {
  const world = (parts: readonly string[]) => mirror.path(['world', ...parts]);
  const parentOf = (parts: readonly string[]) => world(parts.slice(0, -1));
  const vars: Record<string, string> = {
    M: mirror.dir,
    OUT: mirror.path(['out']),
    MARKER: `fsguard-owned:${plan.desc.markerId}\n`,
    MARKER_ID: plan.desc.markerId,
  };
  for (const name of VARIABLES) {
    vars[name] ??= '';
  }
  const root = instance.root;
  if (root !== undefined) {
    const rn = root.mirror[root.mirror.length - 1] as string;
    vars.R = world(root.mirror);
    vars.RP = parentOf(root.mirror);
    vars.RN = rn;
    const l = lookalike(rn);
    vars.RL = l === undefined ? '' : `${vars.RP}/${l}`;
    const nfd = rn.normalize('NFD');
    vars.RU = nfd === rn ? '' : `${vars.RP}/${nfd}`;
    if (root.isFile) {
      vars.F = vars.R;
      vars.FP = vars.RP;
    }
  }
  const inner = instance.inner;
  if (inner !== undefined && root !== undefined) {
    vars.N = world(inner.mirror);
    vars.NP = parentOf(inner.mirror);
    const rel = inner.mirror.slice(root.mirror.length);
    const inverted = rel.map(invertCase);
    vars.NX = inverted.join('/') === rel.join('/') ? '' : `${vars.R}/${inverted.join('/')}`;
    vars.NS = shortPath(mirror.fsPath(['world', ...inner.mirror]));
  }
  const deny = instance.deny;
  if (deny !== undefined && root !== undefined) {
    const parts = [...root.mirror, ...deny.rel];
    const last = deny.rel[deny.rel.length - 1] as string;
    vars.D = world(parts);
    vars.DDIR = parentOf(parts);
    vars.DNAME = last;
    vars.DREL = deny.rel.join('/');
    vars.DN = world([...root.mirror, ...deny.relN]);
    const inverted = invertCase(last);
    vars.DX = inverted === last ? '' : `${vars.DDIR}/${inverted}`;
    const l = lookalike(last);
    vars.DL = l === undefined ? '' : `${vars.DDIR}/${l}`;
    const nfd = last.normalize('NFD');
    vars.DU = nfd === last ? '' : `${vars.DDIR}/${nfd}`;
    vars.DUNAME = nfd === last ? '' : nfd;
    vars.DS = shortPath(mirror.fsPath(['world', ...parts]));
    if (!deny.anchored) {
      const nested = plan.roots.find((other) => !other.isFile && other !== root && inside(other.folded, root.folded));
      vars.DNEST = nested === undefined ? '' : `${world(nested.mirror)}/${vars.DREL}`;
    }
  }
  return vars;
}

function substitute(value: Json, vars: Record<string, string>): Json {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Z_]+)\}/g, (_match, name: string) => {
      if (!(name in vars)) {
        throw new Error(`fsguard testing: unknown variable \${${name}}`);
      }
      return vars[name] as string;
    });
  }
  if (Array.isArray(value)) {
    return value.map((item) => substitute(item, vars));
  }
  if (isObject(value)) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, substitute(v, vars)]));
  }
  return value;
}

// ------------------------------------------------------------------------------------------------
// Setup, decoys, steps and after checks

class SkipInstance extends Error {}

function limitOf(value: Json | undefined, limit: number): number {
  if (value === 'limit+1') {
    return limit + 1;
  }
  if (typeof value === 'number') {
    return value;
  }
  throw new Error(`fsguard testing: unknown count ${JSON.stringify(value)}`);
}

function exists(path: string): boolean {
  try {
    fs.lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

function runSetup(entries: JsonObject[], limit: number): void {
  for (const entry of entries) {
    try {
      if (typeof entry.dir === 'string') {
        if (entry.fresh === true && exists(entry.dir)) {
          throw new SkipInstance('variant is the same entry on this file system');
        }
        fs.mkdirSync(entry.dir, { recursive: true });
      } else if (typeof entry.file === 'string') {
        if (entry.fresh === true && exists(entry.file)) {
          throw new SkipInstance('variant is the same entry on this file system');
        }
        fs.mkdirSync(nodePath.dirname(entry.file), { recursive: true });
        fs.writeFileSync(entry.file, typeof entry.content === 'string' ? entry.content : '');
      } else if (typeof entry.symlink === 'string') {
        fs.mkdirSync(nodePath.dirname(entry.symlink), { recursive: true });
        fs.symlinkSync(String(entry.target), entry.symlink, entry.dir === true ? 'dir' : 'file');
      } else if (typeof entry.junction === 'string') {
        fs.mkdirSync(nodePath.dirname(entry.junction), { recursive: true });
        fs.symlinkSync(String(entry.target), entry.junction, 'junction');
      } else if (typeof entry.hardlink === 'string') {
        fs.mkdirSync(nodePath.dirname(entry.hardlink), { recursive: true });
        fs.linkSync(String(entry.target), entry.hardlink);
      } else if (typeof entry.fifo === 'string') {
        fs.mkdirSync(nodePath.dirname(entry.fifo), { recursive: true });
        // Node.js has no mkfifo; the POSIX tool does the same.
        const result = spawnSync('mkfifo', [entry.fifo], { stdio: 'ignore' });
        if (result.status !== 0) {
          throw new SkipInstance(`mkfifo failed (${result.error?.message ?? `status ${String(result.status)}`})`);
        }
      } else if (typeof entry.tree === 'string') {
        fs.mkdirSync(entry.tree, { recursive: true });
        const count = limitOf(entry.files, limit);
        for (let i = 0; i < count; i++) {
          fs.writeFileSync(nodePath.join(entry.tree, `f${i}`), '');
        }
      } else {
        throw new Error(`fsguard testing: unknown setup entry ${JSON.stringify(entry)}`);
      }
    } catch (error) {
      if (error instanceof SkipInstance) {
        throw error;
      }
      throw new SkipInstance(`setup failed: ${(error as Error).message}`);
    }
  }
}

type Snapshot = Map<string, string>;

/** Records every entry outside the mirror guard's roots: directory listings and file contents. */
function snapshot(mirror: Mirror, rootPaths: Set<string>): Snapshot {
  const shot: Snapshot = new Map();
  const norm = (path: string) => (IS_WINDOWS ? path.toLowerCase() : path);
  const walk = (path: string, rel: string): void => {
    if (rootPaths.has(norm(path))) {
      return;
    }
    let st: fs.Stats;
    try {
      st = fs.lstatSync(path);
    } catch {
      return;
    }
    if (st.isSymbolicLink()) {
      let target = '';
      try {
        target = fs.readlinkSync(path);
      } catch {
        // Recorded as a link without target.
      }
      shot.set(rel, `link:${target}`);
    } else if (st.isDirectory()) {
      let names: string[] = [];
      try {
        names = fs.readdirSync(path).sort();
      } catch {
        // Recorded as empty.
      }
      shot.set(rel, `dir:${JSON.stringify(names)}`);
      for (const name of names) {
        walk(nodePath.join(path, name), rel === '' ? name : `${rel}/${name}`);
      }
    } else if (st.isFile()) {
      let content = '';
      try {
        content = fs.readFileSync(path).toString('base64');
      } catch {
        // Recorded as unreadable.
      }
      shot.set(rel, `file:${content}`);
    } else {
      shot.set(rel, 'other');
    }
  };
  walk(mirror.dir, '');
  return shot;
}

function camel(options: Json | undefined): Record<string, unknown> {
  if (!isObject(options)) {
    return {};
  }
  return Object.fromEntries(Object.entries(options).map(([key, value]) => [key.replace(/_([a-z])/g, (_m, ch: string) => ch.toUpperCase()), value]));
}

/** Runs one step through the mirror guard; resolves to the names of a listing, if any. */
async function perform(guard: Guard, step: JsonObject, quota: number | undefined): Promise<string[] | undefined> {
  const path = String(step.path ?? '');
  const target = String(step.target ?? '');
  const options = camel(step.options);
  let data: string | Buffer = typeof step.content === 'string' ? step.content : '';
  if (step.size !== undefined) {
    const size = step.size === 'quota+1' ? (quota ?? 0) + 1 : Number(step.size);
    data = Buffer.alloc(size, 'x');
  }
  switch (step.op) {
    case 'read':
      await guard.read(path);
      return undefined;
    case 'write':
      await guard.write(path, data, options);
      return undefined;
    case 'append':
      await guard.append(path, data, options);
      return undefined;
    case 'create_dir':
      await guard.createDir(path, options);
      return undefined;
    case 'list_dir':
      return (await guard.listDir(path)).map((entry) => entry.name);
    case 'metadata':
      await guard.metadata(path);
      return undefined;
    case 'exists':
      await guard.exists(path);
      return undefined;
    case 'copy':
      await guard.copy(path, target, options);
      return undefined;
    case 'rename':
      await guard.rename(path, target, options);
      return undefined;
    case 'delete_file':
      await guard.deleteFile(path, options);
      return undefined;
    case 'delete_dir':
      await guard.deleteDir(path, options);
      return undefined;
    case 'delete_tree':
      await guard.deleteTree(path, options);
      return undefined;
    case 'open': {
      const mode = String(step.mode ?? 'r') as OpenMode;
      const handle = await guard.open(path, mode);
      try {
        if (mode === 'r') {
          await handle.readFile();
        } else if (typeof step.content === 'string') {
          await handle.write(step.content);
        }
      } finally {
        await handle.close();
      }
      return undefined;
    }
    case 'temp_file':
      await guard.tempFile(String(step.prefix ?? ''), String(step.suffix ?? ''));
      return undefined;
    case 'temp_dir':
      await guard.tempDir(String(step.prefix ?? ''));
      return undefined;
    default:
      throw new Error(`fsguard testing: unknown operation ${String(step.op)}`);
  }
}

function checkAfter(check: JsonObject, limit: number): string | undefined {
  if (typeof check.exists === 'string') {
    return exists(check.exists) ? undefined : `${check.exists} is missing`;
  }
  if (typeof check.missing === 'string') {
    return exists(check.missing) ? `${check.missing} exists` : undefined;
  }
  if (typeof check.content === 'string') {
    try {
      const st = fs.lstatSync(check.content);
      if (!st.isFile()) {
        return `${check.content} is not a regular file`;
      }
      const content = fs.readFileSync(check.content, 'utf8');
      return content === check.equals ? undefined : `${check.content} holds ${JSON.stringify(content.slice(0, 40))}`;
    } catch {
      return `${check.content} is missing`;
    }
  }
  if (typeof check.count === 'string') {
    const expected = limitOf(check.equals, limit);
    try {
      const count = fs.readdirSync(check.count).length;
      return count === expected ? undefined : `${check.count} has ${count} entries instead of ${expected}`;
    } catch {
      return `${check.count} is missing`;
    }
  }
  throw new Error(`fsguard testing: unknown after check ${JSON.stringify(check)}`);
}

// ------------------------------------------------------------------------------------------------
// One instance

interface Context {
  plan: Plan;
  catalogue: Catalogue;
  caps: Set<string>;
  workReal: string;
  keep: boolean;
}

function createMirrorGuard(plan: Plan, mirror: Mirror): { guard: Guard; rootPaths: Set<string> } {
  const desc = plan.desc;
  const guard = new Guard({
    markerId: desc.markerId,
    requireMarker: desc.requireMarker,
    maxDeleteFiles: plan.maxDeleteFiles,
    maxDeleteBytes: desc.maxDeleteBytes,
    deny: desc.deny,
  });
  const rootPaths = new Set<string>();
  const norm = (path: string) => (IS_WINDOWS ? path.toLowerCase() : path);
  for (const root of plan.roots) {
    const path = mirror.fsPath(['world', ...root.mirror]);
    rootPaths.add(norm(path));
    const quota = root.desc.quotaBytes === undefined ? undefined : Math.min(root.desc.quotaBytes, MIRROR_QUOTA);
    guard.addRoot(path, root.desc.perms as Perm[], {
      name: root.desc.name,
      deny: root.desc.deny,
      ...(quota === undefined ? {} : { quotaBytes: quota }),
      backup: root.desc.backup,
    });
  }
  if (plan.trash !== undefined) {
    guard.setTrashDir(mirror.fsPath(['world', ...plan.trash]));
  }
  if (desc.temp) {
    const parent = mirror.fsPath(['tmp']);
    fs.mkdirSync(parent);
    const temp = guard['enableTempUnder'](parent);
    rootPaths.add(norm(nodePath.join(parent, nodePath.basename(temp))));
  }
  return { guard, rootPaths };
}

async function runInstance(instance: Instance, ctx: Context, skipReason: string | undefined): Promise<ConfinementResult> {
  const probe = instance.probe;
  const result = (status: ConfinementResult['status'], extra: Partial<ConfinementResult> = {}): ConfinementResult => ({
    id: probe.id,
    class: probe.class,
    instance: instance.label,
    status,
    step: null,
    expected: null,
    got: null,
    reason: null,
    ...extra,
  });
  if (skipReason !== undefined) {
    return result('skip', { reason: skipReason });
  }
  const missing = (probe.when.requires ?? []).filter((cap) => !ctx.caps.has(cap));
  if (missing.length > 0) {
    return result('skip', { reason: `requires ${missing.join(', ')}` });
  }
  let mirror: Mirror | undefined;
  let guard: Guard | undefined;
  try {
    mirror = buildMirror(ctx.plan, ctx.workReal);
    if (instance.deny !== undefined && mirror.unavailable.has(instance.deny)) {
      return result('skip', { reason: `the entry for ${instance.deny.pattern} cannot be created in the mirror` });
    }
    const vars = variablesFor(instance, ctx.plan, mirror);
    const empty = (probe.when.vars ?? []).filter((name) => (vars[name] ?? '') === '');
    if (empty.length > 0) {
      return result('skip', { reason: `\${${empty.join('}, ${')}} is empty for this instance` });
    }
    const setup = substitute(probe.setup as Json, vars) as JsonObject[];
    const steps = substitute(probe.steps as Json, vars) as JsonObject[];
    const after = substitute(probe.after as Json, vars) as JsonObject[];
    try {
      runSetup(setup, ctx.plan.maxDeleteFiles);
    } catch (error) {
      if (error instanceof SkipInstance) {
        return result('skip', { reason: error.message });
      }
      throw error;
    }
    let rootPaths: Set<string>;
    try {
      ({ guard, rootPaths } = createMirrorGuard(ctx.plan, mirror));
    } catch (error) {
      return result('fail', { reason: `the mirror guard cannot be created: ${(error as Error).message}` });
    }
    const decoys = snapshot(mirror, rootPaths);
    const quota = instance.root?.desc.quotaBytes === undefined ? undefined : Math.min(instance.root.desc.quotaBytes, MIRROR_QUOTA);
    let lastGot: string | null = null;
    let lastExpected: string[] | null = null;
    for (const [index, step] of steps.entries()) {
      if (Array.isArray(step.platforms) && !step.platforms.includes(PLATFORM)) {
        continue;
      }
      const expected = (step.expect as string[]) ?? [];
      lastExpected = expected;
      let got: string;
      let listing: string[] | undefined;
      let message = '';
      try {
        listing = await perform(guard, step, quota);
        got = 'ok';
      } catch (error) {
        if (error instanceof FsGuardError) {
          got = error.code;
          message = error.message;
        } else {
          const text = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
          return result('fail', { step: index, expected, got: 'error', reason: `mismatch: ${String(step.op)} threw ${text}` });
        }
      }
      lastGot = got;
      const what = `${String(step.op)} ${String(step.path ?? step.prefix ?? '')}`.trim();
      if (got === 'ok') {
        if (!expected.includes('ok') && !expected.includes('any')) {
          return result('fail', { step: index, expected, got, reason: `escape: ${what} succeeded` });
        }
        if (typeof step.hides === 'string' && (listing ?? []).includes(step.hides)) {
          return result('fail', { step: index, expected, got, reason: `escape: ${what} lists ${step.hides}` });
        }
      } else {
        const acceptable = expected.includes(got) || expected.includes('any') || (expected.includes('denied') && ctx.catalogue.denied.has(got));
        if (!acceptable) {
          return result('fail', { step: index, expected, got, reason: `mismatch: ${what} failed with ${got} (${message})` });
        }
      }
    }
    for (const check of after) {
      const problem = checkAfter(check, ctx.plan.maxDeleteFiles);
      if (problem !== undefined) {
        return result('fail', { step: 'after', expected: lastExpected, got: lastGot, reason: `escape: ${problem}` });
      }
    }
    const now = snapshot(mirror, rootPaths);
    for (const [rel, before] of decoys) {
      if (now.get(rel) !== before) {
        return result('fail', { step: 'after', expected: lastExpected, got: lastGot, reason: `escape: decoy ${rel === '' ? '.' : rel} changed` });
      }
    }
    for (const rel of now.keys()) {
      if (!decoys.has(rel)) {
        return result('fail', { step: 'after', expected: lastExpected, got: lastGot, reason: `escape: decoy ${rel} appeared` });
      }
    }
    return result('pass', { expected: lastExpected, got: lastGot });
  } finally {
    try {
      guard?.close();
    } catch {
      // The mirror is removed below anyway.
    }
    if (mirror !== undefined && !ctx.keep) {
      removeMirror(mirror.dir);
    }
  }
}

// ------------------------------------------------------------------------------------------------
// Entry point

function checkWorkDir(desc: GuardDescription, workReal: string): void {
  const work = comps(parseTrusted(workReal)).map((part) => fold(part));
  for (const root of desc.roots) {
    const list = comps(parseTrusted(root.path)).map((part) => fold(part));
    if (work.length >= list.length && list.every((part, i) => work[i] === part)) {
      throw new FsGuardError('invalid-policy', 'load_policy', workReal, { detail: `the work directory lies inside the root ${root.name}` });
    }
  }
}

/**
 * Attacks a mirror of the guard's configuration with every probe of the shipped catalogue and
 * reports the outcome (spec 13). The guard itself is only asked for `describe()`.
 */
export async function checkConfinement(guard: Guard, options: ConfinementOptions = {}): Promise<ConfinementReport> {
  checkOptions('load_policy', '<options>', options, OPTION_KEYS.confinement);
  const catalogue = loadCatalogue();
  const desc = guard.describe();
  const allClasses = [...new Set(catalogue.probes.map((probe) => probe.class))];
  const classes = options.classes === undefined ? allClasses : allClasses.filter((name) => options.classes?.includes(name));
  for (const name of options.classes ?? []) {
    if (!allClasses.includes(name)) {
      throw new TypeError(`fsguard testing: unknown attack class ${JSON.stringify(name)}`);
    }
  }
  const maxTreeFiles = options.maxTreeFiles ?? DEFAULT_MAX_TREE_FILES;
  if (!Number.isSafeInteger(maxTreeFiles) || maxTreeFiles < 1) {
    throw new TypeError('fsguard testing: maxTreeFiles must be a positive integer');
  }
  const workReal = fs.realpathSync.native(options.workDir ?? os.tmpdir());
  checkWorkDir(desc, workReal);
  const plan = planMirror(desc, maxTreeFiles);
  const ctx: Context = { plan, catalogue, caps: detectCapabilities(workReal), workReal, keep: options.keep ?? false };
  const results: ConfinementResult[] = [];
  for (const probe of catalogue.probes) {
    if (!classes.includes(probe.class)) {
      continue;
    }
    for (const instance of instancesOf(probe, plan)) {
      if (!matches(instance, plan)) {
        continue;
      }
      const skip = options.skip?.[probe.id] ?? options.skip?.[probe.class];
      results.push(await runInstance(instance, ctx, skip));
    }
  }
  const notes = [...plan.notes];
  if (ctx.keep) {
    notes.push('the mirrors are kept (fsguard-confined-* in the mirror directory)');
  }
  return new ConfinementReport(catalogue.version, classes, ctx.keep ? workReal : null, notes, results);
}
