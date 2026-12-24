// Path resolution, root matching and deny patterns (spec 4.2 to 4.4 and 5).
import * as fs from 'node:fs';
import type { ErrorCode } from './errors.js';
import {
  IS_LINUX,
  IS_MAC,
  IS_WINDOWS,
  errnoOf,
  kindOf,
  lstatOrUndefined,
  mapFirmlinks,
  redirects,
  sameIdentity,
  statOrUndefined,
  type EntryKind,
  type Stat,
} from './fsx.js';
import { formatPath, parseInput, parseTrusted, type ParsedPath } from './paths.js';
import { foldParts, isMarkerName, patternDenies, type DenyPattern } from './patterns.js';
import type { Perm } from './perms.js';
import { fold, nfc } from './unicode.js';

/** A registered root (spec 2). Immutable except for the quota usage. */
export interface RootEntry {
  readonly name: string;
  /** Canonical path with stored names, in DOS form on Windows. */
  readonly canonical: string;
  readonly parsed: ParsedPath;
  /** Folded components for the lenient pre-filter (on Windows the first is the drive or share). */
  readonly folded: readonly string[];
  readonly isFile: boolean;
  /** Identity of the directory (directory roots) or of the file (file roots). */
  readonly dev: bigint;
  readonly ino: bigint;
  /** Identity of the parent directory (file roots). */
  readonly parentDev: bigint;
  readonly parentIno: bigint;
  /** Stored name of a file root. */
  readonly storedName: string | undefined;
  readonly perms: ReadonlySet<Perm>;
  readonly ownDeny: readonly string[];
  /** Own patterns and the guard's global ones. */
  readonly deny: readonly DenyPattern[];
  readonly quotaBytes: number | undefined;
  readonly backup: boolean;
  readonly grant: boolean;
  readonly temp: boolean;
  usage: number | undefined;
}

/** A path after shape validation, normalization and resolution. */
export interface Resolved {
  /** The argument as the caller passed it. */
  readonly input: string;
  /** Normalized path N (spec 4.2). */
  readonly n: ParsedPath;
  readonly nText: string;
  /** Resolved path C with stored names (spec 4.3). */
  readonly c: ParsedPath;
  readonly cText: string;
  /** lstat of C (the last component is not followed). */
  readonly stat: Stat | undefined;
  /** Kind of C; Windows name-surrogate reparse points that lstat reports as directories are links. */
  readonly kind: EntryKind | undefined;
  /** Whether the parent of C exists (as anything). */
  readonly parentExists: boolean;
  /** Containing roots, least specific first; the last one governs. */
  readonly containing: readonly RootEntry[];
}

/** A failure before or during resolution: the code and the normalized path if there is one. */
export class PathRejected extends Error {
  constructor(
    readonly code: ErrorCode,
    readonly nText: string | undefined,
    detail?: string,
  ) {
    super(detail ?? code);
    this.name = 'PathRejected';
  }
}

/** Components compared by the lenient pre-filter: the drive or share counts as one on Windows. */
export function comps(path: ParsedPath): string[] {
  return IS_WINDOWS ? [path.prefix, ...path.parts] : [...path.parts];
}

function fromComps(list: readonly string[]): ParsedPath {
  return IS_WINDOWS ? { prefix: list[0] ?? '', parts: list.slice(1) } : { prefix: '', parts: [...list] };
}

/** Folded components of a path for the lenient comparison (drive letters and shares included). */
export function foldedComps(path: ParsedPath): string[] {
  return comps(path).map((part) => fold(part));
}

function isProc(path: ParsedPath): boolean {
  return IS_LINUX && path.parts[0] === 'proc';
}

function joinText(dir: string, name: string): string {
  const sep = IS_WINDOWS ? '\\' : '/';
  return dir.endsWith(sep) ? dir + name : dir + sep + name;
}

/** realpath(3) / GetFinalPathNameByHandleW of an existing path, in the guard's spelling. */
export function canonicalize(path: string): string {
  return mapFirmlinks(fs.realpathSync.native(path));
}

/** The case and normalization variants that tell whether a directory folds names (Linux). */
function variantOf(name: string): string | undefined {
  const swapped = name.replace(/\p{L}/gu, (ch) => {
    const lower = ch.toLowerCase();
    return lower === ch ? ch.toUpperCase() : lower;
  });
  if (swapped !== name) {
    return swapped;
  }
  const composed = nfc(name);
  if (composed !== name) {
    return composed;
  }
  const decomposed = name.normalize('NFD');
  return decomposed !== name ? decomposed : undefined;
}

function readNames(dir: string): string[] | undefined {
  try {
    return fs.readdirSync(dir);
  } catch {
    return undefined;
  }
}

/** The name stored in `dir` for the entry reached as `name` (which exists, identity `stat`). */
function storedByListing(dir: string, name: string, stat: Stat): string {
  const names = readNames(dir);
  if (names === undefined || names.includes(name)) {
    return name;
  }
  const folded = fold(name);
  const candidates = [...names.filter((entry) => fold(entry) === folded), ...names.filter((entry) => fold(entry) !== folded)];
  for (const entry of candidates) {
    const st = lstatOrUndefined(joinText(dir, entry));
    if (st !== undefined && sameIdentity(st, stat)) {
      return entry;
    }
  }
  return name;
}

/**
 * Linux: the stored name of an existing entry, which differs from the given one only in a
 * case-insensitive directory (ext4/f2fs casefold, vfat, exfat, cifs). A directory folds names if a
 * case or normalization variant of the name reaches the same inode.
 */
function linuxStoredName(dir: string, name: string): string {
  const stat = lstatOrUndefined(joinText(dir, name));
  if (stat === undefined) {
    return name;
  }
  const variant = variantOf(name);
  if (variant !== undefined) {
    const other = lstatOrUndefined(joinText(dir, variant));
    if (other === undefined || !sameIdentity(other, stat)) {
      return name;
    }
  }
  return storedByListing(dir, name, stat);
}

/**
 * Resolves paths against a snapshot of the roots. One instance per operation, so all paths of an
 * operation see the same roots (spec 12).
 */
export class Resolver {
  constructor(
    readonly roots: readonly RootEntry[],
    private readonly hasProcRoot: boolean,
  ) {}

  /** Shape validation and normalization (spec 4.1 and 4.2); throws {@link PathRejected}. */
  normalize(input: string): ParsedPath {
    const parsed = parseInput(input);
    if (!parsed.ok) {
      throw new PathRejected(parsed.code, undefined);
    }
    if (isProc(parsed.path) && !this.hasProcRoot) {
      throw new PathRejected('proc-path', formatPath(parsed.path));
    }
    return parsed.path;
  }

  /** Full resolution of an argument (spec 4.1 to 4.4); throws {@link PathRejected}. */
  resolve(input: string): Resolved {
    const n = this.normalize(input);
    return this.resolveNormalized(input, n);
  }

  resolveNormalized(input: string, n: ParsedPath): Resolved {
    const nText = formatPath(n);
    let resolved: Resolved;
    try {
      resolved = this.resolveInner(input, n, nText);
    } catch (error) {
      if (error instanceof PathRejected) {
        throw error;
      }
      // A path that cannot be resolved (permissions, I/O) is never inside a root by accident.
      throw new PathRejected('io-error', nText, `cannot resolve the path: ${(error as Error).message}`);
    }
    if (isProc(resolved.c) && !this.hasProcRoot) {
      throw new PathRejected('proc-path', nText);
    }
    return resolved;
  }

  private resolveInner(input: string, n: ParsedPath, nText: string): Resolved {
    if (n.parts.length === 0) {
      // A file-system root has no name to keep unresolved (spec 4.3 step 1): it is resolved
      // completely, so a subst drive or a mapped volume lands on the directory it stands for.
      let c = n;
      if (statOrUndefined(nText) !== undefined) {
        c = parseTrusted(canonicalize(nText));
      }
      const stat = lstatOrUndefined(formatPath(c));
      return this.finish(input, n, nText, c, stat, stat === undefined ? undefined : kindOf(stat), true);
    }
    const parent = n.parts.slice(0, -1);
    const name = n.parts[n.parts.length - 1] as string;
    // Deepest existing ancestor A of the parent P; existence follows links (spec 4.3 step 2).
    let depth = parent.length;
    for (; depth > 0; depth--) {
      if (statOrUndefined(formatPath({ prefix: n.prefix, parts: parent.slice(0, depth) })) !== undefined) {
        break;
      }
    }
    const ancestor = formatPath({ prefix: n.prefix, parts: parent.slice(0, depth) });
    let base: ParsedPath;
    try {
      base = parseTrusted(canonicalize(ancestor));
    } catch (error) {
      const code = errnoOf(error);
      if (code === 'ENOENT' || code === 'ENOTDIR') {
        base = { prefix: n.prefix, parts: parent.slice(0, depth) };
      } else {
        throw error;
      }
    }
    const parentExists = depth === parent.length && statOrUndefined(ancestor) !== undefined;
    const pParts = [...base.parts, ...parent.slice(depth)];
    const pText = formatPath({ prefix: base.prefix, parts: pParts });
    let leaf = name;
    let stat: Stat | undefined;
    let kind: EntryKind | undefined;
    if (parentExists) {
      stat = lstatOrUndefined(joinText(pText, name));
      if (stat !== undefined) {
        kind = kindOf(stat);
        if (IS_WINDOWS || IS_MAC) {
          [leaf, kind] = this.storedLeaf(pText, name, stat, kind);
        }
      }
    }
    const c: ParsedPath = { prefix: base.prefix, parts: [...pParts, leaf] };
    return this.finish(input, n, nText, c, stat, kind, parentExists);
  }

  /** Windows and macOS: the stored name of the last component, and whether it redirects. */
  private storedLeaf(parentText: string, name: string, stat: Stat, kind: EntryKind): [string, EntryKind] {
    if (kind !== 'link') {
      let real: string | undefined;
      try {
        real = canonicalize(joinText(parentText, name));
      } catch {
        real = undefined;
      }
      if (real !== undefined) {
        const parsed = parseTrusted(real);
        const parentOfReal = formatPath({ prefix: parsed.prefix, parts: parsed.parts.slice(0, -1) });
        const same = IS_WINDOWS ? parentOfReal.toLowerCase() === parentText.toLowerCase() : parentOfReal === parentText;
        const last = parsed.parts[parsed.parts.length - 1];
        if (same && last !== undefined && fold(last) === fold(name)) {
          return [last, kind];
        }
        if (same && last !== undefined && IS_WINDOWS) {
          // An 8.3 alias of the same entry.
          const st = lstatOrUndefined(real);
          if (st !== undefined && sameIdentity(st, stat)) {
            return [last, kind];
          }
        }
      }
      if (IS_WINDOWS) {
        // A name-surrogate reparse point that lstat reports as a directory or file: it resolves
        // somewhere else (volume mount points, junctions to volume GUID paths), so it is a link.
        return [storedByListing(parentText, name, stat), 'link'];
      }
    }
    return [storedByListing(parentText, name, stat), kind];
  }

  private finish(
    input: string,
    n: ParsedPath,
    nText: string,
    resolvedC: ParsedPath,
    stat: Stat | undefined,
    kind: EntryKind | undefined,
    parentExists: boolean,
  ): Resolved {
    let c = resolvedC;
    let cc = comps(c);
    const folded = cc.map((part) => fold(part));
    const candidates = this.roots.filter((root) => {
      const k = root.folded.length;
      if (root.isFile ? cc.length !== k : cc.length < k) {
        return false;
      }
      for (let i = 0; i < k; i++) {
        if (folded[i] !== root.folded[i]) {
          return false;
        }
      }
      return true;
    });
    if (candidates.length > 0 && IS_LINUX) {
      // Stored names of the components inside the shallowest candidate root (spec 4.3 step 5).
      const from = Math.min(...candidates.map((root) => (root.isFile ? root.folded.length - 1 : root.folded.length)));
      const list = [...cc];
      for (let i = Math.max(from, 1); i < list.length; i++) {
        const dir = formatPath(fromComps(list.slice(0, i)));
        const stored = linuxStoredName(dir, list[i] as string);
        if (stored !== list[i]) {
          list[i] = stored;
        }
      }
      cc = list;
      c = fromComps(list);
    }
    const stats = new Map<number, Stat | undefined>();
    const statAt = (k: number): Stat | undefined => {
      if (!stats.has(k)) {
        stats.set(k, k === cc.length ? stat ?? lstatOrUndefined(formatPath(fromComps(cc))) : lstatOrUndefined(formatPath(fromComps(cc.slice(0, k)))));
      }
      return stats.get(k);
    };
    const containing: RootEntry[] = [];
    for (const root of candidates) {
      const k = root.folded.length;
      if (root.isFile) {
        const parent = statAt(k - 1);
        if (parent !== undefined && parent.dev === root.parentDev && parent.ino === root.parentIno && cc[k - 1] === root.storedName) {
          containing.push(root);
        }
      } else {
        const st = statAt(k);
        if (st !== undefined && !st.isSymbolicLink() && sameIdentity(st, root)) {
          containing.push(root);
        }
      }
    }
    containing.sort((a, b) => a.folded.length - b.folded.length);
    if (containing.length > 0) {
      // The components of a containing root are the root's own stored spelling.
      const list = [...cc];
      for (const root of containing) {
        const rc = comps(root.parsed);
        const k = root.isFile ? rc.length - 1 : rc.length;
        for (let i = 0; i < k; i++) {
          list[i] = rc[i] as string;
        }
      }
      c = fromComps(list);
    }
    return { input, n, nText, c, cText: formatPath(c), stat, kind, parentExists, containing };
  }

  /** Relative components of C below a containing root (spec 4.4). */
  relative(resolved: { c: ParsedPath }, root: RootEntry): string[] {
    return comps(resolved.c).slice(root.folded.length);
  }

  /** True if the relative path of `parts` (components of a path) is denied by a containing root. */
  deniedParts(cparts: readonly string[], containing: readonly RootEntry[]): boolean {
    if (cparts.length > 0 && isMarkerName(cparts[cparts.length - 1] as string)) {
      // The reserved marker name (spec 10.2), unless it is a root itself.
      const last = containing[containing.length - 1];
      if (last === undefined || last.folded.length < cparts.length) {
        return true;
      }
    }
    for (const root of containing) {
      if (root.deny.length === 0) {
        continue;
      }
      const rel = foldParts(cparts.slice(root.folded.length));
      if (rel.length > 0 && root.deny.some((pattern) => patternDenies(pattern, rel))) {
        return true;
      }
    }
    return false;
  }

  /** Step 4 of spec 4.5 for one resolved path. */
  denied(resolved: Resolved): boolean {
    return this.deniedParts(comps(resolved.c), resolved.containing);
  }

  /**
   * True if a registered root (of any kind) lies strictly below the directory at C, under the
   * lenient comparison (spec 4.5 step 5), which errs on the side of protecting.
   */
  rootBelow(resolved: { c: ParsedPath }): boolean {
    const folded = foldedComps(resolved.c);
    return this.roots.some((root) => {
      if (root.folded.length <= folded.length) {
        return false;
      }
      for (let i = 0; i < folded.length; i++) {
        if (root.folded[i] !== folded[i]) {
          return false;
        }
      }
      return true;
    });
  }

  /** True if C is a directory root itself (by identity). */
  isDirRoot(resolved: Resolved): boolean {
    const governing = resolved.containing[resolved.containing.length - 1];
    return governing !== undefined && !governing.isFile && governing.folded.length === comps(resolved.c).length;
  }

  /** The root whose directory has this identity, if any (delete_tree walks, spec 4.5 step 5). */
  dirRootWithIdentity(stat: { dev: bigint; ino: bigint }): RootEntry | undefined {
    return this.roots.find((root) => !root.isFile && sameIdentity(root, stat));
  }

  /** The file root with this parent identity and stored name, if any. */
  fileRootAt(parent: { dev: bigint; ino: bigint }, name: string): RootEntry | undefined {
    return this.roots.find((root) => root.isFile && root.parentDev === parent.dev && root.parentIno === parent.ino && root.storedName === name);
  }

  /** Roots containing a path given as components that need not exist (trash and rename walks). */
  containingOf(cparts: readonly string[], base: Resolved): RootEntry[] {
    const folded = cparts.map((part) => fold(part));
    return base.containing.filter((root) => {
      if (root.isFile && folded.length !== root.folded.length) {
        return false;
      }
      return root.folded.every((part, i) => folded[i] === part);
    });
  }
}
