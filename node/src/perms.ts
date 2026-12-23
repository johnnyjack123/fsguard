/** Permission names, in the canonical order of the specification. */
export const Perm = {
  READ: 'read',
  CREATE: 'create',
  MODIFY: 'modify',
  DELETE: 'delete',
  RENAME: 'rename',
} as const;

/** One permission: `read`, `create`, `modify`, `delete` or `rename`. */
export type Perm = (typeof Perm)[keyof typeof Perm];

/** All permissions in canonical order. */
export const ALL_PERMS: readonly Perm[] = Object.freeze(['read', 'create', 'modify', 'delete', 'rename']);

/** Preset: read files, list directories, query metadata. */
export const READ_ONLY: readonly Perm[] = Object.freeze(['read']);

/** Preset: every permission. Grant it only when the program really needs to delete and move. */
export const READ_WRITE: readonly Perm[] = ALL_PERMS;

/** A permission set as accepted by {@link Guard.addRoot}: a preset name or a list. */
export type PermsInput = 'read-only' | 'read-write' | readonly Perm[];

/** Parses a permission set; throws a `TypeError` with a readable message on bad input. */
export function parsePerms(input: unknown): Set<Perm> {
  if (input === 'read-only') {
    return new Set(READ_ONLY);
  }
  if (input === 'read-write') {
    return new Set(READ_WRITE);
  }
  if (!Array.isArray(input)) {
    throw new TypeError(`perms must be "read-only", "read-write" or a list of permissions, got ${JSON.stringify(input)}`);
  }
  const set = new Set<Perm>();
  for (const item of input) {
    if (typeof item !== 'string' || !(ALL_PERMS as readonly string[]).includes(item)) {
      throw new TypeError(`unknown permission ${JSON.stringify(item)}`);
    }
    if (set.has(item as Perm)) {
      throw new TypeError(`duplicate permission ${JSON.stringify(item)}`);
    }
    set.add(item as Perm);
  }
  return set;
}

/** Returns the permissions of a set in canonical order. */
export function sortPerms(perms: Iterable<Perm>): Perm[] {
  const set = new Set(perms);
  return ALL_PERMS.filter((perm) => set.has(perm));
}
