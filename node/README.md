# fsguard for Node.js

Deny-by-default file access for Node.js ≥ 20, written in TypeScript, without runtime dependencies.
Behaviour, error codes and the policy format are shared with the other implementations (specification 1.0); see
the [main README](https://github.com/johnnyjack123/fsguard#readme) and the
[specification](https://github.com/johnnyjack123/fsguard/blob/main/spec/SPEC.md).

## Install

```sh
npm i github:johnnyjack123/fsguard#semver:^0.1
```

The `prepare` script builds the package during a git install (TypeScript is a dev dependency).

## Quick start

```ts
import { Guard, FsGuardError } from 'fsguard'; // or: const { Guard } = require('fsguard');

const guard = new Guard();
guard.addRoot('./config', 'read-only');
guard.addRoot(dataDir, ['read', 'create', 'modify'], { deny: ['*.key'], quotaBytes: 50_000_000 });

const settings = await guard.readText('./config/settings.json');
await guard.write(guard.join(dataDir, 'notes', userName + '.md'), text); // atomic by default

try {
  await guard.deleteTree(dataDir);
} catch (error) {
  if (error instanceof FsGuardError) console.error(error.code, error.message); // root-protected
}
```

Every operation exists as `async` (returning promises, `open` gives a `FileHandle`) and as `…Sync`
(`openSync` gives a file descriptor): `read`, `readText`, `write`, `append`, `createDir`, `listDir`,
`metadata`, `exists`, `copy`, `rename`, `deleteFile`, `deleteDir`, `deleteTree`, `open`, `tempFile`,
`tempDir`. Further: `explain`/`check`, `canonical`/`canonicalSync` (the resolved path, no event),
`describe()` (roots and options as plain data), `safeJoin`/`guard.join`, `grant` (works with
`using`), `enableTemp`/`close`, `onEvent`, `setTrashDir`, `refreshUsage`, `Guard.fromPolicy` and
`Guard.fromPolicyFile`.

**Audit hook.** `onEvent(hook)` runs after each decision and before the file system is touched. A
hook that throws, or returns exactly `false`, vetoes the operation (`vetoed`). The promise API
awaits a hook that returns a promise; a rejection or a resolved `false` is a veto. The `…Sync`
methods cannot wait, so a hook that returns a promise vetoes them without touching anything; use
the promise API with asynchronous hooks.

## Policy file

```ts
const guard = Guard.fromPolicyFile('fsguard.json', { DATA: dataDir });
```

```json
{
  "version": 1,
  "roots": [
    { "name": "data", "path": "${DATA}", "perms": "read-write", "deny": ["*.key"] },
    { "name": "assets", "path": "./assets" }
  ],
  "temp": true
}
```

Relative paths are resolved against the policy file's directory.

## Node's permission model

`applyKernelSandbox()` reports `applied: false`: Node.js cannot restrict itself without a native
addon. As a second line of defence, start the process with flags derived from the roots:

```ts
const flags = guard.nodePermissionFlags({ extraRead: [appDir] });
// ['--permission', '--allow-fs-read=…', '--allow-fs-write=…']
```

The flags are coarse on purpose (spec 11): every root becomes a whole directory or file with read
or write access. Deny patterns, nested read-only roots, quotas and the marker rules are enforced by
the guard only, and Node's permission model compares path strings, so it does not stop links. One
flag per path needs Node 22 or later; Node 20 expects comma-separated lists.

## Guarantees

Node.js has no `openat`, `unlinkat` or `renameat`. How close this package gets to them depends on
the platform (spec 8):

| Platform | Content operations (`read`, `write`, `append`, `copy`, `open`, temp files) | Namespace operations (`createDir`, `rename`, `deleteFile`, `deleteDir`, `deleteTree`, the final rename of an atomic write, copy or backup) |
|---|---|---|
| Linux (with `/proc`) | race-free | race-free |
| macOS 11 and later | race-free (`O_NOFOLLOW_ANY`) | checked (narrowed by `/.vol`) |
| macOS 10.15 | verified | checked (narrowed by `/.vol`) |
| Linux without `/proc` | verified | checked |
| Windows | verified (new files: pinned; in-place writes: unshared) | pinned |

- **race-free**: on Linux every directory is opened component by component from the root, never
  following a link, and checked against the root's identity; operations act on names inside that
  directory through `/proc/self/fd/<fd>/<name>`, so a directory swapped for a link afterwards
  cannot redirect them. On macOS every open carries `O_NOFOLLOW_ANY`, so the kernel refuses a link
  anywhere in the path.
- **narrowed by `/.vol`** (macOS): namespace calls address directories as
  `/.vol/<device>/<inode>/<name>`. The kernel translates that into the directory's current path and
  looks it up, so a directory that moved is still found, but a link swapped in during that lookup
  is followed: the window shrinks to the kernel's path lookup, and the level stays **checked**.
  `FSGUARD_NODE_NO_VOLFS=1` turns the volfs path off.
- **verified**: the opened handle (device and inode) is compared with the checked entry, and the
  parent directories are checked against their recorded identities before and after. A swap is
  reported as `race-detected` before a byte is read or written, and the handle is closed. Files the
  operation created are removed when they can still be found.
- **pinned** (Windows): before the system call the guard creates a pin file
  `.fsguard-pin-<random>.tmp` in each directory involved, opened unshared and delete-on-close, and
  checks that it sits in the checked directory. While a file below a directory is open, NTFS
  refuses to rename that directory or any of its ancestors, and nobody else can open or move the
  pin, so no junction can be swapped in. The pin disappears when it is closed, also after a crash
  of the process. Where no pin can be created (no right to create files in the directory, a
  read-only volume), the operation falls back to **checked**.
- **checked** (D12): the parent directory's identity is re-verified right before and after each
  system call, and the operation's own artifacts are removed on `race-detected`. A process that
  swaps a directory inside a root for a link or junction at exactly the right moment can still
  redirect a namespace operation. If untrusted processes can write to your roots and the guard
  runs at this level, use the Rust or C++ version there.

Every platform checks type and link count on the opened handle (`special-file`, `hard-link`) and
opens without blocking, so a FIFO cannot hang the program.

**In-place writes on Windows are unshared.** `append`, `write` with `atomic: false` or on a file
root, and `open`/`openSync` in a writing mode (`w`, `a`, `r+`, `x`) open the file with share mode 0
(libuv's `UV_FS_O_EXLOCK`). Nobody can then remove the opened hard link before its link count is
read, which would otherwise let a write go into a file outside the roots (spec 8). libuv cannot
deny only deletion, so the lock is complete: while such a write runs, or while a writing handle
from `open` is open, other programs cannot even read the file (they get `EBUSY`), and this guard's
own operations that open, delete or rename it fail with `io-error`. A log appended through a
handle that stays open is therefore locked for log viewers until it is closed; append with
`append`/`appendSync` per entry, or write atomically, if others need to read the file meanwhile.
Reads, atomic writes (`write` by default, copies and backups) and namespace operations are not
locked. The other implementations deny only deletion and renaming. On Linux and macOS the window
stays a documented limit (spec 8, "Hard links on POSIX"). Volume mount points and every other
name-surrogate reparse point count as links. `deleteTree` never follows links.

## Testing your configuration

`fsguard/testing` attacks a copy of your guard's configuration with the confinement catalogue of
the specification (spec 13): traversal, links, junctions, deny-pattern variants, case and Unicode
spellings, 8.3 names, streams, hard links, nested roots, quotas, trash and more. It builds a mirror
in a temporary directory and never touches your roots; it uses only `guard.describe()`.

```ts
import { test } from 'node:test';
import { assertConfined } from 'fsguard/testing';

test('the file guard is confined', async () => {
  await assertConfined(createAppGuard()); // throws ConfinementError listing every failing probe
});
```

`checkConfinement(guard, options)` returns the report instead (`report.toJSON()` gives the
language-neutral form). Options: `classes`, `skip` (probe id or class → reason), `workDir` (must not
lie inside a root), `keep` (keep the mirrors for inspection) and `maxTreeFiles` (default 2000).

## Development

From the repository root: `npm install`, `npm run typecheck`, `npm test` (builds, then runs the
conformance vectors through the sync and the async API plus the unit tests).
`node node/scripts/catalogue.mjs` copies `conformance/confinement/catalogue.json` into
`node/src/testing/catalogue.ts`; CI checks the copy with `--check`.
