# fsguard for Node.js

Deny-by-default file access for Node.js ≥ 20, written in TypeScript, without runtime dependencies.
Behaviour, error codes and the policy format are shared with the Rust, Python and C++ versions; see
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
`tempDir`. Further: `explain`/`check`, `safeJoin`/`guard.join`, `grant` (works with `using`),
`enableTemp`/`close`, `onEvent`, `setTrashDir`, `refreshUsage`, `Guard.fromPolicy` and
`Guard.fromPolicyFile`.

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

One flag per path needs Node 22 or later; Node 20 expects comma-separated lists.

## Guarantees

Node.js has no `openat`, `O_PATH` or handle-relative deletes, so this implementation checks the
resolved path and then verifies what it opened:

- Content operations (`read`, `write`, `append`, `copy`, `open`, `tempFile`) open with `O_NOFOLLOW`
  on POSIX, compare the opened handle (device and inode) with the checked entry and re-resolve the
  parent afterwards. A swapped file or a parent replaced by a link is reported as `race-detected`,
  and the handle is closed before any byte is read or written; the window between the last check
  and a rename of an atomic temp file remains.
- Namespace operations (`createDir`, `rename`, `deleteFile`, `deleteDir`, `deleteTree`, `listDir`)
  re-check the entry and its parent right before the system call. A swap in the remaining window
  of a few microseconds is not detected. `deleteTree` never follows links: a directory replaced by
  a link after the scan is removed as a link.

Use the Rust or C++ version where an attacker controls parts of the directory tree at the same time.

## Development

From the repository root: `npm install`, `npm run typecheck`, `npm test` (builds, then runs the
conformance vectors through the sync and the async API plus the unit tests).
