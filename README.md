# fsguard

A deny-by-default file-system guard for **Rust, Python, Node.js, C++, Dart/Flutter and C#/.NET**:
one specification, six functionally identical implementations, one shared conformance suite.

A program registers the folders (or single files) it may touch, each with the smallest set of
permissions it needs. Every file operation then goes through the guard. The guard resolves a path
the way the operating system would (links, junctions, 8.3 short names, `..`, `\\?\` prefixes,
letter case) and refuses anything that does not land inside a registered root with the right
permission. A recursive delete pointed at the wrong folder fails instead of wiping it.

```python
from fsguard import Guard, Perm

guard = Guard()
guard.add_root(app_data, Perm.READ | Perm.CREATE | Perm.MODIFY)  # no delete, no rename
guard.add_root(inbox, Perm.READ, deny=[".git", "*.key"])

guard.write(app_data / "state.json", '{"ok": true}')   # atomic: temp file + rename
guard.read_text(inbox / "note.md")
guard.delete_tree(app_data / "cache")                   # FsGuardError: permission-missing
guard.write(app_data / ".." / "elsewhere.txt", "x")     # FsGuardError: outside-roots
```

## Contents

- [What it protects against, and what not](#what-it-protects-against-and-what-not)
- [Quick start](#quick-start)
- [Permission model](#permission-model)
- [Path security](#path-security)
- [Platform guarantees](#platform-guarantees)
- [Extras](#extras)
- [Policy files](#policy-files)
- [Kernel sandbox](#kernel-sandbox)
- [Enforcement in your project](#enforcement-in-your-project)
- [Updates](#updates)
- [Development](#development)
- [Licence](#licence)

## What it protects against, and what not

fsguard protects against **bugs in your own code**:

- a wrong or empty path variable (`base + "/" + name` with an empty `base` becomes `/name`), a
  stray `..`, a relative path resolved against an unexpected working directory;
- untrusted names from archives, URLs or users (zip slip, absolute names, `..`, Windows device
  names such as `CON`, NTFS alternate data streams such as `a.txt:hidden`, trailing dots and
  spaces that Windows silently strips);
- symlinks, junctions and other reparse points inside a data folder that lead somewhere else;
- a recursive delete that walks into a link, deletes far more than expected (circuit breaker) or
  hits a folder the program did not create (ownership marker);
- a race between checking a path and using it, as far as the platform allows (see
  [Platform guarantees](#platform-guarantees));
- another program replacing a registered root: roots are pinned by their file identity, so a
  replaced root matches nothing and operations fail instead of landing elsewhere;
- FIFOs and device files inside a root, which could hang the program or be read endlessly;
- data loss on overwrite (atomic writes, optional backups and trash).

fsguard does **not** protect against:

- **malicious code in the same process.** Anything can call the operating system directly; the
  guard is a seat belt, not a sandbox. The optional [kernel sandbox](#kernel-sandbox) narrows
  this on Linux.
- other programs changing files. The guard narrows what a concurrent process can do (see
  [Platform guarantees](#platform-guarantees)) but locks no folder against other programs; on
  Windows, Python, Dart and C# cannot keep a folder from being moved away during an operation;
- bind mounts and other mounts inside a root: reads and writes follow them like ordinary folders
  (they are not links); only `delete_tree` stops at them (`cross-device`). Windows volume mount
  points count as links;
- with Node.js on macOS (and on Linux without `/proc`), a concurrent process that swaps folders
  inside a root at the moment a namespace operation runs (see
  [Platform guarantees](#platform-guarantees));
- reading through a hard link to a file outside the roots (in-place writes through hard links
  are refused, atomic writes replace the link);
- on network file systems (NFS, SMB, FUSE), on Linux without `/proc` and on other POSIX systems,
  a narrow window for an in-place write (`append`,
  `open` for writing, `write` with `atomic: false`, and every write, copy or backup onto a file
  root) to a file that another process hard-links into a root from outside and unlinks again
  during the operation; it needs write access inside the root, the same file system and two won
  races. Atomic writes into a directory root are not affected (specification section 8, "Hard
  links on POSIX");
- paths you hand to a third-party library that opens files itself. Call `check()` first; the
  gap between check and use is then yours.

## Quick start

All six implementations share the operation names of the [specification](spec/SPEC.md)
(Appendix A lists the spelling per language) and pass the same conformance vectors. Pin a release commit; see [Updates](#updates).

### Rust

```toml
[dependencies]
fsguard = { git = "https://github.com/johnnyjack123/fsguard", tag = "v1.0.0" }
```

```rust
use fsguard::{Code, Guard, Perms, RootOptions};

fn main() -> Result<(), fsguard::Error> {
    let guard = Guard::new();
    guard.add_root_with("C:/Users/me/AppData/Local/MyApp",
        RootOptions::new(Perms::READ | Perms::CREATE | Perms::MODIFY).name("data"))?;
    guard.add_root_with("C:/Users/me/Documents/Inbox",
        RootOptions::new(Perms::READ_ONLY).deny([".git", "*.key"]))?;

    let note = guard.read_to_string("C:/Users/me/Documents/Inbox/note.md")?;
    let out = guard.join("data", ["notes", "copy.md"])?; // safe for untrusted names
    guard.write(&out, note.as_bytes())?;                  // atomic: temp file + rename

    let err = guard.delete_tree("C:/Users/me/AppData/Local/MyApp/cache").unwrap_err();
    assert_eq!(err.code(), Code::PermissionMissing);
    Ok(())
}
```

`Guard` is `Clone + Send + Sync`; `fsguard::Error` converts into `std::io::Error`.

### Python (3.10+)

```sh
pip install "fsguard @ git+https://github.com/johnnyjack123/fsguard@v1.0.0#subdirectory=python"
```

```python
from fsguard import Guard, Perm, READ_ONLY

with Guard() as guard:  # closing removes the private temp root, if enabled
    guard.add_root(data_dir, Perm.READ | Perm.CREATE | Perm.MODIFY, name="data")
    guard.add_root(inbox, READ_ONLY, deny=[".git", "*.key"])

    note = guard.read_text(inbox / "note.md")
    guard.write(guard.join("data", "notes", user_name + ".md"), note, create_parents=True)
```

Errors are `fsguard.FsGuardError` subclasses with a stable `code`; `AccessDenied` is also a
`PermissionError`, `NotFound` a `FileNotFoundError`. The package is fully typed (`py.typed`).

### Node.js (20+)

```sh
npm install github:johnnyjack123/fsguard#v1.0.0
```

```js
import { Guard } from 'fsguard'; // CommonJS: const { Guard } = require('fsguard')

const guard = new Guard();
guard.addRoot(dataDir, ['read', 'create', 'modify'], { name: 'data' });
guard.addRoot(inbox, 'read-only', { deny: ['.git', '*.key'] });

const note = await guard.readText(path.join(inbox, 'note.md'));
await guard.write(guard.join('data', 'notes', userName + '.md'), note); // atomic

using picked = guard.grant(fileFromDialog, 'read-only'); // revoked at the end of the scope
```

Every operation also has a synchronous variant (`writeSync`, `readTextSync`, …). ESM and
CommonJS builds are included; TypeScript types ship with the package.

### C++ (C++17, CMake)

```cmake
include(FetchContent)
FetchContent_Declare(fsguard
  GIT_REPOSITORY https://github.com/johnnyjack123/fsguard.git
  GIT_TAG v1.0.0
  SOURCE_SUBDIR cpp)
FetchContent_MakeAvailable(fsguard)
target_link_libraries(my_app PRIVATE fsguard::fsguard)
```

```cpp
#include <fsguard/fsguard.hpp>

fsguard::Guard guard;
fsguard::RootOptions data;
data.name = "data";
guard.add_root(data_dir, fsguard::Perms::read() | fsguard::Perms::create() | fsguard::Perms::modify(), data);
fsguard::RootOptions in;
in.deny = {".git", "*.key"};
guard.add_root(inbox, fsguard::Perms::read_only(), in);

std::string note = guard.read_text(inbox / "note.md");
guard.write(guard.join("data", {"notes", user_name + ".md"}), note);   // atomic, fsync'd

try {
    guard.delete_tree(data_dir / "cache");
} catch (const fsguard::Error& e) {
    // e.code() == fsguard::Code::permission_missing, e.code_name() == "permission-missing"
}
```

Paths are `std::filesystem::path`; names in results and errors are UTF-8. Builds with MSVC, GCC
and Clang without dependencies; `find_package(fsguard)` works after `cmake --install`.

### Dart and Flutter (Dart 3.5+)

```yaml
dependencies:
  fsguard:
    git:
      url: https://github.com/johnnyjack123/fsguard
      path: dart
      ref: v1.0.0
```

```dart
import 'package:fsguard/fsguard.dart';

final guard = Guard()
  ..addRoot(dataDir, perms: Perms.read | Perms.create | Perms.modify, name: 'data')
  ..addRoot(inbox, deny: ['.git', '*.key']); // read-only by default

final note = guard.readText('$inbox/note.md');
guard.write(guard.join('data', ['notes', '$userName.md']), note, createParents: true); // atomic

try {
  guard.deleteTree('$dataDir/cache');
} on FsGuardError catch (e) {
  print(e.code); // permission-missing
}
```

Pure Dart (`dart:io` and `dart:ffi`, no dependencies), so it works in Flutter apps on the desktop
and on mobile; take the roots from `path_provider`. The API is synchronous on purpose: checking and
acting must not be split by an `await`. Run long operations in `Isolate.run`.

### C# and .NET (.NET 8+)

fsguard is not on nuget.org yet; each GitHub release carries `Fsguard.<version>.nupkg`. Put it into
a folder of your repository (or download it in CI) and add that folder as a package source with
package source mapping ([full recipe](csharp/README.md#install)):

```sh
gh release download v1.0.0 --repo johnnyjack123/fsguard --pattern "Fsguard.1.0.0.nupkg" --dir packages
```

```xml
<PackageReference Include="Fsguard" Version="1.0.0" />
```

```csharp
using Fsguard;

using var guard = new Guard();
guard.AddRoot(dataDir, Perms.Read | Perms.Create | Perms.Modify, new RootOptions { Name = "data" });
guard.AddRoot(inbox, Perms.ReadOnly, new RootOptions { Deny = [".git", "*.key"] });

string note = guard.ReadText(Path.Join(inbox, "note.md"));
guard.WriteText(guard.Join("data", "notes", userName + ".md"), note,
    new WriteOptions { CreateParents = true });                     // atomic

try { guard.DeleteTree(Path.Join(dataDir, "cache")); }
catch (FsGuardException e) when (e.Code == ErrorCode.PermissionMissing) { /* "permission-missing" */ }
```

Synchronous methods plus `…Async` variants, `FsGuardException` derives from `IOException`, no
dependencies beyond the base class library. The package targets .NET 8 for reach (Microsoft's
support for .NET 8 ended in November 2026) and is tested on .NET 10.

## Permission model

The guard denies everything until roots are registered. A root is a directory (covering everything
below it) or a single file. Each root has a permission set:

| permission | allows |
|---|---|
| `read` | read files, list directories, metadata, existence |
| `create` | create files and directories that do not exist yet |
| `modify` | change existing files (overwrite, truncate, append) |
| `delete` | delete files, links and directories |
| `rename` | move or rename an entry away from where it is |

Presets: **read-only** = `read`; **read-write** = all five. **Grant only what the program needs:**
read-only unless it must write, `create`/`modify` without `delete` and `rename` unless it must
delete or move. A log writer needs `create` and `modify`; a photo importer that moves files from an
inbox needs `read` and `rename` on the inbox and `create` on the library.

| operation | needs |
|---|---|
| read, list, metadata, exists | `read` |
| write, append, open for writing | `create` for a new file, `modify` to change an existing one |
| create directory | `create` |
| copy | `read` on the source; `create`/`modify` on the destination |
| rename, move | `rename` on the source; `create`/`modify` on the destination |
| delete file, directory, tree | `delete` on every entry |

- **Roots can nest; the most specific root decides.** `C:\Project` read-write plus
  `C:\Project\config` read-only makes the config folder read-only. Permissions are never merged.
- **Deny patterns** make parts of a root untouchable for every operation, including reading and
  existence checks: `.git` (any component named `.git`, at any depth), `*.key`, `/build` (only at
  the top), `cache/**/*.tmp`. They match case-insensitively on every platform. Denied entries do
  not show up in directory listings. A policy's top-level `deny` list applies to all roots.
- **A registered directory root cannot be deleted or renamed** through the guard; empty it with
  `delete_tree(root, contents_only=True)`.
- **Roots are dynamic.** Add and remove them at run time; `grant(path, perms)` returns a handle
  for a one-off grant (for example a file the user picked in a dialog) that is revoked when the
  handle is dropped.

## Path security

Every path goes through the same pipeline (specification section 4):

1. **Shape checks** before touching the disk. Empty paths and NUL characters are rejected
   everywhere. On Windows also: the device namespace (`\\.\`, `\??\`, `\\?\GLOBALROOT`),
   drive-relative (`C:foo`) and rooted-without-drive (`\foo`) paths, characters Windows forbids,
   NTFS alternate data streams (`a.txt:s`, `a.txt::$DATA`), trailing dots and spaces, and device
   names (`CON`, `NUL.txt`, `COM1`, `LPT9.log`, `CONIN$` …) in any component. `\\?\C:\…` and
   `\\?\UNC\…` are unwrapped once and then checked like any other path; anything that is or
   becomes a device path (`\\?\UNC\.\C:\…`, `//?/C:/…`) is rejected. Components longer than 255
   characters and paths longer than the platform's limit are rejected everywhere.
2. **Lexical normalization.** `.` and `..` are resolved before any file-system access, as Windows
   and `path.resolve` do. On Linux, `/proc` is rejected because its magic links bypass normal
   resolution.
3. **Resolution.** The existing part of the parent directory is resolved by the OS
   (`GetFinalPathNameByHandleW`, `F_GETPATH` on macOS, `realpath`), which follows every link,
   expands 8.3 short names and maps macOS firmlinks; every existing component gets its stored
   spelling (letter case, Unicode form), also in case-insensitive folders on Linux. **The last
   component is never followed**: `delete_file(link)` deletes the link, `read(link)` is refused
   with `link-in-path`.
4. **Root matching by file identity** (device and inode; volume serial and file id on Windows):
   two spellings of the same folder are the same root, and a sibling that only looks alike (other
   letter case in a case-sensitive folder, the Kelvin sign `K` for `K`) is never inside it. A link
   can lead anywhere, but the place it leads to is what is checked, so it can never lead out of the
   roots.
5. Deny patterns (case-insensitive after Unicode normalization, against stored names, inherited by
   nested roots and grants), protected roots and every folder that contains one, final-link rule,
   special files (FIFOs, sockets, devices), permissions, hard links (no in-place writes to a file
   with several links, checked on the opened file), quotas.

`list_dir` returns paths in your own spelling: the folder exactly as you passed it plus the stored
entry name, so a listing of `C:\Users\RUNNER~1\data` gives `C:\Users\RUNNER~1\data\a.txt`.
`canonical(path)` returns the resolved spelling when you need to compare paths from different
sources.

`safe_join(base, untrusted, …)` joins untrusted relative names for archives, URLs and user input.
It applies the Windows rules on every platform and treats both `/` and `\` as separators, so a
name accepted on Linux is also safe on Windows.

## Platform guarantees

The level at which each implementation closes the gap between checking a path and using it
(specification section 8; the language READMEs give the details):

- **race-free**: opened relative to a handle of the root, one component at a time, never following
  links (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, or an `openat` walk with
  `O_NOFOLLOW`); every operation acts relative to the verified parent directory handle.
- **verified**: opened without following the last link, then the handle is verified
  (`GetFinalPathNameByHandleW` and the reparse tag on Windows, device and inode on POSIX) and the
  operation acts through the handle. Deletes and renames on Windows go through the handle
  (`FileDispositionInfoEx`, `FileRenameInfoEx`).
- **checked**: the decision is made on the resolved path; the parent folder's identity is checked
  right before and after the system call, which then uses the path text.

| implementation | Linux | macOS | Windows |
|---|---|---|---|
| Rust | race-free (`openat2`, fallback `openat` walk) | race-free (`openat` walk, `renameatx_np`) | verified; creations and renames hold the parent folder open without delete sharing |
| C++ | race-free (`openat2`, fallback `openat` walk) | race-free (`openat` walk, `renameatx_np`) | verified; creations, renames and trash moves hold the parent folder open without delete sharing |
| Python | race-free (`openat` walk through `os.open(dir_fd=…)`); `exists` is checked | race-free (same, `F_GETPATH` for the stored spelling) | verified (`NtCreateFile` walk relative to the parent handle, no dependencies); folder handles allow delete sharing; `exists` is checked |
| Node.js | with `/proc`: race-free; without: verified content, checked namespace operations | content race-free (macOS 11+, `O_NOFOLLOW_ANY`), namespace operations checked, narrowed by `/.vol` | content verified, namespace operations pinned (checked where no pin can be created) |
| Dart | race-free (`openat` walk through `dart:ffi`, `renameat2`, `statx`) | race-free (same, `renameatx_np`, `F_GETPATH`) | verified (`NtCreateFile` walk relative to the parent handle, deletes and renames through `NtSetInformationFile`); folder handles allow delete sharing |
| C# | race-free (libc `openat` walk via P/Invoke, `renameat2`, `statx`) | race-free (same, `renameatx_np`, `getattrlist`) | verified (`NtCreateFile` walk relative to the parent handle, deletes and renames through the handles); folder handles allow delete sharing |

Every implementation pins a registered root by its file identity: a root that another process
replaces matches nothing afterwards. The guard refuses to delete or rename a root or any folder that
contains one; protecting them against other programs is up to the system's permissions. Type and
link count are checked on the opened file, so a FIFO never blocks. An in-place modification opens
only the entry the decision saw (same identity, or created exclusively), so a file cannot be swapped
for a hard link between the check and the write. On Linux and macOS a process could still put a hard
link in and remove it again right after the open; there the opened name is checked once more after
the link count: on Linux under the folder's lock through `/proc/self/fd`, on macOS with
`fcntl(F_GETPATH)` and a second lookup of the name, which must find the file with a single link. On
Linux this closes the window on local file systems. On macOS, which has no such lock, it narrows the
window to a race inside the kernel, and on network file systems (NFS, SMB, FUSE) a narrow window
remains (specification section 8, "Hard links on POSIX").

On Windows, in-place modifications (`append`, `open` in a writing mode, `write` with
`atomic: false`, and writes, copies and backups onto a file root) open the file without delete
sharing, so its name cannot be removed or renamed until the write ends; a stream from `open` in a
writing mode does the same until it is closed. Node.js can only open such files without any
sharing: other programs cannot even read them meanwhile (`EBUSY`), and while another program has
the file open, even for reading, Node.js cannot write it in place (it retries briefly, then
`io-error`); use atomic writes for files that others read (see the
[Node.js README](node/README.md#guarantees)).

"Folder handles allow delete sharing" (Python, Dart and C# on Windows) is a documented limit:
another process can move a folder away after it was verified. The operation still acts through
the verified handles, and entries it created are verified and removed again on a mismatch, but it
is not prevented; Rust and C++ hold the parent folder of creations and renames so that NTFS
refuses the move.

Node.js has no `openat`, `O_PATH` or handle-based deletes. "Checked" namespace operations (create
directory, rename, delete, the final rename of atomic writes, copies and backups) re-verify the
parent folder right before and after the system call and remove what they created when they
detect a race; "narrowed by `/.vol`" (macOS) shrinks the window but stays checked. A process that
swaps a folder for a link at the right moment can still redirect them: the 0.1.0 audit hit up to
38 % of attempts with a dedicated attacker on Linux, before 1.0 added the `/proc` walk and the
pins. On Windows, pin files keep every folder involved in place while the system call runs
("pinned"); where no pin can be created the operation is checked. If untrusted processes can
write inside your roots, use Node.js on Linux with `/proc` or on Windows, and another
implementation on macOS.

The policy decisions themselves (roots, permissions, deny patterns, Windows path rules,
`delete_tree` never following links, circuit breaker, markers) are identical everywhere; the
conformance suite runs on every platform in CI.

### File systems

fsguard identifies roots and entries by their file identity (device and inode on POSIX, volume
serial and file id on Windows) and compares names the way the file system does (D1, specification
4.4). On NTFS, APFS, ext4, btrfs and other local file systems the identity is stable. On FAT and
exFAT, Windows derives the file id from the directory entry, so it changes when an entry is moved
or renamed: a root moved that way matches nothing afterwards, and operations fail closed
(`outside-roots` or `race-detected`). Network file systems (SMB, NFS) may report unstable or reused
identities and may cache names; the guard then fails closed in the same way, but its race
guarantees hold only as far as the server keeps its identities. Keep roots that need the
guarantees above on a local file system.

## Extras

- **Explain**: `explain(op, path)` tells whether an operation would be allowed and why
  (`code`, resolved path, matching root, required and granted permissions) without doing it.
- **Dry run**: check and report every operation without changing the file system.
- **Audit hook**: one callback per operation, after the decision and before the action, also for
  denied operations. Raising from it vetoes the operation (in Python and Node.js returning
  `False`/`false` does too); asynchronous hooks are awaited by asynchronous operations.
- **Circuit breaker**: `delete_tree` refuses to delete more than 10 000 files or 1 GiB in one call
  (configurable per guard and per call) and deletes nothing when it refuses.
- **Ownership marker**: `create_dir(path, marker=True)` drops `.fsguard-owned` with your
  program's marker id (`marker_id`); with `require_marker`, `delete_tree` only deletes directories
  that carry it. The name is reserved: the guard never reads, writes or lists such files.
- **Trash**: with `trash_dir`, deletes move entries into a folder inside your roots instead of
  deleting them (`permanent=True` deletes for real). The OS recycle bin is deliberately not used:
  it lies outside the roots and is not reversible for the program.
- **Backup before overwrite**: keep `<file>.bak` before `write` replaces a file.
- **Quotas**: cap the total size of a root.
- **Scoped grants**: one-off access to a single file (or folder) until it is revoked; in Rust and
  C++ also when the handle is dropped. Grants inside an area that a root denies are refused.
- **Temp root**: `enable_temp()` creates a private temp folder, `temp_file()` and `temp_dir()`
  create entries in it, `close()` removes it.
- **Policy files**: load roots and options from JSON with variables (below).
- **Test helper**: `assert_confined(guard)` rebuilds your configuration in a temp folder, attacks
  it (links, `..`, letter case and Unicode variants, 8.3 names, streams, hard links, renames out of
  the roots, nested roots, deny patterns, oversized deletes, forged markers …) and fails your test
  if anything escapes. New attack classes arrive with fsguard updates (specification section 13).

## Policy files

```json
{
  "$schema": "https://github.com/johnnyjack123/fsguard/blob/main/spec/policy.schema.json",
  "version": 1,
  "roots": [
    { "name": "data", "path": "${LOCALAPPDATA}/MyApp", "perms": "read-write", "create": true,
      "deny": [".git"], "quota_bytes": 1073741824 },
    { "name": "inbox", "path": "${HOME}/Documents/Inbox", "perms": ["read", "rename"] }
  ],
  "deny": ["*.key", "*.pem", ".env"],
  "max_delete_files": 10000,
  "require_marker": true,
  "trash_dir": "${LOCALAPPDATA}/MyApp/trash"
}
```

`${NAME}` expands caller-supplied variables first, then `HOME`, `TEMP`, `CWD`, on Windows
`APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA`, on POSIX the XDG directories; `${env:NAME}` reads the
environment. Unknown keys, unknown permissions and missing roots are errors, so a typo cannot
silently widen or narrow the policy. The parser is strict and identical in every language:
duplicate keys, a byte order mark, comments, numbers with a sign, fraction or exponent, unset or
empty variables, `..` in a variable and unsupported glob syntax (`[…]`, `{…}`, a leading `!`) are
`invalid-policy`. Relative paths are resolved against the policy file's folder; a policy loaded
from a string accepts only absolute paths. A file-system root (`/`, `C:\`) needs
`"allow_filesystem_root": true`.

## Kernel sandbox

`apply_kernel_sandbox()` asks the kernel to enforce a coarse version of the policy for the rest of
the process's life, so that even code that bypasses the guard cannot write outside the roots.

| platform | what happens |
|---|---|
| Linux (Rust, C++, Python, C#) | Landlock: writes, creates, deletes and renames are confined to the roots with the matching permissions; with `restrict_reads` also reads. Call it early, before starting threads. The kernel rules are coarser than the guard: a `create` root also allows overwriting and removing at kernel level (atomic writes need it), nested read-only roots and deny patterns stay user-space only (Landlock unions rules). |
| Windows | No self-applied per-process file sandbox exists. AppContainer or a low-integrity token can confine a **child** process; that is out of scope. Returns `applied: false`. |
| macOS | `sandbox_init` is deprecated; returns `applied: false`. |
| Dart | Returns `applied: false`: Landlock binds only the calling thread, and Dart isolates run on a thread pool. |
| Node.js | No access to the system calls; returns `applied: false`. `guard.nodePermissionFlags()` derives `--permission --allow-fs-read=… --allow-fs-write=…` for Node's own permission model, which you pass when starting a (child) process. One flag per path needs Node 22+. The flags cover whole roots: deny patterns and nested read-only roots are not expressed (a read-write root with a nested read-only root is writable as a whole at Node's level); only the guard enforces them. |

## Enforcement in your project

The guard only helps if code cannot bypass it by accident. Ready-to-copy configs in
[`enforce/`](enforce/) ban direct file APIs outside the guard, and each is tested against a fixture
in CI:

| language | config | how |
|---|---|---|
| Rust | [`enforce/rust/clippy.toml`](enforce/rust/clippy.toml) | copy next to `Cargo.toml`; `cargo clippy -- -D clippy::disallowed_methods -D clippy::disallowed_types` |
| Python | [`enforce/python/ruff.toml`](enforce/python/ruff.toml) | merge into your ruff config (rule `TID251`) |
| Node.js | [`enforce/node/eslint.config.mjs`](enforce/node/eslint.config.mjs) | spread `fsguardRules` into your ESLint flat config (ESLint 9.37+; covers JavaScript and TypeScript, see the header for typescript-eslint) |
| C++ | [`enforce/cpp/.clang-tidy`](enforce/cpp/.clang-tidy) | optional, clang-tidy 21+; the scanner below is the main check |
| Dart | [`enforce/dart/analysis_options.yaml`](enforce/dart/analysis_options.yaml) | strict analysis; the Dart analyzer cannot ban APIs, so the scanner below is the main check |
| C# | [`enforce/csharp/BannedSymbols.txt`](enforce/csharp/BannedSymbols.txt) | with `Microsoft.CodeAnalysis.BannedApiAnalyzers` (rule `RS0030`); [setup](enforce/csharp/README.md) |

Linters cannot see everything (ruff does not know that `p` is a `pathlib.Path`, ESLint does not
know what a `require` alias points to), so also run the **bypass scanner** in CI. It is one
dependency-free Python file for Rust, Python, JavaScript/TypeScript, C/C++, Dart and C#:

```sh
python tools/bypass_scan.py src/ --format github            # all access
python tools/bypass_scan.py src/ --writes-only               # only access that can change files
```

The scanner fails closed: a file it cannot parse or read is a finding (`--allow-unparsable` turns
these into warnings). By default it skips only version-control folders, tool caches,
`node_modules`, Cargo's `target/` and virtual environments; `build/`, `out/`, `dist/`, `vendor/`
and `third_party/` are scanned. Mark a justified exception with a comment containing
`fsguard: allow(<reason>)` on the line, or alone on the line above (only real comments count, not
strings), and list generated or vendored folders in `.fsguard-scan-ignore` at the scan root. What
neither the linters nor the scanner can see (reflection, FFI, libraries that open files themselves)
is listed under "Known limits" in [`tools/bypass_scan.py`](tools/bypass_scan.py).

## Updates

fsguard is meant to be fixed in one place and picked up by every project. Pulling unreviewed new
code into every build automatically would also pull in every mistake (or a compromised release)
without review, so the recommended setup is:

1. **Pin the commit of a release** and keep its tag as a comment on the same line (snippets
   below, all forms in [`docs/consumer/README.md`](docs/consumer/README.md)): a tag can be moved,
   a commit cannot; Renovate and the update check read the version from the comment.
2. **Let Renovate open a pull request for each new release.** The PR runs the project's own tests,
   including the tests that prove the program cannot act outside its roots. Patch releases merge
   on their own when that CI is green (enable *Allow auto-merge* and require the CI check on the
   default branch); minor and major releases wait for your review. Renovate waits until the GitHub
   release is two days old, measured by its publication date (a tag's commit date can be
   backdated).
   [`docs/consumer/renovate.json`](docs/consumer/renovate.json) updates the pins in `Cargo.toml`,
   `package.json`, requirements files, `pyproject.toml`, CMake files, `pubspec.yaml`, .NET project
   files and workflows. Dependabot's
   support for git pins differs per ecosystem and does not cover CMake, so it is only used for
   the other GitHub Actions ([`docs/consumer/dependabot.yml`](docs/consumer/dependabot.yml)).
3. **Run the update check in CI** so that security releases cannot be missed even when nobody
   merges the PR. `tools/check_update.py` finds the pinned versions, warns about newer releases and
   fails when a newer release is marked as a security fix (a `### Security` section in its notes)
   and when the releases cannot be fetched (exit 3; `--allow-network-errors` for offline builds).
   Copy [`docs/consumer/fsguard-update.yml`](docs/consumer/fsguard-update.yml) into
   `.github/workflows/` (weekly and on pull requests), or use the composite action:

   ```yaml
   - uses: johnnyjack123/fsguard/.github/actions/check-update@<commit of v1.0.0> # v1.0.0
     with:
       fail-on-security: true
   ```

   `<commit of v1.0.0>` stands for the commit of the release tag (`git rev-parse v1.0.0^{commit}`);
   it is filled in once the release exists ([`docs/RELEASING.md`](docs/RELEASING.md), step 6).

   Locally, before a build: `python check_update.py --path .` (exit 1 on a pending security fix).

| ecosystem | pin | update |
|---|---|---|
| Cargo | `fsguard = { git = "https://github.com/johnnyjack123/fsguard", rev = "<commit>" } # v1.0.0` | Renovate PR, then `cargo update -p fsguard` |
| npm | release tarball `…/releases/download/vX.Y.Z/fsguard-X.Y.Z.tgz` installed with `npm install --ignore-scripts` (releases after v0.1.0), or `"github:johnnyjack123/fsguard#v1.0.0"` with a committed `package-lock.json` (runs fsguard's `prepare` build at install) | Renovate PR |
| pip | `fsguard @ git+https://github.com/johnnyjack123/fsguard@<commit>#subdirectory=python  # v1.0.0` | Renovate PR |
| CMake | `FetchContent_Declare(... GIT_TAG <commit> # v1.0.0` + `SOURCE_SUBDIR cpp)` | Renovate PR |
| pub | `fsguard: {git: {url: …/fsguard, path: dart, ref: <commit>}} # v1.0.0` | Renovate PR, then `dart pub upgrade fsguard` |
| NuGet | `<PackageReference Include="Fsguard" Version="1.0.0" />` + the release's `.nupkg` in a local source, verified with `sha256sum -c SHA256SUMS` or `gh attestation verify` | Renovate PR; CI downloads the `.nupkg` of the pinned version before `dotnet restore` |

The repository is public, so installs, the update check (with the workflow's default token) and
Renovate need no extra credentials. A **private fork** needs a fine-grained token with read access
in CI (stored as `FSGUARD_TOKEN`; `check_update.py` also reads `GH_TOKEN` and `GITHUB_TOKEN`), and
its macOS and Windows-on-Arm CI jobs only run on demand (`macos` input).

**Versioning**: semantic versioning with tags `vX.Y.Z`. Before 1.0, a minor release may change the
API; patch releases never do. Every release has notes generated from [CHANGELOG.md](CHANGELOG.md).

**Registries later**: the packages are ready for crates.io (`cargo publish` in `rust/`), npm
(`npm publish` at the repository root, which builds through `prepare`), PyPI (`python -m build`
and `twine upload` in `python/`), pub.dev (`dart pub publish` in `dart/`) and nuget.org (the
release's `.nupkg`); this needs accounts and is not done yet. Once published,
consumers switch to plain version requirements and Renovate and Dependabot work natively.

## Development

```
spec/          specification and policy schema
conformance/   shared test vectors (JSON) and their format
rust/          crate                         cargo test
python/        package                       pip install -e "python[test]" && pytest python/tests
node/          TypeScript sources and tests  npm install && npm test   (package.json at the root)
cpp/           library                       cmake -S cpp -B build && cmake --build build && ctest --test-dir build
dart/          package                       cd dart && dart pub get && dart test
csharp/        library and tests             cd csharp && dotnet test
enforce/       lint configs and fixtures
tools/         bypass scanner, update check  python -m unittest discover -s tools/tests
docs/consumer/ templates for projects that use fsguard
```

A change in behaviour starts in `spec/SPEC.md` and `conformance/vectors/`; every implementation
must then pass the suite. CI runs each language on Linux and Windows (and on macOS and Windows on
Arm when the repository is public, or on demand with the `macos` input).

Releasing: add the version's section to `CHANGELOG.md` (with a `### Security` section for a
security fix), set the same version in `rust/Cargo.toml`, `python/pyproject.toml`,
`python/src/fsguard/__init__.py`, `package.json`, `cpp/CMakeLists.txt`, `dart/pubspec.yaml` and
`csharp/src/Fsguard/Fsguard.csproj` (a test checks that they agree), then tag `vX.Y.Z` and push the tag; the release workflow
creates the GitHub release with checksums and build provenance. The full checklist, the repository
settings it relies on (tag ruleset, immutable releases) and how to verify a release are in
[docs/RELEASING.md](docs/RELEASING.md).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
