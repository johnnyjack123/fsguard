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
- data loss on overwrite (atomic writes, optional backups and trash).

fsguard does **not** protect against:

- **malicious code in the same process.** Anything can call the operating system directly; the
  guard is a seat belt, not a sandbox. The optional [kernel sandbox](#kernel-sandbox) narrows
  this on Linux.
- other programs changing files, except that handle-based checks detect many races;
- someone replacing a registered root or one of its parent directories;
- mount points and bind mounts inside a root (they are not links);
- reading through a hard link to a file outside the roots (in-place writes through hard links
  are refused, atomic writes replace the link);
- paths you hand to a third-party library that opens files itself. Call `check()` first; the
  gap between check and use is then yours.

## Quick start

All six implementations share the operation names of the [specification](spec/SPEC.md)
(Appendix A lists the spelling per language) and pass the same conformance vectors. Pin a release tag; see [Updates](#updates).

### Rust

```toml
[dependencies]
fsguard = { git = "https://github.com/johnnyjack123/fsguard", tag = "v0.1.0" }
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
pip install "fsguard @ git+https://github.com/johnnyjack123/fsguard@v0.1.0#subdirectory=python"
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
npm install github:johnnyjack123/fsguard#v0.1.0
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
  GIT_TAG v0.1.0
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
      ref: v0.1.0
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
gh release download v0.1.0 --repo johnnyjack123/fsguard --pattern "Fsguard.0.1.0.nupkg" --dir packages
```

```xml
<PackageReference Include="Fsguard" Version="0.1.0" />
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
   `\\?\UNC\…` are unwrapped and then checked like any other path.
2. **Lexical normalization.** `.` and `..` are resolved before any file-system access, as Windows
   and `path.resolve` do. On Linux, `/proc` is rejected because its magic links bypass normal
   resolution.
3. **Resolution.** The existing part of the parent directory is resolved by the OS
   (`GetFinalPathNameByHandleW` / `realpath`), which follows every link and expands 8.3 short
   names; on macOS the on-disk letter case is restored. **The last component is never followed**:
   `delete_file(link)` deletes the link, `read(link)` is refused with `link-in-path`.
4. **Root matching** on whole components, case-insensitively on Windows and case-sensitively on
   Linux and macOS (where the resolved path carries the on-disk case). A link can lead anywhere,
   but the place it leads to is what is checked, so it can never lead out of the roots.
5. Deny patterns, protected roots, final-link rule, permissions, hard links (no in-place writes to
   a file with several links), quotas.

`safe_join(base, untrusted, …)` joins untrusted relative names for archives, URLs and user input.
It applies the Windows rules on every platform and treats both `/` and `\` as separators, so a
name accepted on Linux is also safe on Windows.

## Platform guarantees

The level at which each implementation closes the gap between checking a path and using it:

- **race-free**: opened relative to a handle of the root, one component at a time, never following
  links (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, or an `openat` walk with
  `O_NOFOLLOW`); every operation acts relative to the verified parent directory handle.
- **verified**: opened without following the last link, then the handle is verified
  (`GetFinalPathNameByHandleW` and the reparse tag on Windows, device and inode on POSIX) and the
  operation acts through the handle. Deletes and renames on Windows go through the handle
  (`FileDispositionInfoEx`, `FileRenameInfoEx`).
- **checked**: the decision is made on the resolved path; the operation then uses that path text.

| implementation | Linux | macOS | Windows |
|---|---|---|---|
| Rust | race-free (`openat2`, fallback `openat` walk) | race-free (`openat` walk, `renameatx_np`) | verified; creations and renames also hold the parent directory open without delete sharing, so it cannot be swapped meanwhile |
| C++ | race-free (`openat2`, fallback `openat` walk) | race-free (`O_NOFOLLOW_ANY`, `renameatx_np`) | verified; a rename whose destination directory was swapped after the check is detected afterwards (`race-detected`), not undone |
| Python | race-free (`openat` walk with `O_NOFOLLOW` through `os.open(dir_fd=…)`); `exists` and the hard-link count are checked | race-free (same, `F_GETPATH` for the stored spelling) | race-free walk with `NtCreateFile` relative to the parent handle, never following reparse points, then verified with `GetFinalPathNameByHandleW`; `metadata` and `exists` are checked (`ctypes`, no dependencies) |
| Node.js | checked + post-open verification | checked + post-open verification | checked + post-open verification |
| Dart | race-free (`openat` walk through `dart:ffi`, `renameat2`, `statx`) | race-free (same, `renameatx_np`, `F_GETPATH`) | `NtCreateFile` walk relative to the parent handle, never following reparse points, verified with `GetFinalPathNameByHandleW`; deletes and renames through `NtSetInformationFile` on the handles |
| C# | race-free (libc `openat` walk via P/Invoke, `renameat2`, `statx`) | race-free (same, `renameatx_np`, `getattrlist`) | verified: `NtCreateFile` walk relative to the verified parent handle, deletes and renames through the handles; directory handles allow delete sharing (as in Python and Dart) |

In every implementation a registered root is opened by its path and trusted; protecting the
roots themselves and their parent directories is up to the system's permissions.

Node.js has no `openat`, `O_PATH` or handle-based deletes. Its content operations open with
`O_NOFOLLOW` (POSIX), compare device and inode of the opened handle with the checked entry and
report a swap as `race-detected` before a byte is read or written. Namespace operations (create
directory, rename, delete, list) re-check right before the system call, which leaves a window of
microseconds. Use Rust, C++ or Python where another process may change the tree at the same time.

The policy decisions themselves (roots, permissions, deny patterns, Windows path rules,
`delete_tree` never following links, circuit breaker, markers) are identical everywhere; the
conformance suite runs on every platform in CI.

## Extras

- **Explain**: `explain(op, path)` tells whether an operation would be allowed and why
  (`code`, resolved path, matching root, required and granted permissions) without doing it.
- **Dry run**: check and report every operation without changing the file system.
- **Audit hook**: one callback per operation, after the decision and before the action, also for
  denied operations. Raising from it vetoes the operation.
- **Circuit breaker**: `delete_tree` refuses to delete more than 10 000 files or 1 GiB in one call
  (configurable per guard and per call) and deletes nothing when it refuses.
- **Ownership marker**: `create_dir(path, marker=True)` drops `.fsguard-owned`; with
  `require_marker`, `delete_tree` only deletes directories that carry it.
- **Trash**: with `trash_dir`, deletes move entries into a folder inside your roots instead of
  deleting them (`permanent=True` deletes for real). The OS recycle bin is deliberately not used:
  it lies outside the roots and is not reversible for the program.
- **Backup before overwrite**: keep `<file>.bak` before `write` replaces a file.
- **Quotas**: cap the total size of a root.
- **Scoped grants**: one-off access to a single file that ends when the handle is dropped.
- **Temp root**: `enable_temp()` creates a private temp folder, `temp_file()` and `temp_dir()`
  create entries in it, `close()` removes it.
- **Policy files**: load roots and options from JSON with variables (below).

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
silently widen or narrow the policy. Relative paths are resolved against the policy file's folder.

## Kernel sandbox

`apply_kernel_sandbox()` asks the kernel to enforce a coarse version of the policy for the rest of
the process's life, so that even code that bypasses the guard cannot write outside the roots.

| platform | what happens |
|---|---|
| Linux (Rust, C++, Python, C#) | Landlock: writes, creates, deletes and renames are confined to the roots with the matching permissions; with `restrict_reads` also reads. Call it early, before starting threads. The kernel rules are coarser than the guard: a `create` root also allows overwriting and removing at kernel level (atomic writes need it), nested read-only roots and deny patterns stay user-space only (Landlock unions rules). |
| Windows | No self-applied per-process file sandbox exists. AppContainer or a low-integrity token can confine a **child** process; that is out of scope. Returns `applied: false`. |
| macOS | `sandbox_init` is deprecated; returns `applied: false`. |
| Dart | Returns `applied: false`: Landlock binds only the calling thread, and Dart isolates run on a thread pool. |
| Node.js | No access to the system calls; returns `applied: false`. `guard.nodePermissionFlags()` derives `--permission --allow-fs-read=… --allow-fs-write=…` for Node's own permission model, which you pass when starting a (child) process. One flag per path needs Node 22+. |

## Enforcement in your project

The guard only helps if code cannot bypass it by accident. Ready-to-copy configs in
[`enforce/`](enforce/) ban direct file APIs outside the guard, and each is tested against a fixture
in CI:

| language | config | how |
|---|---|---|
| Rust | [`enforce/rust/clippy.toml`](enforce/rust/clippy.toml) | copy next to `Cargo.toml`; `cargo clippy -- -D clippy::disallowed_methods -D clippy::disallowed_types` |
| Python | [`enforce/python/ruff.toml`](enforce/python/ruff.toml) | merge into your ruff config (rule `TID251`) |
| Node.js | [`enforce/node/eslint.config.mjs`](enforce/node/eslint.config.mjs) | spread `fsguardRules` into your ESLint flat config |
| C++ | [`enforce/cpp/.clang-tidy`](enforce/cpp/.clang-tidy) | optional, clang-tidy 19+; the scanner below is the main check |
| Dart | [`enforce/dart/analysis_options.yaml`](enforce/dart/analysis_options.yaml) | strict analysis; the Dart analyzer cannot ban APIs, so the scanner below is the main check |
| C# | [`enforce/csharp/BannedSymbols.txt`](enforce/csharp/BannedSymbols.txt) | with `Microsoft.CodeAnalysis.BannedApiAnalyzers` (rule `RS0030`); [setup](enforce/csharp/README.md) |

Linters cannot see everything (ruff does not know that `p` is a `pathlib.Path`, ESLint does not
know what a `require` alias points to), so also run the **bypass scanner** in CI. It is one
dependency-free Python file for Rust, Python, JavaScript/TypeScript, C/C++, Dart and C#:

```sh
python tools/bypass_scan.py src/ --format github            # all access
python tools/bypass_scan.py src/ --writes-only               # only access that can change files
```

Mark a justified exception with a comment containing `fsguard: allow(<reason>)` on the line or
the line above, and list generated or vendored folders in `.fsguard-scan-ignore`.

## Updates

fsguard is meant to be fixed in one place and picked up by every project. Pulling unreviewed new
code into every build automatically would also pull in every mistake (or a compromised release)
without review, so the recommended setup is:

1. **Pin an exact release tag** in every project (snippets below). Git tags can be moved; for
   the strictest setup pin the commit SHA and keep the tag in a comment.
2. **Let Renovate open a pull request for each new release.** The PR runs the project's own tests,
   including the tests that prove the program cannot act outside its roots. Patch releases merge
   on their own when that CI is green (enable *Allow auto-merge* and require the CI check on the
   default branch); minor and major releases wait for your review.
   [`docs/consumer/renovate.json`](docs/consumer/renovate.json) updates the pins in `Cargo.toml`,
   `package.json`, requirements files, `pyproject.toml`, CMake files, `pubspec.yaml`, .NET project
   files and workflows. Dependabot's
   support for git-tag pins differs per ecosystem and does not cover CMake, so it is only used for
   GitHub Actions ([`docs/consumer/dependabot.yml`](docs/consumer/dependabot.yml)).
3. **Run the update check in CI** so that security releases cannot be missed even when nobody
   merges the PR. `tools/check_update.py` finds the pinned versions, warns about newer releases and
   fails when a newer release is marked as a security fix (a `### Security` section in its notes).
   Copy [`docs/consumer/fsguard-update.yml`](docs/consumer/fsguard-update.yml) into
   `.github/workflows/` (weekly and on pull requests), or use the composite action:

   ```yaml
   - uses: johnnyjack123/fsguard/.github/actions/check-update@v0.1.0
     with:
       fail-on-security: true
   ```

   Locally, before a build: `python check_update.py --path .` (exit 1 on a pending security fix).

| ecosystem | pin | update |
|---|---|---|
| Cargo | `fsguard = { git = "https://github.com/johnnyjack123/fsguard", tag = "v0.1.0" }` | Renovate PR, then `cargo update -p fsguard` |
| npm | `"fsguard": "github:johnnyjack123/fsguard#v0.1.0"` (or `#semver:^0.1` with a committed lockfile) | Renovate PR; npm builds the package on install (`prepare`) |
| pip | `fsguard @ git+https://github.com/johnnyjack123/fsguard@v0.1.0#subdirectory=python` | Renovate PR |
| CMake | `FetchContent_Declare(... GIT_TAG v0.1.0 SOURCE_SUBDIR cpp)` | Renovate PR |
| pub | `fsguard: {git: {url: …/fsguard, path: dart, ref: v0.1.0}}` | Renovate PR, then `dart pub upgrade fsguard` |
| NuGet | `<PackageReference Include="Fsguard" Version="0.1.0" />` + the release's `.nupkg` in a local source | Renovate PR; CI downloads the `.nupkg` of the pinned version before `dotnet restore` |

**While this repository is private**, other repositories need a token with read access to it:
installs via git use your git credentials locally, CI needs a fine-grained token (stored as
`FSGUARD_TOKEN`), Renovate's app must be installed on both repositories, and the composite action
can only be used after enabling *Settings → Actions → Access* for your repositories. Making the
repository public removes all of that and also makes the macOS and Windows-on-Arm CI jobs free.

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
creates the GitHub release.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
