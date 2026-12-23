# fsguard specification

Version 1 of the fsguard behaviour. Every implementation (Rust, Python, Node.js, C++) follows this
document; the shared conformance suite in `conformance/` turns it into executable checks. Where an
implementation cannot meet a requirement on a platform, the README's guarantee table says so.

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose and threat model

fsguard keeps a program's file-system access inside the locations the program registered. It
protects against **bugs in the program's own code**: a wrong path, an empty variable that turns
`base + "/" + name` into `/`, an unchecked file name from a ZIP archive or a network message, a
recursive delete that walks into a link, a race between checking a path and using it.

It is **not** a security boundary against malicious code in the same process. Code that wants to
bypass the guard can call the operating system directly. The optional kernel sandbox (section 11)
narrows that gap where the platform offers one.

## 2. Concepts

**Guard.** An object that holds a policy and performs every file operation. It denies by default:
a fresh guard without roots allows nothing.

**Root.** A registered location: a directory (covering everything below it) or a single file
(covering exactly that file). Each root has:

| field | meaning | default |
|---|---|---|
| `path` | the location; MUST exist when it is registered, unless `create` is true | required |
| `perms` | the permission set (section 3) | read-only |
| `name` | unique identifier used in errors, events and `remove_root` | the canonical path |
| `deny` | glob patterns relative to the root that are never touched (section 5) | none |
| `quota_bytes` | upper bound for the total size of regular files below the root (section 10.4) | none |
| `create` | create the directory (and its missing parents) at registration | false |
| `backup` | keep a `.bak` copy of a file before `write` overwrites it (section 10.3) | false |

At registration the root path is resolved completely (all links followed) to its **canonical
path**. Links at or above a root are therefore allowed; everything below the canonical path is
subject to the rules of section 4.

Roots MAY nest. **The most specific root decides**: a path is governed by the registered root with
the longest canonical path that contains it. Permissions are never merged across roots. This lets a
program carve a read-only exception out of a read-write tree.

Registering a root whose canonical path or name equals an existing root's is an `invalid-policy`
error. `remove_root(name)` unregisters a root; an unknown name is an `invalid-policy` error.

## 3. Permissions

| permission | allows |
|---|---|
| `read` | read file contents, list directories, query metadata and existence |
| `create` | create files and directories that do not exist yet |
| `modify` | change the contents of existing files (overwrite, truncate, append) |
| `delete` | delete files, links and directories |
| `rename` | move or rename an entry away from its current location |

Presets: **read-only** = `{read}`; **read-write** = `{read, create, modify, delete, rename}`.

Least privilege is the documented default: grant `read` unless the program must write, and never
grant `delete` or `rename` without a reason.

### 3.1 Required permissions per operation

`T` is the resolved target, `S` the resolved source, `D` the resolved destination. "Replaces"
means the target exists and the call allows overwriting it (`overwrite` true, the default for
`write`); a call that does not allow overwriting needs only `create` and then fails with
`already-exists` if the target exists.

| operation | requires |
|---|---|
| `read`, `read_text` | `read` on T |
| `write` | `modify` on T if it replaces T, otherwise `create` |
| `append` | `modify` on T if T exists, otherwise `create` |
| `create_dir` | `create` on every directory it creates (with `exist_ok` on an existing directory: `create` on T) |
| `list_dir` | `read` on T |
| `metadata`, `exists` | `read` on T |
| `copy` | `read` on S; `modify` on D if it replaces D, otherwise `create` |
| `rename` | `rename` on S; `modify` on D if it replaces D, otherwise `create` |
| `delete_file`, `delete_dir` | `delete` on T |
| `delete_tree` | `delete` on T and on every entry below it, each judged by its own most specific root |
| `open` mode `r` | `read` |
| `open` mode `w` | `modify` if T exists, otherwise `create` |
| `open` mode `a` | `modify` if T exists, otherwise `create` |
| `open` mode `x` | `create` |
| `open` mode `r+` | `read` and `modify` |
| `temp_file`, `temp_dir` | `create` in the temp root (always granted, section 10.6) |

## 4. Path resolution

Every path argument goes through the same pipeline before any decision. The pipeline is the heart
of fsguard; implementations MUST follow the order below because the order decides which error code
is reported when several apply.

### 4.1 Shape validation (no file-system access)

1. An empty path, or a path containing a NUL character, is rejected: `invalid-path`.
2. **Windows only:**
   1. `\\.\…`, `//./…`, `\??\…` and `\\?\GLOBALROOT…` address the device namespace:
      `device-namespace`.
   2. A verbatim prefix is unwrapped: `\\?\X:\rest` becomes `X:\rest`, `\\?\UNC\server\share\rest`
      becomes `\\server\share\rest`. Any other `\\?\` form: `device-namespace`.
   3. `/` is treated as `\`.
   4. A drive-relative path (`C:foo`) or a rooted path without a drive (`\foo`): `ambiguous-path`.
   5. A UNC path needs a server and a share (`\\server\share`), otherwise `invalid-path`.
   6. Every component of the path as given (not the components the current directory contributes
      to a relative path), except `.` and `..`, is checked in this order:
      - contains a character below U+0020 or one of `< > " | ? *`: `invalid-path`;
      - contains `:` (an NTFS alternate data stream such as `a.txt:secret` or `a.txt::$DATA`):
        `alternate-data-stream`;
      - ends with `.` or a space, which Windows silently strips: `trailing-dot-or-space`;
      - is a reserved device name: the part before the first `.`, with trailing spaces removed,
        compared case-insensitively against `CON PRN AUX NUL COM0`–`COM9` `LPT0`–`LPT9`
        `COM¹ COM² COM³ LPT¹ LPT² LPT³ CONIN$ CONOUT$`: `device-name`.
3. **POSIX:** only rule 1 applies. Backslashes, colons, trailing dots and names like `CON` are
   ordinary characters.

### 4.2 Lexical normalization

A relative path is joined to the process's current directory. Then `.` and empty components are
removed and each `..` removes the preceding component (never going above the file-system root or
the UNC share). This happens **before** any file-system access, the same way Windows and Node's
`path.resolve` work: `dir/link/..` means `dir`, even on POSIX where the kernel would follow `link`.
The guard always acts on the path it computed, so check and action agree.

**Linux:** if the normalized path is `/proc` or lies below `/proc/`, it is rejected with
`proc-path` unless a registered root itself lies below `/proc`. `/proc/self/root/…`,
`/proc/self/cwd/…` and `/proc/<pid>/fd/…` are magic links that bypass normal resolution.

### 4.3 Resolution

Let `N` be the normalized path. Operations are of two kinds:

- **Entry operations** act on the directory entry itself and never follow a link in the last
  component: `metadata`, `exists`, `delete_file`, `delete_dir`, `delete_tree`, `rename` (source and
  destination), and the destination of `copy`, `write` and `append`.
- **Content operations** act on what the entry contains: `read`, `list_dir`, `open`, the source of
  `copy`, and `write`/`append` when the target exists.

Resolution is the same for both: the last component is **never** followed.

1. Let `P` be the parent of `N` and `name` its last component. (If `N` is a file-system root, `P` is
   `N` and there is no `name`.)
2. Find the deepest existing ancestor `A` of `P` (`P` itself if it exists). Existence follows links.
3. Resolve `A` completely with the platform's canonicalization (`GetFinalPathNameByHandleW` on
   Windows, `realpath(3)` on POSIX), which follows every link and expands 8.3 short names. On macOS
   the result MUST carry the on-disk letter case (see the implementation notes).
4. The resolved path is `C = canonical(A) + (P minus A) + name`.
5. **Windows and macOS:** if an entry exists at `C` (checked without following a link), its last
   component is replaced by the name stored in the directory. Otherwise an 8.3 short name
   (`SECRET~1` for `secretstuff`) or, on a case-insensitive volume, a different letter case in the
   last component would slip past deny patterns and root matching. A link in the last component is
   not followed: its own stored name is used.

Links in the intermediate components of `N` are therefore followed, and the decision is made on the
place they actually lead to. A link can never lead out of the registered roots, because the
location it leads to is what is checked. Linux: if `C` lies below `/proc`, the `proc-path` rule of
4.2 applies again.

### 4.4 Root matching

`C` is matched against the canonical root paths by whole components: `C` is inside a directory root
`R` if `C == R` or `C` starts with `R` followed by a separator. A file root matches only
`C == R`. Comparison is **case-insensitive on Windows** (ASCII letters MUST be folded, other letters
SHOULD be folded with the Unicode simple lowercase mapping) and **case-sensitive elsewhere**; on
macOS the canonical forms carry on-disk case, so case-sensitive comparison is correct for both
case-sensitive and case-insensitive volumes. The most specific matching root wins (section 2). No
match: `outside-roots`.

The part of `C` below the root, split into components, is the **relative path** used for deny
patterns.

### 4.5 Decision order

For one path the checks run in this order; the first failing check produces the error code:

1. shape validation (4.1), `proc-path` (4.2);
2. resolution (4.3), `proc-path` on `C`;
3. `outside-roots` (4.4);
4. `denied-by-pattern` (section 5);
5. `root-protected`: the operation would delete or rename a directory root itself (`delete_dir`,
   `delete_tree` without `contents_only`, `rename` source or destination), or `delete_tree`/`rename`
   would take a registered directory root below `C` with it, or a delete would move the trash
   directory (10.5) into itself;
6. `link-in-path`: the last component is a link (symlink, junction or any other name-surrogate
   reparse point) and the operation is a content operation, or `write`, `append` or `copy` would
   replace it;
7. `permission-missing` (section 3.1);
8. `hard-link`: an in-place modification (`append`, `write` with `atomic: false`, `open` in mode
   `w`, `a` or `r+`) of an existing regular file whose link count is greater than 1;
9. `quota-exceeded` (section 10.4);
10. operation-specific errors: `not-found`, `already-exists`, `is-a-directory`, `not-a-directory`,
    `directory-not-empty`, `cross-device`, `io-error`, `delete-limit-exceeded`, `marker-missing`.

For two-path operations (`copy`, `rename`) the source is checked completely before the destination.

A link that is the last component is never followed, so `delete_file(link)` deletes the link and
leaves its target alone, `rename(link, …)` moves the link, and `metadata(link)` reports kind
`link`.

## 5. Deny patterns

Each root has deny patterns; a policy's top-level `deny` list is added to every root. A path whose
relative path matches a pattern is denied for **every** operation, including `read` and `exists`.
If a pattern matches a directory, everything below it is denied as well. The root itself (empty
relative path) never matches.

Syntax (a subset of gitignore):

- `/` separates components; `\` in a pattern is also a separator.
- `*` matches any run of characters within one component, `?` exactly one character.
- `**` as a whole component matches zero or more components.
- A pattern **without** `/` (other than a trailing one) matches a component at any depth:
  `.git` matches `.git`, `sub/.git` and `a/b/.git/config`; `*.key` matches every `.key` file.
- A pattern **with** `/` is anchored at the root: `build/out` matches only `<root>/build/out`;
  a leading `/` only anchors (`/build` = `build` at the top level).
- A trailing `/` is ignored.
- Matching is **case-insensitive on every platform**. On a case-sensitive file system this denies
  more than strictly needed, which is the safe direction.

Formally: a relative path `c1/…/cn` is denied if some prefix `c1/…/ck` (1 ≤ k ≤ n) matches the
pattern, where an unanchored pattern matches a prefix if it matches its last component `ck`.

`list_dir` omits entries that are denied; for the program they do not exist.

## 6. Operations

All operations take paths as the language's native path or string type. Text is UTF-8. Data is
bytes; in dynamically typed languages a string argument is encoded as UTF-8.

### 6.1 Reading

- `read(path) -> bytes`, `read_text(path) -> string`: the whole file. A directory: `is-a-directory`.
- `list_dir(path) -> [DirEntry]`: entries of a directory, sorted by name (ordinal), without denied
  entries and without the ownership marker (10.2). `DirEntry = {name, path, kind}`. A file:
  `not-a-directory`.
- `metadata(path) -> Metadata`: `{kind, size, modified, readonly}` without following a final link.
  `kind` is `file`, `dir`, `link` or `other`; `size` is the file size in bytes and 0 for anything
  that is not a regular file.
- `exists(path) -> bool`: whether an entry exists (a dangling link exists). A path outside the
  roots is an **error**, not `false`.

### 6.2 Writing

- `write(path, data, options)`. Options: `atomic` (default true), `overwrite` (default true;
  false on an existing file gives `already-exists`), `create_parents` (default false; creates
  missing parent directories, each requiring `create`), `backup` (default: the root's setting),
  `fsync` (default true).
  - Atomic writes go to a temporary file `.<name>.fsguard-<random>.tmp` in the target's directory,
    are flushed (`fsync` true: file data, and on POSIX the directory after the rename), and are
    renamed over the target. Readers see the old or the new content, never a mix. Replacing the
    directory entry also breaks a hard link instead of writing through it. The temporary file is
    an implementation detail: it needs no extra permission and is not matched against deny
    patterns.
  - If the target is covered only by a **file root** (a grant for a single file), the guard may not
    create a sibling, so the write happens in place (truncate and write) even when `atomic` is
    true.
- `append(path, data, options)`. Option `create` (default true): create a missing file; false
  gives `not-found`.
- `create_dir(path, options)`. Options: `parents` (default false), `exist_ok` (default false;
  false on an existing directory gives `already-exists`), `marker` (default false; writes the
  ownership marker into the directory it creates, section 10.2).

### 6.3 Copy and rename

- `copy(src, dst, options)`: copies a regular file. Option `overwrite` (default false). The
  destination is written atomically like `write`. A directory as source: `is-a-directory`; a link
  as source: `link-in-path`.
- `rename(src, dst, options)`: moves a file, link or directory. Option `overwrite` (default false;
  only a file or link can be replaced, never a directory). Different volumes: `cross-device`; the
  guard never falls back to copy-and-delete.

### 6.4 Deleting

- `delete_file(path, options)`: deletes a file or link (also a directory symlink or junction, as a
  link). A directory: `is-a-directory`. Option `permanent` (section 10.5).
- `delete_dir(path, options)`: deletes an empty directory. A directory whose only entry is the
  ownership marker counts as empty. Otherwise `directory-not-empty`.
- `delete_tree(path, options) -> DeleteStats {files, dirs, bytes}`: deletes recursively. Options:
  `max_files`, `max_bytes` (default: the guard's limits), `require_marker` (default: the guard's
  setting), `contents_only` (default false: delete the children, keep the directory),
  `missing_ok` (default false: a missing path gives `not-found`; true returns zeros), `permanent`.
  - A file or link is deleted as a single entry.
  - **Never follows links**: a link inside the tree is deleted as a link; its target is untouched.
  - **Two phases.** Phase 1 walks the tree without following links and checks every entry against
    its most specific root (deny patterns, `delete`, protected roots), counting `files` (every
    non-directory entry), `dirs` (directories, including the top directory unless
    `contents_only`) and `bytes` (sizes of regular files). If any entry is denied, or a limit is
    exceeded, nothing is deleted. Phase 2 deletes bottom-up, again without following links and
    with the same per-entry checks for entries that appeared in the meantime.
  - **Circuit breaker:** more than `max_files` files or more than `max_bytes` bytes gives
    `delete-limit-exceeded`. Guard defaults: 10 000 files and 1 GiB. Raise them per call or per
    guard when a program legitimately deletes more.
  - **Ownership marker:** with `require_marker`, the top directory must contain the marker
    (10.2), otherwise `marker-missing`.
- Deleting does not depend on file attributes or modes: the guard's `delete` permission decides.
  On Windows a file with the read-only attribute is deleted like any other
  (`FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`), just as `unlink` on POSIX ignores the file's
  mode. Git object files, for example, are read-only on Windows.

### 6.5 Streams

`open(path, mode) -> handle` returns the language's native file handle or stream, opened through
the guard and verified (section 8). Modes: `r` (read, must exist), `w` (truncate or create), `a`
(append, create if missing), `x` (create, must not exist: `already-exists`), `r+` (read and write,
must exist). Bindings MAY accept their native spellings (`rb`, `wb`, …). Streams are not covered
by quotas beyond the check at open time.

### 6.6 Safe join

`safe_join(base, part, …) -> path` joins untrusted relative names (from archives, URLs, user
input) below `base` without touching the file system and without consulting the policy. Each part
may contain `/` or `\`; **both are separators on every platform**, and the Windows rules apply on
every platform so that a name accepted on Linux is also safe on Windows. Every component is checked
in this order:

1. empty input: `invalid-path`; empty components and `.` are skipped;
2. a leading separator, a drive letter (`C:`), or a UNC prefix: `absolute-path`;
3. `..`: `parent-reference`;
4. the component checks of 4.1 rule 2.6 (`invalid-path`, `alternate-data-stream`,
   `trailing-dot-or-space`, `device-name`).

If no component remains (`"."`), the result is `invalid-path`. The result is `base` joined with the
components using the platform separator. The guard method `join(root_name, part, …)` uses the
root's canonical path as base.

### 6.7 Explain and check

`explain(op, path, target?) -> Decision` runs the decision pipeline (section 4.5, steps 1 to 9)
without changing anything and returns `{allowed, code, op, path, target, root, required, granted,
message}`. `code` is `allowed` or the error code; `path` and `target` are the resolved paths;
`root` is the matching root's name; `required` and `granted` list permission names in the order
`read, create, modify, delete, rename`. For `open`, `op` is `open:r`, `open:w`, `open:a`, `open:x`
or `open:r+`. For `delete_tree` only the top path is examined. Quotas are checked as if the
operation added no bytes, so `explain` reports `quota-exceeded` only when the usage already
exceeds the quota. Options are the defaults (for `write`, `overwrite` is true).

`check(op, path, target?)` raises the error that `explain` describes. It exists for paths that must
be handed to code outside the guard (a third-party library that opens files itself); the gap
between check and use is then the caller's responsibility.

## 7. Errors

Every failure is one error type carrying `code`, `op`, `path`, `target` (optional), a message of
the form `fsguard: <op> <path>: <reason>`, and the underlying OS error where there is one.
Languages MAY add subclasses or categories. Codes:

| category | codes |
|---|---|
| denied by policy | `outside-roots`, `permission-missing`, `denied-by-pattern`, `link-in-path`, `hard-link`, `proc-path`, `root-protected` |
| invalid path | `invalid-path`, `ambiguous-path`, `device-namespace`, `alternate-data-stream`, `trailing-dot-or-space`, `device-name`, `absolute-path`, `parent-reference` |
| limits | `quota-exceeded`, `delete-limit-exceeded`, `marker-missing` |
| file system | `not-found`, `already-exists`, `is-a-directory`, `not-a-directory`, `directory-not-empty`, `cross-device`, `io-error` |
| other | `race-detected`, `invalid-policy`, `unsupported`, `vetoed` |

`race-detected` means the verified handle (section 8) did not match the checked path: something
changed the file system between check and use. `op` is one of: `read`, `write`, `append`,
`create_dir`, `list_dir`, `metadata`, `exists`, `copy`, `rename`, `delete_file`, `delete_dir`,
`delete_tree`, `open`, `temp_file`, `temp_dir`, `safe_join`, `add_root`, `remove_root`,
`load_policy`, `kernel_sandbox`.

## 8. Acting on what was checked (TOCTOU)

Checking a path and then using the path text leaves a window in which a directory can be replaced
by a link. Implementations close or narrow that window as far as the platform and runtime allow,
and document the result per platform. Three levels are defined:

- **checked**: the decision is made on the resolved path, then the operation uses that path. A
  race can redirect the operation.
- **verified**: the object is opened without following a final link, the opened handle is verified
  (Windows: `GetFinalPathNameByHandleW` matches the checked path and the handle is not a
  name-surrogate reparse point; POSIX: device and inode of the handle equal those of the checked
  entry), and the operation acts through the handle. Creation is verified right after creating; on
  a mismatch the new entry is removed through its handle and `race-detected` is raised.
- **race-free**: the path is opened relative to a handle of the root, one component at a time,
  never following links (Linux `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS`, falling back to `openat` with `O_NOFOLLOW | O_DIRECTORY` per component;
  macOS the same walk, `O_NOFOLLOW_ANY` where available), and every operation acts relative to the
  verified parent handle (`openat`, `unlinkat`, `mkdirat`, `renameat`, `fstatat` with
  `AT_SYMLINK_NOFOLLOW`).

On Windows, deletes SHOULD use `SetFileInformationByHandle` with `FileDispositionInfoEx`
(`FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS`, falling back to
`FileDispositionInfo`) on a handle opened with `FILE_FLAG_OPEN_REPARSE_POINT |
FILE_FLAG_BACKUP_SEMANTICS` and verified; renames SHOULD use `FileRenameInfoEx` on the verified
source handle.

The roots themselves and their ancestors are trusted: fsguard does not defend against someone
replacing a root's parent directory.

## 9. Audit hook and dry run

### 9.1 Audit hook

`on_event(callback)` installs one hook (replacing a previous one; none clears it). It is called
synchronously, once per operation, **after the decision and before the file system is touched**,
also for denied operations. The event carries `op`, `path`, `target`, `allowed`, `code`, `root`
and `dry_run`. If the hook raises, the operation is aborted and the hook's error propagates; a
hook can therefore veto operations. In languages where the hook reports failure by returning an
error value instead of raising (Rust), the operation fails with the code `vetoed` and the hook's
message.

Every operation of sections 6.1 to 6.5 and 10.6 reports exactly one event per call, with the
operation's spec name (`read` also for `read_text`, `open` for every mode), the path the call was
given after resolution (or as given when it is rejected before resolution) and, for `copy` and
`rename`, the target. `delete_tree`, `copy` and `rename` report one event for the whole call, not one per entry;
backups and moves into the trash are part of the call and report nothing extra. `code` is
`allowed` for allowed operations. `explain`, `check`, `safe_join`, `join`, `enable_temp`, `close`
and root management (`add_root`, `remove_root`, `grant`, revoking) do not call the hook;
`temp_file` and `temp_dir` do.

### 9.2 Dry run

With the guard option `dry_run`, every operation is checked and reported to the hook as usual.
Operations that would change the file system (`write`, `append`, `create_dir`, `copy`, `rename`,
`delete_*`, `open` in a writing mode) are not performed and report success as soon as the
decision (4.5 up to `quota-exceeded`) allows them; errors that only performing would reveal
(`not-found`, `already-exists`, `is-a-directory`, `directory-not-empty` …) are not reported.
`delete_tree` runs phase 1 as usual and returns what it would delete, including its limits and
marker checks and `not-found` for a missing path unless `missing_ok`; `open` in a writing mode returns a handle to the null device. Reading, listing and metadata work normally. Temporary files and directories (10.6) are
created for real, because they live in the guard-owned temp root.

## 10. Extras

### 10.1 Scoped grants

`grant(path, perms) -> Grant` registers a root (typically a single file the user picked in a
dialog) and returns a handle that unregisters it when revoked, dropped or disposed
(`revoke()`, `Drop`, context manager, `using`/`Symbol.dispose`, RAII). Being a root, a grant is the
most specific root for its path.

### 10.2 Ownership marker

`create_dir(path, marker: true)` writes an empty file named `.fsguard-owned` into the new
directory. `delete_tree` with `require_marker` (per call, or the guard option `require_marker`)
deletes only directories that contain it, so a recursive delete pointed at the wrong directory
fails instead of wiping it. `list_dir` hides the marker.

### 10.3 Backup before overwrite

With `backup` (root option or `write` option), `write` copies an existing target to
`<target>.bak` (replacing an older backup) before overwriting it. The backup needs no extra
permission.

### 10.4 Quotas

`quota_bytes` limits the total size of regular files below a directory root. Usage is measured by
a scan (links are not followed) the first time a quota-checked operation runs for the root and is
then updated by the guard's own operations; operations whose effect on usage is not cheap to
compute (moving directories between roots) mark the usage as unknown, and the next check rescans.
`write`, `append`, `copy` and `rename` into the root fail with `quota-exceeded` if the usage after
the operation would exceed the quota (replacing a file counts the difference in size). `open` in a
writing mode fails if the usage already exceeds the quota. Changes made by other programs are only
noticed on a rescan (`refresh_usage(root_name)`).

### 10.5 Trash

With the guard option `trash_dir` (a directory inside a root that grants `create`, otherwise
`invalid-policy` when the policy is loaded; created on first use), `delete_file`, `delete_dir` and `delete_tree` move the entry into the trash directory as
`<UTC yyyymmddThhmmssZ>-<6 hex digits>-<name>` instead of deleting it, unless the call passes
`permanent: true`. The source still needs `delete`. All checks of `delete_tree` phase 1 still apply.
Moving across volumes fails with `cross-device`; nothing is deleted then. If the trash directory
lies inside the entry being deleted, or is that entry, the call fails with `root-protected` and
nothing is moved; with `permanent: true` the normal rules apply. The operating system's
recycle bin is not used: it lies outside the registered roots, and moving data there is not
reversible for the program.

### 10.6 Temp root

`enable_temp()` creates a private directory `fsguard-<random>` in the system temp directory,
registers it as a read-write root named `temp` and returns its path (calling it again returns the
same path). `temp_file(prefix, suffix)` creates an empty file there exclusively and returns its
path; `temp_dir(prefix)` creates a directory. `close()` (and the language's destructor or
finalizer, best effort) deletes the temp root and unregisters it.

### 10.7 Policy files

`from_policy(json, vars)` and `from_policy_file(path, vars)` build a guard from a JSON document
validated against `spec/policy.schema.json`:

```json
{
  "version": 1,
  "roots": [
    { "name": "data", "path": "${LOCALAPPDATA}/MyApp", "perms": "read-write", "create": true,
      "deny": [".git"], "quota_bytes": 1073741824 },
    { "name": "inbox", "path": "${HOME}/Documents/Inbox", "perms": ["read", "rename"] }
  ],
  "deny": ["*.key", "*.pem"],
  "max_delete_files": 10000,
  "max_delete_bytes": 1073741824,
  "require_marker": false,
  "dry_run": false,
  "trash_dir": "${LOCALAPPDATA}/MyApp/trash",
  "temp": false
}
```

- `version` MUST be 1. Unknown keys, wrong types, unknown permission names, duplicate names and
  missing root paths are `invalid-policy` errors.
- `perms` is `"read-only"`, `"read-write"` or a list of permission names; default `"read-only"`.
- Strings in `path` and `trash_dir` expand `${NAME}`: first from the caller's `vars`, then the
  built-ins `HOME`, `TEMP`, `CWD`; on Windows `APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA`; on POSIX
  `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME` (with their XDG
  defaults). `${env:NAME}` reads an environment variable. An unknown or unset variable is an
  `invalid-policy` error.
- A relative root path is resolved against the directory of the policy file, or the current
  directory for `from_policy`.
- `temp: true` calls `enable_temp()`.
- Programmatic equivalents exist for every key (guard options `dry_run`, `require_marker`,
  `max_delete_files`, `max_delete_bytes`, `trash_dir`).

## 11. Kernel sandbox (optional)

`apply_kernel_sandbox(restrict_reads = false) -> {applied, abi, reason}` asks the kernel to enforce
a coarse version of the policy for the rest of the process's life. It is irreversible.

- **Linux (Landlock, Rust, C++, Python, C#):** a ruleset handles the write-type rights
  (`WRITE_FILE`, `TRUNCATE` from ABI 3, `MAKE_REG`, `MAKE_DIR`, `REMOVE_FILE`, `REMOVE_DIR`, `REFER`
  from ABI 2) and, with `restrict_reads`, `READ_FILE` and `READ_DIR`. Each root grants:
  `read` → `READ_FILE`, `READ_DIR`; `create` → `MAKE_REG`, `MAKE_DIR`, and `WRITE_FILE` plus
  `REMOVE_FILE` because Landlock checks opening a new file for writing as `WRITE_FILE` and the
  rename that completes an atomic write as a removal from the temporary name; `modify` →
  `WRITE_FILE`, `TRUNCATE`, and `MAKE_REG` plus `REMOVE_FILE` because an atomic replace creates a
  temporary file and renames it over the target, which Landlock sees as a creation and a removal;
  `delete` → `REMOVE_FILE`, `REMOVE_DIR`; `rename` → `REFER`, `REMOVE_FILE`, `REMOVE_DIR`.
  `/dev/null` keeps `WRITE_FILE`. Then `PR_SET_NO_NEW_PRIVS` and `landlock_restrict_self`. So at
  kernel level a `create` root also allows overwriting and removing files; the user-space guard
  keeps the finer distinction. Implementations MUST NOT pass `O_TRUNC` when they create a new file
  (Landlock checks it as `TRUNCATE`, which a `create`-only root lacks); `O_CREAT | O_EXCL` without
  `O_TRUNC` is enough for a file that does not exist yet. Landlock restricts the
  calling thread and threads and processes it creates afterwards, so call it early, before
  starting threads. Landlock unions rules, so nested read-only roots inside a read-write root and
  deny patterns are enforced only by the user-space guard. With `restrict_reads` the program must
  register read roots for everything its runtime loads (shared libraries, interpreters, `/proc`).
  Without Landlock support the call returns `applied: false` with the reason.
- **Windows:** there is no per-process file-system sandbox a running process can apply to itself.
  AppContainer and low-integrity tokens can confine a **child** process; that is outside the scope
  of this API. The call returns `applied: false`.
- **macOS:** `sandbox_init` is deprecated and undocumented; the call returns `applied: false`.
- **Dart:** returns `applied: false`; Landlock binds the calling thread and its later children,
  and Dart isolates run on a thread pool, so no single thread can be restricted reliably.
- **C#:** Landlock as above, with the caveat that it binds the calling thread and the threads it
  starts; thread-pool threads (and so `…Async` methods) that already exist keep full rights.
- **Node.js:** no access to these system calls without a native addon; the call returns
  `applied: false`. Node's own permission model (`node --permission --allow-fs-read=…
  --allow-fs-write=…`) can be used at process start instead; the README shows how to derive the
  flags from a policy.

## 12. Implementation notes

- Canonicalization MUST expand 8.3 short names on Windows and MUST carry the on-disk letter case on
  macOS. Python's `os.path.realpath` does not fix case on macOS; use `fcntl(F_GETPATH)` on an
  opened descriptor there.
- A link is anything the platform reports as a symbolic link, plus on Windows every name-surrogate
  reparse point (`IsReparseTagNameSurrogate`: symlinks, junctions, mount points). Other reparse
  points (cloud files such as OneDrive placeholders, deduplicated files) are ordinary files.
- Windows paths longer than 260 characters SHOULD work (internally use the `\\?\` form).
- Every operation MUST be safe to call from several threads on the same guard; registering and
  removing roots MAY take a lock.
- The canonical form of a Windows path in results and errors is the DOS form (`C:\…`,
  `\\server\share\…`), not the verbatim form.

## Appendix A. Names per language

| spec | Rust | Python | Node.js | C++ | Dart | C# |
| --- | --- | --- | --- | --- | --- | --- |
| guard type | `fsguard::Guard` | `fsguard.Guard` | `Guard` | `fsguard::Guard` | `Guard` | `Fsguard.Guard` |
| `add_root` | `add_root`, `add_root_with` | `add_root(path, perms, *, name, deny, …)` | `addRoot(path, perms, opts)` | `add_root` | `addRoot(path, {perms, name, deny, …})` | `AddRoot(path, Perms, RootOptions)` |
| `read` / `read_text` | `read`, `read_to_string` | `read_bytes`, `read_text` | `read`, `readText` (+ `…Sync`) | `read`, `read_text` | `read`, `readText` | `Read`, `ReadText` (+ `…Async`) |
| `write` | `write`, `write_with` | `write(path, data, *, …)` | `write` (+ `writeSync`) | `write` | `write` | `Write`, `WriteText` |
| `append` | `append`, `append_with` | `append` | `append` | `append` | `append` | `Append`, `AppendText` |
| `create_dir` | `create_dir`, `create_dir_with` | `create_dir` | `createDir` | `create_dir` | `createDir` | `CreateDir` |
| `list_dir` | `list_dir` | `list_dir` | `listDir` | `list_dir` | `listDir` | `ListDir` |
| `metadata`, `exists` | `metadata`, `exists` | `metadata`, `exists` | `metadata`, `exists` | `metadata`, `exists` | `metadata`, `exists` | `Metadata`, `Exists` |
| `copy`, `rename` | `copy`, `rename` (+ `_with`) | `copy`, `rename` | `copy`, `rename` | `copy`, `rename` | `copy`, `rename` | `Copy`, `Rename` |
| `delete_*` | `delete_file`, `delete_dir`, `delete_tree` | same | `deleteFile`, `deleteDir`, `deleteTree` | same as Rust | same as Node.js | `DeleteFile`, `DeleteDir`, `DeleteTree` |
| `open` | `open(path, OpenMode)` → `std::fs::File` | `open(path, mode)` → file object | `open` → `FileHandle`, `openSync` → fd | `open` → `fsguard::File` | `open` → `GuardFile` | `Open` → `FileStream` |
| `safe_join` | `fsguard::safe_join`, `Guard::join` | `fsguard.safe_join`, `Guard.join` | `safeJoin`, `guard.join` | `fsguard::safe_join`, `Guard::join` | `safeJoin`, `guard.join` | `Guard.SafeJoin`, `guard.Join` |
| `explain`, `check` | `explain`, `check` | `explain`, `check` | `explain`, `check` | `explain`, `check` | `explain`, `check` | `Explain`, `Check` |
| policy | `Guard::from_policy_json`, `Guard::from_policy_file` | `Guard.from_policy`, `Guard.from_policy_file` | `Guard.fromPolicy`, `Guard.fromPolicyFile` | `Guard::from_policy_json`, `Guard::from_policy_file` | `Guard.fromPolicy`, `Guard.fromPolicyFile` | `Guard.FromPolicy`, `Guard.FromPolicyFile` |
| error | `fsguard::Error` (`code()`) | `fsguard.FsGuardError` (`.code`) | `FsGuardError` (`.code`) | `fsguard::Error` (`code()`) | `FsGuardError` (`.code`) | `FsGuardException` (`Code`, `CodeName`) |

Option names are the spec's snake_case names (camelCase in Node.js and Dart, PascalCase
properties of option objects in C#).
