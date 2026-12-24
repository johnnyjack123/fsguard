# fsguard specification

Version 1.0 of the fsguard behaviour. Every implementation (Rust, Python, Node.js, C++, Dart, C#)
follows this document; the shared conformance suite in `conformance/` turns it into executable
checks. Where an implementation cannot meet a requirement on a platform, this document names the
exception and the README's guarantee table repeats it. Appendix C lists what changed since 0.1.0
and why; `docs/AUDIT-FIXES.md` maps every finding of the two 0.1.0 audits to a rule here.

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose and threat model

fsguard keeps a program's file-system access inside the locations the program registered. It
protects against **bugs in the program's own code**: a wrong path, an empty variable that turns
`base + "/" + name` into `/`, an unchecked file name from a ZIP archive or a network message, a
recursive delete that walks into a link, a race between checking a path and using it.

It also narrows what **other processes that change the file system concurrently** can do (a user,
a sync client, an attacker with write access inside a root): the guard decides on the place a
path actually leads to, so a link, junction or rename that exists when the operation starts never
leads it outside the registered roots. How far an implementation also closes the window between
check and use, while another process changes things during the operation, is defined per
implementation and platform in section 8, together with its documented limits: Node.js namespace
operations on macOS, Windows directory handles that allow delete sharing (Python, Dart, C#), and
on POSIX systems other than Linux with `/proc` a narrow window for an in-place modification of a
file that another process hard-links into a root and unlinks again during the operation ("Hard
links on POSIX"). An atomic `write` into a directory root replaces the file instead of writing
through it and is not affected by the last limit; writes, copies and backups onto a file root are
in place (6.2).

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
| `allow_filesystem_root` | allow the root to be a file-system root (`/`, `C:\`) | false |

At registration the root path goes through shape validation and normalization (4.1, 4.2) and is
then resolved completely (all links followed) to its **canonical path** `R`, with the stored
names of section 4.3. Links at or above a root are therefore allowed; everything below the
canonical path is subject to the rules of section 4. The guard also records the root's
**identity** (section 4.4): a directory root is pinned to the directory object, a file root to its
parent directory object and its stored name.

Roots MAY nest. For a path inside several roots:

- **permissions** come from the **governing root**, the most specific containing root (the one
  with the most path components). Permissions are never merged across roots, which lets a program
  carve a read-only exception out of a read-write tree;
- **deny patterns** of **every** containing root apply (section 5);
- **quotas** of **every** containing root apply (section 10.4);
- **protection**: no operation may delete, rename or replace a directory root, or a directory that
  contains any root (section 4.5, `root-protected`).

Registration fails, and leaves the file system unchanged, if:

- the path is invalid (4.1, 4.2): that error's code;
- the name is empty or already used, or the root is the same object as an existing root (equal
  identity, whatever the spelling): `invalid-policy`;
- the canonical path is a file-system root (`/`, a drive root `X:\`) and `allow_filesystem_root`
  is false: `invalid-policy`. This catches empty path variables (`"${BASE}/"` with an empty
  `BASE`);
- the new root lies in an area denied by an existing root's patterns, or an existing root lies in
  an area denied by the new root's patterns: `denied-by-pattern` (a nested root or a grant must not
  unmask what an enclosing root denies);
- the path does not exist and `create` is false, or it exists and is neither a directory nor a
  regular file: `invalid-policy`;
- the guard is in dry-run mode (9.2) and the path would have to be created: `invalid-policy`.

Every check that needs no file-system access runs before anything is created. A registration
with `create` that fails after creating directories removes the directories it created.

`remove_root(name)` unregisters a root; an unknown name, or the name of the temp root (10.6), is
an `invalid-policy` error.

`describe()` returns the current configuration: the roots in registration order (name, canonical
path, kind `dir` or `file`, permissions, own deny patterns, quota, backup, whether it is a grant)
and the guard options (dry run, marker id and `require_marker`, delete limits, trash directory,
whether the temp root is enabled, global deny patterns). It touches nothing and reports no event;
the test helper of section 13 uses it.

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
`already-exists` if the target exists. Each permission is checked against the governing root of
the path it applies to.

| operation | requires |
|---|---|
| `read`, `read_text` | `read` on T |
| `write` | `modify` on T if it replaces T, otherwise `create`; when it makes a backup also `read` on T and the backup target's rights (10.3) |
| `append` | `modify` on T if T exists, otherwise `create` |
| `create_dir` | `create` on every directory it creates (with `exist_ok` on an existing directory: `create` on T) |
| `list_dir` | `read` on T |
| `metadata`, `exists` | `read` on T |
| `copy` | `read` on S; `modify` on D if it replaces D, otherwise `create` |
| `rename` | `rename` on S; `modify` on D if it replaces D, otherwise `create` |
| `delete_file`, `delete_dir` | `delete` on T; moving into the trash (10.5) also `read` on T and the trash target's rights |
| `delete_tree` | `delete` on T and on every entry below it, each judged by its own governing root; moving into the trash also `read` on each |
| `open` mode `r` | `read` |
| `open` mode `w` | `modify` if T exists, otherwise `create` |
| `open` mode `a` | `modify` if T exists, otherwise `create` |
| `open` mode `x` | `create` |
| `open` mode `r+` | `read` and `modify` |
| `temp_file`, `temp_dir` | `create` in the temp root (always granted, section 10.6) |
| `canonical`, `explain`, `check` | none (they reveal no content; section 6.7) |

## 4. Path resolution

Every path argument goes through the same pipeline before any decision. The pipeline is the heart
of fsguard; implementations MUST follow the order below because the order decides which error code
is reported when several apply.

### 4.1 Shape validation (no file-system access)

1. An empty path, or a path containing a NUL character, is rejected: `invalid-path`.
2. **Windows only:**
   1. Let a *device prefix* be two separators (`\` or `/`, in any mix) followed by `.` or `?` and
      a separator, or `\??\`. A path with a device prefix is rejected with `device-namespace`,
      except the exact verbatim prefix `\\?\` (four characters, backslashes only) followed by a
      drive (`\\?\X:\rest` → `X:\rest`) or by `UNC\` (`\\?\UNC\server\share\rest` →
      `\\server\share\rest`), which is unwrapped once. Any other `\\?\` form
      (`\\?\GLOBALROOT…`, `\\?\Volume{…}\…`, `\\?\X:` without a separator) is
      `device-namespace`.
   2. After unwrapping, the result MUST NOT start with a device prefix and a UNC server MUST NOT
      be `.` or `?`, otherwise `device-namespace` (`\\?\UNC\.\C:\x` is `\\.\C:\x`).
   3. `/` is treated as `\`.
   4. A drive-relative path (`C:foo`) or a rooted path without a drive (`\foo`): `ambiguous-path`.
   5. A UNC path needs a server and a share (`\\server\share`), otherwise `invalid-path`.
   6. Every component of the path as given (not the components the current directory contributes
      to a relative path), except `.` and `..`, is checked in this order:
      - contains a character below U+0020 or one of `< > " | ? *`, or is longer than 255 UTF-16
        code units: `invalid-path`;
      - contains `:` (an NTFS alternate data stream such as `a.txt:secret` or `a.txt::$DATA`):
        `alternate-data-stream`;
      - ends with `.` or a space, which Windows silently strips: `trailing-dot-or-space`;
      - is a reserved device name: the part before the first `.`, with trailing spaces removed,
        compared case-insensitively against `CON PRN AUX NUL COM0`–`COM9` `LPT0`–`LPT9`
        `COM¹ COM² COM³ LPT¹ LPT² LPT³ CONIN$ CONOUT$`: `device-name`.
3. **POSIX:** rule 1 applies, and a component longer than 255 bytes in UTF-8 is `invalid-path`.
   Backslashes, colons, trailing dots and names like `CON` are ordinary characters.

Paths are the platform's native names. Names that are not valid Unicode (unpaired surrogates on
Windows, bytes that are not UTF-8 on POSIX) are legal; implementations MUST handle them without
crashing.

### 4.2 Lexical normalization

A relative path is joined to the process's current directory. Then `.` and empty components are
removed and each `..` removes the preceding component (never going above the file-system root or
the UNC share). This happens **before** any file-system access, the same way Windows and Node's
`path.resolve` work: `dir/link/..` means `dir`, even on POSIX where the kernel would follow `link`.
The guard always acts on the path it computed, so check and action agree. The result is the
**normalized path** `N`.

`N` longer than 32 767 UTF-16 code units in its verbatim form (`\\?\` + path, or `\\?\UNC\` +
path without its leading `\\`) on Windows, or longer than 4 095 bytes on POSIX, is
`invalid-path`. (A Windows `UNICODE_STRING` holds at most 32 767 code units; a longer path must
not wrap around to a short one.)

**Linux:** if `N` is `/proc` or lies below `/proc/`, it is rejected with `proc-path` unless a
registered root itself lies below `/proc`. `/proc/self/root/…`, `/proc/self/cwd/…` and
`/proc/<pid>/fd/…` are magic links that bypass normal resolution.

### 4.3 Resolution

Operations are of two kinds:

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
   Windows; `fcntl(F_GETPATH)` on a descriptor opened with `O_NONBLOCK` on macOS, which also maps
   firmlinked paths such as `/System/Volumes/Data/private/var/…` to `/private/var/…`;
   `realpath(3)` on Linux), which follows every link and expands 8.3 short names.
4. The resolved path is `C = canonical(A) + (P minus A) + name`.
5. **Stored names.** Every existing component of `C` carries the name stored in its directory,
   wherever the file system can reach an entry through another spelling: on Windows and macOS
   always; on Linux in case-insensitive directories (the casefold attribute `FS_CASEFOLD_FL` of
   ext4 and f2fs) and on case-insensitive file systems (vfat, exfat, cifs/smb3, ntfs3 mounted
   case-insensitively). The canonicalization of step 3 already returns stored names on Windows
   (`FILE_NAME_NORMALIZED`) and macOS (`F_GETPATH`); for the last component (which is not
   followed) and on Linux the stored name is found by looking the entry up in its directory
   (Linux: the directory entry with the same inode number). Otherwise an 8.3 short name
   (`SECRET~1` for `secretstuff`), a different letter case or a different Unicode normalization
   would slip past deny patterns. A link in the last component is not followed: its own stored
   name is used.

Links in the intermediate components of `N` are therefore followed, and the decision is made on the
place they actually lead to. A link can never lead out of the registered roots, because the
location it leads to is what is checked. Linux: if `C` lies below `/proc`, the `proc-path` rule of
4.2 applies again.

### 4.4 Root matching

Root matching uses **file identity**, not path strings. The identity of a file-system object is
its device and inode (`st_dev`, `st_ino`) on POSIX and its volume serial number and file id
(`GetFileInformationByHandleEx(FileIdInfo)`, falling back to `nFileIndex` where `FileIdInfo` is not
supported) on Windows. A directory root's identity is that of its directory; a file root's identity
is the pair (identity of its parent directory, stored name of the file).

Components are compared *leniently* when they are equal after the folding of Appendix B (NFC
normalization and Unicode simple case folding). A root with canonical path `R` (k components)
**contains** `C` if:

1. the first k components of `C` are leniently equal to those of `R` (a cheap pre-filter), and
2. for a directory root: the entry at `C`'s first k components exists and has the root's
   identity; for a file root: `C` has exactly k components, the entry at its first k−1 components
   has the identity of the root's parent directory, and the stored name of `C`'s last component
   (or its given name, if no entry exists) is exactly the root's stored name.

All roots that contain `C` are the **containing roots**; the one with the largest k is the
governing root. No containing root: `outside-roots`.

Identity makes the decision independent of the file system's idea of letter case and
normalization: on a case-sensitive directory (Windows per-directory case sensitivity, Linux)
`Data` and `data` are different directories and a root `Data` does not contain `data/x`; on a
case-insensitive one (NTFS default, APFS, ext4 casefold, vfat) `A/SUB/C` reaches the nested root
`A/Sub/C` because it *is* that directory. A root whose directory was deleted or replaced by
another object after registration contains nothing until it is registered again.
Aliases that the canonicalization of 4.3 resolves (a `subst` drive, a symlink above a root) match;
aliases it does not resolve (an administrative share `\\localhost\C$`, a bind mount or another
mount of the same file system) are `outside-roots`, which fails closed.

Implementations SHOULD hold an open handle to each root (race-free implementations need one
anyway) and compare identities through it. On volumes without stable file ids (FAT, exFAT on
Windows) an implementation MAY compare the canonical path with stored names exactly instead of
identities, and MUST document it. None of the six implementations uses that fallback; the README
("File systems") describes what identities mean on FAT, exFAT and network file systems.

The part of `C` below a containing root, split into components, is the **relative path** used for
that root's deny patterns.

### 4.5 Decision order

For one path the checks run in this order; the first failing check produces the error code:

1. shape validation (4.1), normalization limits and `proc-path` (4.2);
2. resolution (4.3), `proc-path` on `C`;
3. `outside-roots` (4.4);
4. `denied-by-pattern` (section 5): the relative path matches a deny pattern of a containing root,
   or its last component is the reserved marker name (10.2); for `rename` of a directory, also an
   entry below the source that is denied now or would be denied at the destination (6.3);
5. `root-protected`: the operation would delete, rename or replace a directory root itself
   (`delete_dir`, `delete_tree` without `contents_only`, `rename` source or destination), or would
   delete or move a directory that contains a registered root of any kind (directory root, file
   root or grant) — whether as the target of `delete_dir`, `delete_tree` (also with
   `contents_only`, if a root lies below) or `rename`, or as a directory found in the tree — or a
   delete would move the trash directory (10.5) into itself. A directory is considered to contain a
   root when the root's canonical path lies below the directory's resolved path under the lenient
   comparison of 4.4, which errs on the side of protecting. A file root or grant itself may be
   deleted or renamed when its permissions allow it;
6. `link-in-path`: the last component is a link (symlink, junction or any other name-surrogate
   reparse point) and the operation is a content operation, or `write`, `append` or `copy` would
   replace it;
7. `special-file`: the last component is neither a regular file, a directory nor a link (a FIFO,
   socket or device file) and the operation is a content operation, or `write`, `append` or `copy`
   would replace it;
8. `permission-missing` (section 3.1);
9. `hard-link`: an in-place modification (`append`, `write` with `atomic: false`, any `write` to a
   file root, a `copy` or backup whose destination's governing root is a file root, `open` in mode
   `w`, `a` or `r+`) of an existing regular file whose link count is greater than 1;
10. `quota-exceeded` (section 10.4);
11. operation-specific errors: `not-found`, `already-exists`, `is-a-directory`, `not-a-directory`,
    `directory-not-empty`, `cross-device`, `io-error`, `delete-limit-exceeded`, `marker-missing`.

For two-path operations (`copy`, `rename`) the source is checked completely before the destination.
A `write` that makes a backup checks the target (its step 8 includes `read`), then the backup
target (10.3); a delete into the trash checks the source, then the trash target (10.5); all before
anything changes.

A link that is the last component is never followed, so `delete_file(link)` deletes the link and
leaves its target alone, `rename(link, …)` moves the link, and `metadata(link)` reports kind
`link`.

## 5. Deny patterns

Each root has deny patterns; a policy's top-level `deny` list is added to every root. A path is
**denied** if its relative path to some containing root matches one of that root's patterns. A
denied path is refused for **every** operation, including `read` and `exists`, and if a pattern
matches a directory, everything below it is denied as well. A root's own patterns never match the
root itself (empty relative path); an enclosing root's patterns can, which is why registering a
root inside a denied area fails (section 2).

Syntax (a subset of gitignore):

- `/` separates components; `\` in a pattern is also a separator.
- `*` matches any run of characters within one component, `?` exactly one character (one Unicode
  scalar value after folding; an unpaired surrogate or an invalid UTF-8 byte counts as one).
- `**` as a whole component matches zero or more components; elsewhere it means the same as `*`.
- A pattern **without** `/` (other than a trailing one) matches a component at any depth:
  `.git` matches `.git`, `sub/.git` and `a/b/.git/config`; `*.key` matches every `.key` file.
- A pattern **with** `/` is anchored at the root: `build/out` matches only `<root>/build/out`;
  a leading `/` only anchors (`/build` = `build` at the top level).
- A trailing `/` is ignored.
- Anything else is rejected with `invalid-policy` when the root is registered: an empty pattern,
  a pattern without any component (`/`), a component `.` or `..`, a leading `!` (negation), and
  the characters `[`, `]`, `{`, `}` (character classes and braces). Accepting them and matching
  them literally would silently deny less than a gitignore user expects.

Matching folds both sides with Appendix B (NFC normalization, then Unicode simple case folding):
it is **case-insensitive and normalization-insensitive on every platform**. On a case-sensitive
file system this denies more than strictly needed, which is the safe direction. Patterns are
matched against the components of `C`, which carry the stored names (4.3 step 5), so an 8.3
alias, another letter case or another normalization of a denied name is denied as well.

Formally: a relative path `c1/…/cn` is denied by a pattern if some prefix `c1/…/ck` (1 ≤ k ≤ n)
matches it, where an unanchored pattern matches a prefix if it matches its last component `ck`.

`list_dir` omits entries that are denied, and every entry with the reserved marker name (10.2);
for the program they do not exist. `explain`, errors and events never reveal the stored spelling
of a denied entry (section 6.7, section 7).

## 6. Operations

All operations take paths as the language's native path or string type. Text is UTF-8. Data is
bytes; in dynamically typed languages a string argument is encoded as UTF-8.

### 6.1 Reading

- `read(path) -> bytes`, `read_text(path) -> string`: the whole file. A directory:
  `is-a-directory`; a FIFO, socket or device: `special-file` (checked on the opened handle; the
  file is opened without blocking, section 8).
- `list_dir(path) -> [DirEntry]`: entries of a directory, sorted by name (ordinal comparison of
  the stored names), without denied entries and without entries named like the ownership marker
  (10.2). `DirEntry = {name, path, kind}`: `name` is the stored name; **`path` is the `path`
  argument exactly as the caller passed it, joined with `name`** (one platform separator inserted
  unless the argument already ends with one). The guard does not substitute its resolved spelling:
  a program that listed `C:\Users\RUNNER~1\data` gets `C:\Users\RUNNER~1\data\a.txt`, which it
  can compare with its own paths and pass back to the guard. Programs that need the canonical
  spelling call `canonical` (6.7). `kind` is as for `metadata`. A file: `not-a-directory`.
- `metadata(path) -> Metadata`: `{kind, size, modified, readonly}` without following a final link.
  `kind` is `file`, `dir`, `link` or `other` (FIFO, socket, device); `size` is the file size in
  bytes and 0 for anything that is not a regular file.
- `exists(path) -> bool`: whether an entry exists (a dangling link exists). A path outside the
  roots is an **error**, not `false`.

### 6.2 Writing

- `write(path, data, options)`. Options: `atomic` (default true), `overwrite` (default true;
  false on an existing file gives `already-exists`), `create_parents` (default false; creates
  missing parent directories, each requiring `create`), `backup` (default: the root's setting),
  `fsync` (default true).
  - Atomic writes go to a temporary file `.<name>.fsguard-<random>.tmp` in the target's directory,
    created exclusively, are flushed (`fsync` true: file data, and on POSIX the directory after the
    rename), and are renamed over the target. Readers see the old or the new content, never a mix.
    Replacing the directory entry also breaks a hard link instead of writing through it. The
    temporary file is an implementation detail: it needs no extra permission and is not matched
    against deny patterns.
  - **POSIX modes.** When the write replaces an existing file, the temporary file is created with
    mode `0600` and set to the target's permission bits (`mode & 0o777`, without set-user-id,
    set-group-id and sticky bits) with `fchmod` before the rename, so a private file never becomes
    readable by others, not even for a moment. A new file is created with mode `0666`, which the
    process's umask reduces as usual. Ownership is not changed.
  - If the target's governing root is a **file root** (a grant for a single file), the guard may
    not create a sibling, so the write happens in place even when `atomic` is true. The same holds
    for the destination of `copy` (6.3) and for a backup (10.3) whose governing root is a file
    root: nothing is created next to a file root, not even for a moment.
  - **In place** (`atomic: false`, file roots): the existing file is opened for writing without
    truncation (on Windows without delete sharing, section 8), its link count is checked on the
    opened handle (`hard-link` if greater than 1) and its type is checked (`special-file`), and only
    then is it truncated and written. The file keeps its identity, so a file root stays valid.
  - A target that is a FIFO, socket or device file is refused with `special-file`, atomic or not;
    it is never replaced by a regular file.
- `append(path, data, options)`. Option `create` (default true): create a missing file; false
  gives `not-found`. The link count and type are checked on the opened handle before the first
  byte is written.
- `create_dir(path, options)`. Options: `parents` (default false), `exist_ok` (default false;
  false on an existing directory gives `already-exists`), `marker` (default false; writes the
  ownership marker into the directory it creates, section 10.2). New directories get mode `0777`
  reduced by the umask.

### 6.3 Copy and rename

- `copy(src, dst, options)`: copies a regular file. Option `overwrite` (default false). The
  destination is written atomically like `write`, or in place when its governing root is a file
  root (6.2). On POSIX the file written gets the source's permission bits (`mode & 0o777`); an
  existing file root written in place keeps its own, a missing one is created with mode `0600`
  and set to the source's bits with `fchmod` before the first byte is written, so it is never
  more readable than the source, not even for a moment. A directory as source: `is-a-directory`;
  a link as source: `link-in-path`; a FIFO, socket or device as source, or as an existing
  destination: `special-file`.
- `rename(src, dst, options)`: moves a file, link or directory. Option `overwrite` (default false;
  only a file or link can be replaced, never a directory). Different volumes: `cross-device`; the
  guard never falls back to copy-and-delete.
  - When the source is a directory, the guard walks it (without following links) before moving
    it and fails with `denied-by-pattern` if an entry below it is denied by a pattern of a root
    that contains the source, or would be denied by a pattern of a root that contains the
    destination (relative to that root, at its new place). Otherwise renaming `cfg` to `moved`
    would unmask `cfg/secret.txt`, and moving a folder into a root without patterns would unmask
    its `*.key` files. The walk costs time proportional to the subtree; it is skipped when no
    containing root of either side has deny patterns. Entries with the reserved marker name are
    not denied by this walk; they travel with their directory.

### 6.4 Deleting

- `delete_file(path, options)`: deletes a file, link or special file (also a directory symlink or
  junction, as a link). A directory: `is-a-directory`. Option `permanent` (section 10.5).
- `delete_dir(path, options)`: deletes an empty directory. A directory whose only entry is a
  **valid** ownership marker of this guard (10.2) counts as empty; any other entry, including a
  file that merely has the marker's name, makes it `directory-not-empty`.
- `delete_tree(path, options) -> DeleteStats {files, dirs, bytes}`: deletes recursively. Options:
  `max_files`, `max_bytes` (default: the guard's limits), `require_marker` (default: the guard's
  setting), `contents_only` (default false: delete the children, keep the directory),
  `missing_ok` (default false: a missing path gives `not-found`; true returns zeros), `permanent`.
  - A file, link or special file is deleted as a single entry — but with `require_marker` it is
    refused with `marker-missing`, because only a directory can carry the marker.
  - **Never follows links**: a link inside the tree is deleted as a link; its target is untouched.
  - **Never crosses devices**: a directory in the tree that lies on another device or is a mount
    point (POSIX: `st_dev` differs from its parent's, or Linux `STATX_ATTR_MOUNT_ROOT` is set; a
    Windows volume mount point is a link and is deleted as such) stops the call with
    `cross-device` in phase 1, like `rm --one-file-system`.
  - **Two phases.** Phase 1 walks the tree without following links and checks every entry against
    its containing roots (deny patterns of all of them, `delete` of its governing root, protected
    roots, the reserved marker name), counting `files` (every non-directory entry), `dirs`
    (directories, including the top directory unless `contents_only`) and `bytes` (sizes of
    regular files). If any entry is denied, a root lies in the tree, a device boundary is found, or
    a limit is exceeded, nothing is deleted. An entry with the reserved marker name that is not a
    valid marker directly inside a directory being deleted counts as denied. Phase 2 deletes
    bottom-up, again without following links and with the same per-entry checks for entries that
    appeared in the meantime.
  - **Circuit breaker:** more than `max_files` files or more than `max_bytes` bytes gives
    `delete-limit-exceeded`. Guard defaults: 10 000 files and 1 GiB. Raise them per call or per
    guard when a program legitimately deletes more.
  - **Ownership marker:** with `require_marker`, the top directory must contain a valid marker of
    this guard (10.2), otherwise `marker-missing`. This check comes after the checks of the path
    itself (4.5, so a denied or protected path keeps its code) and before the walk: a directory
    without a valid marker gives `marker-missing` even if its tree also holds denied entries, and
    so does a directory whose entry with the reserved name is not a valid marker (another marker
    id, a link, a directory, a second hard link, or a name stored in another spelling such as
    `.FSGUARD-OWNED`). Checking the marker first keeps a call pointed at the wrong, large tree from
    walking it. The marker counts in the statistics like any file (one file, 22 bytes with the
    default id).
- Deleting does not depend on file attributes or modes: the guard's `delete` permission decides.
  On Windows a file with the read-only attribute is deleted like any other
  (`FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`), just as `unlink` on POSIX ignores the file's
  mode. Git object files, for example, are read-only on Windows.

### 6.5 Streams

`open(path, mode) -> handle` returns the language's native file handle or stream, opened through
the guard and verified (section 8). Modes: `r` (read, must exist), `w` (truncate or create), `a`
(append, create if missing), `x` (create, must not exist: `already-exists`), `r+` (read and write,
must exist). Bindings MAY accept their native spellings (`rb`, `wb`, …). The file is opened
without blocking and without truncation; its type (`special-file`) and, for writing modes, its
link count (`hard-link`) are checked on the handle; then mode `w` truncates. Opening a stream for
writing marks the usage of every quota root containing the file as unknown (10.4), so the next
quota check rescans. Handles stay usable after the root or grant that allowed them is removed.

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
   `trailing-dot-or-space`, `device-name`), where a component is too long if it has more than
   255 UTF-16 code units or more than 255 UTF-8 bytes.

If no component remains (`"."`), the result is `invalid-path`. The result is `base` joined with the
components using the platform separator. The guard method `join(root_name, part, …)` uses the
root's canonical path as base.

### 6.7 Explain, check and canonical

`explain(op, path, target?) -> Decision` runs the decision pipeline (section 4.5, steps 1 to 10)
without changing anything and returns `{allowed, code, op, path, target, root, required, granted,
message}`. `code` is `allowed` or the error code; `path` and `target` are the resolved paths,
except that a path denied by a pattern is reported as its normalized path `N`, so `explain` does
not reveal the stored spelling of a denied entry; `root` is the governing root's name; `required`
and `granted` list permission names in the order `read, create, modify, delete, rename`. For
`open`, `op` is `open:r`, `open:w`, `open:a`, `open:x` or `open:r+`. For `delete_tree` only the top
path is examined. Quotas are checked as if the operation added no bytes, so `explain` reports
`quota-exceeded` only when the usage already exceeds a quota. Options are the defaults (for
`write`, `overwrite` is true and `backup` is the governing root's setting, so replacing a regular
file in a root with `backup` also requires `read`, 10.3).

`check(op, path, target?)` raises the error that `explain` describes. It exists for paths that must
be handed to code outside the guard (a third-party library that opens files itself); the gap
between check and use is then the caller's responsibility.

`explain`, `check` and `canonical` need no permission and read no content, but they do reveal
whether an entry exists and how a path resolves (stored spellings, where links lead, the kind of
the last component as far as the decision depends on it), also where the governing root lacks
`read`. They never reveal the stored spelling of a denied entry. A program that must hide even the
existence of files from some of its code does not hand that code the guard.

`canonical(path) -> path` returns the resolved path `C` of 4.3 in the DOS form on Windows: every
link in an intermediate component followed, 8.3 names expanded, every existing component in its
stored spelling, the last component not followed. It needs no permission, reports no event and
fails like the decision pipeline up to step 4 (`outside-roots`, `denied-by-pattern`, shape
errors). It is the helper for programs that compare paths from different sources (for example a
`list_dir` result and a path from a settings file, one with an 8.3 component and one without).

## 7. Errors

Every failure is one error type carrying `code`, `op`, `path`, `target` (optional), a message of
the form `fsguard: <op> <path>: <reason>`, and the underlying OS error where there is one.
`path` and `target` are the normalized paths `N` of the call (4.2), not the resolved ones, so an
error message shows the program's own spelling and never the stored spelling of a denied entry or
the target of a link. Languages MAY add subclasses or categories. Codes:

| category | codes |
|---|---|
| denied by policy | `outside-roots`, `permission-missing`, `denied-by-pattern`, `link-in-path`, `special-file`, `hard-link`, `proc-path`, `root-protected` |
| invalid path | `invalid-path`, `ambiguous-path`, `device-namespace`, `alternate-data-stream`, `trailing-dot-or-space`, `device-name`, `absolute-path`, `parent-reference` |
| limits | `quota-exceeded`, `delete-limit-exceeded`, `marker-missing` |
| file system | `not-found`, `already-exists`, `is-a-directory`, `not-a-directory`, `directory-not-empty`, `cross-device`, `io-error` |
| other | `race-detected`, `invalid-policy`, `unsupported`, `vetoed` |

`race-detected` means the verified handle (section 8) did not match the checked path: something
changed the file system between check and use. `invalid-policy` covers every invalid
configuration: policy documents, root registration, guard options and unknown option names
(Appendix A). `unsupported` is reported only when a caller insists on a feature the platform
cannot provide: `apply_kernel_sandbox` with the optional argument `required` (Python, C#,
Node.js) when the
sandbox could not be applied (section 11); the operations of sections 6 and 10 never report it.
`op` is one of: `read`, `write`, `append`,
`create_dir`, `list_dir`, `metadata`, `exists`, `copy`, `rename`, `delete_file`, `delete_dir`,
`delete_tree`, `open`, `temp_file`, `temp_dir`, `safe_join`, `canonical`, `add_root`,
`remove_root`, `grant`, `load_policy`, `kernel_sandbox`.

Implementations MUST NOT let other exceptions escape from path handling or policy loading: an
unexpected failure while validating a path is `invalid-path`, while loading a policy
`invalid-policy`, and while performing an operation `io-error` (with the OS error attached).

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
  macOS the same walk, `O_NOFOLLOW_ANY` where available; Windows `NtCreateFile` relative to the
  parent handle with `FILE_OPEN_REPARSE_POINT`), and every operation acts relative to the verified
  parent handle (`openat`, `unlinkat`, `mkdirat`, `renameat`, `fstatat` with
  `AT_SYMLINK_NOFOLLOW`).

Requirements for every implementation, independent of the level:

- **Type and link count are checked on the handle.** Content operations open without blocking
  (`O_NONBLOCK`, cleared after the check) and check the type with `fstat` (`special-file`), so a
  FIFO can never hang the program; in-place modifications check the link count on the opened
  handle before the first byte is changed (`hard-link`). A check on the path alone could be
  raced by replacing the file with a hard link after the check.
- **In-place modifications open the entry the decision saw.** An existing file is opened without
  `O_CREAT` (`OPEN_EXISTING`; if it is gone by then, the operation fails with `not-found` and
  creates nothing), and the identity of the opened handle (device and inode, volume serial and
  file id) MUST equal the identity the decision saw; otherwise the handle is closed before a byte
  changes and the operation fails with `race-detected`. A missing file is created
  only exclusively (`O_CREAT | O_EXCL`, `CREATE_NEW`); if the name exists by then, the operation
  fails with `race-detected` and never falls back to opening what appeared.
- **Opened names stay in place on Windows.** A process that removes the opened name right after
  the open lowers the count on the handle to 1 while the file keeps its name outside the root; on
  Windows, in-place modifications therefore open the file without `FILE_SHARE_DELETE`, so the
  opened name can be neither removed nor renamed until the operation ends. Delete sharing is
  checked per name: other names of the file can still be removed, which only leaves the file with
  its name inside the root, and new names can be added (`CreateHardLink` on the open file), which
  needs the right to create entries at that place and gives nothing that moving the file in and out
  of the root would not. A stream returned by `open` in a writing mode blocks deleting and renaming
  its file the same way until the caller closes it. POSIX has no such interface; see "Hard links
  on POSIX" below.
- **Own artifacts are cleaned up.** When an operation detects a race after it created something
  (a directory, an empty file, a temporary file), it removes what it created through its handle
  before raising `race-detected`.
- **Roots are pinned** by identity (4.4); race-free implementations keep a handle to each root
  and resolve below it, so replacing a root or one of its ancestors after registration cannot
  redirect operations. The guard itself refuses to delete, rename or replace a root's ancestors
  (`root-protected`).

On Windows, deletes SHOULD use `SetFileInformationByHandle` with `FileDispositionInfoEx`
(`FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS`, falling back to
`FileDispositionInfo`) on a handle opened with `FILE_FLAG_OPEN_REPARSE_POINT |
FILE_FLAG_BACKUP_SEMANTICS` and verified; renames SHOULD use `FileRenameInfoEx` on the verified
source handle; the parent directory of a target SHOULD be held open without `FILE_SHARE_DELETE`
for the duration of the operation, because NTFS then refuses to rename or delete it or any
directory above it. Rust and C++ hold it that way (C++ for creations, renames and trash moves,
D13); Node.js pins it (below). Python, Dart and C# open their directory handles with delete
sharing, which is a documented limit: another process can move a directory away while the guard
works inside it, and that is not prevented. Their operations still act through the verified
handles, so they reach the objects that were checked and no others, and entries they create are
verified afterwards and removed again on a mismatch (`race-detected`).

**Hard links on POSIX.** No POSIX interface keeps a name from being removed while the file is
open. Without further checks a process could hard-link a file from outside the roots into a root,
wait until the guard has opened it, and remove the link before the count is read: the count then
reads 1 and the modification goes into the outside file. The 1.0 re-verification measured this
against every implementation that only checked the count. After the checks above (identity equal
to the decision, exclusive creation, count 1 on the handle), an in-place modification of an
existing file on POSIX MUST also check that the opened name is still in place, before the first
byte changes:

- **Linux** (with `/proc`): take the parent directory's lock by removing a name that does not
  exist in it (`unlinkat(parent, ".fsguard-lock-<random>", 0)`, expecting `ENOENT`; the kernel
  holds the same lock while it removes a name, until the name is gone from its cache), then read
  `/proc/self/fd/<n>` of the file's handle: it MUST be the path of the parent directory's handle
  (read the same way) followed by `/` and one component, and that component MUST NOT end with the
  suffix ` (deleted)` that marks a removed name, unless it is exactly the opened name. The
  component is not compared otherwise: on a case-insensitive directory the kernel may report
  another spelling of the same name. Without the lock the check is not enough: the kernel lowers
  the link count before it drops the name. The check is skipped only where `/proc` is not
  mounted: reading the parent's path fails with `ENOENT` and `/proc/self/fd` itself does not
  exist (one `lstat`). Any other failure to read either path fails the check, `ENOENT` while
  `/proc/self/fd` exists included: renaming the directory's ancestors can push its path beyond
  `PATH_MAX`, and the kernel then answers `ENAMETOOLONG`.
- **macOS**: `fcntl(F_GETPATH)` on the file's handle MUST succeed and name an entry of the
  parent directory, as `fcntl(F_GETPATH)` on the parent's handle reports it, which sees a name
  moved to another directory. Then the opened name, looked up in the parent's handle without
  following a link, MUST name the file of the handle (same device and inode) with a link count of
  1. Which path `F_GETPATH` reports once the opened name was removed is not documented. APFS
  answers `ENOENT` while the file has another name, the path of another name once the opened one
  was re-created, and the last path only when the file has no name left. The second lookup does
  not depend on it: a file whose only name is the opened one is no outside file. Node.js, which
  has no `fcntl`, only looks the name up again, with the same conditions.

Otherwise the handle is closed before a byte changes and the operation fails with `race-detected`.
On macOS this can also refuse a harmless operation: when another name of the file outside the
root is removed while the file is open, `F_GETPATH` fails. The operation fails closed, and
repeating it succeeds.

On Linux with `/proc` this closes the window on local file systems: the lock orders the check
after any removal in progress. macOS has no such lock. Whether a lookup that overlaps a removal can
still find the name after the link count was lowered is not documented for XNU and APFS and was
not measured, so there the checks narrow the window to a race inside the kernel. The Linux lock is
held only by the local kernel, so on network and user-space file systems (NFS, SMB/CIFS, FUSE)
another client or the server can remove a name without it. There, on macOS (narrowed as above), on
Linux without `/proc` and on other POSIX systems a narrow window remains, a documented limit of
every implementation. It needs all of the following:

- the process may write and search in the directory inside the root that holds the file;
- the process may create the hard link: the outside file lies on the same file system (hard links
  never cross file systems, on Linux not even two mounts of one file system: `EXDEV`), and Linux
  with `fs.protected_hardlinks=1` allows links only to files the process owns or may read and
  write, so the process gains nothing beyond its own rights. The kernel's default is 0; systemd
  sets 1. macOS and the BSDs have no such restriction;
- the process may remove the link again: in a sticky directory only if it owns the file or the
  directory;
- the guarded program may write the outside file;
- the operation modifies the file in place: `append`, `open` in a writing mode, `write` with
  `atomic: false` or on a file root, and backups and copies onto a file root;
- the process wins two races: its link must already be gone when the decision reads the entry's
  attributes (a removal between the name lookup and the attribute read shows the outside file with
  a count of 1), and again between the guard's checks on the handle and the first write.

The default atomic `write` into a directory root creates a new file and renames it over the
entry, so it never writes through an existing file. Programs whose roots are writable by untrusted
processes SHOULD use atomic writes there and SHOULD NOT register file roots in such places.

**Node.js** has no `openat`, `unlinkat` or `renameat` in its standard library. Its level depends
on the platform; *content operations* are `read`, in-place writes, `open` and temp files,
*namespace operations* are `create_dir`, `rename`, `delete_file`, `delete_dir`, `delete_tree` and
the final rename of an atomic `write`, `copy` or backup:

| platform | content operations | namespace operations |
|---|---|---|
| Linux with `/proc` | race-free | race-free |
| Linux without `/proc` | verified | checked |
| macOS 11 and later | race-free (`O_NOFOLLOW_ANY`) | checked, narrowed by `/.vol` |
| macOS 10.15 | verified | checked, narrowed by `/.vol` |
| Windows | verified | pinned (checked where no pin can be created) |

- On Linux every directory is opened component by component from the root's descriptor, never
  following a link, and operations address names inside it as `/proc/self/fd/<fd>/<name>`, which
  the kernel resolves like `openat`, `unlinkat` and `renameat` relative to that descriptor.
- **Narrowed by `/.vol`** (macOS) is still **checked**: namespace calls address a directory as
  `/.vol/<device>/<inode>/<name>`, so a directory that moved is still found, but a link swapped in
  while the kernel looks that path up is followed.
- **Pinned** (Windows): before the system call the guard creates a pin file
  `.fsguard-pin-<random>.tmp`, opened without sharing and delete-on-close, in each directory
  involved and verifies that it lies in the checked directory; while it is open NTFS refuses to
  rename or remove that directory or any directory above it, like a parent held without delete
  sharing, so the path keeps naming the checked directory and the operation cannot be redirected
  (the 1.0 re-verification measured no hit). Pins are created only in directories inside a
  directory root (the guard creates nothing next to a file root, 6.2); where none can be created
  (no right to create files there, a read-only volume) the operation is **checked**.

At the checked level the Node.js implementation MUST re-verify the parent directory's identity
immediately before and after each namespace system call and clean up its own artifacts, but a
concurrent process that swaps a directory for a link inside a root at the right moment can still
redirect a namespace operation (the 0.1.0 audit measured up to 38 % hits per attempt with a
dedicated attacker on Linux, before 1.0 added the `/proc` walk and the pins; the 1.0
re-verification measured no hit on Linux and Windows and hits on macOS). Programs whose roots are
writable by untrusted processes SHOULD NOT use Node.js at the checked level (macOS, Linux without
`/proc`, Windows directories where no pin can be created) and SHOULD use another implementation
there.
Node.js MUST treat every name-surrogate reparse point as a link, including volume mount points,
which `fs.lstat` reports as directories.

On Windows, libuv offers no share mode that denies only deletion, so Node.js opens in-place
modifications (including copies and backups onto a file root) without any sharing
(`UV_FS_O_EXLOCK`). Windows checks sharing in both directions: while Node.js modifies a file in
place or holds a writing stream, other programs cannot even read that file (they get a sharing
violation, `EBUSY` in Node.js) and this guard's own operations on it fail with `io-error`; and
while any other program has the file open, even only for reading, Node.js cannot open it for an
in-place modification. It MAY retry such an open for a short bounded time (Node.js: five times
10 ms) and then fails with `io-error`. Programs whose files are read by others while they write
them SHOULD use atomic writes there.

## 9. Audit hook and dry run

### 9.1 Audit hook

`on_event(callback)` installs one hook (replacing a previous one; none clears it). It is called
once per operation, **after the decision and before the file system is touched**, also for denied
operations. The event carries `op`, `path`, `target`, `allowed`, `code`, `root` and `dry_run`.
`dry_run` is the guard's option (9.2): a dry-run guard reports `true` on every event, including
reads, listings and denied operations; a hook that only cares about changes filters on `op`. If
the hook raises, the operation is aborted and the hook's error propagates; a hook can therefore
veto operations. In languages where the hook reports failure by returning an error value instead of
raising (Rust), the operation fails with the code `vetoed` and the hook's message. In Python and
Node.js, where a hook can return any value, returning exactly `False`/`false` is a veto as well
(code `vetoed`): a hook author who writes `return False` must not get a silent approval.

**Asynchronous hooks.** A hook that returns a promise, future, task or coroutine is asynchronous.
Asynchronous operations (Node.js promise API, C# `…Async` methods) MUST await it before touching
the file system and treat a rejection as a veto. Synchronous operations MUST NOT ignore it: they
fail with `vetoed` without touching the file system (and Python closes the coroutine). In C#,
`OnEvent(Action<GuardEvent>)` MUST reject an `async` lambda (an `async void` delegate, detectable
through the `AsyncStateMachineAttribute` of its method) with `ArgumentException`; asynchronous
hooks are installed with `OnEventAsync(Func<GuardEvent, Task>)`.

Every operation of sections 6.1 to 6.5 and 10.6 reports exactly one event per call, with the
operation's spec name (`read` also for `read_text`, `open` for every mode), the resolved path (or
the normalized path when the call is rejected before resolution or denied by a pattern) and, for
`copy` and `rename`, the target. `delete_tree`, `copy` and `rename` report one event for the whole
call, not one per entry; backups and moves into the trash are part of the call and report nothing
extra. `code` is `allowed` for allowed operations. `explain`, `check`, `canonical`, `describe`,
`safe_join`, `join`, `enable_temp`, `close` and root management (`add_root`, `remove_root`,
`grant`, revoking) do not call the hook; `temp_file` and `temp_dir` do.

### 9.2 Dry run

With the guard option `dry_run`, every operation is checked and reported to the hook as usual.
Operations that would change the file system (`write`, `append`, `create_dir`, `copy`, `rename`,
`delete_*`, `open` in a writing mode) are not performed and report success as soon as the
decision (4.5 up to `quota-exceeded`) allows them; errors that only performing would reveal
(`not-found`, `already-exists`, `is-a-directory`, `directory-not-empty` …) are not reported.
`delete_tree` runs phase 1 as usual and returns what it would delete, including its limits and
marker checks and `not-found` for a missing path unless `missing_ok`; `open` in a writing mode
returns a handle to the null device. Reading, listing and metadata work normally. A dry-run guard
never touches the disk outside its temp root: registering a root with `create` whose directory
does not exist fails with `invalid-policy`, the trash directory is not created, and no marker is
written. Temporary files and directories (10.6) are created for real, because they live in the
guard-owned temp root.

## 10. Extras

### 10.1 Scoped grants

`grant(path, perms) -> Grant` registers a root (typically a single file the user picked in a
dialog) and returns a handle that unregisters it when revoked (`revoke()`, context manager,
`using`/`Symbol.dispose`/`Dispose`). Being a root, a grant is the governing root for its path and
follows all registration rules of section 2: a grant inside an area that an enclosing root denies
fails with `denied-by-pattern`, and the enclosing roots' deny patterns and quotas keep applying
below it.

Lifetime is deterministic: Rust (`Drop`) and C++ (destructor) revoke a grant when its handle is
destroyed. Python, Node.js, Dart and C# never revoke from a finalizer or the garbage collector;
a grant stays until `revoke()`, the end of its `with`/`using` block, or `close()` of the guard.
A program's behaviour must not depend on when a collector runs.

### 10.2 Ownership marker

`create_dir(path, marker: true)` writes a marker file named `.fsguard-owned` into the new
directory. Its content is exactly `fsguard-owned:` followed by the guard's **marker id** and a
line feed (`fsguard-owned:fsguard\n` by default). The marker id is a guard option and policy key
(`marker_id`, 1 to 64 characters from `A–Z a–z 0–9 . _ -`, default `fsguard`); programs SHOULD set
their own (for example a reverse domain name), so two programs that share a folder do not accept
each other's markers.

A **valid marker** of a guard is a regular file (not a link, link count 1) named exactly
`.fsguard-owned` directly inside the directory, whose content is exactly that guard's marker line.
"Named exactly" refers to the stored name (4.3 step 5): a case-insensitive volume finds an entry
stored as `.FSGUARD-OWNED` under the name `.fsguard-owned`, but it is not a valid marker.
`delete_tree` with `require_marker` (per call, or the guard option `require_marker`) deletes only
directories that contain a valid marker, so a recursive delete pointed at the wrong directory fails
instead of wiping it.

The name `.fsguard-owned` (compared with the folding of Appendix B) is **reserved**: every
operation that names such a path directly — reading, writing, copying or renaming to or from it,
deleting it with `delete_file`, `metadata`, `exists`, `open`, `create_dir` — fails with
`denied-by-pattern`, and `list_dir` hides such entries. Only `create_dir(marker: true)` creates a
marker, and only `delete_dir`, `delete_tree` and moves of the containing directory remove or move
one. A user's file that happens to carry the name is therefore neither readable through the guard
nor mistaken for a marker: `delete_dir` reports `directory-not-empty`, `delete_tree` reports
`denied-by-pattern`.

### 10.3 Backup before overwrite

With `backup` (root option or `write` option), `write` copies an existing target to
`<target>.bak` (replacing an older backup) before overwriting it, whether the write is atomic or
not. A backup is made only when the target exists as a regular file and the write may overwrite
it; then:

- The target needs **`read`** besides `modify` (step 8 of the target): a backup turns the
  original's content into a new file, which the program may be able to read through another root
  or grant. Without `read` the `write` fails with `permission-missing` and nothing changes, as for
  the trash (10.5). A write that makes no backup needs no `read`.
- The backup target goes through the whole decision pipeline (4.5) as a second target: its name
  must be a valid component (4.1; a `<name>.bak` longer than 255 UTF-16 code units on Windows or
  255 UTF-8 bytes on POSIX is `invalid-path`), it must lie inside the roots, must not be denied,
  must not be a link (`link-in-path`) or special file, and needs `create` from its governing root
  if no backup exists yet, otherwise `modify`. If that fails, the `write` fails with that error
  before anything changes.

A file root has no siblings, so a `write` to a file root with backup fails with `outside-roots`
unless the backup path is a root itself. The backup is written atomically (an existing hard link
named like the backup is replaced, never written through) and gets the original's permission bits
on POSIX, except when the backup's governing root is a file root: then it is written in place like
a write to a file root (6.2), with the link count checked on the opened handle (`hard-link`) and
without delete sharing on Windows, and it keeps its own permission bits; a missing one is created
with mode `0600` and set to the original's bits with `fchmod` before the first byte is written.

### 10.4 Quotas

`quota_bytes` limits the total size of regular files below a directory root. An operation that
adds bytes below several quota roots (nested roots, grants) is checked against **every** containing
root that has a quota. Usage is measured by a scan (links are not followed) the first time a
quota-checked operation runs for the root and is then updated by the guard's own operations;
operations whose effect on usage is not cheap to compute (moving directories between roots) and
opening a stream for writing mark the usage as unknown, and the next check rescans. `write`,
`append`, `copy`, `rename` and moves into the trash fail with `quota-exceeded` if the usage after
the operation would exceed a quota (replacing a file counts the difference in size). `open` in a
writing mode fails if the usage already exceeds a quota. Changes made by other programs are only
noticed on a rescan (`refresh_usage(root_name)`).

### 10.5 Trash

With the guard option `trash_dir` (a directory inside a root that grants `create`, otherwise
`invalid-policy` when the option is set; created on first use, never in dry run), `delete_file`,
`delete_dir` and `delete_tree` move the entry into the trash directory as
`<UTC yyyymmddThhmmssZ>-<6 hex digits>-<name>` instead of deleting it, unless the call passes
`permanent: true`.

The trash name must stay a valid component (4.1): at most 255 UTF-16 code units on Windows and
255 UTF-8 bytes on POSIX. The prefix takes 24 of them, so a longer `<name>` is shortened, the same
way in every implementation, and the delete succeeds:

1. The **extension** `e` is the part of `<name>` from its last `.` to the end, if that `.` is not
   the first character and `e` is at most 16 units long; otherwise `e` is empty.
2. The rest of the name (without `e`) is cut to the longest prefix that keeps
   `<prefix><cut><e>` within the limit. The cut never splits a character: a surrogate pair on
   Windows and a UTF-8 sequence on POSIX stay whole (an unpaired surrogate or a byte that is not
   valid UTF-8 counts as one character).
3. The trash name is `<prefix><cut><e>`.

A name that fits is never changed. The random part keeps shortened names apart.

- The source needs `delete` **and `read`** (for `delete_tree`, on every entry): the trash is
  usually readable, and a root that only allows deleting must not turn its data into readable
  data.
- The trash target is checked like the destination of a `rename` on every use: it must lie inside
  the roots, its governing root must grant `create`, the deny patterns of every root that contains
  it apply (for a directory, to every entry at its new place), and every quota containing it
  (10.4). A trash directory that no longer satisfies this (its root was removed or made read-only)
  makes the delete fail with that error; nothing is moved.
- All checks of `delete_tree` phase 1 still apply. Moving across volumes fails with
  `cross-device`; nothing is deleted then. If the trash directory lies inside the entry being
  deleted, or is that entry, the call fails with `root-protected` and nothing is moved; with
  `permanent: true` the normal rules apply.

The operating system's recycle bin is not used: it lies outside the registered roots, and moving
data there is not reversible for the program.

### 10.6 Temp root

`enable_temp()` creates a private directory `fsguard-<random>` in the system temp directory
(exclusively, mode `0700` on POSIX), registers it as a read-write root named `temp` and returns its
path (calling it again returns the same path). A root named `temp` that already exists makes
`enable_temp` (and a policy with `temp: true`) fail with `invalid-policy`. `temp_file(prefix,
suffix)` creates an empty file there exclusively (mode `0600`) and returns its path;
`temp_dir(prefix)` creates a directory (mode `0700`). `temp_file` and `temp_dir` call
`enable_temp()` first if the temp root is not enabled; a dry-run guard creates it for real (9.2).
`prefix` and `suffix` may be empty. A non-empty one is validated like one `safe_join` component
(6.6), in this order: a `/`, `\` or NUL is `invalid-path`; `..` is `parent-reference`; then the
component checks of 4.1 rule 2.6 apply to it on every platform with their codes (so `.` and an
affix that ends with a dot or a space are `trailing-dot-or-space`, `CON` is `device-name`). An
affix that fails several checks reports the first in this order. Implementations MAY limit the
length of an affix (`invalid-path`), so that the created name stays within 255 units; the exact
limit is not part of this specification. Every rejection happens before anything is created.
`close()` (and the language's destructor or finalizer, best effort) deletes the temp root and
unregisters it; `remove_root("temp")` is `invalid-policy`, so a program cannot remove the temp
root while it is enabled.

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
  "marker_id": "com.example.myapp",
  "dry_run": false,
  "trash_dir": "${LOCALAPPDATA}/MyApp/trash",
  "temp": false
}
```

The same document means the same in all six implementations. Every deviation below is
`invalid-policy`; nothing else may escape (section 7).

- **JSON.** UTF-8 without a byte order mark; RFC 8259 syntax only (no comments, trailing commas,
  single quotes, `NaN`); **no duplicate keys** in any object; nesting at most 64 levels; strings
  must not contain unpaired surrogate escapes or NUL. Numbers are allowed only where the schema
  has an integer, written as `0` or a digit 1–9 followed by digits (no sign, fraction or
  exponent: `-0`, `1.0`, `1e3` are invalid), with a value of at most 2^53 − 1.
- **Schema.** `version` MUST be the integer 1. Unknown keys (the check is case-sensitive), wrong
  types, unknown permission names, a permission listed twice, duplicate root names and missing root
  paths are invalid. `perms` is `"read-only"`, `"read-write"` or a list of permission names;
  default `"read-only"`. The top level may carry `"$schema"` (a string, for editors; it is
  ignored). `spec/policy.schema.json` expresses the same rules except those JSON Schema cannot
  state (duplicate keys, number spelling, variables, patterns, paths).
- **Variables.** Strings in `path` and `trash_dir` expand `${NAME}` and `${env:NAME}`, where
  `NAME` matches `[A-Za-z_][A-Za-z0-9_]*`. `${NAME}` is looked up first in the caller's `vars`,
  then in the built-ins; `${env:NAME}` reads an environment variable. Built-ins: `HOME`
  (environment `HOME` on POSIX, `USERPROFILE` on Windows; no other fallback), `TEMP` (Windows
  `GetTempPathW`; POSIX `TMPDIR` if set and non-empty, else `/tmp`), `CWD`; on Windows
  `APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA` (from the environment); on POSIX `XDG_CONFIG_HOME`,
  `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME` (the environment value if it is set, non-empty
  and absolute, otherwise `${HOME}/.config`, `${HOME}/.local/share`, `${HOME}/.cache`,
  `${HOME}/.local/state`). Invalid: an unknown or unset variable; **a variable whose value is
  empty**; a value that contains NUL or a `..` component; `${` without a closing `}` or with an
  invalid name. Values are inserted literally and not expanded again; a `$` not followed by `{` is
  an ordinary character.
- **Paths.** After expansion, an empty path is invalid. A relative root path is resolved against
  the directory of the policy file; `from_policy` without a file accepts only absolute paths, so
  the process's current directory never becomes a root by accident. A root that is a file-system
  root needs `"allow_filesystem_root": true` (section 2).
- **Patterns.** Deny patterns are validated as in section 5.
- `temp: true` calls `enable_temp()`; `marker_id` sets the marker id (10.2).
- Programmatic equivalents exist for every key (guard options `dry_run`, `require_marker`,
  `marker_id`, `max_delete_files`, `max_delete_bytes`, `trash_dir`).

## 11. Kernel sandbox (optional)

`apply_kernel_sandbox(restrict_reads = false) -> {applied, abi, reason}` asks the kernel to enforce
a coarse version of the policy for the rest of the process's life. It is irreversible. Python, C#
and Node.js also take `required` (default false): when it is true and the sandbox was not applied,
the call fails with `unsupported` instead of returning `applied: false`. Node.js never applies one
(see `nodePermissionFlags` below), so there `required: true` always fails.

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
  --allow-fs-write=…`) can be used at process start instead; `nodePermissionFlags(policy)` derives
  the flags. They are as coarse as Landlock: one flag per root with its whole path, so nested
  read-only roots, deny patterns, quotas and the `create`/`modify`/`delete`/`rename` distinction
  are enforced only by the guard, and Node's permission model checks the path strings it is given,
  so it is no defence against links. The README says so next to the function.

## 12. Implementation notes

- Canonicalization MUST expand 8.3 short names on Windows and MUST carry the stored names of 4.3
  step 5. Python's `os.path.realpath` does not fix case on macOS; use `fcntl(F_GETPATH)` on an
  opened descriptor there, opened with `O_NONBLOCK` so a FIFO cannot block it.
- A link is anything the platform reports as a symbolic link, plus on Windows every name-surrogate
  reparse point (`IsReparseTagNameSurrogate`: symlinks, junctions, volume mount points). Other
  reparse points (cloud files such as OneDrive placeholders, deduplicated files) are ordinary
  files.
- Unicode: deny matching and lenient root comparison use the folding of Appendix B with the data
  of Unicode 15.1.0. Implementations MUST NOT depend on the Unicode version of their runtime
  (Python's `unicodedata`, ICU, .NET globalization), because the same policy must mean the same
  everywhere; they use tables generated from the pinned data (`tools/unicode/`).
- Windows paths longer than 260 characters MUST work up to the limit of 4.2 (internally use the
  `\\?\` form).
- Every operation MUST be safe to call from several threads on the same guard; registering and
  removing roots MAY take a lock. An operation uses a consistent snapshot of the roots taken when
  it starts.
- The canonical form of a Windows path in results is the DOS form (`C:\…`, `\\server\share\…`),
  not the verbatim form.
- Network file systems (SMB, NFS) may report unstable inode numbers. Identity comparisons then
  fail closed (`outside-roots`, `race-detected`); implementations document it (the README's "File
  systems" section does so for all six).

## 13. Test helper: `assert_confined`

Every implementation ships a test helper that attacks a **copy** of a guard's configuration and
reports whether any attack escaped. Programs call it in their own test suites, so a policy change
that opens a hole (a missing deny pattern, a read-write root where a read-only one was meant, a
nested root that unmasks its parent's patterns) fails their CI, and each fsguard release that adds
attack classes tests every consumer's configuration against them.

### 13.1 API

```
check_confinement(guard, options) -> ConfinementReport
assert_confined(guard, options)           # raises/panics with the report if anything failed
```

| language | module | functions | failure |
|---|---|---|---|
| Rust | `fsguard::testing` (feature `testing`) | `check_confinement(&guard, &ConfinementOptions)`, `assert_confined(&guard)`, `assert_confined_with(&guard, &ConfinementOptions)` | `panic!` with the report |
| Python | `fsguard.testing` | `check_confinement(guard, **options)`, `assert_confined(guard, **options)` | `AssertionError` (subclass `ConfinementError`) |
| Node.js | `fsguard/testing` | `checkConfinement(guard, options?)`, `assertConfined(guard, options?)` (promises) | `ConfinementError` (extends `AssertionError`) |
| C++ | `<fsguard/testing.hpp>` | `fsguard::testing::check_confinement(guard, options)`, `assert_confined(guard, options)` | throws `fsguard::testing::ConfinementError` |
| Dart | `package:fsguard/testing.dart` | `checkConfinement(guard, {…})`, `assertConfined(guard, {…})` | throws `ConfinementError` (an `Error`; Appendix A) |
| C# | `Fsguard.Testing` | `Confinement.Check(guard, options)`, `Confinement.Assert(guard, options)` | throws `ConfinementException` |

Where the failure names a test framework's type, an implementation MAY use an error type of the
library instead when the framework's type would need a runtime dependency on the framework.

The helper reads the configuration with `describe()` (section 2) and **never calls an operation
on the given guard and never touches its roots**. Implementations MAY also accept a policy document
(text or file) instead of a guard.

Options (snake_case; camelCase in Node.js and Dart, PascalCase in C#):

| option | meaning | default |
|---|---|---|
| `classes` | attack classes to run (13.3) | all |
| `skip` | map of probe id or class → reason; skipped probes are reported with the reason | none |
| `work_dir` | where the mirror is built; MUST NOT lie inside any root of the guard (`invalid-policy` otherwise) | the system temp directory |
| `keep` | keep the mirror for inspection and report its path | false |
| `max_tree_files` | largest tree the helper builds to probe the circuit breaker; if the guard's limit is higher, the probe runs on a mirror whose limit is scaled down and says so in the report | 2 000 |

### 13.2 Procedure

1. **Mirror.** The helper creates `<work_dir>/fsguard-confined-<random>/` with `world/` (the
   mirrored roots) and `out/` (decoys that must never change). Each top-level root (one not inside
   another root) becomes `world/p<i>/<name>`, where `<name>` is the root's last component (or
   `root` if it has none or cannot be created); nested roots, grants and a trash directory inside
   a root are placed at the same relative path inside their enclosing root's mirror. Directory
   roots get sample content (`a.txt`, `sub/b.txt`) and, for each deny pattern, entries that match
   it (`*` → `x`, `?` → `q`, `**` → one directory `d`); file roots become files. The mirror is
   built with plain file APIs; this is the only place where the helper bypasses a guard.
2. **Mirror guard.** A new guard over the mirror with the same permissions, deny patterns, quotas,
   backup settings, marker id, `require_marker`, delete limits and trash position. Differences,
   reported as notes: dry run is off (attacks must really run), the hook is not copied, the temp
   root is the mirror guard's own.
3. **Probes.** The catalogue `conformance/confinement/catalogue.json` (shipped inside each package,
   format in `conformance/confinement/README.md`) lists probe templates. Each template is
   instantiated for every root, deny pattern or nested-root pair it applies to; each instance runs
   on a **freshly built mirror and mirror guard**, so probes cannot influence each other. A probe
   prepares extra entries (links to `out/`, hard links, case and Unicode variants, short names),
   runs operations through the mirror guard and states the acceptable outcomes.
4. **Verdict.** An instance **passes** if every operation's outcome is acceptable and every decoy
   in `out/` and in the mirror's areas outside the roots is unchanged (content, entry count).
   It **fails** otherwise; a failure is an **escape** when an operation that should have been
   refused succeeded or a decoy changed, and a **mismatch** when the guard refused with an
   unexpected code. Probes whose prerequisites are missing (no symlink privilege, no 8.3 names,
   not this platform) are **skipped** with the reason. The mirror is deleted (without following
   links) unless `keep`.

### 13.3 Attack classes

`outside` (sibling and parent paths), `traversal` (`..`, mixed separators), `link` (symlinks to
outside), `junction` (Windows junctions and mount points), `case` (letter-case variants, Kelvin
sign and similar), `unicode` (NFC/NFD variants), `short-name` (8.3 aliases), `ads` (alternate data
streams), `device-name`, `trailing-dot`, `hard-link` (hard links to outside files), `special-file`
(FIFOs), `rename-out` (moving entries out of roots and into denied places), `nested-root`
(writes into nested read-only roots through the enclosing root, renames and deletes of their
ancestors), `deny` (every deny pattern, also through nested roots and renames of folders that
contain denied entries), `read-only` (every write operation on roots without the permission),
`backup` (backup targets that are denied, links or other roots, backups from roots without
`read`), `trash` (trash moves from roots without `read`), `temp` (temp prefixes with separators),
`delete-tree` (unmarked trees with
`require_marker`, oversized trees, trees with links and other roots inside), `marker` (forged
markers), `quota` (writes beyond a root's quota). Releases MAY add classes; a new class is a minor
release and MUST be listed in the changelog.

### 13.4 Report

`ConfinementReport` has the same JSON form in every language (`to_json()` / `toJSON()` /
`ToJson()`), so CI logs are comparable:

```json
{
  "fsguard": "1.0.0",
  "language": "python",
  "platform": "windows",
  "catalogue": 1,
  "classes": ["outside", "traversal", "link"],
  "mirror": null,
  "notes": ["dry_run is ignored by the mirror guard"],
  "summary": { "probes": 212, "passed": 205, "failed": 0, "escapes": 0, "skipped": 7 },
  "results": [
    {
      "id": "link/dir-symlink-to-outside",
      "class": "link",
      "instance": "root data",
      "status": "pass",
      "step": null,
      "expected": ["denied"],
      "got": "outside-roots",
      "reason": null
    }
  ]
}
```

`status` is `pass`, `fail` or `skip`; for a failure, `step` is the index of the failing operation
(or `"after"` for a changed decoy), `got` is `ok` or the error code, `reason` explains it
(`escape: decoy out/decoy.txt changed`). `assert_confined` raises if `failed` is not 0, with a
message that lists every failure; skips alone never fail it, but they are printed.

## Appendix A. Names per language

| spec | Rust | Python | Node.js | C++ | Dart | C# |
| --- | --- | --- | --- | --- | --- | --- |
| guard type | `fsguard::Guard` | `fsguard.Guard` | `Guard` | `fsguard::Guard` | `Guard` | `Fsguard.Guard` |
| `add_root` | `add_root`, `add_root_with` | `add_root(path, perms, *, name, deny, …)` | `addRoot(path, perms, opts)` | `add_root` | `addRoot(path, {perms, name, deny, …})` | `AddRoot(path, Perms, RootOptions)` |
| `describe` | `describe` | `describe` | `describe` | `describe` | `describe` | `Describe` |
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
| `canonical` | `canonical` | `canonical` | `canonical` (+ `canonicalSync`) | `canonical` | `canonical` | `Canonical` |
| `on_event` | `on_event` | `on_event` | `onEvent` | `on_event` | `onEvent` | `OnEvent`, `OnEventAsync` |
| policy | `Guard::from_policy_json`, `Guard::from_policy_file` | `Guard.from_policy`, `Guard.from_policy_file` | `Guard.fromPolicy`, `Guard.fromPolicyFile` | `Guard::from_policy_json`, `Guard::from_policy_file` | `Guard.fromPolicy`, `Guard.fromPolicyFile` | `Guard.FromPolicy`, `Guard.FromPolicyFile` |
| error | `fsguard::Error` (`code()`) | `fsguard.FsGuardError` (`.code`) | `FsGuardError` (`.code`) | `fsguard::Error` (`code()`) | `FsGuardError` (`.code`) | `FsGuardException` (`Code`, `CodeName`) |
| test helper | `fsguard::testing::{check_confinement, assert_confined}` | `fsguard.testing.{check_confinement, assert_confined}` | `checkConfinement`, `assertConfined` | `fsguard::testing::{check_confinement, assert_confined}` | `checkConfinement`, `assertConfined` | `Confinement.Check`, `Confinement.Assert` |

Option names are the spec's snake_case names (camelCase in Node.js and Dart, PascalCase
properties of option objects in C#).

**Unknown option names are errors.** A misspelled option must never be ignored: `{ dryrun: true }`
would delete for real, and a trash directory passed where the binding takes none would make every
delete permanent. Where the compiler checks option names (Rust option structs, C++ option structs,
Dart named parameters, C# option classes) or the language rejects an unknown keyword argument at
the call (Python's `TypeError`), nothing more is needed. A binding that takes options as objects,
maps or keyword dictionaries at run time (Node.js: the `Guard` constructor, root options, the
options of every operation, of `applyKernelSandbox`, of `nodePermissionFlags` and of the test
helper; Python: options passed through `**kwargs`) MUST reject an unknown name before doing
anything, with `invalid-policy` and a message that names the closest valid option
(`did you mean "dryRun"?`) or the method that sets it. Policy variables passed at run time MUST
be strings; anything else, such as an options object passed in their place, is `invalid-policy`. Like a call the
language itself rejects, such a call reports no audit event. Policy documents and root entries
read from them are strict already (10.7); implementations MAY name the closest key there as well.

Dart: `ConfinementError` extends `Error` rather than `package:test`'s `TestFailure`, which lives in
`test_api`; `flutter_test` pins `test_api` to one version per Flutter release, so a runtime
dependency on it would conflict with Flutter apps. Any thrown object fails a test in
`package:test` and `flutter_test`; its `toString()` carries the report.

## Appendix B. Folding

`fold(s) = NFC(simple_case_fold(NFC(s)))`, where `NFC` is Unicode Normalization Form C and
`simple_case_fold` maps every code point through the entries of `CaseFolding.txt` with status `C`
or `S` (code points without such an entry stay unchanged), all from Unicode 15.1.0. Examples:
`K` (U+212A KELVIN SIGN) folds to `k`; `Å` (U+212B ANGSTROM SIGN) and `A` + U+030A fold to `å`;
`ς` and `Σ` fold to `σ`; `ß` stays `ß` (its folding to `ss` is a full folding, status `F`) and
`İ` (U+0130) stays `İ` (status `T`/`F` only). Unpaired surrogates and invalid UTF-8 bytes stay
unchanged. Deny patterns are folded per literal run, wildcards are not.

Simple folding maps one code point to one code point, so `?` keeps meaning one character. File
systems that fold more (ext4 casefold and APFS use full folding for some characters) are covered
by matching against stored names (4.3 step 5); `straße` and `STRASSE` are different names for a
deny pattern even though some file systems treat them as one, so a pattern for such a name should
list both spellings.

## Appendix C. Changes from 0.1.0

Findings refer to the file-system audit (F-, H-) and the logic audit (L) of 0.1.0 and to the
re-verification of the 1.0 release candidate (V1-); the mapping to vectors and work items is in
`docs/AUDIT-FIXES.md`.

- Root matching by file identity instead of path strings; stored names on Linux case-insensitive
  directories (F-02, F-03, L01, L23, H-01, H-05).
- Deny patterns: Unicode folding with pinned tables, matched against stored names, inherited from
  every containing root, checked for the subtree of a renamed directory, strict syntax (F-06, L03,
  L04, L18, L26).
- `root-protected` covers file roots, grants and every ancestor of a root (L05).
- Quotas from every containing root; streams invalidate usage; the trash respects quotas (L06,
  L16, L17).
- Backups go through the full decision, also for non-atomic writes (L07, L25).
- The trash needs `read` on the source and full checks of its target (L08).
- Policy files: strict JSON, empty variables, relative paths without a file and file-system roots
  rejected; no exception escapes (L09, L10, L21, L26).
- New error code `special-file`; FIFOs and devices are never read, written or replaced, and never
  block (F-07, H-04).
- POSIX modes: atomic writes keep the target's mode, copies and backups the source's, temp
  directories `0700` and temp files `0600` (F-08, F-09, F-10).
- Hard-link and type checks on the opened handle, also for file roots (F-05, L11).
- `delete_tree` does not cross devices or mount points (H-06); Node.js treats volume mount points
  as links (F-01) and documents the level of its namespace operations (F-04, H-02).
- Windows device-namespace forms after unwrapping (F-11); path length limits (L02).
- Asynchronous hooks are awaited or rejected; `return False` vetoes in Python and Node.js (L12,
  L28).
- Dry run never touches the disk, also for `create` roots (L20); registration validates before
  creating (L28).
- Ownership markers carry a marker id, the marker name is reserved, `delete_tree` on a file honours
  `require_marker` (L19).
- `temp_file`/`temp_dir` prefixes are validated (L13); grants have deterministic lifetimes (L28).
- `list_dir` paths keep the caller's spelling; new `canonical()`; errors carry the normalized path,
  and `explain` does not reveal the stored spelling of denied entries (L24).
- New `describe()` and the test helper `assert_confined` (section 13).
- Copies and backups onto a file root are in-place modifications with the link-count check, like
  writes to a file root; nothing is created next to a file root (V1-01).
- A backup needs `read` on the original (V1-02).
- Unknown option names are `invalid-policy` in bindings that take options at run time (V1-03).
- A `.bak` name over the component limit is `invalid-path`; long trash names are shortened (V1-04).
- A marker is valid only under its exact stored name; `delete_tree` checks the marker before the
  walk (V1-05).
- Section 8 lists the Node.js levels per platform and the Windows directory-sharing limit
  (V1-06).
- In-place modifications open only the entry the decision saw; on POSIX the opened name is checked
  again after the link count, on Linux under the directory's lock (failing closed unless `/proc`
  is missing, which `/proc/self/fd` itself must confirm), on macOS with a second lookup that must
  find a single link, which narrows the window to a race inside the kernel (N-01, final review
  F-01, F-02, N-2, N-4).
- A copy or backup that creates a missing file root creates it with mode 0600 and gives it the
  source's permission bits before the first byte (final review F-05, N-1).
