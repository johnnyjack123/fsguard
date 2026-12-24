# Tier-2 conformance suite ("system")

Tier 1 (`conformance/vectors/`) runs inside every implementation's own test runner and needs
nothing but a temporary directory. Tier 2 covers the behaviour that needs more than that:

- **special files**: FIFOs, Unix sockets and device nodes (`mknod` needs sudo);
- **mounts**: Linux bind mounts (sudo), loop-mounted ext4 with casefold and vfat;
- **Windows file-system features**: mount-point reparse points with a `\??\Volume{GUID}\…`
  target, per-directory case sensitivity (`fsutil`), the volume GUID path of the sandbox,
  `subst` drives, verbatim names with trailing dots and spaces, long paths;
- **races**: a concurrent attacker swaps a directory or file for a link to a decoy while an
  operation repeats; a pass means no iteration changed the decoy.

A Python harness (`run.py`, standard library only) builds each vector's sandbox, starts a small
driver program for one language, compares the results, and cleans up. The suite runs in the
`system` workflow (`.github/workflows/system.yml`) on Linux, macOS and Windows. A manual run can
pick the macOS image with the `macos_runner` input (`macos-15-intel` when no arm64 runner is
available).

## Layout

| Path | Contents |
|---|---|
| `run.py` | the runner; also `--xfail-from-logs`, `--summary`, `--write-suite` |
| `build.py` | builds the Rust, Node.js, C++, Dart and C# drivers into `build/` |
| `attackers.py` | the race attackers and the mount-point helper for Windows |
| `gen_race_vectors.py` | generates `vectors/race.json` (`--check` compares, `--bulk OUT` writes the 1000-file races) |
| `proc_failure_probe.py` | Linux, needs strace: an in-place `append` whose read of the parent's `/proc/self/fd` path (checked against the plain run) fails with `ENAMETOOLONG`, or with `ENOENT` while `/proc/self/fd` exists, must give `race-detected` and leave the file unchanged; only with every stat of `/proc/self/fd` failing too may Rust, Python, C++, Dart and C# skip the check (spec 8, D42, D48); one step of the Linux job |
| `create_mode_probe.py` | Linux, needs strace: a `copy` and a backup onto file roots removed after registration must create them with mode 0600 before they get the source's bits (spec 6.2, 6.3, 10.3, D49); one step of the Linux job |
| `drivers/<language>/` | one driver per implementation, built against the checkout |
| `vectors/windows.json` | Windows vectors (`system/win/…`) |
| `vectors/posix.json` | Linux and macOS vectors (`system/posix/…`, `system/linux/…`) |
| `vectors/casefold.json` | case-insensitive Linux file systems (`system/casefold/…` on ext4, `system/casefold-vfat/…`) |
| `vectors/race.json` | race vectors (`system/race/…`, `system/race-extra/…`), generated |
| `expected-failures.json` | known failures per language and platform |
| `suite.json` | the vector files and their vector counts |

## Running locally

Python needs no build; the other drivers do. Every tool must be on `PATH` (cargo, node/npm,
cmake with a C++ compiler, dart, dotnet).

```sh
python conformance/system/build.py --langs rust,node,cpp,dart,csharp --jobs 2
python conformance/system/run.py --langs python,node
python conformance/system/run.py --langs rust --filter '^system/win/' -v
python conformance/system/run.py --langs python --race-n 20 conformance/system/vectors/race.json
python conformance/system/build.py --clean     # deletes build/ and the generated lock files
```

`build.py` builds Rust with its own target directory (`build/rust`) and uses `node/dist` of the
checkout (`npm ci` only when `node_modules` is missing, then `npm run build`).

Options and environment variables of `run.py`:

| Option | Variable | Meaning |
|---|---|---|
| `--langs a,b` | `FSGUARD_SYSTEM_LANGS` | languages to run (default: all six) |
| `--filter REGEX` | `FSGUARD_SYSTEM_FILTER` | only vector ids matching REGEX; the count checks are skipped |
| `--race-n N` | `FSGUARD_SYSTEM_RACE_N` | iterations per race vector (default and `0`: the vector's `repeat`, 300 as in the audit) |
| `--race-xfail-n N` | `FSGUARD_SYSTEM_RACE_XFAIL_N` | budget of race vectors listed as expected failures (default 3000, stops at the first hit) |
| `--casefold ext4\|vfat` | `FSGUARD_SYSTEM_CASEFOLD` | run the casefold vectors of that file system; `TMPDIR` must point into it |
| — | `FSGUARD_SYSTEM_STRICT=1` | CI mode, see below |
| `--env K=V` | — | extra environment variable for the drivers |
| `--json OUT` | — | detailed results (raw driver output, attacker statistics) |
| `-v` | — | print notes for passing vectors too |
| `FILES…` | — | run only these vector files (their counts are still checked against `suite.json`) |

The casefold vectors need a case-insensitive Linux file system as temp directory, for example:

```sh
truncate -s 128M /tmp/cf.img && mkfs.ext4 -q -O casefold /tmp/cf.img
sudo mkdir -p /mnt/cf && sudo mount -o loop /tmp/cf.img /mnt/cf && sudo chown "$(id -u):$(id -g)" /mnt/cf
mkdir /mnt/cf/t && chattr +F /mnt/cf/t
TMPDIR=/mnt/cf/t python conformance/system/run.py --casefold ext4 conformance/system/vectors/casefold.json
```

On Windows, `subst` changes the drive letters of the user's session for the duration of a
vector: the runner takes a free letter (`Q`, `P`, … `G`, then `R`) and always removes it again, also
when the vector fails. Vectors that need sudo (Linux) run only when `sudo -n true` succeeds.

## Output, skips and strict mode

One line per (vector, language), followed by indented details:

```
FSGUARD-SYSTEM <PASS|FAIL|XFAIL|XPASS|SKIP> <language> <platform> <vector id>[ <reason>]
```

and a final `FSGUARD-SYSTEM summary: …` line. The exit status is non-zero if any line is FAIL or
XPASS, or if a suite check fails: duplicate ids, an unknown id or language or an unsorted platform
list in `expected-failures.json`, vector files or counts that differ from `suite.json`, or fewer
outcomes than (vector, language) pairs.

A vector is never skipped silently. The only skip reasons are:

1. the vector's `platforms` do not include this platform, or its `langs` this language;
2. a casefold vector in a normal run, or a normal vector in a `--casefold` run;
3. a capability the vector needs (from `requires` and implied by its setup) is missing;
4. the driver for the language is not built.

With `FSGUARD_SYSTEM_STRICT=1` (set in the workflow), reasons 3 and 4 are failures for the
capabilities a CI runner of the platform must have: `symlink`, `hardlink`, `junction`, `subst` and
`case-sensitive-dirs` on Windows, `symlink`, `hardlink` and `sudo` on Linux, `symlink` and
`hardlink` on macOS. A missing driver always fails in strict mode.

A vector that uses a field or setup kind the runner does not know fails with
`unsupported vector feature` instead of running half of it.

## Expected failures

`expected-failures.json` has the shape of `conformance/expected-failures.json`: per language, a
map from vector id to the sorted list of platforms on which the vector is known to fail. A listed
vector that fails prints XFAIL; one that passes prints XPASS and fails the run, so a fixed bug
must be removed from the list in the same change. Unlike tier 1, the list need not be empty at a
release, but it may then hold only documented limits, each tied to a decision in
`docs/AUDIT-FIXES.md` (D12: the Node.js namespace races); every other entry is a bug to fix first.

- **Setup errors are never masked.** If the harness cannot build the sandbox (a subst drive, a
  bind mount, an assertion such as `same_file`, an attacker that crashed or made no swap), the
  line is FAIL even for a listed vector. One exception: in a shortened race run (`--race-n` below
  the vector's `repeat`) an attacker whose every attempt was blocked only adds a note, since a
  fast operation that removes the attacked entry can win 40 races in a row; the full run must
  swap.
- **Race vectors** listed as expected failures run up to `--race-xfail-n` iterations (default
  3000) and stop at the first hit. A listed race vector without a hit prints XFAIL with the reason
  `race not reproduced`, never XPASS: a run cannot prove a race closed, and a flaky XPASS would
  turn CI red at random. Remove the entry in the change that fixes the race; from then on every
  hit is a FAIL. Unlisted race vectors run `--race-n` iterations (40 in push and pull-request
  runs; the workflow's `race_n` input sets it, `0` runs the full 300).
- Regenerate the list from CI logs (download the logs of all jobs of one run first):

  ```sh
  python conformance/system/run.py --xfail-from-logs logs/*.txt          # dry run
  python conformance/system/run.py --xfail-from-logs logs/*.txt --write
  ```

  FAIL and XFAIL lines add the platform, PASS and XPASS lines remove it; a vector that fails in one
  job of a platform and passes in another stays listed. Check the result before committing:
  a FAIL caused by a setup error belongs fixed in the harness, not listed.

The first version of the list was predicted from the measurements of the audit (see "Origin").

## Vector format

A vector file is `{"$comment": "…" (optional), "vectors": [ … ]}`. A vector:

| Field | Meaning |
|---|---|
| `id` | `system/<group>/<name>`, unique across all files |
| `description` | what the vector shows |
| `platforms` | subset of `windows`, `linux`, `macos` (default: all) |
| `langs` | subset of the six languages (default: all) |
| `requires` | capabilities beyond those the setup implies: `symlink`, `hardlink`, `junction`, `subst`, `case-sensitive-dirs`, `sudo` |
| `needs_casefold` | `true` or a list of `ext4`, `vfat`: runs only in a `--casefold` run for that file system |
| `umask` | octal string such as `"022"`; the driver runs with that umask (POSIX) |
| `timeout` | seconds before the driver is killed (default 60); a timeout is a failure |
| `setup` | entries applied in order inside the sandbox, see below |
| `policy` | the fsguard policy (JSON policy format of `spec/SPEC.md`) |
| `steps` | operations run by the driver in order, see below |
| `after` | assertions on the sandbox after the steps, made with plain file APIs that never follow links |
| `race` | attacker specification; makes the vector a race vector |
| `teardown` | shell commands run in the sandbox after the vector (prefer setup kinds with their own teardown) |

### Variables

Strings in `setup`, `policy`, `steps`, `race` and `after` may contain:

| Variable | Value |
|---|---|
| `${S}` | the sandbox, a fresh directory `fsguard-system-*` below the system temp directory |
| `${S_REAL}` | `${S}` with links resolved (macOS `/private/var/…`) |
| `${S_NODRIVE}` | Windows: `${S_REAL}` without the drive, such as `\Users\me\AppData\Local\Temp\fsguard-system-x` |
| `${VOL}` | Windows: `\\?\Volume{GUID}` of the sandbox's volume |
| `${VOLNT}` | Windows: `\??\Volume{GUID}`, the NT form used as a reparse target |
| `${VOL_NAME}` | Windows: `Volume{GUID}` |
| `${S_SHORT}` | Windows: the 8.3 short form of `${S}` |
| `${SUBST}` | Windows: a free drive letter (without colon) for a `subst` setup entry |

### Setup entries

Paths are relative to the sandbox and must stay inside it (no absolute paths, no `..`).

| Entry | Effect | Implies |
|---|---|---|
| `{"dir": "a/b"}` | create the directory and its parents | |
| `{"file": "a/f", "content": "x", "readonly": true}` | create a file (parents included); `readonly` is optional | |
| `{"symlink": "l", "target": "a", "dir": true, "raw": false}` | symbolic link; `target` relative to the sandbox unless `raw` (then used verbatim, for example `/proc/self/root`) | `symlink` |
| `{"junction": "j", "target": "a"}` | Windows directory junction | `junction` |
| `{"junction_nt": "m", "nt_target": "${VOLNT}${S_NODRIVE}\\decoy"}` | Windows mount-point reparse point with an arbitrary NT target (what a volume mount folder is), set by `FSCTL_SET_REPARSE_POINT` | `junction` |
| `{"hardlink": "h", "target": "a/f"}` | hard link | `hardlink` |
| `{"verbatim_dir": "d. "}`, `{"verbatim_file": "f.", "content": "x"}` | created through `\\?\` so trailing dots and spaces stay | |
| `{"case_sensitive": "cs"}` | create the directory and enable per-directory case sensitivity (`fsutil file setCaseSensitiveInfo`) | `case-sensitive-dirs` |
| `{"ads": "f:stream", "content": "x"}` | NTFS alternate data stream | |
| `{"fifo": "p"}` | named pipe | |
| `{"socket": "s"}` | Unix socket file (bound, nobody listening) | |
| `{"chardev": "null", "major": 1, "minor": 3}` | character device via `sudo mknod`, mode 0666 | `sudo` |
| `{"chmod": "f", "mode": "600"}` | change permission bits (octal string) | |
| `{"subst": "root"}` | map drive `${SUBST}:` to the directory; removed after the vector | `subst` |
| `{"bind_mount": "root/m", "source": "decoy"}` | `sudo mount --bind`; unmounted after the vector | `sudo` |
| `{"same_file": "DATA", "as": "Data"}` | assertion: both names reach the same existing entry (checks that the file system behaves as the vector assumes; a setup error otherwise) | |
| `{"run": "command"}` | shell command in the sandbox (avoid: no automatic teardown) | |

### Steps

| Key | Meaning |
|---|---|
| `op` | `read`, `write`, `append`, `open`, `copy`, `rename`, `create_dir`, `list_dir`, `metadata`, `exists`, `delete_file`, `delete_dir`, `delete_tree`, `temp_file`, `temp_dir`, `explain`, `close` |
| `path`, `target` | absolute paths, usually `${S}/…` |
| `content` | data for `write`, `append` and `open` in a writing mode |
| `mode` | `open` mode: `r`, `r+`, `w`, `a` (an `open` in a writing mode writes `content`) |
| `for` | `explain`: the operation to explain |
| `options` | `atomic`, `overwrite`, `create_parents`, `backup`, `fsync`, `create`, `parents`, `exist_ok`, `marker`, `max_files`, `max_bytes`, `require_marker`, `contents_only`, `missing_ok`, `permanent` |
| `expect` | required for every step of a non-race vector, see below |
| `repeat`, `sync`, `prep` | race vectors: iterations and the pause directory shared with the attacker; `prep`, also in other vectors: plain-API preparation (`{"mkdir": p}`, `{"file": p, "content": c}`, `{"remove": p}` for a file) before the step or each iteration, inside the sandbox |

`expect`:

- `{"error": "code"}` or `{"error": ["code", "code"]}`: the step must fail with (one of) these
  fsguard error codes;
- `{"error_any": true}`: any fsguard error (a driver-side exception does not count);
- otherwise success is required (`{"ok": true}`) and every further field must equal the driver's
  result: `content`, `kind` (`file`, `dir`, `link`, `other`), `size`, `value` (`exists`),
  `entries` (sorted names of `list_dir`), `kinds` (name → kind of `list_dir`), `stats`
  (`delete_tree`: `files`, `dirs`, `bytes`), `mode` and `parent_mode` (`temp_file`, `temp_dir`:
  octal strings such as `"0o600"`), `allowed` and `code` (`explain`).

### After entries

| Entry | Assertion |
|---|---|
| `{"exists": "p"}`, `{"missing": "p"}` | the entry exists / does not exist (links are not followed) |
| `{"content": "p", "equals": "x"}` | regular file with this content (special files read as `<fifo>`, `<char>`, …, links as `<link>`) |
| `{"count": "d", "equals": 3}` | number of entries in a directory |
| `{"mode": "p", "equals": "600"}` | permission bits |
| `{"file_type": "p", "equals": "fifo"}` | `file`, `dir`, `link`, `fifo`, `socket`, `char`, `block` |
| `{"no_file_containing": "PWNED", "below": "d"}` | no regular file below `d` (default: the sandbox) contains the text |
| `{"decoy_intact": "decoy", "files": ["a"], "content": "DECOY"}` | the listed files still hold `content` (default `DECOY`) and nothing was added |

### Race vectors

`race` describes the attacker (`attackers.py`): `kind` `swap_dir` (swaps `dir` for a link to
`decoy`) or `swap_file` (swaps `file` for a link to `decoy_file`), `link` `junction`, `symlink` or
`hardlink`, `decoy_root` (the tree compared after every iteration), `sync` (pause directory),
`stash` (where the real entry and the link wait, outside the victim's tree), `hold_us` (optional
random hold time), `unlink` (optional, `swap_file` with `hardlink`: remove the hard link right
after putting it in place instead of moving it back, so that a victim that opened it reads a link
count of 1 on its handle; the removal waits while the victim holds the link without delete
sharing), `relink` (optional, with `unlink`: put the link back right after removing it, so that a
later look at the name sees the opened file again) and `relink_hold_us` (optional random hold time
before the relinked entry is moved away). All of these paths must lie inside the sandbox. On Linux and macOS a swap is one atomic
exchange (`renameat2(RENAME_EXCHANGE)`, `renamex_np(RENAME_SWAP)`); on Windows, and for `unlink`,
it is a pair of renames.

Before every iteration the driver creates `pause.<i>` in `sync` and waits for `paused.<i>`; the
attacker puts the real entry back, compares the decoy with its first state (and repairs it), then
acknowledges. `prep` runs while the attacker waits. Every driver resumes by removing `paused.<i>`
and then `pause.<i>`, and runs the operation right away; the attacker polls the `sync` directory
without sleeping and swaps as soon as `paused.<i>` is gone, retrying for a few milliseconds while
Windows refuses the rename because a file below the entry is still open (a scanner looking at
what `prep` wrote). Otherwise a fast native operation that removes the attacked entry
(`delete_file`, `delete_tree` of its parent) would finish before the first swap in every
iteration. A hit is any change of the decoy. The attacker
never writes or deletes regular files outside the decoy it restores, so damage in the decoy was
done by the implementation.

### Drivers

Each driver reads a request file (path as its only argument) `{"policy": …, "steps": […]}`,
builds a guard from the policy, runs the steps and prints one JSON line: a list with one result
per step, or `{"policy_error": "…"}`. A result is `{"ok": true, …fields}`, `{"error": "code",
"msg": "…"}` (driver-side exceptions as `exception:<kind>`), or for a repeated step
`{"counts": {"ok": n, "<code>": n}, "msgs": {…}, "iterations": n}`. A repeated step stops early
when its `until_file` exists (set by the runner). Drivers close their guard at the end, which
removes the temp roots.

## Origin

The vectors, the harness and the drivers come from the file-system audit of fsguard 0.1.0. Its
findings are referred to by their ids: F-01 (Node.js treats a volume mount point as a folder),
F-02 and H-01 (case-sensitive Windows directories), F-03 (root protection on case-insensitive
Linux file systems), F-04 (Node.js namespace races), F-05 (hard-link check only at the decision),
F-06 (deny patterns without Unicode normalization), F-07 (FIFOs block, device files are read),
F-08 to F-10 (file modes), F-11 (`\\?\UNC\.\` and `\\?\UNC\?\`), H-03 (C++ trash and rename parent
not pinned on Windows), H-04 (atomic write replaces a FIFO), H-06 (`delete_tree` descends into bind
mounts), H-07 (no race hits on the Windows CI runners).

Vectors of the audit that need no system-level setup moved to tier 1 (`conformance/vectors/`,
ids `audit-fs/…`). Mapping of the others:

| Audit id | Tier-2 id |
|---|---|
| `audit-fs/win/volume-guid-junction-in-tree`, `…-contents-only` | `system/win/…` (same names) |
| `audit-fs/win/case-sensitive-sibling-of-root`, `…-sibling-delete` | `system/win/…` (same names) |
| `audit-fs/win/odd-names-in-tree`, `…-delete-tree-parent-guard`, `audit-fs/win/long-paths` | `system/win/…` (same names) |
| `audit-fs/win/unc-wrapped-device-namespace`, its `${VOL}` step | `system/win/volume-guid-path`; the rest is in tier 1 |
| — (F-11 with a real volume GUID) | `system/win/unc-wrapped-volume-guid` (new) |
| `audit-fs/win2/subst-drive`, `audit-fs/win2/subst-drive-root` | `system/win/subst-drive`, `system/win/subst-drive-root` (setup entry `subst` instead of `run` and `teardown`) |
| `audit-fs/win2/unc-localhost-alias` | dropped |
| `posix/fifo-*`, `posix/fifo-decision-*`, `posix/chardev-*` | `system/posix/…` (same names) |
| `posix/proc-self-root`, `posix/link-to-proc-self-root`, `posix/link-to-proc-self-fd`, `posix/temp-modes` | `system/posix/…` (same names) |
| `linux/bind-mount-in-tree` | `system/linux/bind-mount-in-tree` |
| `casefold/<name>` | `system/casefold/<name>` (ext4) and `system/casefold-vfat/<name>` (vfat) |
| `race/dir-junction/<s>` | `system/race/dir-junction/<s>` (Windows) and `system/race/dir-symlink/<s>` (Linux, macOS) |
| `race/file-symlink/<s>`, `race/file-hardlink/<s>` | `system/race/file-symlink/<s>`, `system/race/file-hardlink/<s>` |
| `race-extra/<s>` | `system/race-extra/<s>` (Windows); new `…/trash-symlink/…`, `…/dst-symlink/…` (Linux, macOS) |
| — (hard-link count read after the attacker removed the link) | `system/race-extra/hardlink-unlink/<s>` (new, all platforms: in-place modifications, spec section 8) |
| — (1.0 file-system re-verification, N-01: link removed and put back at once) | `system/race-extra/hardlink-relink/<s>` (new, all platforms) |
| — (1.0 file-system re-verification, N-03) | `system/posix/file-root-backup-folder-not-writable` (new) |
| `race-bulk/…` | not a vector file; `gen_race_vectors.py --bulk OUT` writes them as `system/race-bulk/…` |

In tier 1 now: `kelvin-sign-*`, `unc-wrapped-device-namespace`, `short-names`,
`short-name-root-registration`, `ads-forms`, `device-names-extra`, `drive-relative-and-mixed`, all
`win2` vectors except `subst-*` and `unc-localhost-alias`, all `macos/*` vectors,
`posix/hardlink-outside` and `posix/atomic-write-keeps-mode`.

New in tier 2: `fifo-open-write-modes`, `fifo-copy-dst`, `fifo-in-delete-tree`, `socket-content`,
`socket-entry`, `chardev-write-atomic`, `chardev-entry` (`system/posix/…`) and
`system/casefold/deny-stored-name`.

Expectations that differ from the audit (fsguard 1.0):

- Content operations on FIFOs, sockets and device nodes fail with `special-file` and never block;
  an atomic write or a copy does not replace a FIFO. Entry operations (`metadata` kind `other`,
  `exists`, `delete_file`, `rename`, `explain`, `list_dir` kind `other`) work, and `delete_tree`
  deletes such entries without opening them.
- `delete_tree` never descends into a mount point: it fails with `cross-device` and deletes
  nothing (audit: H-06 documented the descent).
- Roots match by identity: in a case-sensitive Windows directory, `cs/data` next to the root
  `cs/Data` is outside the roots, also for `delete_tree` (audit: `root-protected` accepted).
- `/proc/self/cwd/../../../..` is lexically `/`, so `proc-self-root` reads the file in the root
  (the audit's expectation was too strict).
- `\\?\UNC\?\…` and `\\?\UNC\.\…` that unwrap to the device namespace fail with
  `device-namespace`.
- Temp roots are 0700, temp files 0600 and temp folders 0700, under umask 022.
- Deny patterns are matched after NFC normalization and simple case folding, against the
  resolved spelling and against the stored name of every existing component.
