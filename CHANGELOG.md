# Changelog

All notable changes to fsguard are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Releases that fix a security problem carry a
`### Security` section; `tools/check_update.py` fails builds that pin an older version.

## [Unreleased]

## [1.0.0] - 2026-12-24

Version 1.0 of the specification and of all six implementations. It closes every finding of two
independent security audits of 0.1.0 (a file-system audit, F-01 to F-11, and a logic audit, L01 to
L29), of their re-verification of the release candidate (V1-01 to V1-09, N-01 to N-04) and of a
final review (F-01 to F-07 and its follow-up notes N-1 to N-4); the decisions, vectors and work
items are listed in `docs/AUDIT-FIXES.md`. Every language passes the whole conformance suite on
Linux, macOS and Windows with an empty list of expected failures; the system-level suite lists only
the documented Node.js namespace races on macOS (D12).

### Breaking changes

- Ownership markers contain `fsguard-owned:<marker id>` plus a line feed; markers written by 0.1.0
  are not accepted. A marker counts only under its exact stored name `.fsguard-owned`
  (`delete_tree(require_marker)` reports `marker-missing` for `.FSGUARD-OWNED`; Python and Dart
  accepted it), and the name is reserved: entries with it are `denied-by-pattern` everywhere else.
- A write that makes a backup needs `read` on the file it replaces (otherwise
  `permission-missing`, nothing changes), and `create` or `modify` for the backup file. The trash
  needs `read` and `delete` on the source.
- Registering a root or grant inside an area that another root's deny patterns cover, or one whose
  patterns cover an existing root, fails with `denied-by-pattern`.
- Policies loaded from a string accept only absolute paths; a file-system root needs
  `allow_filesystem_root`; unknown keys, permissions listed twice and empty variables are
  `invalid-policy`.
- `remove_root("temp")` is refused with `invalid-policy`; `close()` removes the temp root.
- Python, Node.js, Dart and C# no longer revoke grants from a finalizer; revoke them explicitly.
- Python and Node.js: a hook that returns exactly `False`/`false` vetoes the operation (`vetoed`).
  C#: `OnEvent` rejects an `async` lambda; asynchronous hooks go through `OnEventAsync`.
- Node.js: unknown option names (`{ dryrun: true }`, `trashDir` in the constructor) throw
  `invalid-policy` naming the closest valid option, instead of being ignored. The same holds for
  the options of `applyKernelSandbox` and `nodePermissionFlags`, and `Guard.fromPolicy` and
  `fromPolicyFile` reject variables that are not strings, such as `{ dryRun: true }` passed in
  their place. `applyKernelSandbox({ required: true })` throws `unsupported`, as in Python and C#.
  Python's `Guard.from_policy` and `from_policy_file` likewise reject every variable that is not a
  string, also one the policy does not use.
- In-place modifications fail with `race-detected` when the file changed or appeared between the
  check and the open, and with `not-found` when it vanished; they never create a file the decision
  did not expect.
- Copies and backups onto a file root are written in place: they keep the file's identity and mode
  and are refused with `hard-link` through a second hard link (Node.js replaced the file). A
  missing file root that a copy or backup creates is created with `0600` and gets the source's
  permission bits before the first byte. Before, Rust, Python, C++, Dart and C# left it at `0666`
  reduced by the umask, so a `0600` source could become readable by others, and Node.js created it
  that way before setting the source's bits, which left a moment in which another local user could
  open it.
- Python: an entry that appears at a name the decision saw as missing, a link too, is
  `race-detected` for in-place modifications, as in the other languages (it was `link-in-path`).
- Node.js on Windows: in-place modifications are opened without any sharing (see below), so other
  programs get `EBUSY` while they run, and they fail with `io-error` after a short retry while
  another program has the file open.

### Security

- Roots are matched by file identity instead of path strings: in case-sensitive folders on Windows
  (Node.js), with the Kelvin sign and similar letters, and on case-insensitive Linux folders
  (vfat, exFAT, casefold, SMB) siblings of a root were reachable (F-02, F-03, L01).
- Path length limits: an overlong path no longer wraps around to a short one (L02, Dart).
- Windows volume mount points count as links, and `delete_tree` never crosses devices or mount
  points (F-01, H-06).
- Deny patterns apply inside nested roots, grants and renamed folders, fold Unicode and letter case
  against stored names, and reject unsupported glob syntax (F-06, L03, L04, L18, L26).
- Folders that contain a file root or grant are protected (L05); backups, the trash and quotas go
  through the full decision (L06, L07, L08, L16, L17, L25).
- Hard-link and file-type checks on the opened file; FIFOs and devices never block and are never
  read or written (F-05, F-07, L11, H-04). New error code `special-file`.
- On Windows, in-place modifications (`append`, `open` for writing, `write` with `atomic: false`,
  and writes, copies and backups onto a file root) open the file without delete sharing, so a
  process cannot remove the opened hard link between the open and the link-count check: Rust, C++,
  Python, Dart and C# deny deletion and renaming only; Node.js, whose libuv has no such share mode,
  opens them unshared (`UV_FS_O_EXLOCK`), so other programs cannot even read the file meanwhile,
  and another program's open handle makes Node.js retry briefly and then fail with `io-error`.
- Hard links on Linux and macOS (N-01, all six languages): in-place modifications open only the
  entry the decision saw (same identity, or created exclusively) and check the opened name again
  after the link count, on Linux under the directory's lock through `/proc/self/fd`, on macOS with
  `fcntl(F_GETPATH)` and a second lookup of the name, which must find the file with a single link.
  On Linux with `/proc` this closes the window on local file systems; on macOS, which has no such
  lock, it narrows the window to a race inside the kernel. There, on network file systems (NFS,
  SMB, FUSE), on Linux without `/proc` and on other POSIX systems a narrow window remains,
  documented in specification section 8 with its preconditions. Only a missing `/proc` skips the
  Linux check, confirmed by `/proc/self/fd` itself being absent; any other failure to read the
  paths, such as `ENAMETOOLONG` after ancestors were renamed or `ENOENT` while `/proc/self/fd`
  exists, is `race-detected` (F-01, N-4 of the final review).
- Copies and backups onto a file root no longer create a temporary file or a pin next to it, which
  wrote a full copy of the content into a folder the program never registered and failed in
  folders without write access (V1-01, N-03, Node.js).
- A backup made a file readable that its root did not allow to read (V1-02, all languages).
- Node.js no longer ignores misspelled options, which could turn `dryRun` into a real delete
  (V1-03).
- POSIX modes: atomic writes keep the target's mode, copies and backups get the source's, the temp
  root is private (F-08, F-09, F-10).
- `\\?\UNC\.\…` and `\\?\UNC\?\…` are rejected as device paths (F-11).
- Strict, identical policy parsing; empty variables can no longer make the working directory or
  `/` a root (L09, L10, L21, L26).
- Asynchronous audit hooks can veto (L12); temp prefixes are validated (L13); dry run never
  touches the disk outside the guard's own temp root (L20); ownership markers carry a marker id and
  the marker name is reserved (L19).
- `tools/bypass_scan.py` fails closed on files it cannot parse or read, scans `build/`, `out/`,
  `dist/`, `vendor/` and `third_party/`, honours allow comments only in real comments and detects
  the evasions found by the audit (L14). The lint configs in `enforce/` ban more APIs and the
  ESLint config covers TypeScript (L15).
- Release chain: assets are never replaced, releases carry checksums and build provenance,
  `tools/check_update.py` reports network errors, consumer docs pin commit SHAs (L22).

### Added

- `describe()`, `canonical(path)`, the guard option and policy key `marker_id`, the root key
  `allow_filesystem_root`.
- Test helper `assert_confined` / `check_confinement` (specification section 13) with the attack
  catalogue `conformance/confinement/catalogue.json`.
- Conformance suite: the audits' vectors, strict policy parsing, the 1.0 decisions and a generated
  permission matrix (tier 1, `conformance/vectors/`), and a system-level tier (`conformance/system/`)
  for races, mounts, special files and modes. Runners report one status line per vector, fail on
  unexplained skips and accept failures only from `conformance/expected-failures.json` (L29).
- `tools/conformance.py` (suite index, format checks, matrix, expected failures) and
  `tools/unicode/` (pinned Unicode tables for deny-pattern folding).
- The re-verification's vectors (`conformance/vectors/audit-v1.json`, the tier-2 hard-link races
  `system/race-extra/hardlink-unlink/*` on every platform and `system/race-extra/hardlink-relink/*`
  with the attacker mode `relink`), backup cases in the permission matrix, the confinement probe
  `backup/needs-read` and the capability `env-empty`.
- `conformance/system/proc_failure_probe.py`, a step of the Linux system job: for every language,
  an in-place `append` whose read of the parent's `/proc/self/fd` path (checked against the plain
  run) fails with `ENAMETOOLONG`, or with `ENOENT` while `/proc/self/fd` exists (injected with
  strace), must give `race-detected` and leave the file unchanged; only with the stat of
  `/proc/self/fd` failing too do Rust, Python, C++, Dart and C# skip the check.
  `conformance/system/create_mode_probe.py` checks with strace that a copy or backup creates a
  missing file root with `0600`. The `system` workflow's `macos_runner` input selects
  `macos-15-intel` when no arm64 runner is available.
- Documentation of the guarantees per language and platform (README "Platform guarantees" and
  "File systems", specification section 8), including the documented limit that Python, Dart and
  C# open directory handles on Windows with delete sharing.

### Changed

- `list_dir` entries carry the caller's spelling of the listed folder joined with the stored name;
  `canonical()` returns the resolved spelling.
- Names derived from a path stay valid: a `<name>.bak` over 255 units is `invalid-path` before
  anything changes, and trash names over 255 units are shortened (the extension kept), so files
  with long names can be deleted into the trash (V1-04).
- Node.js: namespace operations are race-free on Linux with `/proc` and pinned on Windows; on macOS
  they stay checked (narrowed by `/.vol`). Pins are never created next to a file root.
- `nodePermissionFlags()` is documented as covering whole roots only (L27).
- `temp_file` and `temp_dir` enable the temp root on demand in every language (Rust required
  `enable_temp` first).
- The event field `dry_run` is the guard's option on every event, reads, listings and denied
  operations included (C++ set it only for operations that change files).

## [0.1.0] - 2026-12-23

### Added

- Language-neutral specification (`spec/SPEC.md`) and JSON schema for policy files.
- Shared conformance suite: 86 vectors with 461 steps, run by every implementation against a real
  file system, including adversarial cases for symlinks, junctions, hard links, 8.3 short names,
  NTFS alternate data streams, Windows device names and namespaces, trailing dots and spaces,
  `/proc` magic links and case sensitivity.
- Implementations for Rust (crate), Python (package, 3.10+), Node.js (package, 20+, ESM and CJS),
  C++ (C++17, CMake), Dart and Flutter (package, Dart 3.5+) and C# (.NET 8+, NuGet package
  attached to each release).
- Deny-by-default guard with roots, permissions `read`, `create`, `modify`, `delete`, `rename`,
  presets read-only and read-write, nested roots where the most specific root decides, and deny
  patterns.
- Operations: read, write (atomic by default), append, create_dir, list_dir, metadata, exists,
  copy, rename, delete_file, delete_dir, delete_tree, open, temp files, safe_join, explain, check.
- `delete_tree` that never follows links, checks every entry before deleting anything, has a
  circuit breaker (files and bytes) and can require an ownership marker.
- Handle-based verification and race-free resolution where the platform allows it.
- Extras: dry run, audit hook with veto, scoped grants, backup before overwrite, per-root quotas,
  trash directory, private temp root, policy files with variables, Linux Landlock sandbox
  (Rust, C++, Python, C#).
- Enforcement configs for clippy, ruff, ESLint, clang-tidy, the Dart analyzer and the .NET
  BannedApiAnalyzers, and `tools/bypass_scan.py` for all six languages.
- `tools/check_update.py` (Cargo, npm, pip, CMake, pub and .NET pins), a composite action and
  templates for Renovate (patch releases merge automatically when CI is green), Dependabot and a
  scheduled update check.

[Unreleased]: https://github.com/johnnyjack123/fsguard/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/johnnyjack123/fsguard/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/johnnyjack123/fsguard/releases/tag/v0.1.0
