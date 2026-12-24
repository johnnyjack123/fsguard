# Changelog

All notable changes to fsguard are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Releases that fix a security problem carry a
`### Security` section; `tools/check_update.py` fails builds that pin an older version.

## [Unreleased]

Version 1.0 of the specification. It closes every finding of two independent security audits of
0.1.0 (a file-system audit, F-01 to F-11, and a logic audit, L01 to L29); the decisions, vectors and
work items are listed in `docs/AUDIT-FIXES.md`. The implementations follow before the release.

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
- On Windows, in-place modifications open the file without delete sharing, so a process cannot
  remove the opened hard link between the open and the link-count check. On Linux and macOS this
  window is a documented limit (specification section 8, "Hard links on POSIX").
- POSIX modes: atomic writes keep the target's mode, copies and backups get the source's, the temp
  root is private (F-08, F-09, F-10).
- `\\?\UNC\.\…` and `\\?\UNC\?\…` are rejected as device paths (F-11).
- Strict, identical policy parsing; empty variables can no longer make the working directory or
  `/` a root (L09, L10, L21, L26).
- Asynchronous audit hooks can veto (L12); temp prefixes are validated (L13); dry run never
  touches the disk (L20); ownership markers carry a marker id and the marker name is reserved (L19).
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

### Changed

- `list_dir` entries carry the caller's spelling of the listed folder joined with the stored name;
  `canonical()` returns the resolved spelling.
- The ownership marker's content is `fsguard-owned:<marker id>` plus a line feed; markers written
  by 0.1.0 are not accepted.
- The trash needs `read` and `delete` on the source; a write with backup needs `create` or
  `modify` for the backup file.
- Policies loaded from a string accept only absolute paths; a file-system root needs
  `allow_filesystem_root`.
- Python, Node.js, Dart and C# no longer revoke grants from a finalizer; revoke them explicitly.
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

[Unreleased]: https://github.com/johnnyjack123/fsguard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/johnnyjack123/fsguard/releases/tag/v0.1.0
