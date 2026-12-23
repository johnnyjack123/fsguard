# Changelog

All notable changes to fsguard are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Releases that fix a security problem carry a
`### Security` section; `tools/check_update.py` fails builds that pin an older version.

## [Unreleased]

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
