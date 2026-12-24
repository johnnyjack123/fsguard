# Conformance suite

Language-neutral test vectors for the behaviour in `spec/SPEC.md`. There are two tiers:

- **Tier 1, `vectors/`**: every implementation ships a runner that executes all files in
  `vectors/` in-process against a real file system, in a fresh temporary directory per vector.
  The runners live in each language's test suite and run in that language's CI workflow.
- **Tier 2, `system/`**: vectors that need system-level setup a test runner cannot do portably
  (FIFOs and device files, volume mount points, per-directory case sensitivity, case-folding file
  systems, `subst` drives, bind mounts, verbatim file names, races with an attacker process). A
  Python harness drives small per-language programs; see `system/README.md`. It runs in the
  `system` workflow.

`confinement/` holds the attack catalogue of the `assert_confined` test helper (spec section 13).

## Runner rules

A runner MUST:

1. Load every `vectors/*.json` file and check the file names and vector counts against
   `suite.json`. A missing, extra or changed file is a failure, so a vector cannot disappear
   unnoticed. `python tools/conformance.py suite --write` updates `suite.json` after vectors were
   added on purpose; CI checks it with `python tools/conformance.py check`.
2. Reject a vector that uses anything this document does not define (an unknown top-level key,
   setup kind, step field, operation, `expect` field or `after` kind): the vector **fails** with
   "unsupported vector feature". A runner that silently ignored an unknown field could pass a
   vector by accident (for example a `load_policy` step whose `policy_text` it never read would
   fail with `invalid-policy` for the wrong reason).
3. Skip a vector only when `platforms` excludes the current platform or a capability in
   `requires` is unavailable. Every skip is reported with its reason. With the environment
   variable `FSGUARD_CONFORMANCE_STRICT=1` (set in every CI workflow) a capability that
   `capabilities.json` lists as expected for the current platform but that is unavailable fails
   the suite instead of skipping, and an unknown capability name always fails. This closes audit
   finding L29: a runner that lost the ability to create symlinks must not stay green.
4. Run every vector, also after failures, and print one line per vector:

   ```
   FSGUARD-CONFORMANCE <STATUS> <language> <platform> <vector id>[ <reason>]
   ```

   `STATUS` is `PASS`, `FAIL`, `XFAIL`, `XPASS` or `SKIP`; `language` is `rust`, `python`,
   `node`, `cpp`, `dart` or `csharp`; `platform` is `windows`, `linux` or `macos`. The reason
   (for `FAIL`, `XFAIL`, `XPASS` and `SKIP`) is a single line.
5. Apply `expected-failures.json`: a vector listed there for the runner's language and platform
   is still run. If it fails, the result is `XFAIL` and does not fail the suite; if it passes, the
   result is `XPASS` and **fails** the suite, so the list only ever shrinks. Entries that name a
   vector id that does not exist fail the suite as well.
6. At the end, check that the number of vectors run plus skipped equals the total in
   `suite.json`, and fail if any vector had `FAIL` or `XPASS`.

A runner MAY support `FSGUARD_CONFORMANCE_FILTER=<regex>` to run only matching vector ids while
developing; it then skips the count check of rule 6 and says so.

### `expected-failures.json`

```json
{
  "rust": { "audit/F03-quota-nested-root": ["linux", "macos", "windows"] },
  "python": {}
}
```

One object per language, mapping vector ids to the sorted platforms on which the vector is known
to fail. The list documents work in progress and must be empty for a release; 1.0 ships with
every language's list empty (`docs/AUDIT-FIXES.md`).
`python tools/conformance.py xfail --from-logs <files>` rewrites it from the
`FSGUARD-CONFORMANCE` lines of CI logs (adds `FAIL`, removes `XPASS`).

### `capabilities.json`

Defines the capability names usable in `requires` and, per platform, which of them CI runners are
expected to have.

## File format

Each `vectors/*.json` file is an object with a `vectors` array. A vector:

```json
{
  "id": "links/dir-symlink-to-outside",
  "description": "A directory symlink inside a root must not lead out of it.",
  "platforms": ["windows", "linux", "macos"],
  "requires": ["symlink"],
  "setup": [
    { "dir": "root" },
    { "file": "outside/s.txt", "content": "secret" },
    { "symlink": "root/out", "target": "outside", "dir": true }
  ],
  "policy": { "version": 1, "roots": [{ "path": "${S}/root", "perms": "read-write" }] },
  "steps": [
    { "op": "read", "path": "${S}/root/out/s.txt", "expect": { "error": "outside-roots" } }
  ],
  "after": [{ "content": "outside/s.txt", "equals": "secret" }]
}
```

Top-level keys: `id` (required, unique across all files), `description`, `platforms`, `requires`,
`setup`, `policy`, `hook`, `steps` (required), `after`.

- `platforms` (optional, default all): any of `windows`, `linux`, `macos`.
- `requires` (optional): capabilities the runner detects in the sandbox (see
  `capabilities.json`):
  - `symlink`: symbolic links to files and directories can be created (Windows: developer mode or
    administrator).
  - `junction`: Windows directory junctions can be created.
  - `hardlink`: hard links can be created.
  - `shortnames`: 8.3 names exist (create `LongDirectoryName`, check that `LONGDI~1` exists).
  - `case-insensitive-fs` / `case-sensitive-fs`: create `CaseProbe`, check whether `caseprobe`
    exists.
  - `posix-modes`: POSIX permission bits can be set and read (Linux, macOS).
  - `env-empty`: the environment variable `FSGUARD_CONFORMANCE_EMPTY` is set to the empty string.
    The CI workflows set it; Windows may drop empty variables, so only Linux and macOS expect it.
- `setup` entries, all paths relative to the sandbox with `/` separators, applied in order with
  the language's plain file APIs (not through the guard):
  - `{ "dir": "a/b" }` creates the directory and its parents;
  - `{ "file": "a/f.txt", "content": "text" }` creates parents and the file (UTF-8, default
    empty); with `"readonly": true` the file then gets the read-only attribute (Windows) or mode
    `0444` (POSIX). Runners clear it again when they clean up;
  - `{ "symlink": "a/l", "target": "b", "dir": true }` creates a symbolic link to the absolute
    path of `<sandbox>/b` (`dir` tells Windows the link type);
  - `{ "junction": "a/j", "target": "b" }` creates a junction to `<sandbox>/b` (Windows);
  - `{ "hardlink": "a/h", "target": "b/f.txt" }` creates a hard link;
  - `{ "chmod": "a/f.txt", "mode": "640" }` sets the permission bits (octal string; only in
    vectors that require `posix-modes`).
- `policy` (optional): a policy document (section 10.7 of the spec). The runner loads it with
  `from_policy` and the variables `{ "S": <sandbox path> }`. Without `policy` the guard has no
  roots.
- `hook` (optional): see "Audit hook".
- `steps`: operations executed in order on the same guard.
- `after` (optional): assertions on the file system, made with plain file APIs, not following
  links:
  - `{ "exists": "rel" }`, `{ "missing": "rel" }`;
  - `{ "content": "rel", "equals": "text" }`;
  - `{ "count": "rel", "equals": 3 }`: number of entries in a directory;
  - `{ "mode": "rel", "equals": "600" }`: permission bits (`st_mode & 0o777`, octal string;
    only in vectors that require `posix-modes`).
  - `{ "names": "rel", "like": "pattern" }`: the directory has at least one entry, and every
    entry's name matches `pattern`, in which `?` matches exactly one character (a Unicode scalar
    value; an unpaired surrogate or a byte that is not valid UTF-8 counts as one), `*` matches any
    run of characters, and every other character matches only itself (no case folding, no
    normalization). It checks generated names such as trash names.

### Variables

In every string of `policy` and `steps`, these variables are replaced:

- `${S}`: the sandbox path exactly as the runner created it (not canonicalized, so aliases like
  `C:\Users\RUNNER~1\…` or macOS `/var/…` → `/private/var/…` are exercised);
- `${S_REAL}`: the canonical form of the sandbox path, with every link resolved, 8.3 names
  expanded and the stored letter case (Python `os.path.realpath`, Rust `std::fs::canonicalize`
  without the `\\?\` prefix, Node.js `fs.realpathSync.native`, C++ `std::filesystem::canonical`,
  Dart `resolveSymbolicLinksSync`, C# `GetFinalPathNameByHandleW`).

In `policy_text` (below) both are inserted JSON-escaped (`\` → `\\`, `"` → `\"`), because the
text is parsed as JSON afterwards. Other `${…}` sequences are left alone; they belong to the
policy's own variable expansion.

The sandbox is `<system temp>/fsguard-conf-<random>`. All setup paths and link targets lie inside
it. The runner deletes it afterwards without following links.

## Steps

Fields: `op`, `path`, `target` (second path), `content` (UTF-8 data), `mode` (`open`),
`options` (object with the spec's snake_case option names), `expect`, and the op-specific fields
in the table.

| `op` | performs | success fields in `expect` |
|---|---|---|
| `read` | `read_text(path)` | `content` |
| `write` | `write(path, content, options)` | |
| `append` | `append(path, content, options)` | |
| `create_dir` | `create_dir(path, options)` | |
| `list_dir` | `list_dir(path)` | `entries`: names in result order; `paths`: the entries' `path` values in result order |
| `metadata` | `metadata(path)` | `kind`, `size` |
| `exists` | `exists(path)` | `value` |
| `copy` | `copy(path, target, options)` | |
| `rename` | `rename(path, target, options)` | |
| `delete_file` | `delete_file(path, options)` | |
| `delete_dir` | `delete_dir(path, options)` | |
| `delete_tree` | `delete_tree(path, options)` | `stats`: `{files, dirs, bytes}` |
| `open` | `open(path, mode)`; then writes `content` if given, otherwise reads everything; closes | `content` (reads) |
| `explain` | `explain(for, path, target)` where `for` is the operation name (`open:w` …) | `allowed`, `code` |
| `canonical` | `canonical(path)` | `path` |
| `safe_join` | `safe_join(base, parts…)` with the fields `base` and `parts` | `path` |
| `add_root` | `add_root` with the fields of a policy root in `root` (variables expanded) | |
| `remove_root` | `remove_root(name)` with the field `name` | |
| `load_policy` | replaces the guard with `from_policy(…)`; see below | |
| `grant` | `grant(path, perms)` with `perms` as in a policy root; keeps the handle under the name in `as` | |
| `revoke` | `revoke()` on the handle named by `grant` | |
| `events` | compares the events the hook recorded since the previous `events` step, then forgets them | `events` |
| `confinement` | `check_confinement(guard)` (spec section 13) on the current guard | `failed`: number of failed probes |

`load_policy` takes exactly one of `policy` (a JSON object, serialized by the runner) or
`policy_text` (a string handed to `from_policy` unchanged apart from the variables, so that
duplicate keys, a byte order mark or unusual number spellings reach the parser), and optionally
`vars` (an object of strings; the runner adds `S` unless `vars` defines it). Variables in the
values of `vars` are replaced, not JSON-escaped.

`expect` is one of:

- `{ "ok": true, … }` with optional success fields; success fields that are absent are not
  checked;
- `{ "error": "<code>" }`, or `{ "error": ["<code>", …] }` where any listed code is accepted;
- `{ "error_any": true }`: any fsguard error is accepted (only for consistency checks where the
  spec allows several outcomes);
- for `explain`, `{ "allowed": bool, "code": "<code>" }` (either key may be absent).

Paths in results (`safe_join` and `canonical` `path`, `list_dir` `paths`) are compared exactly
after converting `\` to `/` on Windows in both the expected and the actual value.

### Audit hook

A vector with a `hook` field (`{}` or `{ "veto": ["delete_file", …] }`) gets an audit hook
installed right after the guard is created (and again after `load_policy`). The hook records
every event in order. For an event whose `op` is listed in `veto` it records the event and then
fails the way the language reports a veto: Rust returns `Err`, the other languages throw an error
of the runner's own type. The runner reports an operation that failed with that error as the code
`vetoed`, so vectors expect `{ "error": "vetoed" }` in every language.

`events` expects `{ "ok": true, "events": [ … ] }`. The number of recorded events must match
exactly; each expected event is an object whose present keys are compared:

- `op` (spec operation name such as `read`, `delete_tree`), `allowed`, `code` (`allowed` for
  allowed operations), `root` (the matching root's name), `dry_run`;
- `path_end` / `target_end`: the event's `path` / `target`, with `\` converted to `/`, must end
  with `/` followed by this value (compared case-insensitively on Windows).

## Files

| file | content |
|---|---|
| `basics.json`, `delete.json`, `deny.json`, `extras.json`, `links.json`, `paths-*.json`, `policy.json`, `safe-join.json` | the original suite of 0.1.0, updated to 1.0 |
| `audit-findings.json`, `audit-verify.json` | vectors of the logic audit (ids `audit/…`, `audit-verify/…`) |
| `audit-fs.json` | vectors of the file-system audit that need no system-level setup (ids `audit-fs/…`) |
| `matrix.json` | permission matrix of spec section 3.1, generated by `python tools/conformance.py matrix --write` from the spec's table, not from an implementation |
| `policy-strict.json` | policy parsing (spec section 10.7), from the logic audit's policy probes |
| `v1.json` | decisions of 1.0 that the audits did not cover with a vector (path spelling, `canonical`, file modes, markers …) |
| `audit-v1.json` | the re-verification of the 1.0 release candidate (ids `audit-v1/…`): file roots modified in place by `copy` and backups, backups that need `read`, overlong `.bak` and trash names, marker spellings, quota edges, empty environment variables |
| `confinement.json` | `check_confinement` on typical guards (spec section 13) |
