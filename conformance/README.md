# Conformance suite

Language-neutral test vectors for the behaviour in `spec/SPEC.md`. Every implementation ships a
small runner that executes all files in `vectors/` against a real file system in a fresh temporary
directory per vector. A runner MUST NOT skip a vector for any reason other than `platforms` and
`requires`, and MUST report each skip with its reason.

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

- `platforms` (optional, default all): any of `windows`, `linux`, `macos`.
- `requires` (optional): capabilities the runner detects in the sandbox; skip if missing.
  - `symlink`: symbolic links to files and directories can be created (Windows: developer mode or
    administrator).
  - `junction`: Windows directory junctions can be created.
  - `hardlink`: hard links can be created.
  - `shortnames`: 8.3 names exist (create `LongDirectoryName`, check that `LONGDI~1` exists).
  - `case-insensitive-fs` / `case-sensitive-fs`: create `CaseProbe`, check whether `caseprobe`
    exists.
- `setup` entries, all paths relative to the sandbox with `/` separators, applied in order with
  the language's plain file APIs (not through the guard):
  - `{ "dir": "a/b" }` creates the directory and its parents;
  - `{ "file": "a/f.txt", "content": "text" }` creates parents and the file (UTF-8, default
    empty); with `"readonly": true` the file then gets the read-only attribute (Windows) or mode
    `0444` (POSIX). Runners clear it again when they clean up;
  - `{ "symlink": "a/l", "target": "b", "dir": true }` creates a symbolic link to the absolute
    path of `<sandbox>/b` (`dir` tells Windows the link type);
  - `{ "junction": "a/j", "target": "b" }` creates a junction to `<sandbox>/b` (Windows);
  - `{ "hardlink": "a/h", "target": "b/f.txt" }` creates a hard link.
- `policy` (optional): a policy document (section 10.7 of the spec). The runner loads it with
  `from_policy` and the variables `{ "S": <sandbox path> }`. Without `policy` the guard has no
  roots.
- `steps`: operations executed in order on the same guard. In every string, `${S}` is replaced
  by the sandbox path exactly as the runner created it (not canonicalized, so aliases like
  `C:\Users\RUNNER~1\…` or macOS `/var/…` → `/private/var/…` are exercised).
- `after` (optional): assertions on the file system, made with plain file APIs, not following
  links:
  - `{ "exists": "rel" }`, `{ "missing": "rel" }`;
  - `{ "content": "rel", "equals": "text" }`;
  - `{ "count": "rel", "equals": 3 }`: number of entries in a directory.

The sandbox is `<system temp>/fsguard-conf-<random>`. All setup paths and link targets lie inside
it. The runner deletes it afterwards without following links.

## Steps

Common fields: `op`, `path`, `target` (second path), `content` (UTF-8 data), `mode` (`open`),
`options` (object with the spec's snake_case option names), `expect`.

| `op` | performs | success fields in `expect` |
|---|---|---|
| `read` | `read_text(path)` | `content` |
| `write` | `write(path, content, options)` | |
| `append` | `append(path, content, options)` | |
| `create_dir` | `create_dir(path, options)` | |
| `list_dir` | `list_dir(path)` | `entries`: names, sorted |
| `metadata` | `metadata(path)` | `kind`, `size` |
| `exists` | `exists(path)` | `value` |
| `copy` | `copy(path, target, options)` | |
| `rename` | `rename(path, target, options)` | |
| `delete_file` | `delete_file(path, options)` | |
| `delete_dir` | `delete_dir(path, options)` | |
| `delete_tree` | `delete_tree(path, options)` | `stats`: `{files, dirs, bytes}` |
| `open` | `open(path, mode)`; then writes `content` if given, otherwise reads everything; closes | `content` (reads) |
| `explain` | `explain(for, path, target)` where `for` is the operation name (`open:w` …) | `allowed`, `code` |
| `safe_join` | `safe_join(base, parts…)` | `path` |
| `add_root` | `add_root` with the fields of a policy root in `root` (variables expanded) | |
| `remove_root` | `remove_root(name)` | |
| `load_policy` | replaces the guard with `from_policy(policy, {S})` | |
| `grant` | `grant(path, perms)` with `perms` as in a policy root; keeps the handle under the name in `as` | |
| `revoke` | `revoke()` on the handle named by `grant` | |
| `events` | compares the events the hook recorded since the previous `events` step, then forgets them | `events` |

`expect` is either `{ "ok": true, … }` with optional success fields, `{ "error": "<code>" }`, or for
`explain` `{ "allowed": bool, "code": "<code>" }`. Success fields that are absent are not checked.
`path` in `safe_join` results is compared after converting `\` to `/` on Windows.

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
