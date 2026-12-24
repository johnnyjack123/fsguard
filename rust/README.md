# fsguard (Rust)

Deny-by-default guard for file access. A program registers the directories or single files it
needs, each with the smallest set of permissions that works (`read`, `create`, `modify`, `delete`,
`rename`), and does every file operation through the guard. Everything else fails with an error
that carries a stable code.

This crate implements the language-neutral specification in
[`spec/SPEC.md`](https://github.com/johnnyjack123/fsguard/blob/main/spec/SPEC.md) and passes the
shared [conformance vectors](https://github.com/johnnyjack123/fsguard/tree/main/conformance). See
the [main README](https://github.com/johnnyjack123/fsguard#readme) for the concepts and the other
languages.

## Quick start

```toml
[dependencies]
fsguard = { git = "https://github.com/johnnyjack123/fsguard", tag = "v1.0.0" }
```

```rust
use fsguard::{Code, Guard, Perms, RootOptions, TreeOptions};

fn main() -> Result<(), fsguard::Error> {
    let guard = Guard::new();
    // Read and write below data/, but never touch .git or key files there.
    guard.add_root_with(
        "/srv/app/data",
        RootOptions::new(Perms::READ_WRITE).name("data").deny([".git", "*.key"]),
    )?;
    // Configuration is read-only.
    guard.add_root("/srv/app/config.toml", Perms::READ)?;

    let config = guard.read_to_string("/srv/app/config.toml")?;
    guard.write("/srv/app/data/state.json", config.as_bytes())?; // atomic by default

    // Untrusted names from users, archives or URLs: join them safely.
    let p = guard.join("data", ["uploads", "report.pdf"])?;
    guard.write(&p, b"%PDF-")?;

    // Recursive deletes are bounded (10 000 files / 1 GiB by default) and never follow links.
    guard.delete_tree_with("/srv/app/data/cache", TreeOptions { missing_ok: true, ..Default::default() })?;

    match guard.read("/etc/passwd") {
        Err(e) if e.code() == Code::OutsideRoots => eprintln!("{e}"),
        other => panic!("unexpected: {other:?}"),
    }
    Ok(())
}
```

A policy can also come from a JSON file (`Guard::from_policy_file`, schema in
`spec/policy.schema.json`), with variables such as `${HOME}`, `${LOCALAPPDATA}` or
`${env:NAME}`.

Other features: audit hook with veto (`on_event`), dry run, `explain`/`check`, scoped grants that
are revoked on drop, a private temp root (`enable_temp`, or on the first `temp_file`/`temp_dir`)
that is removed when the last clone of the guard is dropped, quotas, backups before overwrite, a
trash directory instead of deleting, an ownership marker for recursive deletes, and
`apply_kernel_sandbox` (Linux Landlock).

`describe()` returns the configuration and `canonical(path)` the resolved spelling of a path. With
the feature `testing`, `fsguard::testing::assert_confined(&guard)` and `check_confinement` attack a
mirror of the guard's roots in a scratch directory with the probe catalogue of spec section 13
(shipped inside the crate); they never touch the guard's own roots:

```toml
[dev-dependencies]
fsguard = { git = "https://github.com/johnnyjack123/fsguard", tag = "v1.0.0", features = ["testing"] }
```

## Guarantees per platform

| platform | level | how |
|---|---|---|
| Linux | race-free | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS)` from a descriptor of the root (fallback: `openat(O_NOFOLLOW \| O_DIRECTORY)` per component), then `openat`/`mkdirat`/`unlinkat`/`renameat2(RENAME_NOREPLACE)`/`fstatat` relative to the verified parent |
| macOS | race-free | the same walk with `openat(O_NOFOLLOW)`; `renameatx_np(RENAME_EXCL)` |
| Windows | verified, parent pinned | `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`; the handle's `GetFinalPathNameByHandleW` must match the checked path and must not be a link; reads, writes, deletes (`FileDispositionInfoEx`, POSIX semantics) and renames (`FileRenameInfoEx`) act through that handle. Creations and renames also hold the verified parent directory open without delete sharing until they are done |

On Windows, a directory swapped for a link before an operation is detected (`race-detected`). During
a creation or rename the parent directory is held open without `FILE_SHARE_DELETE`; NTFS then
refuses to rename or delete it or any directory above it, so the operation cannot be redirected
while it runs (tested on NTFS). In-place writes (`append`, `open` in a writing mode, `write` with
`atomic: false` or on a file root, backups and copies into a file root) open the file without
`FILE_SHARE_DELETE`, so nobody can remove the opened hard link before its link count is read; a
`File` from `open` in a writing mode keeps its file from being deleted or renamed until it is
dropped. Linux and macOS act relative to directory descriptors. Linux and macOS cannot keep the name
in place, so there the opened handle must be the entry the decision saw, and after the link count
the opened name is checked again: on Linux under the directory's lock through `/proc/self/fd`, on
macOS with `fcntl(F_GETPATH)` and a second lookup of the name, which must find the file with a
single link. On Linux this closes the window on local file systems. On macOS, which has no such
lock, it narrows the window to a race inside the kernel, and network file systems keep a narrow
documented window (specification section 8, "Hard links on POSIX").

## Rust specifics

- `Guard` is `Clone + Send + Sync`; clones share roots, options and the hook.
- `fsguard::Error` converts into `std::io::Error` (denials become `PermissionDenied`).
- The audit hook returns `Result<(), String>`; an `Err` aborts the operation with the code
  `vetoed`.
- Minimum Rust version 1.85. Dependencies: `serde_json`, plus `libc` (Unix) or `windows-sys`
  (Windows).

## Tests

```sh
cargo test               # unit tests, API tests and the shared conformance vectors
cargo test --test conformance -- '^delete/'   # only vectors whose id matches the regex
```

The conformance runner prints one `FSGUARD-CONFORMANCE <status> rust <platform> <id>` line per
vector and a summary; failures listed in `../conformance/expected-failures.json` are accepted
(see `../conformance/README.md`). `FSGUARD_CONFORMANCE_STRICT=1` fails when a capability the
platform should have (symlinks, junctions, 8.3 names …) is missing instead of skipping.

## License

MIT OR Apache-2.0
