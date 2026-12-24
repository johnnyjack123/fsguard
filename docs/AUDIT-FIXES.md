# Audit fixes for fsguard 1.0

Two independent security audits examined fsguard 0.1.0 in December 2026:

- the **file-system audit** (findings F-01 to F-11, notes H-01 to H-07): the OS layer on Windows,
  Linux and macOS — links, junctions, mount points, case and Unicode handling, races, special files,
  permissions;
- the **logic audit** (findings L01 to L29): the decision logic, policy parsing, the conformance
  suite, the enforcement tools and the release chain, with a differential test of all six
  implementations.

A **re-verification** of the 1.0 release candidate followed in December 2026 by both auditors: the
logic auditor's findings V1-01 to V1-09 and the file-system auditor's findings N-01 to N-04; their
decisions are D34 to D41.

Thanks to both audits; the reports are not part of this repository. This document maps every
finding to a decision of the 1.0 specification (`spec/SPEC.md`), to the conformance vectors that
check it, and to the work per language. "All" means all six implementations. Vector ids are those
of `conformance/vectors/` (tier 1, in-process runners), `conformance/system/` (tier 2, `system/…`)
and the confinement catalogue (`conformance/confinement/catalogue.json`, probe ids).

## Triage

- **47 items** (file-system audit: 3 high, 6 medium, 2 low, 7 notes; logic audit: 2 high,
  12 medium, 9 low, 6 notes) map to **33 decisions** below (D1–D33; D32 and D33 come from the
  maintainers, not from the audits).
- **Duplicates merged:** F-02 and L01 (Node.js matches roots with `toLowerCase`); H-01 and L23
  (another object than the named one in case-sensitive folders); F-06 and the folding part of L26;
  F-05 and L11 (in-place writes through hard links, different languages); H-04 into F-07; H-02 and
  H-07 into F-04; L25 into L07; the quota part of L17 into L06/L16.
- **All five high findings** (F-01, F-02, F-03, L01, L02) are fixed in 1.0, as is every medium and
  low finding. Nothing is closed as "won't fix". What stays a documented limit: the level of
  Node.js namespace operations outside Linux (D12), the coarse Node.js permission flags (D30), what
  the bypass scanner and the linters cannot see (D27, D28), the text-based detection of security
  releases (D29) and Windows directory handles with delete sharing in Python, Dart and C# (D39).
- **The re-verification** maps to D34–D41: V1-01 to V1-07 to D34–D39, N-01 (medium: the POSIX
  hard-link window, hit in all six languages) to D40, N-02 to D41, N-03 to D34 and N-04 to D39.
  V1-08 (the tag ruleset) was a repository setting; the owner has since set it up as
  `docs/RELEASING.md` describes. V1-09 is the release checklist (versions and pins), done with the
  version bump to 1.0.0.

## Decisions

| # | findings | decision (spec section) | vectors | work |
|---|---|---|---|---|
| D1 | F-02 (high), F-03 (high), L01 (high), L23, H-01 | **Roots are matched by file identity** (POSIX `st_dev`/`st_ino`, Windows volume serial + file id), never by comparing path strings; every existing component is used in its stored spelling, also on Linux case-insensitive directories (casefold, vfat, exFAT, CIFS); a lenient string comparison is only a pre-filter (2, 4.3, 4.4) | `audit-fs/win/kelvin-sign-sibling-of-root`, `audit-fs/win/kelvin-sign-new-sibling`, `audit-fs/win2/nested-root-protection-8dot3-and-case`, `audit-fs/macos/case-insensitive-root`, `audit-verify/case-insensitive-nested-root`, `v1/duplicate-root-through-link`, `v1/duplicate-root-other-case`, `v1/canonical-case`, `system/win/case-sensitive-*`, `system/casefold/*`, `system/casefold-vfat/*`; probes `case/*` | all; Node.js replaces its `toLowerCase` matching |
| D2 | L02 (high) | **Path length limits** before any file-system access: a component over 255 UTF-16 units (Windows) or 255 UTF-8 bytes (POSIX), a path over 32 767 UTF-16 units in verbatim form or 4 095 bytes → `invalid-path` (4.1, 4.2, 6.6) | `v1/path-length-limit-windows`, `v1/path-length-limit-posix`, `v1/component-length-limit`, `policy-strict/long-path-40k` | all; Dart's NT path overflow is the acute case |
| D3 | F-01 (high), H-06 | Every name-surrogate reparse point is a link, including volume mount points; **`delete_tree` never crosses devices or mount points** (`cross-device`) (4.3, 6.4, 8) | `system/win/volume-guid-junction-*`, `system/win/volume-guid-path`, `system/linux/bind-mount-in-tree`; probes `junction/*`, `delete-tree/link-to-outside` | Node.js (mount points), all (`cross-device`) |
| D4 | L03 | **Deny patterns of every containing root apply**, also inside nested roots and grants; registering a root or grant inside an area that a containing root denies, or a root whose patterns deny an existing root, is `denied-by-pattern` in either order (2, 5) | `audit/F01-nested-root-keeps-parent-deny`, `audit/F01b-grant-keeps-parent-deny`, `audit-verify/nested-roots-order-independent`, `audit-verify/denied-target-every-op`, `v1/grant-inside-denied-area`, `v1/registration-deny-order-independent`, `v1/deny-applies-through-nested-root-of-other-name`; probe `deny/through-nested-root` | all |
| D5 | L04 | **Renaming a directory** checks its subtree against the patterns of the source and destination roots (4.5 step 4, 6.3) | `audit/F02-rename-dir-unmasks-anchored-deny`, `audit/F02b-rename-dir-into-root-without-patterns`, `v1/rename-dir-into-denied-destination`; probe `deny/rename-folder-with-denied-entry` | all |
| D6 | L05 | **`root-protected`** covers every directory that contains any root, file roots and grants included (4.5 step 5) | `audit/F11-rename-parent-of-file-root`, `audit-verify/rename-parent-of-dir-root`, `v1/file-root-ancestors-protected`; probes `nested-root/ancestors-protected`, `nested-root/root-itself-protected` | all |
| D7 | F-06, L26 (folding) | **Deny folding** `fold(s) = NFC(simple_case_fold(NFC(s)))` with pinned Unicode 15.1.0 tables (`tools/unicode/`), applied to stored names; `?` is one code point (5, Appendix B) | `v1/deny-nfd-and-fold-everywhere`, `audit-fs/macos/nfd-deny`, `audit-fs/macos/nfd-existing-deny`, `audit-fs/macos/nfd-nested-root`, `audit-fs/macos/case-insensitive-deny`, `audit-fs/macos/case-insensitive-existing-deny`, `policy-strict/deny-unicode-fold`, `policy-strict/deny-kelvin`, `policy-strict/deny-dotted-I`, `policy-strict/deny-sigma`; probes `case/deny-*`, `unicode/*` | all, on the generated tables |
| D8 | F-05, L11 | **Hard-link check on the opened handle** before the first byte changes, also for file roots (4.5 step 9, 8) | `audit/F12-file-root-hard-link-in-place`, `audit-fs/win2/hardlink-to-outside`, `audit-fs/win2/hardlink-backup`, `audit-fs/posix/hardlink-outside`, `links/hard-link-in-place-modification`, `system/race/file-hardlink/*`; probes `hard-link/*` | Python, C#, Dart (F-05), C++ (L11), all verify |
| D9 | F-07, H-04 | New error **`special-file`**: content operations open with `O_NONBLOCK` and check the type on the handle; FIFOs, sockets and devices are never read, written or replaced by an atomic write, and never block (4.5 step 7, 8) | `system/posix/fifo-*`, `system/posix/socket-*`, `system/posix/chardev-*`; probe `special-file/fifo` | Rust, Node.js, Python, Dart (macOS hangs), all |
| D10 | F-08, F-09, F-10 | **POSIX modes:** atomic writes keep the target's permission bits, copies and backups get the source's, temp root and temp directories `0700`, temp files `0600` (6.2, 6.3, 10.3, 10.6) | `audit-fs/posix/atomic-write-keeps-mode`, `v1/modes-copy-and-backup`, `system/posix/temp-modes` | C++ (F-08), Rust (F-09), all (F-10) |
| D11 | F-11 | **Device namespace:** only `\\?\X:\` and `\\?\UNC\` are unwrapped, once; anything that is or becomes a device path is `device-namespace` (4.1) | `audit-fs/win/unc-wrapped-device-namespace`, `audit-fs/win/drive-relative-and-mixed`, `v1/device-namespace-after-unwrap`, `system/win/unc-wrapped-volume-guid`; probe `traversal/device-namespace` | Rust, Python, Dart, C# |
| D12 | F-04, H-02, H-07 | **Node.js levels documented:** content operations verified, namespace operations checked with parent identity re-verified before and after each system call, own artifacts removed on `race-detected`; programs with roots writable by untrusted processes should use another implementation (8) | `system/race/*`, `system/race-extra/*` (Node.js namespace races stay listed as a known limit there) | Node.js; README guarantee table |
| D13 | H-03 | The destination parent of `rename` and trash moves is held open on Windows (8) | `system/race-extra/dst-junction/*`, `system/race-extra/trash-junction/*` | C++ |
| D14 | H-05 | **Canonicalization on macOS** with `fcntl(F_GETPATH)` on a non-blocking descriptor, which maps firmlinks (4.3) | `audit-fs/macos/firmlink-and-private` | Rust, Node.js, C# |
| D15 | L06, L16, L17 (quota) | **Quotas of every containing root** apply; opening a stream for writing marks usage unknown; trash moves count (10.4) | `audit/F03-quota-nested-root`, `audit/F03b-quota-grant`, `audit/F04-quota-after-open-stream`, `audit/F08-trash-respects-quota`, `audit-verify/quota-rename-and-copy-in`, `v1/quota-all-containing-roots`; probe `quota/oversized-write` | Rust, Node.js, C++ (L06); Python, Node.js, Dart, C# (L16); all (L17) |
| D16 | L07, L25 | **Backups** go through the whole decision as a second target (inside the roots, not denied, not a link, `create`/`modify`), also with `atomic: false`; they replace a hard link instead of writing through it (10.3) | `audit/F05-backup-respects-deny`, `audit/F05b-backup-respects-nested-read-only-root`, `audit/F06-backup-non-atomic-write`, `audit-fs/win2/backup-name-is-link`, `v1/backup-target-is-a-link`, `v1/backup-needs-create-or-modify`, `v1/backup-on-file-root-is-outside`; probes `backup/*`, `hard-link/backup-name` | all (L25: Python, Dart, C#) |
| D17 | L08, L17 (trash) | **Trash** needs `read` and `delete` on the source; its target is checked like a rename destination on every use, never created in a dry run (10.5) | `audit/F07-trash-needs-read-on-source`, `v1/trash-target-respects-deny`, `v1/trash-revalidated-on-use`, `v1/trash-delete-tree-needs-read`, `delete/trash*`; probes `trash/*` | all; Rust also revalidates the trash root |
| D18 | L09, L10, L21, L26 (parser) | **Strict policy parsing**, identical everywhere: no BOM, no duplicate keys, nesting ≤ 64, integers without sign or fraction up to 2^53−1, no unpaired surrogates or NUL, case-sensitive keys; variables never empty, no `..`, no re-expansion; relative paths only in policy files; a file-system root needs `allow_filesystem_root`; every failure is `invalid-policy`, nothing else escapes (2, 10.7) | `policy-strict/*` (67, from the logic audit's policy probes), `audit-verify/policy-type-confusion`, `v1/relative-root-needs-a-file`, `v1/filesystem-root-needs-opt-in`, `v1/policy-new-keys`, `policy/*` | all |
| D19 | L12, L28 (hooks) | **Asynchronous hooks** are awaited by asynchronous operations and refused by synchronous ones (`vetoed`); C# rejects `async void` lambdas and offers `OnEventAsync`; returning exactly `False`/`false` vetoes in Python and Node.js (9.1) | `audit-verify/hook-veto-every-mutation`, `extras/audit-hook*`; language unit tests for async hooks | Node.js, C#, Python |
| D20 | L13 | **Temp prefixes and suffixes** are validated like one `safe_join` component (10.6) | probe `temp/prefix-with-separators`; language unit tests | Rust, all validate |
| D21 | L18 | **Strict glob syntax:** `[`, `]`, `{`, `}`, a leading `!`, `.`/`..` components, empty patterns and `/` alone are `invalid-policy` (5) | `audit/F09-unsupported-glob-syntax-rejected`, `policy-strict/deny-*`, `v1/registration-validates-before-creating` | all (C++ also accepted `/`) |
| D22 | L19 | **Ownership marker** `fsguard-owned:<marker_id>\n`, valid only as a regular file with one link; the name `.fsguard-owned` is reserved; `delete_tree` on a file honours `require_marker` (6.4, 10.2) | `audit/F10-marker-name-reserved`, `audit/F10b-delete-dir-keeps-user-file-named-like-marker`, `audit/F10c-delete-tree-on-file-honours-require-marker`, `audit-fs/win2/marker-*`, `v1/marker-*`, `v1/delete-tree-keeps-user-file-named-like-marker`, `delete/ownership-marker*`; probes `marker/*` | all |
| D23 | L20 | **Dry run never touches the disk** outside the guard's own temp root (temporary files and directories are created for real there); a dry-run policy with `create` on a missing root is `invalid-policy` (9.2) | `v1/dry-run-does-not-create-roots`, `audit-verify/dry-run-backup-trash-marker-parents`, `extras/dry-run` | all |
| D24 | L24 | Errors carry the normalized path; `explain` and events show it instead of the stored spelling for denied entries (6.7, 7, 9.1) | `audit-verify/denied-target-every-op`; language unit tests | Node.js, Rust, C++, Dart |
| D25 | L28 (lifetimes, side effects) | **Grant lifetimes** are deterministic (Rust/C++ destructor; never a finalizer elsewhere); registration validates everything before creating a directory; `close()` removes the temp root's directory, and `remove_root("temp")` is refused with `invalid-policy` (2, 10.1, 10.6) | `v1/registration-validates-before-creating`, `audit-verify/revoked-grant-and-removed-root`; language unit tests | Python, Node.js (create before validation), Dart, C# (finalizers), Node.js (temp) |
| D26 | — (regression) | Audit vectors that 0.1.0 already passed in most languages stay as regression tests: short names, alternate data streams, device names, drive-relative paths, Unicode dots and slashes, named forks, circuit breaker, read-only attribute, junctions in the middle of a path, file roots | `audit-fs/win/short-names`, `audit-fs/win/short-name-root-registration`, `audit-fs/win/ads-forms`, `audit-fs/win/device-names-extra`, `audit-fs/win2/*`, `audit-fs/macos/namedfork` | as the runs show |
| D27 | L14 | **Bypass scanner fails closed** (unparsable or unreadable files are findings; `--allow-unparsable` to opt out), narrow default exclusions, allow comments only in real comments, a real lexer for JS/TS, Rust, C++, C# and Dart, detection of the audit's evasion corpus; limits documented in the scanner | `tools/tests/test_evasions.py` (193 cases), `tools/tests/test_bypass_scan.py` | done in phase 1 |
| D28 | L15 | **Lint configs** extended: ESLint covers TypeScript, added banned APIs in every language, optional process bans, the C# and clang-tidy limits documented | `tools/tests/test_enforce.py` | done in phase 1 |
| D29 | L22 | **Release chain:** no asset replacement, checksums and build provenance, visible network errors and pagination in `check_update.py`, SHA pins and release-date based Renovate age in the consumer docs; the repository owner enables a tag ruleset and immutable releases (`docs/RELEASING.md`) | `tools/tests/test_check_update.py` | done in phase 1; the owner enabled the tag ruleset and immutable releases (V1-08) |
| D30 | L27 | `nodePermissionFlags` stays coarse (whole roots, no deny patterns, no nested read-only roots) and is documented as such (11) | — | Node.js README and API docs |
| D31 | L29 | **The conformance CI fails on unexplained skips:** runners check `suite.json`, reject unknown features, skip only by `platforms`/`requires`, fail in strict mode when an expected capability is missing, report one status line per vector, and accept failures only from `expected-failures.json` (which must be empty for a release) | the whole suite | done in phase 1 |
| D32 | — (maintainers) | **Path spelling of listings:** `DirEntry.path` is the caller's argument joined with the stored name, so a program that lists `C:\Users\RUNNER~1\data` gets paths it can compare with its own; `canonical(path)` returns the resolved spelling (6.1, 6.7) | `v1/list-dir-caller-spelling`, `v1/list-dir-short-name-root`, `v1/canonical`, `v1/canonical-links`, `v1/canonical-case` | all |
| D33 | — (maintainers) | **Test helper `assert_confined`** attacks a mirror of a guard's configuration with the probe catalogue; new attack classes reach every consumer with fsguard updates (13) | `confinement/*`; the catalogue | all |
| D34 | V1-01 (medium), N-03 | **Copies and backups onto a file root are in-place modifications**, like writes to a file root: the link count is checked on the opened handle (`hard-link`), Windows opens without delete sharing (Node.js: unshared), and nothing is created next to the file root, not even a temporary file or a pin; the file keeps its identity, so the root stays valid (4.5 step 9, 6.2, 6.3, 8, 10.3) | `audit-v1/file-root-copy-through-hard-link`, `audit-v1/file-root-copy-keeps-identity`, `audit-v1/file-root-backup-onto-file-root`, `audit-v1/file-root-backup-through-hard-link`, `system/race-extra/hardlink-unlink/copy-file-root`, `system/race-extra/hardlink-unlink/write-backup-file-root`, `audit-v1/file-root-backup-no-temp-outside`, `system/posix/file-root-backup-folder-not-writable` | Node.js (copies and backups replaced the file through a temporary sibling and pinned its parent); all: step 9 in the decision |
| D35 | V1-02 | **A backup needs `read` on the original**, like the trash (D17): otherwise a root with `create` and `modify` only could turn content it may not read into a readable `.bak`. Without `read` the write fails with `permission-missing` and nothing changes; a write that makes no backup needs no `read` (3.1, 4.5, 10.3) | `audit-v1/backup-needs-read`, `matrix/write-existing-backup/*`, `matrix/write-new-backup/*`; probe `backup/needs-read` | all |
| D36 | V1-03 | **Unknown option names are errors.** Bindings that take options at run time reject an unknown or misspelled name before doing anything, with `invalid-policy` and the closest valid name ("did you mean `dryRun`?"), mirroring strict policy files (D18); compiler-checked options (Rust, C++, Dart, C#) and Python's keyword arguments need nothing more (Appendix A, 7) | language unit tests (Node.js: constructor, root options, every operation, `checkConfinement`) | Node.js; checked in all six |
| D37 | V1-04 | **Derived names stay valid components:** a `<name>.bak` over 255 units is `invalid-path` before anything changes; a trash name over 255 units is shortened deterministically (extension of at most 16 units kept, the rest cut without splitting a character), so a file with a long name can still be deleted into the trash (10.3, 10.5) | `audit-v1/backup-name-too-long`, `audit-v1/trash-name-too-long`, `audit-v1/trash-name-long-extension`, `audit-v1/trash-name-leading-dot`, `audit-v1/trash-dir-name-too-long`, `audit-v1/trash-name-utf8-boundary`, `audit-v1/trash-name-surrogate-boundary` | all (`.bak`: Python, Dart; trash names: all) |
| D38 | V1-05 | **A marker is valid only under its exact stored name**, and `delete_tree` checks the marker after the checks of the path itself and before the walk, so a marker stored as `.FSGUARD-OWNED` gives `marker-missing` like any other invalid marker (another id, a link, a directory). The existing rule "marker before the walk" (and its vectors) decided the order; the walk's reserved-name check only applies to trees that passed the marker check (6.4, 10.2) | `audit-v1/marker-stored-name-other-case`, `audit-v1/marker-other-case-not-empty`, `audit-v1/marker-name-folded-variants` | Python, Dart (accepted the other spelling as the marker) |
| D39 | V1-06, V1-07, N-04 | **Guarantees documented as implemented:** section 1 refers to section 8 for every limit; section 8 lists the Node.js levels per platform, defines "narrowed by `/.vol`" (macOS) as a form of *checked* and "pinned" (Windows; checked where no pin can be created), and adds the Windows `CreateHardLink` case (new names on an open file give nothing that moving the file would not); the Windows directory handles of Python, Dart and C# allow delete sharing (a documented limit); the README's guarantee table follows the language READMEs. Spec gaps closed: the dry-run temp-root exception (9.2, D23), `unsupported` only for `apply_kernel_sandbox(required)` (7, 11), the class `quota` (13.3), the order of the temp affix checks (10.6), `$schema` and duplicate permissions (10.7), what `explain`/`canonical` reveal (6.7), FAT/exFAT and network file systems (4.4, 12, README) | `audit-v1/policy-perm-listed-twice`, `audit-v1/env-variable-empty` (capability `env-empty`), `audit-v1/rename-dir-into-quota-root`, `audit-v1/trash-dir-into-quota-root` | documentation; no behaviour change |
| D40 | N-01 (medium) | **In-place modifications open only the entry the decision saw, and on POSIX check the opened name again.** An existing file is opened without `O_CREAT` and its handle must have the identity the decision saw; a missing file is created only exclusively (`EEXIST` is `race-detected`, never a fallback open). After the link count, Linux takes the parent directory's lock (`unlinkat` of a name that does not exist, which waits for a removal in progress) and checks `/proc/self/fd/<n>` for a removed name; macOS checks `fcntl(F_GETPATH)` and looks the name up again, because `F_GETPATH` keeps reporting the last path of an open file after its name was removed (seen in macOS CI; Node.js, without `fcntl`, only looks the name up again). The hard-link window is closed on Linux with `/proc` (the auditor's probe: 0 of 1 430 476 decoys accepted with the lock) and a narrow documented limit on macOS and other POSIX systems, with complete preconditions (same file system, write access inside the root, `protected_hardlinks`, two won races) (8) | `system/race-extra/hardlink-unlink/*` (now all platforms), `system/race-extra/hardlink-relink/*` (new attacker mode `relink`); language unit tests that swap or create the target between decision and act | all |
| D41 | N-02 | **Node.js EXLOCK in both directions:** an in-place open denies all sharing, so another program's open handle, even a reader's, blocks it; Node.js retries five times 10 ms and then fails with `io-error`. Documented in section 8 and the Node.js README with the advice to write files that others read atomically | — (Windows sharing behaviour of other processes) | Node.js |

## How the fixes landed (history)

The work ran in two phases. Phase 1 changed the specification, the conformance suite, the runners,
the tools and the documentation, and listed every new vector a language still failed in
`conformance/expected-failures.json` and `conformance/system/expected-failures.json`. Phase 2
changed the implementations in three parallel packages (Rust and C++; Python and Dart; Node.js and
C#) and removed each entry with its fix. Phase 2 is complete: **both lists are empty for 1.0**, and
a release needs them empty. The re-verification's fixes (D34–D39) went in the same way: spec text
and vectors first, then all six languages in one change.

At the start of phase 2 each language listed between 72 and 79 tier-1 vectors and between 36 and
55 tier-2 vectors as expected failures; the shared prerequisites were the generated folding tables
in `tools/unicode/`, runner support for `canonical` and `confinement`, and the catalogue copies
checked in CI.

## Known limits after 1.0

- Node.js namespace operations are race-free only on Linux with `/proc`; elsewhere they are
  checked (narrowed by `/.vol` on macOS and by pins on Windows), and creating a file is race-free
  only on Linux with `/proc` and macOS 11+ (D12, specification section 8).
- Python, Dart and C# hold directories on Windows with handles that allow delete sharing: another
  process can move a directory away while an operation runs. The operation still acts through
  verified handles, and created entries are verified and removed on a mismatch (D39, section 8).
- Writes, copies and backups onto a file root are in place, so on Windows Node.js opens them
  unshared (`UV_FS_O_EXLOCK`): another process that has the file open makes the operation fail
  with `io-error` (`EBUSY`) instead of waiting (D34, section 8).
- On macOS, on Linux without `/proc` and on other POSIX systems, a narrow window remains for an
  in-place modification of a file that another process hard-links into a root and unlinks during
  the operation; it needs write access inside the root, the same file system and two won races
  (D40, specification section 8, "Hard links on POSIX"). Linux with `/proc` closes it with the
  directory lock and the `/proc` name check, Windows by opening without delete sharing
  (`system/race-extra/hardlink-unlink/*`, `system/race-extra/hardlink-relink/*`).
- `nodePermissionFlags` and the kernel sandboxes (Landlock, Seatbelt, AppContainer) restrict whole
  roots; deny patterns and nested read-only roots are enforced by the guard only (11).
- The bypass scanner and the linters find direct file access in source code; reflection, FFI and
  libraries that open files themselves stay out of reach (see the scanner's "Known limits" and the
  READMEs in `enforce/`).
- Security releases are recognized by their release notes, which the repository owner can edit;
  tag protection and immutable releases depend on repository settings (`docs/RELEASING.md`).
