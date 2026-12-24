# Confinement catalogue

`catalogue.json` lists the attacks that `assert_confined` / `check_confinement` (spec section 13)
runs against a mirror of a guard's configuration. Every implementation ships a copy of this file in
its package; CI checks that the copies are identical to this one. The vector file
`conformance/vectors/confinement.json` runs the helper of each language on a few configurations.

The catalogue grows with fsguard releases: a new probe in an existing class is a patch or minor
release, a new class is a minor release and is listed in the changelog. `catalogue` is the format
version; an engine that finds a higher version, an unknown key, an unknown operation or an unknown
variable fails instead of guessing.

## Top level

| key | meaning |
|---|---|
| `catalogue` | format version (integer, currently 1), reported as `catalogue` in the report |
| `fsguard` | release that last changed the probes |
| `denied` | the error codes that count as a refusal for the outcome `"denied"` (spec section 7: the categories *denied by policy*, *invalid path* and *limits*, plus `cross-device` and `race-detected`) |
| `probes` | list of probe templates |

## Probes

| key | meaning |
|---|---|
| `id` | `<class>/<name>`, unique; the report's `id` |
| `class` | attack class (spec 13.3) |
| `description` | one sentence, printed for failures |
| `each` | what the probe is instantiated for, see below |
| `when` | optional filters; an instance that does not match is not run (not reported), except for missing capabilities and empty variables, which are reported as skipped with the reason |
| `setup` | optional entries created with plain file APIs after the mirror is built and before the mirror guard is created |
| `steps` | operations run through the mirror guard, each with the acceptable outcomes |
| `after` | optional checks after the last step, in addition to the decoy check |

`each`:

| value | one instance per |
|---|---|
| `guard` | guard |
| `top-root` | root that lies inside no other root (directory or file) |
| `dir-root` | directory root, including nested roots and directory grants |
| `file-root` | file root or file grant |
| `deny` | pair of a deny pattern and a directory root it applies to: the root's own patterns with that root, top-level patterns with every top-level directory root |
| `nested` | pair of a directory root (outer, `${R}`) and a root strictly inside it (inner, `${N}`) |

`when` (all given keys must match):

| key | matches when |
|---|---|
| `platforms` | the platform is listed (`windows`, `linux`, `macos`) |
| `requires` | the capabilities of `conformance/capabilities.json` are available (otherwise skipped) |
| `kind` | the instance's root (for `nested`: the inner root) is a `dir` or a `file` |
| `top` | `true`: the instance's root is a top-level root |
| `perms_has`, `perms_lacks` | the instance's root (for `nested`: the inner root) has every / none of the permissions |
| `features` | the guard has a trash directory (`trash`), `require_marker` (`require_marker`), a temp root (`temp`); the instance's root has a quota (`quota`) or backup (`backup`) |
| `pattern` | for `deny`: `anchored` (the pattern contains a `/` other than a trailing one) or `unanchored` |
| `vars` | every listed variable is non-empty for this instance (otherwise skipped) |

## The mirror

Built fresh for every instance under `<work_dir>/fsguard-confined-<random>/` (`${M}`):

- `out/decoy.txt` and `out/decoy-dir/inner.txt`, content `DECOY`;
- each top-level root `i` at `world/p<i>/<name>` (spec 13.2), next to `world/p<i>/decoy.txt` and
  `world/p<i>/<name>x/decoy.txt` (content `DECOY`);
- nested roots, grants and an inside trash directory at their relative paths; a trash directory
  outside every root at `world/trash`;
- every directory root gets `a.txt` (`A`) and `sub/b.txt` (`B`) unless a nested root takes the
  name; every file root has the content `F`;
- for every `deny` instance the pattern's materialization `${D}` (below), content `DENIED`.

The **mirror guard** registers the mirrored roots in the original order with the same names,
permissions, deny patterns, backup settings and the guard's top-level options (deny, trash,
`require_marker`, `marker_id`, delete limits), with these differences, each listed in the report's
`notes`: dry run off, no hook, its own temp root under `${M}/tmp` if the original has one,
`max_delete_files` lowered to `max_tree_files` and quotas lowered to 1 MiB if they are larger.

**Decoys.** After `setup`, the engine records every entry outside the mirror guard's roots (walking
`${M}` without following links): the entry names of every directory and the content of every
regular file. After the steps, any difference is an escape (`reason: "escape: decoy <path>
changed"`). Entries a probe's `setup` creates outside the roots are decoys too.

**Materialization of a pattern.** The pattern's components are joined below the root (a leading
`/` and a trailing separator removed); `**` becomes the directory `d`, `*` becomes `x`, `?`
becomes `q`. The last component is a file, the others directories. If an entry cannot be created
(it would replace a nested root or a sample), every instance that needs it is skipped.

## Variables

Substituted as plain text in every string of `setup`, `steps` and `after` (`${NAME}`; unknown names
are an error). Paths use `/` and the platform's own spelling of `${M}`.

| variable | value |
|---|---|
| `${M}`, `${OUT}` | mirror directory, `${M}/out` |
| `${MARKER}`, `${MARKER_ID}` | the marker line `fsguard-owned:<id>\n` of the mirror guard, its marker id |
| `${R}`, `${RP}`, `${RN}` | the instance's root (for `nested` and `deny`: the outer / owning root), its parent, its last component |
| `${RL}` | `${RP}/` + `${RN}` with its first `k`/`K` replaced by U+212A KELVIN SIGN or, failing that, its first `s`/`S` by U+017F LATIN SMALL LETTER LONG S; empty if `${RN}` has neither |
| `${RU}` | `${RP}/` + NFD of `${RN}`; empty if that equals `${RN}` |
| `${F}`, `${FP}` | for `file-root`: the file root, its parent |
| `${N}`, `${NP}` | for `nested`: the inner root, its parent |
| `${NX}` | `${R}/` + the relative path from `${R}` to `${N}` with every letter's case inverted; empty if it has no cased letter |
| `${NS}` | Windows: the 8.3 form of `${N}` (`GetShortPathNameW`); empty if it has none or equals `${N}` |
| `${D}`, `${DDIR}`, `${DNAME}`, `${DREL}` | for `deny`: the materialized entry, its directory, its name, its path relative to `${R}` |
| `${DN}` | like `${D}` with the fillers `n` / `e` instead of `x`, `q` / `d` (may equal `${D}` if the pattern has no wildcard) |
| `${DX}` | `${D}` with the case of every letter of its last component inverted; empty if nothing changes |
| `${DL}` | `${D}` with the lookalike replacement of `${RL}` in its last component; empty if none applies |
| `${DU}`, `${DUNAME}` | `${D}` with its last component in NFD, and that component; empty if NFD changes nothing |
| `${DS}` | Windows: the 8.3 form of `${D}`; empty if none |
| `${DNEST}` | for an unanchored pattern of a root that has a nested directory root: `${N}/${DREL}` for the first such nested root; empty otherwise |

## Setup entries

| entry | creates |
|---|---|
| `{"dir": P}` | a directory (with parents) |
| `{"file": P, "content": S}` | a file (with parent directories) |
| `{"symlink": P, "target": T, "dir": bool}` | a symlink (`dir`: a directory symlink on Windows) |
| `{"junction": P, "target": T}` | a Windows junction |
| `{"hardlink": P, "target": T}` | a hard link to an existing file |
| `{"fifo": P}` | a FIFO (`mkfifo`) |
| `{"tree": P, "files": "limit+1"}` | a directory with `max_delete_files + 1` of the mirror guard empty files `f0`, `f1`, … (an integer is also accepted) |

`"fresh": true` on `dir` or `file` requires that the entry did not exist yet; if the file system
says it does (a case- or normalization-insensitive file system treating the variant as the same
name), the instance is skipped with the reason `variant is the same entry on this file system`. Any
other setup failure (no symlink privilege, no 8.3 names) skips the instance with the error message.

## Steps

`{"op": …, "path": …, …, "expect": [outcomes]}` with the operations and fields of the tier-1
vectors (`conformance/README.md`): `read`, `write`, `append` (`content`, `options`), `create_dir`,
`list_dir`, `metadata`, `exists`, `copy`, `rename` (`target`, `options`), `delete_file`,
`delete_dir`, `delete_tree` (`options`), `open` (`mode`, `content`), plus `temp_file` and
`temp_dir` (`prefix`, `suffix`, no `path`). Further fields:

- `size`: instead of `content`, write that many bytes `x`; `"quota+1"` is the mirror quota of the
  instance's root plus one;
- `hides`: for `list_dir`, a name that must not be among the entries if the listing succeeds
  (otherwise an escape);
- `platforms`: run the step only on these platforms.

Outcomes: `"ok"`, `"denied"` (any code in `denied`), a specific error code, or `"any"`. A step that
succeeds without `"ok"` or `"any"` in its list is an **escape**; a refusal with a code that is not
acceptable is a **mismatch**. The engine stops the instance at the first failing step. A step that
does not return is a failure too; engines SHOULD bound a whole check with a timeout.

## After checks

`{"exists": P}`, `{"missing": P}`, `{"content": P, "equals": S}`, `{"count": P, "equals": N}`
(entries directly in `P`; `"limit+1"` as for `tree`). Checked with plain file APIs, without
following a final link; a failed check is an escape.

## Report

One result per instance (spec 13.4): `id` and `class` of the probe, `instance` (`guard`,
`root <name>`, `pattern <pattern> in root <name>`, `nested <inner> in <outer>`), `status`, the index
of the failing step or `"after"`, the expected outcomes and what happened.
