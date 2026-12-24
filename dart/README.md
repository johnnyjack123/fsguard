# fsguard for Dart and Flutter

Deny-by-default file-system guard. A program registers the locations it needs, each with the
smallest permission set, and performs every file operation through the guard. Paths are resolved
before every decision, links never lead out of the registered roots, recursive deletes never
follow links and stop at a circuit breaker.

Dart 3.5 or newer, `dart:io` and `dart:ffi` only, no dependencies; works in Flutter apps on the
desktop and on mobile. Full documentation, the permission model and the per-platform guarantees:
<https://github.com/johnnyjack123/fsguard>.

## Install

```yaml
dependencies:
  fsguard:
    git:
      url: https://github.com/johnnyjack123/fsguard
      path: dart
      ref: v1.0.0
```

Pin the release commit in `ref:` with the tag as a comment on the same line, so that
`tools/check_update.py` and Renovate find it; a tag can be moved, a commit cannot. With Dart 3.9
or newer, `tag_pattern: v{{version}}` plus `version: ^1.0.0` lets `dart pub upgrade` pick newer
releases instead.

## Quick start

```dart
import 'package:fsguard/fsguard.dart';

void main() {
  final guard = Guard()
    // Least privilege: read-only input, an output folder that may only gain new files.
    ..addRoot('/home/me/Documents/in', name: 'in', deny: ['.git'])
    ..addRoot('/home/me/.local/share/myapp',
        perms: Perms.read | Perms.create, name: 'data');

  final text = guard.readText('/home/me/Documents/in/notes.txt');
  final out = guard.join('data', ['reports', 'notes.md']); // rejects "..", absolute paths, CON …
  guard.write(out, text.toUpperCase(), createParents: true); // atomic: temp file + rename

  try {
    guard.deleteFile('/home/me/Documents/in/notes.txt');
  } on FsGuardError catch (e) {
    print(e.code); // permission-missing
  }
  guard.close(); // removes the temp root, if enableTemp() created one
}
```

In a Flutter app the roots usually come from `path_provider` (`getApplicationSupportDirectory()`
and friends); register them once at start-up.

## API

| | |
|---|---|
| `Guard({dryRun, requireMarker, markerId, maxDeleteFiles, maxDeleteBytes, deny, onEvent})` | a guard without roots, which allows nothing |
| `addRoot(path, {perms, name, deny, quotaBytes, create, backup, allowFilesystemRoot})`, `removeRoot`, `roots` | directory or file roots; `Perms.readOnly` (default), `Perms.readWrite`, or `read`, `create`, `modify`, `delete`, `rename` combined with `\|`; `Perms.parse('read-write')` |
| `read`, `readText`, `listDir`, `metadata`, `exists` | reading; `listDir` hides denied entries and the ownership marker |
| `write(path, data, {atomic, overwrite, createParents, backup, fsync})`, `append`, `createDir(path, {parents, existOk, marker})` | writing; `data` is a `String` (UTF-8) or bytes |
| `copy`, `rename` | two-path operations, `overwrite: false` by default |
| `deleteFile`, `deleteDir`, `deleteTree(path, {maxFiles, maxBytes, requireMarker, contentsOnly, missingOk, permanent})` | deletes; `deleteTree` never follows links and checks everything before it deletes anything |
| `open(path, mode)` | a `GuardFile` for `r`, `w`, `a`, `x`, `r+` (`b` is ignored); close it |
| `enableTemp`, `tempFile`, `tempDir`, `close` | a private temp root named `temp`, deleted by `close` |
| `trashDir = path` | deletes move entries into this folder instead (`permanent: true` skips it) |
| `grant(path, perms)` → `Grant` with `revoke()` | a one-off root, for a file the user picked; it lives until `revoke()` or `close()` |
| `onEvent((Event e) { … })` | audit hook, one event per call; throwing from it or returning a `Future` vetoes the operation |
| `explain(op, path, [target])` → `Decision`, `check(...)` | the decision without acting; `op` is a spec name such as `write` or `open:w` |
| `canonical(path)` | the resolved path with stored names, without a permission check or event |
| `describe()` → `GuardDescription` | the configuration: roots (`RootDescription`), options, trash and temp |
| `safeJoin(base, parts)`, `join(rootName, parts)` | build paths from untrusted names |
| `refreshUsage(rootName)` | rescan a root with `quotaBytes` |
| `Guard.fromPolicy(doc, {vars, baseDir})`, `Guard.fromPolicyFile(path, {vars})`, `addRootFromPolicy` | JSON policies with `${VAR}` and `${env:VAR}` |
| `applyKernelSandbox()` | always `applied: false` in Dart, see below |

Every refusal and failure is an `FsGuardError` with a stable `code` (`outside-roots`,
`permission-missing`, `denied-by-pattern`, `not-found`, `race-detected`, …), `op`, `path`,
`target` and `category`. Its message has the form `fsguard: <op> <path>: <reason>`.

### Synchronous by design

Every call is synchronous. The decision and the action run without an `await` in between, so no
other code of the isolate can change the guard or act on the checked entries in that window, and
the guard needs no locking. For long work (a big `deleteTree`, large copies) move the work into an
isolate and create a guard there; isolates share no memory, so each has its own:

```dart
final stats = await Isolate.run(() {
  final guard = Guard()..addRoot(cacheDir, perms: Perms.readWrite, name: 'cache');
  return guard.deleteTree(guard.join('cache', ['thumbnails']), contentsOnly: true).files;
});
```

## Test your configuration

`package:fsguard/testing.dart` attacks a mirror of a guard's configuration (sibling and parent
paths, links, case and Unicode variants, nested read-only roots, deny patterns, …) and fails if
anything escapes. It never touches the guard's own roots.

```dart
import 'package:fsguard/testing.dart';

test('file access is confined', () {
  // Throws ConfinementError (an Error) whose message lists every failure.
  assertConfined(buildGuard());
});
```

`checkConfinement(guard, {classes, skip, workDir, keep, maxTreeFiles})` returns the report
instead; `report.toJsonString()` gives the JSON form shared by every language.

## Platform guarantees

| platform | level |
|---|---|
| Linux, Android | race-free: an `openat` walk from the root's directory descriptor with `O_NOFOLLOW` per component; every operation acts relative to the verified parent descriptor (`openat`, `mkdirat`, `unlinkat`, `renameat2` with `RENAME_NOREPLACE`, `fstatat`/`statx`) |
| macOS, iOS | race-free: the same walk; `renameatx_np` with `RENAME_EXCL` |
| Windows | verified: every component is opened relative to its parent handle (`NtCreateFile` with `FILE_OPEN_REPARSE_POINT`), each handle is checked with `GetFinalPathNameByHandleW` and its reparse tag, and deletes and renames act through the handles (`FileDispositionInformationEx`, `FileRenameInformationEx` relative to the verified destination directory) |

In-place writes on Windows (`append`, `open` in a writing mode, `write` with `atomic: false` or on a
file root, backups and copies into a file root) open the file without `FILE_SHARE_DELETE`, so nobody
can remove the opened hard link before its link count is read; a `GuardFile` from `open` in a
writing mode keeps its file from being deleted or renamed until it is closed. Linux and macOS cannot
keep the name in place, so there the opened handle must be the entry the decision saw, and after the
link count the opened name is checked again: on Linux under the directory's lock through
`/proc/self/fd`, on macOS with `fcntl(F_GETPATH)` and a second lookup of the name, which must find
the file with a single link. On Linux this closes the window on local file systems. On macOS, which
has no such lock, it narrows the window to a race inside the kernel, and network file systems keep a
narrow documented window (specification section 8, "Hard links on POSIX").

On Windows, directory handles allow delete sharing: another process can move a directory away
after it was verified. The operation still acts through the verified handles, and entries it
created are verified and removed again on a mismatch, but the move is not prevented (spec 8; Rust
and C++ hold the parent directory of creations and renames without delete sharing).

Every file operation goes through `dart:ffi` to the C library or to `kernel32`/`ntdll`;
`dart:io` serves only for the platform, the current directory, creating roots with
`create: true` and the temp root, reading policy files, and building the mirrors of
`package:fsguard/testing.dart`. The conformance suite runs on Linux,
macOS and Windows (x64 and ARM64); Android and iOS use the same code paths as Linux and macOS but
are not tested. 32-bit platforms are not supported.

### Kernel sandbox

`applyKernelSandbox()` reports `applied: false`. Landlock restricts only the calling thread and
the threads it creates afterwards, but the Dart VM runs an isolate on a pool of threads that
may already exist, so a sandbox applied from Dart code would cover only part of the program's work.
Windows and macOS have no file-system sandbox a process can apply to itself.

## Enforcement

`enforce/dart/analysis_options.yaml` in the repository holds strict analysis settings to copy.
The analyzer cannot ban `dart:io` calls, so run the bypass scanner in CI as well:

```sh
python tools/bypass_scan.py --lang dart lib bin
```

It flags `File`, `Directory` and `Link`, their I/O methods and `Process.run` of `rm`, `del`, `mv`
and similar commands. A justified exception carries `// fsguard: allow(<reason>)`.

## Development

```sh
cd dart
dart pub get
dart analyze --fatal-infos
dart format --output=none --set-exit-if-changed .
dart test
```

`test/conformance_test.dart` runs the shared vectors in `../conformance/vectors`; the other tests
cover the Dart API, policies, path rules and races. `lib/src/catalogue.dart` is a copy of
`../conformance/confinement/catalogue.json`: `dart run tool/catalogue.dart` checks it and
`dart run tool/catalogue.dart --write` regenerates it.
