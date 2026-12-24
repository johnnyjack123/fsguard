# fsguard for .NET

Deny-by-default file-system guard for C# and every other .NET language. A program registers the
locations it needs, each with the smallest permission set, and performs every file operation
through the guard. Paths are resolved before every decision, links never lead out of the
registered roots, recursive deletes never follow links and stop at a circuit breaker. Behaviour,
error codes and policy files are shared with the Rust, Python, Node.js and C++ versions; see the
[main README](https://github.com/johnnyjack123/fsguard#readme) and
[spec/SPEC.md](https://github.com/johnnyjack123/fsguard/blob/main/spec/SPEC.md).

The package targets **.NET 8** and has no dependencies beyond the base class library. .NET 8 left
Microsoft support in November 2026; fsguard still targets it so that programs that have not moved
yet can use it, and runs on every later .NET (the tests run on .NET 10).

## Install

fsguard is not published to nuget.org. Each GitHub release carries `Fsguard.<version>.nupkg`;
put it into a folder of your repository and point NuGet at that folder.

```sh
gh release download v1.0.0 --repo johnnyjack123/fsguard --pattern "Fsguard.1.0.0.nupkg" --dir packages
# or without the GitHub CLI:
curl -fsSL --create-dirs -o packages/Fsguard.1.0.0.nupkg https://github.com/johnnyjack123/fsguard/releases/download/v1.0.0/Fsguard.1.0.0.nupkg
```

Releases after v0.1.0 also carry `SHA256SUMS` and build provenance; verify the package before use:

```sh
gh release download vX.Y.Z --repo johnnyjack123/fsguard --pattern SHA256SUMS --dir packages
(cd packages && sha256sum -c SHA256SUMS --ignore-missing)
gh attestation verify packages/Fsguard.X.Y.Z.nupkg --repo johnnyjack123/fsguard
```

`nuget.config` next to your solution:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="fsguard" value="packages" />
  </packageSources>
  <!-- Fsguard comes only from the local folder, even if someone publishes that name elsewhere. -->
  <packageSourceMapping>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
    <packageSource key="fsguard">
      <package pattern="Fsguard" />
    </packageSource>
  </packageSourceMapping>
</configuration>
```

In the project:

```xml
<PackageReference Include="Fsguard" Version="1.0.0" />
```

NuGet picks the lowest version that satisfies a reference, so this stays on 1.0.0 until you change
it (`Version="[1.0.0]"` forbids anything else). Commit the `.nupkg` or download it in CI before
`dotnet restore`. To update, download the new release and change the version in one place.

Alternative without a package: add the repository as a git submodule pinned to a tag and
reference the project.

```sh
git submodule add https://github.com/johnnyjack123/fsguard external/fsguard
git -C external/fsguard checkout v1.0.0
```

```xml
<ProjectReference Include="external/fsguard/csharp/src/Fsguard/Fsguard.csproj" />
```

The project builds with fsguard's own strict settings (warnings are errors, latest analyzers). If a
newer SDK reports a new analyzer warning there, add `AdditionalProperties="TreatWarningsAsErrors=false"`
to the `ProjectReference`.

## Quick start

```csharp
using Fsguard;

using var guard = new Guard();

// Least privilege: read-only input, a data folder that may only gain new files.
guard.AddRoot(inputDir, Perms.ReadOnly, new RootOptions { Name = "in", Deny = [".git", "*.key"] });
guard.AddRoot(dataDir, Perms.Read | Perms.Create, new RootOptions { Name = "data", Create = true });

string text = guard.ReadText(Path.Join(inputDir, "notes.txt"));
string output = guard.Join("data", "reports", untrustedName);   // rejects "..", C:\, CON, a:b …
guard.WriteText(output, text.ToUpperInvariant(), new WriteOptions { CreateParents = true }); // atomic

try
{
    guard.DeleteFile(Path.Join(inputDir, "notes.txt"));
}
catch (FsGuardException e) when (e.Code == ErrorCode.PermissionMissing)
{
    // e.CodeName == "permission-missing", e.Op == "delete_file", e.Path is the normalized path
}
```

Or from a policy file (spec section 10.7); relative root paths are resolved against the file's
directory, `${NAME}` comes from the dictionary or the built-in variables (`HOME`, `TEMP`, `CWD`,
`APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA`, `XDG_*`), `${env:NAME}` from the environment:

```csharp
using var guard = Guard.FromPolicyFile("fsguard.json", new Dictionary<string, string> { ["APP"] = "MyApp" });
```

## API

| area | members |
|---|---|
| roots | `AddRoot(path, Perms, RootOptions { Name, Deny, QuotaBytes, Create, Backup, AllowFilesystemRoot })`, `RemoveRoot`, `Roots`, `Grant(path, Perms)` → `Grant` (`IDisposable`, `Revoke()`), `AddRootFromPolicy`, `Describe()` → `GuardDescription` (roots with name, canonical path, kind, permissions, deny patterns, quota, backup; top-level options) |
| permissions | `[Flags] enum Perms { Read, Create, Modify, Delete, Rename, ReadOnly, ReadWrite }`, `PermNames.Parse("read-write")`, `PermNames.Of(perms)` |
| reading | `Read`, `ReadText`, `ListDir` → `DirEntry(Name, Path, Kind)` (`Path` is your argument joined with the stored name), `Metadata` → `FileMetadata(Kind, Size, Modified, ReadOnly)`, `Exists` |
| writing | `Write`/`WriteText` (atomic by default; `WriteOptions { Atomic, Overwrite, CreateParents, Backup, Fsync }`), `Append`/`AppendText`, `CreateDir(CreateDirOptions { Parents, ExistOk, Marker })`, `Copy`, `Rename` (`MoveOptions { Overwrite }`) |
| deleting | `DeleteFile`, `DeleteDir` (`DeleteOptions { Permanent }`), `DeleteTree(DeleteTreeOptions { MaxFiles, MaxBytes, RequireMarker, ContentsOnly, MissingOk, Permanent })` → `DeleteStats(Files, Dirs, Bytes)` |
| streams | `Open(path, OpenMode.Read/Write/Append/CreateNew/ReadWrite)` or `Open(path, "r"/"w"/"a"/"x"/"r+")` → `FileStream` |
| async | `ReadAsync`, `ReadTextAsync`, `WriteAsync`, `WriteTextAsync`, `AppendAsync`, `AppendTextAsync`, `CreateDirAsync`, `CopyAsync`, `RenameAsync`, `DeleteFileAsync`, `DeleteDirAsync`, `DeleteTreeAsync`, `ListDirAsync`, `MetadataAsync`, `ExistsAsync`, `OpenAsync`, `TempFileAsync`, `TempDirAsync` |
| temp | `EnableTemp()` (private root `temp`, mode `0700`), `TempFile(prefix, suffix)` (`0600`), `TempDir(prefix)` (`0700`); a prefix or suffix with a separator, `.` or `..` is `invalid-path`; `Close()`/`Dispose()` deletes it |
| paths | `Guard.SafeJoin(basePath, parts…)`, `guard.Join(rootName, parts…)`, `guard.Canonical(path)` (the resolved path the guard decides on: links above the root, 8.3 names, `subst` drives and the stored case resolved) |
| decisions | `Explain(op, path, target)` → `Decision(Allowed, Code, Root, Required, Granted, Message …)`, `Check(op, path, target)` |
| hooks | `OnEvent(Action<GuardEvent>)` (also the `EventHook` property), `OnEventAsync(Func<GuardEvent, Task>)` |
| extras | `DryRun`, `TrashDir`, `RequireMarker`, `MarkerId` (marker line `fsguard-owned:<id>\n`), `MaxDeleteFiles`, `MaxDeleteBytes`, `RefreshUsage(rootName)`, `ApplyKernelSandbox(restrictReads, required)` |
| policy | `Guard.FromPolicy(json or JsonElement, variables, baseDirectory)`, `Guard.FromPolicyFile(path, variables)`; strict JSON (no duplicate keys, no byte-order mark, integers only); without `baseDirectory` every root path must be absolute |
| testing | `Fsguard.Testing.Confinement.Check(guard, options)` → `ConfinementReport`, `Confinement.Assert(guard, options)` (throws `ConfinementException`), see below |

Every error is an `FsGuardException` (an `IOException`) with `Code` (`ErrorCode` enum), `CodeName`
(the spec string such as `outside-roots`), `Category`, `Op`, `Path`, `Target` and `Detail`. `Path`
and `Target` are the normalized paths as given, never the stored spelling of a denied entry.
Wrong arguments (an unknown operation name for `Explain`, an unknown mode string) throw
`ArgumentException`. Every `Guard` member is safe to call from several threads.

Notes specific to .NET:

- **Audit hook and veto.** `OnEvent` installs a hook that is called once per operation after the
  decision and before the file system is touched, also for denied operations. An exception thrown
  by the hook aborts the operation and propagates unchanged, so a hook vetoes with its own
  exception type. An `async` lambda passed to `OnEvent` (or `EventHook`, or
  `GuardOptions.EventHook`) is rejected with `ArgumentException`: as an `async void` delegate it
  returns before it has decided, and its exceptions would be lost. Install asynchronous hooks with
  `OnEventAsync`: the `…Async` methods await the task before touching the file system and a
  faulted task vetoes with its exception; the synchronous methods cannot await it and fail with
  `vetoed` without touching the file system while it is installed.
- **Async variants** decide on the thread pool, await an asynchronous hook, then act on the thread
  pool: the handle-relative system calls fsguard relies on (`NtCreateFile`, `openat`) have no
  asynchronous form. They keep UI threads responsive; cancellation is honoured before an operation
  starts, never halfway through. The stream returned by `Open`/`OpenAsync` supports the usual async
  reads and writes.
- **Dry run.** Operations that would change the file system report success as soon as the decision
  allows them; `Open` in a writing mode returns a stream on the null device; `DeleteTree` returns
  what it would delete.
- **Grants** end with `Revoke()`, `Dispose()` or when the guard is closed, never through the
  garbage collector: a grant you drop stays in force until then, so put it in a `using`. fsguard
  has no finalizers at all.
- **Temp root.** `Close()`/`Dispose()` deletes it. A guard that is never disposed deletes it when
  the process exits normally (`AppDomain.ProcessExit`); after a crash or a kill it stays in the
  system temp directory as `fsguard-<random>`.
- **Special files.** FIFOs, sockets and device files are opened non-blocking and refused with
  `special-file` after a type check on the handle; they are never read, written or replaced.
- **Text** is UTF-8 without a byte-order mark; line endings are not changed.

## Guarantees

| platform | level (spec section 8) |
|---|---|
| Windows | **verified**: the root handle is checked against the root's file identity (`FILE_ID_INFO`) on every walk; every component is opened with `NtCreateFile` relative to the handle of its verified parent (`FILE_OPEN_REPARSE_POINT`, so no link is followed), checked against `GetFinalPathNameByHandleW` and the reparse tag; the link count of a file is checked on the opened handle before the first byte changes; deletes use `SetFileInformationByHandle(FileDispositionInfoEx)` and renames `FileRenameInformationEx` relative to the verified destination directory handle; new entries are verified and removed again on a mismatch. As in Python, directory handles allow delete sharing, so a directory that another process moves away after its verification is not prevented (Rust holds parents open without delete sharing). 8.3 names are expanded, paths longer than 260 characters work |
| Linux | **race-free**: libc `openat` walk from the root's descriptor (checked against the root's device and inode) with `O_NOFOLLOW \| O_DIRECTORY \| O_NONBLOCK`, then `openat`, `mkdirat`, `unlinkat`, `renameat`/`renameat2(RENAME_NOREPLACE)` relative to the verified parent; `statx` for metadata and mount points (`DeleteTree` never crosses into a bind mount); case-insensitive folders (casefold, vfat, SMB) are matched by file identity; `/proc` refused unless registered |
| macOS | **race-free**: the same walk, `renameatx_np(RENAME_EXCL)`, canonical paths via `fcntl(F_GETPATH)` (firmlinks such as `/Users` → `/System/Volumes/Data/Users`), stored-name case and normalization via `getattrlist` |

In-place writes on Windows (`Append`, `Open` in a writing mode, `Write` with `Atomic = false` or on
a file root, backups and copies into a file root) open the file without `FILE_SHARE_DELETE`, so
nobody can remove the opened hard link before its link count is read; a `FileStream` from `Open` in
a writing mode keeps its file from being deleted or renamed, by this guard or any other program,
until it is disposed. Linux and macOS cannot keep the name in place, so there the opened handle must
be the entry the decision saw, and after the link count the opened name is checked again: on Linux
under the directory's lock through `/proc/self/fd`, on macOS with `fcntl(F_GETPATH)` and a second
lookup of the name, which must find the file with a single link. On Linux this closes the window on
local file systems. On macOS, which has no such lock, it narrows the window to a race inside the
kernel, and network file systems keep a narrow documented window (specification section 8, "Hard
links on POSIX").

All system calls go through `LibraryImport` P/Invoke; nothing in the guard calls `System.IO.File`
or `Directory` on a checked path. `Exists` answers from the resolution itself and has nothing to
act on.

### Kernel sandbox

`ApplyKernelSandbox()` uses Landlock on Linux (rights mapping as in spec section 11) and returns
`Applied = false` on Windows and macOS (`required: true` throws `unsupported` instead). Landlock
restricts **the calling thread** and threads it starts afterwards. A .NET process already runs other
threads (thread pool, finalizer, timers), and those keep their rights; the `Async` variants run on
the thread pool and are therefore not covered. Call it at the start of a dedicated thread that does
the file work, and treat it as defence in depth for that thread, not for the whole process. The
sandbox grants whole roots: deny patterns, nested read-only roots and quotas are enforced by the
guard only (spec section 11).

## Testing your configuration

`Fsguard.Testing` (in the same package) attacks a **mirror** of a guard's configuration with the
probe catalogue of the specification (spec section 13): traversal, links, junctions, case and
Unicode variants, 8.3 names, alternate data streams, hard links, special files, deny patterns,
nested roots, trash, temp, markers, quotas. It never touches the guard's own roots; each probe runs
on a freshly built mirror in the system temp directory (or `WorkDir`). The catalogue ships inside
the package, so updating fsguard brings new attack classes to every test suite.

```csharp
using Fsguard.Testing;

[Fact]
public void File_access_is_confined()
{
    using var guard = MyApp.BuildGuard();   // the same configuration the program uses
    Confinement.Assert(guard);              // throws ConfinementException listing every escape
}
```

`Confinement.Check(guard, new ConfinementOptions { Classes, Skip, WorkDir, Keep, MaxTreeFiles })`
returns the `ConfinementReport` instead (`Summary`, `Results`, `Notes`, `ToJson()` in the format
shared by every language). Skipped probes (no symlink privilege, no 8.3 names) never fail
`Assert`; they are written to standard error.

## Enforcement

[`enforce/csharp`](https://github.com/johnnyjack123/fsguard/tree/main/enforce/csharp) has a
`BannedSymbols.txt` for Microsoft's BannedApiAnalyzers that turns direct use of `File`,
`Directory`, `FileInfo`, path-taking `FileStream` constructors, `Path.GetTempFileName` and similar
APIs into build errors (`RS0030`). `tools/bypass_scan.py --lang csharp` is the heuristic scanner
for repositories without a build.

## Building and testing

```sh
cd csharp
dotnet build Fsguard.slnx -warnaserror
dotnet test --solution Fsguard.slnx
dotnet pack src/Fsguard/Fsguard.csproj -c Release -o out
```

`global.json` selects the Microsoft.Testing.Platform runner (xUnit v3). The tests run the shared
conformance vectors straight from `../conformance/vectors`, the folding cases of
`../tools/unicode/fold-tests.json`, unit tests, race tests that swap a checked directory for a link
between decision and action, Windows path-rule tests and, on Linux, the Landlock test on a
dedicated thread. `src/Fsguard/Testing/catalogue.json` is a copy of
`../conformance/confinement/catalogue.json`; CI fails if they differ.

Licence: MIT OR Apache-2.0.
