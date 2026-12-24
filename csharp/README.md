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
gh release download v0.1.0 --repo johnnyjack123/fsguard --pattern "Fsguard.0.1.0.nupkg" --dir packages
# or without the GitHub CLI:
curl -fsSL --create-dirs -o packages/Fsguard.0.1.0.nupkg https://github.com/johnnyjack123/fsguard/releases/download/v0.1.0/Fsguard.0.1.0.nupkg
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
<PackageReference Include="Fsguard" Version="0.1.0" />
```

NuGet picks the lowest version that satisfies a reference, so this stays on 0.1.0 until you change
it (`Version="[0.1.0]"` forbids anything else). Commit the `.nupkg` or download it in CI before
`dotnet restore`. To update, download the new release and change the version in one place.

Alternative without a package: add the repository as a git submodule pinned to a tag and
reference the project.

```sh
git submodule add https://github.com/johnnyjack123/fsguard external/fsguard
git -C external/fsguard checkout v0.1.0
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
    // e.CodeName == "permission-missing", e.Op == "delete_file", e.Path is the resolved path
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
| roots | `AddRoot(path, Perms, RootOptions { Name, Deny, QuotaBytes, Create, Backup })`, `RemoveRoot`, `Roots`, `Grant(path, Perms)` → `Grant` (`IDisposable`, `Revoke()`), `AddRootFromPolicy` |
| permissions | `[Flags] enum Perms { Read, Create, Modify, Delete, Rename, ReadOnly, ReadWrite }`, `PermNames.Parse("read-write")`, `PermNames.Of(perms)` |
| reading | `Read`, `ReadText`, `ListDir` → `DirEntry(Name, Path, Kind)`, `Metadata` → `FileMetadata(Kind, Size, Modified, ReadOnly)`, `Exists` |
| writing | `Write`/`WriteText` (atomic by default; `WriteOptions { Atomic, Overwrite, CreateParents, Backup, Fsync }`), `Append`/`AppendText`, `CreateDir(CreateDirOptions { Parents, ExistOk, Marker })`, `Copy`, `Rename` (`MoveOptions { Overwrite }`) |
| deleting | `DeleteFile`, `DeleteDir` (`DeleteOptions { Permanent }`), `DeleteTree(DeleteTreeOptions { MaxFiles, MaxBytes, RequireMarker, ContentsOnly, MissingOk, Permanent })` → `DeleteStats(Files, Dirs, Bytes)` |
| streams | `Open(path, OpenMode.Read/Write/Append/CreateNew/ReadWrite)` or `Open(path, "r"/"w"/"a"/"x"/"r+")` → `FileStream` |
| async | `ReadAsync`, `ReadTextAsync`, `WriteAsync`, `WriteTextAsync`, `AppendAsync`, `AppendTextAsync`, `CreateDirAsync`, `CopyAsync`, `RenameAsync`, `DeleteFileAsync`, `DeleteDirAsync`, `DeleteTreeAsync`, `ListDirAsync`, `MetadataAsync`, `OpenAsync` |
| temp | `EnableTemp()` (private root `temp`), `TempFile(prefix, suffix)`, `TempDir(prefix)`; `Close()`/`Dispose()` deletes it |
| paths | `Guard.SafeJoin(basePath, parts…)`, `guard.Join(rootName, parts…)` |
| decisions | `Explain(op, path, target)` → `Decision(Allowed, Code, Root, Required, Granted, Message …)`, `Check(op, path, target)` |
| extras | `EventHook` (`Action<GuardEvent>`), `DryRun`, `TrashDir`, `RequireMarker`, `MaxDeleteFiles`, `MaxDeleteBytes`, `RefreshUsage(rootName)`, `ApplyKernelSandbox(restrictReads, required)` |
| policy | `Guard.FromPolicy(json or JsonElement, variables, baseDirectory)`, `Guard.FromPolicyFile(path, variables)` |

Every error is an `FsGuardException` (an `IOException`) with `Code` (`ErrorCode` enum), `CodeName`
(the spec string such as `outside-roots`), `Category`, `Op`, `Path`, `Target` and `Detail`.
Wrong arguments (an unknown operation name for `Explain`, an unknown mode string) throw
`ArgumentException`. Every `Guard` member is safe to call from several threads.

Notes specific to .NET:

- **Audit hook and veto.** `EventHook` is called once per operation after the decision and before
  the file system is touched, also for denied operations. An exception thrown by the hook aborts
  the operation and propagates unchanged, so a hook vetoes with its own exception type; the code
  `vetoed` of the other languages is therefore never raised.
- **Async variants** run the synchronous operation on the thread pool: the handle-relative system
  calls fsguard relies on (`NtCreateFile`, `openat`) have no asynchronous form. They keep UI threads
  responsive; cancellation is honoured before an operation starts, never halfway through. The
  stream returned by `Open`/`OpenAsync` supports the usual async reads and writes.
- **Dry run.** Operations that would change the file system report success as soon as the decision
  allows them; `Open` in a writing mode returns a stream on the null device; `DeleteTree` returns
  what it would delete.
- **Grants** end with `Revoke()` or `Dispose()`. A grant nobody references any more is revoked when
  the garbage collector finalizes it, at an unpredictable time, so keep it in a `using` or a field for
  as long as the access is needed. Likewise a guard that is never disposed deletes its temp root
  only when it is finalized.
- **Text** is UTF-8 without a byte-order mark; line endings are not changed.

## Guarantees

| platform | level (spec section 8) |
|---|---|
| Windows | **verified**: every component is opened with `NtCreateFile` relative to the handle of its verified parent (`FILE_OPEN_REPARSE_POINT`, so no link is followed), checked against `GetFinalPathNameByHandleW` and the reparse tag; deletes use `SetFileInformationByHandle(FileDispositionInfoEx)` and renames `FileRenameInformationEx` relative to the verified destination directory handle; new entries are verified and removed again on a mismatch. As in Python, directory handles allow delete sharing, so a directory that another process moves away after its verification is not prevented (Rust holds parents open without delete sharing). 8.3 names are expanded, paths longer than 260 characters work |
| Linux | **race-free**: libc `openat` walk from the root's descriptor with `O_NOFOLLOW \| O_DIRECTORY`, then `openat`, `mkdirat`, `unlinkat`, `renameat`/`renameat2(RENAME_NOREPLACE)` relative to the verified parent; `statx` for metadata; `/proc` refused unless registered |
| macOS | **race-free**: the same walk, `renameatx_np(RENAME_EXCL)`, stored-name case via `getattrlist` |

All system calls go through `LibraryImport` P/Invoke; nothing in the guard calls `System.IO.File`
or `Directory` on a checked path. `Exists` answers from the resolution itself and has nothing to
act on.

### Kernel sandbox

`ApplyKernelSandbox()` uses Landlock on Linux (rights mapping as in spec section 11) and returns
`Applied = false` on Windows and macOS (`required: true` throws `unsupported` instead). Landlock
restricts **the calling thread** and threads it starts afterwards. A .NET process already runs other
threads (thread pool, finalizer, timers), and those keep their rights; the `Async` variants run on
the thread pool and are therefore not covered. Call it at the start of a dedicated thread that does
the file work, and treat it as defence in depth for that thread, not for the whole process.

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
conformance vectors straight from `../conformance/vectors`, unit tests, race tests that swap a
checked directory for a link between decision and action, Windows path-rule tests and, on Linux,
the Landlock test on a dedicated thread.

Licence: MIT OR Apache-2.0.
