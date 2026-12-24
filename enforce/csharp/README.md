# Enforcing fsguard in .NET projects

[`BannedSymbols.txt`](BannedSymbols.txt) feeds Microsoft's
[BannedApiAnalyzers](https://www.nuget.org/packages/Microsoft.CodeAnalysis.BannedApiAnalyzers):
every use of `System.IO.File`, `Directory`, `FileInfo`, `DirectoryInfo`, path-taking `FileStream`,
`StreamReader` and `StreamWriter` constructors, `Path.GetTempFileName`/`GetTempPath`, `ZipFile`,
`TarFile`, `FileSystemEnumerable`, `IsolatedStorageFile`, `Environment.CurrentDirectory`, the
path-taking `Load`/`Save`/`Create` overloads of `XmlDocument`, `XDocument`, `XElement`, `XmlReader`,
`XmlWriter` and `XslCompiledTransform`, and similar APIs becomes diagnostic `RS0030` with a hint to
the matching `Fsguard.Guard` method. Stream wrappers around a guard stream
(`new StreamReader(guard.Open(path))`, `XDocument.Load(guard.Open(path))`) stay allowed.

Copy the file into your repository (pinned to the fsguard release you use) and add to the project,
or to a `Directory.Build.props` for every project:

```xml
<PropertyGroup>
  <WarningsAsErrors>$(WarningsAsErrors);RS0030</WarningsAsErrors>
</PropertyGroup>
<ItemGroup>
  <PackageReference Include="Microsoft.CodeAnalysis.BannedApiAnalyzers" Version="5.6.0">
    <PrivateAssets>all</PrivateAssets>
    <IncludeAssets>runtime; build; native; contentfiles; analyzers; buildtransitive</IncludeAssets>
  </PackageReference>
  <AdditionalFiles Include="$(MSBuildThisFileDirectory)BannedSymbols.txt" />
</ItemGroup>
```

```sh
curl -fsSL -o BannedSymbols.txt https://raw.githubusercontent.com/johnnyjack123/fsguard/v1.0.0/enforce/csharp/BannedSymbols.txt
```

A justified exception (for example a third-party API that insists on a path) is written as

```csharp
#pragma warning disable RS0030 // fsguard: allow(the PDF library opens the file itself; path checked with guard.Check)
pdf.Load(path);
#pragma warning restore RS0030
```

The `fsguard: allow(…)` text also silences `tools/bypass_scan.py --lang csharp`, the heuristic scanner
that needs no build. `enforce/fixtures/csharp` is the fixture `tools/tests/test_enforce.py` builds to
check that the analyzer flags exactly the marked lines of `Bypass.cs` and `BannedOnly.cs`.

## What the analyzer cannot ban

The analyzer bans symbols, so it does not see:

- **P/Invoke.** `[DllImport("kernel32.dll", EntryPoint = "DeleteFileW")]` or
  `[LibraryImport("libc", EntryPoint = "unlink")]` declares a method of your own; nothing in the
  framework is referenced. Run `tools/bypass_scan.py --lang csharp`, which reports such declarations,
  and review every `extern` method.
- **Reflection by name.** `Type.GetType("System.IO.File")`, `Assembly.GetType(...)` and
  `Activator.CreateInstance(...)` reach `File` through a string. Banning `Type.GetType(string)` would
  flag all reflection, so it stays allowed; `typeof(File)` is caught.
- **Libraries that open a path themselves**, such as SQLite (`Data Source=...` in a connection
  string), image or PDF libraries. Check the path with `guard.Check(...)` first and mark the call as
  a justified exception (above).
- **Starting programs.** `Process.Start("cmd", "/c del ...")` can change any file. Banning it flags
  every program start, so the `Process.Start` overloads are a commented-out block at the end of
  `BannedSymbols.txt`; remove the leading `// ` in projects that start no programs. The bypass scanner
  flags file commands run through processes either way.

- **Only the setter of a property.** The analyzer checks a property as a whole, not its `set_`
  accessor. Changing the working directory must be banned, so `Environment.CurrentDirectory` is
  flagged when it is read as well; `Path.GetFullPath(".")` reads it without the ban.
  `Directory.SetCurrentDirectory` is covered by the ban on `Directory`.

In `BannedSymbols.txt`, `//` starts a comment anywhere on a line, so a message cannot contain a URL.
