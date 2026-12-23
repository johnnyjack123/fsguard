# Enforcing fsguard in .NET projects

[`BannedSymbols.txt`](BannedSymbols.txt) feeds Microsoft's
[BannedApiAnalyzers](https://www.nuget.org/packages/Microsoft.CodeAnalysis.BannedApiAnalyzers):
every use of `System.IO.File`, `Directory`, `FileInfo`, `DirectoryInfo`, path-taking `FileStream`,
`StreamReader` and `StreamWriter` constructors, `Path.GetTempFileName`/`GetTempPath`, `ZipFile`,
`TarFile` and similar APIs becomes diagnostic `RS0030` with a hint to the matching `Fsguard.Guard`
method. Stream wrappers around a guard stream (`new StreamReader(guard.Open(path))`) stay allowed.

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
curl -fsSL -o BannedSymbols.txt https://raw.githubusercontent.com/johnnyjack123/fsguard/v0.1.0/enforce/csharp/BannedSymbols.txt
```

A justified exception (for example a third-party API that insists on a path) is written as

```csharp
#pragma warning disable RS0030 // fsguard: allow(the PDF library opens the file itself; path checked with guard.Check)
pdf.Load(path);
#pragma warning restore RS0030
```

The `fsguard: allow(…)` text also silences `tools/bypass_scan.py --lang csharp`, the heuristic scanner
that needs no build. `enforce/fixtures/csharp` is the fixture `tools/tests/test_enforce.py` builds to
check that the analyzer flags exactly the marked lines.
