namespace Fsguard.Tests;

/// <summary>Path shape rules (spec 4.1) and deny patterns (spec 5), beyond the shared vectors.</summary>
public sealed class PathRuleTests : IDisposable
{
    private readonly Sandbox box = new();

    public void Dispose() => box.Dispose();

    private static void RequireWindows()
    {
        if (!Support.IsWindows)
        {
            Assert.Skip("Windows path rules");
        }
    }

    private static ErrorCode? Rejection(string path)
    {
        try
        {
            PathRules.Normalize(path);
            return null;
        }
        catch (RejectedException e)
        {
            return e.Code;
        }
    }

    [Theory]
    [InlineData("CON", ErrorCode.DeviceName)]
    [InlineData("con.txt", ErrorCode.DeviceName)]
    [InlineData("COM\u00b9", ErrorCode.DeviceName)]
    [InlineData("LPT0.log", ErrorCode.DeviceName)]
    [InlineData("CONOUT$", ErrorCode.DeviceName)]
    [InlineData("NUL .txt", ErrorCode.DeviceName)]
    [InlineData("a.txt:s", ErrorCode.AlternateDataStream)]
    [InlineData("name.", ErrorCode.TrailingDotOrSpace)]
    [InlineData("name ", ErrorCode.TrailingDotOrSpace)]
    [InlineData("a\tb", ErrorCode.InvalidPath)]
    [InlineData("a|b", ErrorCode.InvalidPath)]
    public void Windows_component_rules(string name, ErrorCode expected)
    {
        Assert.Equal(expected, PathRules.ComponentCode(name));
    }

    [Theory]
    [InlineData("console")]
    [InlineData("com10")]
    [InlineData("nul_file")]
    [InlineData(".hidden")]
    [InlineData("ä ö ü")]
    public void Ordinary_windows_names_pass(string name)
    {
        Assert.Null(PathRules.ComponentCode(name));
    }

    [Theory]
    [InlineData(@"C:\a\..\b", @"C:\b")]
    [InlineData(@"C:/a/./b//c", @"C:\a\b\c")]
    [InlineData(@"\\?\C:\a\b", @"C:\a\b")]
    [InlineData(@"\\?\UNC\server\share\x", @"\\server\share\x")]
    [InlineData(@"\\server\share\x\..\y", @"\\server\share\y")]
    [InlineData(@"C:\..\..\a", @"C:\a")]
    public void Windows_normalization(string input, string expected)
    {
        RequireWindows();
        Assert.Equal(expected, PathRules.Normalize(input));
    }

    [Theory]
    [InlineData(@"\\.\C:\x", ErrorCode.DeviceNamespace)]
    [InlineData(@"\??\C:\x", ErrorCode.DeviceNamespace)]
    [InlineData(@"\\?\GLOBALROOT\Device\X", ErrorCode.DeviceNamespace)]
    [InlineData(@"C:x", ErrorCode.AmbiguousPath)]
    [InlineData(@"\x", ErrorCode.AmbiguousPath)]
    [InlineData(@"\\server", ErrorCode.InvalidPath)]
    [InlineData(@"C:\a\CON\b", ErrorCode.DeviceName)]
    [InlineData("C:\\a\0b", ErrorCode.InvalidPath)]
    public void Windows_rejections(string input, ErrorCode expected)
    {
        RequireWindows();
        Assert.Equal(expected, Rejection(input));
    }

    [Fact]
    public void Posix_normalization()
    {
        if (Support.IsWindows)
        {
            Assert.Skip("POSIX path rules");
        }
        Assert.Equal("/a/b", PathRules.Normalize("//a/./x/../b/"));
        Assert.Equal("/", PathRules.Normalize("/../.."));
        Assert.Null(Rejection("/tmp/a:b?*<>|"));
        Assert.Equal(ErrorCode.InvalidPath, Rejection("/a\0b"));
    }

    [Fact]
    public void Long_paths_work()
    {
        RequireWindows();
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        var deep = Path.Join([box.Root, .. Enumerable.Repeat(new string('d', 60), 6)]);
        var file = Path.Join(deep, "file.txt");
        Assert.True(file.Length > 300);
        guard.WriteText(file, "deep", new WriteOptions { CreateParents = true });
        Assert.Equal("deep", guard.ReadText(file));
        Assert.Equal(6, guard.DeleteTree(Path.Join(box.Root, new string('d', 60))).Dirs);
    }

    [Fact]
    public void Verbatim_input_is_reported_in_dos_form()
    {
        RequireWindows();
        box.File("root/a.txt", "a");
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadOnly);
        var d = guard.Explain("read", @"\\?\" + Path.Join(box.Root, "a.txt"));
        Assert.True(d.Allowed);
        Assert.DoesNotContain(@"\\?\", d.Path, StringComparison.Ordinal);
        Assert.True(guard.Roots.All(r => !r.Path.StartsWith(@"\\?\", StringComparison.Ordinal)));
    }

    [Fact]
    public void Short_name_of_a_final_component_cannot_dodge_a_deny_pattern()
    {
        RequireWindows();
        if (!Support.Capabilities.Contains("shortnames"))
        {
            Assert.Skip("missing capability: shortnames");
        }
        box.File("root/SecretDocument.txt", "s");
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite, new RootOptions { Deny = ["SecretDocument.txt"] });
        var e = Assert.Throws<FsGuardException>(() => guard.Read(Path.Join(box.Root, "SECRET~1.TXT")));
        Assert.Equal(ErrorCode.DeniedByPattern, e.Code);
    }

    [Theory]
    [InlineData(".git", ".git", true)]
    [InlineData(".git", "sub/.git/config", true)]
    [InlineData("/build", "build", true)]
    [InlineData("/build", "src/build", false)]
    [InlineData("*.key", "a/b/c.KEY", true)]
    [InlineData("secrets/**", "secrets/a/b", true)]
    [InlineData("a/**/z", "a/z", true)]
    [InlineData("a/**/z", "a/b/c/z", true)]
    [InlineData("a?c", "abc", true)]
    [InlineData("a?c", "a/c", false)]
    [InlineData("work", "Wor\u212A", true)]
    [InlineData("caf\u00e9", "cafe\u0301", true)]
    [InlineData("\u03c3x", "\u03c2X", true)]
    [InlineData("stra\u00dfe", "STRASSE", false)]
    [InlineData("build/", "build/x", true)]
    [InlineData(@"a\b", "a/b", true)]
    public void Deny_patterns(string pattern, string rel, bool matches)
    {
        Assert.Equal(matches, new DenyPattern(pattern).Matches(new FoldedPath(rel.Split('/'))));
    }

    [Theory]
    [InlineData("")]
    [InlineData("/")]
    [InlineData("a/./b")]
    [InlineData("../x")]
    [InlineData("!x")]
    [InlineData("[ab].txt")]
    [InlineData("{a,b}")]
    [InlineData("a\0b")]
    public void Invalid_deny_patterns(string pattern)
    {
        Assert.Throws<ArgumentException>(() => new DenyPattern(pattern));
    }
}
