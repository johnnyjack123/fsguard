using System.Runtime.CompilerServices;

namespace Fsguard.Tests;

/// <summary>Behaviour that specification 1.0 added or changed for the C# API.</summary>
public sealed partial class ApiTests
{
    // --- hooks (spec 9.1) ---------------------------------------------------------------------

    [Fact]
    public void On_event_rejects_async_lambdas()
    {
        using var guard = RootGuard();
#pragma warning disable CS1998 // The point is an async lambda without awaits being rejected as well.
        Assert.Throws<ArgumentException>(() => guard.OnEvent(async e => { }));
        Assert.Throws<ArgumentException>(() => guard.EventHook = async e => await Task.Yield());
        Assert.Throws<ArgumentException>(() => new Guard(new GuardOptions { EventHook = async e => { } }).Dispose());
#pragma warning restore CS1998
        Assert.Null(guard.EventHook);
        guard.WriteText(R("a.txt"), "x");
    }

    [Fact]
    public void Synchronous_operations_refuse_an_async_hook_without_touching_the_file_system()
    {
        var events = 0;
        using var guard = RootGuard();
        guard.OnEventAsync(_ =>
        {
            Interlocked.Increment(ref events);
            return Task.CompletedTask;
        });
        Fails(ErrorCode.Vetoed, () => guard.WriteText(R("a.txt"), "x"));
        Fails(ErrorCode.Vetoed, () => guard.CreateDir(R("d")));
        Assert.False(File.Exists(R("a.txt")));
        Assert.False(Directory.Exists(R("d")));
        Assert.Equal(0, events);
        guard.OnEventAsync(null);
        guard.WriteText(R("a.txt"), "x");
    }

    [Fact]
    public async Task Async_operations_await_the_async_hook_before_acting()
    {
        var ct = TestContext.Current.CancellationToken;
        var seen = new List<string>();
        using var guard = RootGuard();
        guard.OnEventAsync(async e =>
        {
            await Task.Delay(20, ct);
            lock (seen)
            {
                seen.Add(e.Op);
            }
            if (e.Op == "delete_file")
            {
                throw new VetoException();
            }
        });
        await guard.WriteTextAsync(R("a.txt"), "x", cancellationToken: ct);
        Assert.Equal("x", box.Read("root/a.txt"));
        await Assert.ThrowsAsync<VetoException>(() => guard.DeleteFileAsync(R("a.txt"), cancellationToken: ct));
        Assert.True(File.Exists(R("a.txt")));
        Assert.Equal(["write", "delete_file"], seen);
    }

    // --- describe, canonical, marker id (spec 2, 6.7, 6.4) ------------------------------------

    [Fact]
    public void Describe_reports_the_configuration()
    {
        var picked = box.File("picked.txt", "p");
        using var guard = new Guard(new GuardOptions { Deny = ["*.key"], RequireMarker = true, MaxDeleteFiles = 7, MarkerId = "app-1" });
        guard.AddRoot(box.Root, Perms.Read | Perms.Create, new RootOptions { Name = "data", Deny = ["secrets/"], QuotaBytes = 4096, Backup = true });
        guard.TrashDir = R(".trash");
        using var grant = guard.Grant(picked);
        guard.EnableTemp();
        var d = guard.Describe();
        Assert.Equal(["*.key"], d.Deny);
        Assert.True(d.RequireMarker);
        Assert.Equal(7, d.MaxDeleteFiles);
        Assert.Equal("app-1", d.MarkerId);
        Assert.False(d.DryRun);
        Assert.True(d.Temp);
        Assert.Equal(guard.Canonical(R(".trash")), d.TrashDir);
        Assert.Equal(3, d.Roots.Count);
        var data = d.Roots[0];
        Assert.Equal(("data", "dir", Perms.Read | Perms.Create, 4096L, true, false, false), (data.Name, data.Kind, data.Perms, data.QuotaBytes!.Value, data.Backup, data.IsGrant, data.IsTemp));
        Assert.Equal(["secrets/"], data.Deny);
        Assert.Equal(guard.Canonical(box.Root), data.Path);
        Assert.Equal((grant.Name, "file", true), (d.Roots[1].Name, d.Roots[1].Kind, d.Roots[1].IsGrant));
        Assert.True(d.Roots[2].IsTemp);
    }

    [Fact]
    public void Canonical_returns_the_resolved_path()
    {
        Directory.CreateDirectory(R("Sub"));
        using var guard = RootGuard();
        var root = Support.RealPath(box.Root);
        Assert.Equal(Path.Join(root, "Sub", "new.txt"), guard.Canonical(R("Sub/new.txt")));
        if (Support.Capabilities.Contains("case-insensitive-fs"))
        {
            // The stored spelling of existing components, the given one of the missing rest.
            Assert.Equal(Path.Join(root, "Sub", "New.TXT"), guard.Canonical(R("sub/New.TXT")));
        }
        Fails(ErrorCode.OutsideRoots, () => guard.Canonical(box.At("elsewhere")));
    }

    [Fact]
    public void Marker_id_sets_the_marker_line()
    {
        using var guard = RootGuard(guardOptions: new GuardOptions { MarkerId = "my.app_2" });
        guard.CreateDir(R("owned"), new CreateDirOptions { Marker = true });
        Assert.Equal("fsguard-owned:my.app_2\n", File.ReadAllText(Path.Join(R("owned"), Guard.MarkerName)));
        Assert.Equal("my.app_2", guard.MarkerId);
        Assert.Throws<ArgumentException>(() => guard.MarkerId = "with space");
        Fails(ErrorCode.InvalidPolicy, () => new Guard(new GuardOptions { MarkerId = "" }).Dispose());
        Fails(ErrorCode.InvalidPolicy, () => new Guard(new GuardOptions { MarkerId = new string('x', 65) }).Dispose());
        // Another guard's marker is not this guard's proof of ownership.
        using var other = RootGuard(guardOptions: new GuardOptions { RequireMarker = true });
        Fails(ErrorCode.MarkerMissing, () => other.DeleteTree(R("owned")));
        guard.DeleteTree(R("owned"), new DeleteTreeOptions { RequireMarker = true });
    }

    [Fact]
    public void A_file_system_root_needs_allow_filesystem_root()
    {
        var fsRoot = Path.GetPathRoot(box.Root)!;
        using var guard = new Guard();
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(fsRoot, Perms.Read));
        Assert.Equal("all", guard.AddRoot(fsRoot, Perms.Read, new RootOptions { Name = "all", AllowFilesystemRoot = true }));
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(box.Root, (Perms)64));
    }

    // --- temp (spec 10.6) ----------------------------------------------------------------------

    [Theory]
    [InlineData("a/b", "")]
    [InlineData("a\\b", "")]
    [InlineData("..", "")]
    [InlineData(".", "")]
    [InlineData("", "/x")]
    [InlineData("", "x\0")]
    public void Temp_prefixes_and_suffixes_are_validated(string prefix, string suffix)
    {
        if (!Support.IsWindows && prefix == "a\\b")
        {
            // A backslash is an ordinary character in POSIX names.
            return;
        }
        var events = new List<GuardEvent>();
        using var guard = new Guard(new GuardOptions { EventHook = events.Add });
        var root = guard.EnableTemp();
        Fails(ErrorCode.InvalidPath, () => guard.TempFile(prefix, suffix));
        if (suffix.Length == 0)
        {
            Fails(ErrorCode.InvalidPath, () => guard.TempDir(prefix));
        }
        Assert.Empty(Directory.GetFileSystemEntries(root));
        Assert.All(events, e => Assert.False(e.Allowed));
        Assert.NotEmpty(events);
    }

    [Fact]
    public void The_temp_root_is_reserved()
    {
        using (var guard = new Guard())
        {
            guard.AddRoot(box.Root, Perms.Read, new RootOptions { Name = "temp" });
            Fails(ErrorCode.InvalidPolicy, () => guard.EnableTemp());
        }
        using (var guard = new Guard())
        {
            var root = guard.EnableTemp();
            Fails(ErrorCode.InvalidPolicy, () => guard.RemoveRoot("temp"));
            Assert.True(Directory.Exists(root));
            if (!Support.IsWindows)
            {
                Assert.Equal(0x1C0, Support.GetMode(root));
                Assert.Equal(0x180, Support.GetMode(guard.TempFile()));
                Assert.Equal(0x1C0, Support.GetMode(guard.TempDir()));
            }
        }
    }

    // --- grants (spec 2) -----------------------------------------------------------------------

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void GrantAndForget(Guard guard, string path) => guard.Grant(path);

    [Fact]
    public void A_grant_lives_until_revoked_not_until_collected()
    {
        var picked = box.File("picked.txt", "p");
        using var guard = new Guard();
        GrantAndForget(guard, picked);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        Assert.Equal("p", guard.ReadText(picked));
        guard.Close();
        Fails(ErrorCode.OutsideRoots, () => guard.Read(picked));
    }

    // --- policies (spec 12) --------------------------------------------------------------------

    [Theory]
    [InlineData("""{ "version": 1, "roots": [{ "path": "relative/dir" }] }""")]
    [InlineData("""{ "version": 1, "version": 1, "roots": [] }""")]
    [InlineData("""{ "version": 1, "roots": [], "max_delete_files": 1.5 }""")]
    [InlineData("""{ "version": 1, "roots": [], "marker_id": "a b" }""")]
    [InlineData("""{ "version": 1, "roots": [], "deny": ["[ab].txt"] }""")]
    [InlineData("\uFEFF{ \"version\": 1, \"roots\": [] }")]
    public void Strict_policies_reject_what_1_0_forbids(string json)
    {
        Fails(ErrorCode.InvalidPolicy, () => Guard.FromPolicy(json).Dispose());
    }

    [Fact]
    public void Policy_keys_of_1_0()
    {
        var root = System.Text.Json.JsonSerializer.Serialize(Path.GetPathRoot(box.Root)!);
        using var guard = Guard.FromPolicy($$"""{ "version": 1, "marker_id": "svc", "roots": [{ "name": "all", "path": {{root}}, "perms": "read-only", "allow_filesystem_root": true }] }""");
        Assert.Equal("svc", guard.MarkerId);
        Assert.Equal("all", guard.Describe().Roots.Single().Name);
    }
}
