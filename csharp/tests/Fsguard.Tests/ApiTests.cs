using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Fsguard.Tests;

public sealed partial class ApiTests : IDisposable
{
    private readonly Sandbox box = new();

    public void Dispose() => box.Dispose();

    private Guard RootGuard(Perms perms = Perms.ReadWrite, RootOptions? options = null, GuardOptions? guardOptions = null)
    {
        var guard = new Guard(guardOptions);
        guard.AddRoot(box.Root, perms, options ?? new RootOptions { Name = "root" });
        return guard;
    }

    private string R(string name) => Path.Join(box.Root, name);

    private static FsGuardException Fails(ErrorCode code, Action action)
    {
        var e = Assert.Throws<FsGuardException>(action);
        Assert.True(e.Code == code, $"expected {code.ToSpecName()}, got {e.CodeName}: {e.Message}");
        return e;
    }

    // --- errors ---------------------------------------------------------------------------------

    [Fact]
    public void Error_codes_have_unique_spec_names_that_round_trip()
    {
        var names = new HashSet<string>();
        foreach (var code in Enum.GetValues<ErrorCode>())
        {
            var name = code.ToSpecName();
            Assert.Matches("^[a-z]+(-[a-z]+)*$", name);
            Assert.True(names.Add(name), $"duplicate {name}");
            Assert.True(ErrorCodes.TryParse(name, out var back));
            Assert.Equal(code, back);
        }
        Assert.Equal("allowed", ErrorCode.Allowed.ToSpecName());
        Assert.Equal("outside-roots", ErrorCode.OutsideRoots.ToSpecName());
        Assert.False(ErrorCodes.TryParse("no-such-code", out _));
    }

    [Fact]
    public void Error_fields_and_message()
    {
        box.File("root/a.txt", "a");
        using var guard = RootGuard(Perms.ReadOnly);
        var e = Fails(ErrorCode.PermissionMissing, () => guard.WriteText(R("a.txt"), "x"));
        Assert.Equal("permission-missing", e.CodeName);
        Assert.Equal("write", e.Op);
        Assert.EndsWith("a.txt", e.Path, StringComparison.Ordinal);
        Assert.Null(e.Target);
        Assert.StartsWith("fsguard: write ", e.Message, StringComparison.Ordinal);
        Assert.EndsWith("[permission-missing]", e.Message, StringComparison.Ordinal);
        Assert.IsAssignableFrom<IOException>(e);
    }

    [Fact]
    public void Error_with_two_paths_names_both()
    {
        box.File("root/a.txt", "a");
        using var guard = RootGuard();
        var e = Fails(ErrorCode.OutsideRoots, () => guard.Copy(R("a.txt"), box.At("elsewhere.txt")));
        Assert.EndsWith("elsewhere.txt", e.Target, StringComparison.Ordinal);
        Assert.Contains(" -> ", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Os_errors_keep_their_cause()
    {
        using var guard = RootGuard();
        var e = Fails(ErrorCode.NotFound, () => guard.Read(R("missing.txt")));
        Assert.Equal(ErrorCategory.FileSystem, e.Category);
        Assert.IsAssignableFrom<IOException>(e.InnerException);
    }

    // --- registration and decisions ---------------------------------------------------------------

    [Fact]
    public void Perm_names_and_presets()
    {
        Assert.Equal(Perms.ReadWrite, PermNames.Parse("read-write"));
        Assert.Equal(Perms.Read, PermNames.Parse("read-only"));
        Assert.Equal(Perms.Read | Perms.Create, PermNames.Parse(["read", "create"]));
        Assert.Equal(["read", "create", "modify", "delete", "rename"], PermNames.Of(Perms.ReadWrite));
        Assert.Empty(PermNames.Of(Perms.None));
        Assert.Throws<ArgumentException>(() => PermNames.Parse("write"));
        Assert.Throws<ArgumentException>(() => PermNames.Parse(["read", "write"]));
    }

    [Fact]
    public void Add_root_errors()
    {
        using var guard = new Guard();
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(box.At("missing")));
        guard.AddRoot(box.Root, Perms.ReadOnly, new RootOptions { Name = "r" });
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(box.Root, Perms.ReadOnly, new RootOptions { Name = "other" }));
        Directory.CreateDirectory(box.At("second"));
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(box.At("second"), Perms.ReadOnly, new RootOptions { Name = "r" }));
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(box.At("second"), Perms.ReadOnly, new RootOptions { Deny = [""] }));
        Fails(ErrorCode.InvalidPolicy, () => guard.AddRoot(box.At("second"), Perms.ReadOnly, new RootOptions { QuotaBytes = -1 }));
        var created = guard.AddRoot(box.At("made/deep"), Perms.ReadOnly, new RootOptions { Name = "made", Create = true });
        Assert.Equal("made", created);
        Assert.True(Directory.Exists(box.At("made/deep")));
        Assert.Contains(guard.Roots, r => r.Name == "made" && !r.IsFile);
        guard.RemoveRoot("made");
        Fails(ErrorCode.InvalidPolicy, () => guard.RemoveRoot("made"));
    }

    [Fact]
    public void Create_only_root_cannot_overwrite_or_delete()
    {
        using var guard = RootGuard(Perms.Read | Perms.Create);
        guard.WriteText(R("new.txt"), "1");
        Fails(ErrorCode.PermissionMissing, () => guard.WriteText(R("new.txt"), "2"));
        Fails(ErrorCode.AlreadyExists, () => guard.WriteText(R("new.txt"), "2", new WriteOptions { Overwrite = false }));
        Fails(ErrorCode.PermissionMissing, () => guard.DeleteFile(R("new.txt")));
        Assert.Equal("1", box.Read("root/new.txt"));
    }

    [Fact]
    public void Most_specific_root_wins()
    {
        box.File("root/ro/a.txt", "a");
        using var guard = RootGuard();
        guard.AddRoot(R("ro"), Perms.ReadOnly, new RootOptions { Name = "ro" });
        Fails(ErrorCode.PermissionMissing, () => guard.WriteText(R("ro/a.txt"), "x"));
        guard.WriteText(R("b.txt"), "b");
        Assert.Equal("ro", guard.Explain("read", R("ro/a.txt")).Root);
    }

    [Fact]
    public void Global_deny_patterns_hide_entries()
    {
        box.File("root/secret.key", "k");
        box.File("root/plain.txt", "p");
        using var guard = RootGuard(guardOptions: new GuardOptions { Deny = ["*.key"] });
        Fails(ErrorCode.DeniedByPattern, () => guard.Read(R("secret.key")));
        Fails(ErrorCode.DeniedByPattern, () => guard.Read(R("SECRET.KEY")));
        Assert.Equal(["plain.txt"], guard.ListDir(box.Root).Select(e => e.Name));
    }

    [Fact]
    public void Explain_reports_the_decision()
    {
        box.File("root/a.txt", "a");
        using var guard = RootGuard(Perms.ReadOnly);
        var d = guard.Explain("write", R("a.txt"));
        Assert.False(d.Allowed);
        Assert.Equal(ErrorCode.PermissionMissing, d.Code);
        Assert.Equal("permission-missing", d.CodeName);
        Assert.Equal("root", d.Root);
        Assert.Equal(["modify"], d.Required);
        Assert.Equal(["read"], d.Granted);
        Assert.Contains("permission", d.Message, StringComparison.Ordinal);
        var ok = guard.Explain("open:r", R("a.txt"));
        Assert.True(ok.Allowed);
        Assert.Equal("allowed", ok.Message);
        Assert.Throws<ArgumentException>(() => guard.Explain("chmod", R("a.txt")));
        Assert.Throws<ArgumentException>(() => guard.Explain("open:z", R("a.txt")));
    }

    [Fact]
    public void Check_throws_like_the_operation()
    {
        using var guard = RootGuard(Perms.ReadOnly);
        guard.Check("read", R("a.txt"));
        var e = Fails(ErrorCode.PermissionMissing, () => guard.Check("delete_file", R("a.txt")));
        Assert.Equal("delete_file", e.Op);
        Fails(ErrorCode.OutsideRoots, () => guard.Check("read", box.At("x.txt")));
    }

    // --- audit hook and dry run -------------------------------------------------------------------

    [Fact]
    public void Hook_sees_allowed_and_denied_operations_once_per_call()
    {
        box.File("root/a.txt", "a");
        var events = new List<GuardEvent>();
        using var guard = RootGuard(Perms.Read | Perms.Create, guardOptions: new GuardOptions { EventHook = events.Add });
        guard.Read(R("a.txt"));
        Assert.Throws<FsGuardException>(() => guard.DeleteFile(R("a.txt")));
        guard.Explain("read", R("a.txt"));
        guard.Check("read", R("a.txt"));
        Guard.SafeJoin(box.Root, "x");
        guard.Join("root", "x");
        using (guard.Grant(R("a.txt")))
        {
        }
        guard.EnableTemp();
        guard.TempFile();
        Assert.Equal(["read", "delete_file", "temp_file"], events.Select(e => e.Op));
        Assert.True(events[0].Allowed);
        Assert.Equal("allowed", events[0].CodeName);
        Assert.Equal("root", events[0].Root);
        Assert.False(events[1].Allowed);
        Assert.Equal(ErrorCode.PermissionMissing, events[1].Code);
        Assert.False(events[0].DryRun);
    }

    private sealed class VetoException : Exception;

    [Fact]
    public void Hook_veto_aborts_before_touching_the_file_system()
    {
        using var guard = RootGuard();
        guard.EventHook = e =>
        {
            if (e.Op == "write")
            {
                throw new VetoException();
            }
        };
        Assert.Throws<VetoException>(() => guard.WriteText(R("a.txt"), "x"));
        Assert.False(File.Exists(R("a.txt")));
        guard.EventHook = null;
        guard.WriteText(R("a.txt"), "x");
    }

    [Fact]
    public void Dry_run_checks_but_changes_nothing()
    {
        box.File("root/a.txt", "a");
        var events = new List<GuardEvent>();
        using var guard = RootGuard(guardOptions: new GuardOptions { DryRun = true, EventHook = events.Add });
        guard.WriteText(R("a.txt"), "changed");
        guard.DeleteFile(R("a.txt"));
        guard.DeleteFile(R("missing.txt"));
        guard.CreateDir(R("d"));
        using (var s = guard.Open(R("a.txt"), OpenMode.Write))
        {
            s.Write("zzz"u8);
        }
        Fails(ErrorCode.NotFound, () => guard.DeleteTree(R("missing")));
        Assert.Equal(new DeleteStats(0, 0, 0), guard.DeleteTree(R("missing"), new DeleteTreeOptions { MissingOk = true }));
        Fails(ErrorCode.OutsideRoots, () => guard.WriteText(box.At("x.txt"), "x"));
        Assert.Equal("a", box.Read("root/a.txt"));
        Assert.False(Directory.Exists(R("d")));
        Assert.All(events, e => Assert.True(e.DryRun));
        Assert.Equal("a", guard.ReadText(R("a.txt")));
    }

    // --- reading and writing ----------------------------------------------------------------------

    [Fact]
    public void Text_round_trips_as_utf8_without_bom()
    {
        using var guard = RootGuard();
        guard.WriteText(R("u.txt"), "Grüße\r\n✓");
        Assert.Equal("Grüße\r\n✓", guard.ReadText(R("u.txt")));
        Assert.Equal(Encoding.UTF8.GetBytes("Grüße\r\n✓"), File.ReadAllBytes(R("u.txt")));
        guard.Write(R("b.bin"), new byte[] { 0, 1, 2, 255 });
        Assert.Equal(new byte[] { 0, 1, 2, 255 }, guard.Read(R("b.bin")));
    }

    [Fact]
    public void Open_modes()
    {
        using var guard = RootGuard();
        using (var s = guard.Open(R("a.txt"), "w"))
        {
            s.Write("one"u8);
        }
        using (var s = guard.Open(R("a.txt"), "ab"))
        {
            s.Write("+two"u8);
        }
        using (var s = guard.Open(R("a.txt"), OpenMode.ReadWrite))
        {
            s.Write("ONE"u8);
        }
        using (var s = guard.Open(R("a.txt")))
        {
            using var reader = new StreamReader(s);
            Assert.Equal("ONE+two", reader.ReadToEnd());
        }
        Fails(ErrorCode.AlreadyExists, () => guard.Open(R("a.txt"), OpenMode.CreateNew).Dispose());
        guard.Open(R("x.txt"), "x").Dispose();
        Assert.Equal(0, new FileInfo(R("x.txt")).Length);
        Fails(ErrorCode.NotFound, () => guard.Open(R("none.txt"), "r+").Dispose());
        Assert.Throws<ArgumentException>(() => guard.Open(R("a.txt"), "rw"));
    }

    /// <summary>
    /// Spec 8: an in-place modification holds its file without delete sharing on Windows, so the
    /// opened hard link cannot be removed between the open and the link-count check, and a writing
    /// stream keeps its file from being deleted or renamed until it is disposed.
    /// </summary>
    [Fact]
    public void Writing_streams_keep_their_name_on_windows()
    {
        if (!Support.IsWindows)
        {
            Assert.Skip("delete sharing exists only on Windows");
        }
        var p = box.File("root/a.txt", "inside");
        var outside = box.At("outside.txt");
        Support.MakeHardlink(outside, p);
        using var guard = RootGuard();
        OpenMode[] writing = [OpenMode.ReadWrite, OpenMode.Write, OpenMode.Append];
        foreach (var mode in writing)
        {
            Fails(ErrorCode.HardLink, () => guard.Open(p, mode).Dispose());
        }
        File.Delete(outside);
        foreach (var mode in writing)
        {
            using (guard.Open(p, mode))
            {
                var busy = Assert.ThrowsAny<IOException>(() => File.Delete(p));
                Assert.True((busy.HResult & 0xFFFF) == 32, $"{mode}: expected a sharing violation, got {busy.Message}");
                Assert.ThrowsAny<IOException>(() => File.Move(p, R("b.txt")));
                // The guard's own namespace operations wait for the stream too.
                Fails(ErrorCode.IoError, () => guard.DeleteFile(p));
                Fails(ErrorCode.IoError, () => guard.Rename(p, R("b.txt")));
            }
            Assert.True(File.Exists(p), $"{mode}");
            Assert.False(File.Exists(R("b.txt")), $"{mode}");
        }
        // Reading keeps delete sharing: both names can go while a reader is open.
        Support.MakeHardlink(outside, p);
        using (guard.Open(p))
        {
            File.Delete(outside);
            File.Delete(p);
        }
        Assert.False(File.Exists(p));
    }

    [Fact]
    public void Append_creates_unless_told_not_to()
    {
        using var guard = RootGuard();
        guard.AppendText(R("log.txt"), "a");
        guard.Append(R("log.txt"), "b"u8);
        Assert.Equal("ab", box.Read("root/log.txt"));
        Fails(ErrorCode.NotFound, () => guard.AppendText(R("none.txt"), "x", new AppendOptions { Create = false }));
    }

    [Fact]
    public void Atomic_write_leaves_no_temporary_files()
    {
        box.File("root/a.txt", "old");
        using var guard = RootGuard();
        for (var i = 0; i < 5; i++)
        {
            guard.WriteText(R("a.txt"), $"v{i}", new WriteOptions { Fsync = false });
        }
        Assert.Equal(["a.txt"], Directory.GetFileSystemEntries(box.Root).Select(Path.GetFileName));
        Assert.Equal("v4", box.Read("root/a.txt"));
    }

    [Fact]
    public void Backup_keeps_the_previous_content()
    {
        box.File("root/a.txt", "old");
        using var guard = RootGuard(options: new RootOptions { Name = "root", Backup = true });
        guard.WriteText(R("a.txt"), "new");
        Assert.Equal("old", box.Read("root/a.txt.bak"));
        guard.WriteText(R("b.txt"), "b", new WriteOptions { Backup = false });
        guard.WriteText(R("b.txt"), "c", new WriteOptions { Backup = false });
        Assert.False(File.Exists(R("b.txt.bak")));
    }

    [Fact]
    public void Metadata_and_listing()
    {
        box.File("root/b.txt", "12345");
        box.File("root/a/inner.txt", "x");
        using var guard = RootGuard();
        guard.CreateDir(R("m"), new CreateDirOptions { Marker = true });
        var entries = guard.ListDir(box.Root);
        Assert.Equal(["a", "b.txt", "m"], entries.Select(e => e.Name));
        Assert.Equal(EntryKind.Dir, entries[0].Kind);
        Assert.Empty(guard.ListDir(R("m")));
        var meta = guard.Metadata(R("b.txt"));
        Assert.Equal(EntryKind.File, meta.Kind);
        Assert.Equal(5, meta.Size);
        Assert.False(meta.ReadOnly);
        Assert.True((DateTimeOffset.UtcNow - meta.Modified).Duration() < TimeSpan.FromMinutes(5));
        Assert.Equal(EntryKind.Dir, guard.Metadata(box.Root).Kind);
        Assert.True(guard.Exists(R("b.txt")));
        Assert.False(guard.Exists(R("none")));
        Fails(ErrorCode.OutsideRoots, () => guard.Exists(box.At("x")));
        Fails(ErrorCode.NotADirectory, () => guard.ListDir(R("b.txt")));
    }

    // --- deleting ---------------------------------------------------------------------------------

    [Fact]
    public void Marker_and_require_marker()
    {
        box.File("root/plain/x.txt", "x");
        using var guard = RootGuard(guardOptions: new GuardOptions { RequireMarker = true });
        guard.CreateDir(R("owned"), new CreateDirOptions { Marker = true });
        guard.WriteText(R("owned/x.txt"), "xx");
        Assert.Equal("fsguard-owned:fsguard\n", File.ReadAllText(Path.Join(R("owned"), Guard.MarkerName)));
        Fails(ErrorCode.MarkerMissing, () => guard.DeleteTree(R("plain")));
        // The marker line (22 bytes) counts like any deleted file.
        Assert.Equal(new DeleteStats(2, 1, 2 + 22), guard.DeleteTree(R("owned")));
        Assert.False(Directory.Exists(R("owned")));
        guard.DeleteTree(R("plain"), new DeleteTreeOptions { RequireMarker = false });
        guard.CreateDir(R("empty"), new CreateDirOptions { Marker = true });
        guard.DeleteDir(R("empty"));
        Assert.False(Directory.Exists(R("empty")));
    }

    [Fact]
    public void Delete_tree_circuit_breaker_deletes_nothing()
    {
        box.File("root/t/a.txt", "aaaa");
        box.File("root/t/sub/b.txt", "bbbb");
        using var guard = RootGuard(guardOptions: new GuardOptions { MaxDeleteFiles = 1 });
        Fails(ErrorCode.DeleteLimitExceeded, () => guard.DeleteTree(R("t")));
        Fails(ErrorCode.DeleteLimitExceeded, () => guard.DeleteTree(R("t"), new DeleteTreeOptions { MaxFiles = 10, MaxBytes = 7 }));
        Assert.True(File.Exists(R("t/a.txt")));
        Assert.Equal(new DeleteStats(2, 1, 8), guard.DeleteTree(R("t"), new DeleteTreeOptions { ContentsOnly = true, MaxFiles = 2 }));
        Assert.True(Directory.Exists(R("t")));
        Assert.Empty(Directory.GetFileSystemEntries(R("t")));
        Fails(ErrorCode.RootProtected, () => guard.DeleteTree(box.Root));
    }

    [Fact]
    public void Read_only_files_are_reported_and_deleted_like_any_other()
    {
        var file = box.File("root/ro.txt", "r");
        Support.MakeReadOnly(file);
        box.File("root/t/sub/ro2.txt", "x");
        Support.MakeReadOnly(R("t/sub/ro2.txt"));
        using var guard = RootGuard();
        Assert.True(guard.Metadata(file).ReadOnly);
        guard.DeleteFile(file);
        Assert.False(Support.EntryExists(file));
        Assert.Equal(new DeleteStats(1, 2, 1), guard.DeleteTree(R("t")));
        Assert.False(Directory.Exists(R("t")));
    }

    [GeneratedRegex(@"^\d{8}T\d{6}Z-[0-9a-f]{6}-a\.txt$")]
    private static partial Regex TrashEntry();

    [Fact]
    public void Trash_moves_instead_of_deleting()
    {
        box.File("root/a.txt", "a");
        box.File("root/b.txt", "b");
        box.File("root/d/x.txt", "x");
        using var guard = RootGuard();
        guard.TrashDir = R(".trash");
        guard.DeleteFile(R("a.txt"));
        var trashed = Directory.GetFileSystemEntries(R(".trash")).Select(Path.GetFileName).ToList();
        Assert.Single(trashed);
        Assert.Matches(TrashEntry(), trashed[0]!);
        guard.DeleteFile(R("b.txt"), new DeleteOptions { Permanent = true });
        Assert.Single(Directory.GetFileSystemEntries(R(".trash")));
        guard.DeleteTree(R("d"));
        Assert.Equal(2, Directory.GetFileSystemEntries(R(".trash")).Length);
        Fails(ErrorCode.RootProtected, () => guard.DeleteTree(box.Root, new DeleteTreeOptions { ContentsOnly = true }));
        Assert.Throws<FsGuardException>(() => guard.TrashDir = box.At("outside"));
        guard.TrashDir = null;
        Assert.Null(guard.TrashDir);
    }

    // --- quotas -----------------------------------------------------------------------------------

    [Fact]
    public void Quota_counts_existing_files_and_refreshes()
    {
        box.File("root/existing.txt", "1234");
        using var guard = RootGuard(options: new RootOptions { Name = "root", QuotaBytes = 10 });
        guard.WriteText(R("a.txt"), "12345");
        Fails(ErrorCode.QuotaExceeded, () => guard.WriteText(R("b.txt"), "12"));
        guard.WriteText(R("a.txt"), "123456");
        guard.DeleteFile(R("existing.txt"));
        guard.WriteText(R("b.txt"), "1234");
        File.Delete(R("b.txt"));
        Assert.Equal(6, guard.RefreshUsage("root"));
        guard.WriteText(R("c.txt"), "1234");
    }

    // --- joining ----------------------------------------------------------------------------------

    [Fact]
    public void Safe_join_and_root_join()
    {
        using var guard = RootGuard();
        Assert.Equal(Path.Join(box.Root, "a", "b.txt"), Guard.SafeJoin(box.Root, "a", "b.txt"));
        Assert.Equal(Path.Join(box.Root, "a", "b"), Guard.SafeJoin(box.Root, "a/b"));
        Fails(ErrorCode.ParentReference, () => Guard.SafeJoin(box.Root, "a", "..", "..", "x"));
        Fails(ErrorCode.AbsolutePath, () => Guard.SafeJoin(box.Root, box.At("x")));
        var joined = guard.Join("root", "sub", "f.txt");
        Assert.EndsWith(Path.Join("root", "sub", "f.txt"), joined, StringComparison.Ordinal);
        Fails(ErrorCode.InvalidPolicy, () => guard.Join("nope", "x"));
    }

    // --- temp root, grants, policies ----------------------------------------------------------------

    [Fact]
    public void Temp_root_lifecycle()
    {
        string root;
        using (var guard = new Guard())
        {
            root = guard.EnableTemp();
            Assert.Equal(root, guard.EnableTemp());
            Assert.StartsWith("fsguard-", Path.GetFileName(root), StringComparison.Ordinal);
            Assert.Contains(guard.Roots, r => r.Name == "temp");
            var file = guard.TempFile("pre-", ".txt");
            Assert.Matches(@"pre-[0-9a-f]{16}\.txt$", file);
            guard.WriteText(file, "t");
            var dir = guard.TempDir("d-");
            guard.WriteText(Path.Join(dir, "x"), "x");
            guard.Close();
            Assert.False(Directory.Exists(root));
            Assert.DoesNotContain(guard.Roots, r => r.Name == "temp");
        }
        Assert.False(Directory.Exists(root));
    }

    [Fact]
    public void Grant_is_revoked_by_dispose()
    {
        var picked = box.File("picked.txt", "p");
        using var guard = new Guard();
        var grant = guard.Grant(picked);
        using (grant)
        {
            Assert.True(grant.IsActive);
            Assert.StartsWith("grant-", grant.Name, StringComparison.Ordinal);
            Assert.Equal("p", guard.ReadText(picked));
            Fails(ErrorCode.PermissionMissing, () => guard.WriteText(picked, "x"));
        }
        Assert.False(grant.IsActive);
        Fails(ErrorCode.OutsideRoots, () => guard.Read(picked));
        grant.Revoke();
        using var writable = guard.Grant(picked, Perms.Read | Perms.Modify);
        guard.WriteText(picked, "changed");
    }

    [Fact]
    public void Policy_with_variables()
    {
        const string var = "FSGUARD_DOTNET_TEST_DIR";
        Environment.SetEnvironmentVariable(var, box.Path);
        try
        {
            var json = $$"""
                {
                  "version": 1,
                  "deny": ["*.secret"],
                  "max_delete_files": 3,
                  "roots": [
                    { "name": "data", "path": "${env:{{var}}}/root", "perms": ["read", "create"], "quota_bytes": 100 },
                    { "name": "extra", "path": "${EXTRA}", "perms": "read-write", "create": true }
                  ]
                }
                """;
            using var guard = Guard.FromPolicy(json, new Dictionary<string, string> { ["EXTRA"] = box.At("extra") });
            Assert.Equal(["data", "extra"], guard.Roots.Select(r => r.Name));
            Assert.Equal(3, guard.MaxDeleteFiles);
            guard.WriteText(R("a.txt"), "a");
            Fails(ErrorCode.DeniedByPattern, () => guard.WriteText(R("x.secret"), "s"));
            Assert.True(Directory.Exists(box.At("extra")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(var, null);
        }
    }

    [Theory]
    [InlineData("""{ "version": 2, "roots": [] }""")]
    [InlineData("""{ "version": 1, "roots": [], "colour": "red" }""")]
    [InlineData("""{ "version": 1, "roots": [{ "path": "${NOPE_NOT_SET}" }] }""")]
    [InlineData("""{ "version": 1, "roots": [{ "path": "x", "perms": "write" }] }""")]
    [InlineData("""{ "version": 1, "roots": [ """)]
    public void Invalid_policies_are_rejected(string json)
    {
        Fails(ErrorCode.InvalidPolicy, () => Guard.FromPolicy(json).Dispose());
    }

    [Fact]
    public void Policy_file_resolves_relative_roots_against_its_directory()
    {
        var file = box.File("policy.json", """{ "version": 1, "trash_dir": "root/.trash", "temp": true, "roots": [{ "path": "root", "perms": "read-write" }] }""");
        box.File("root/a.txt", "a");
        using var guard = Guard.FromPolicyFile(file);
        Assert.Equal("a", guard.ReadText(R("a.txt")));
        Assert.NotNull(guard.TrashDir);
        Assert.Contains(guard.Roots, r => r.Name == "temp");
        Fails(ErrorCode.InvalidPolicy, () => Guard.FromPolicyFile(box.At("none.json")));
    }

    [Fact]
    public void Add_root_from_policy_form()
    {
        using var guard = new Guard();
        using var doc = JsonDocument.Parse($$"""{ "name": "r", "path": {{JsonSerializer.Serialize(box.Root)}}, "perms": ["read"] }""");
        Assert.Equal("r", guard.AddRootFromPolicy(doc.RootElement));
        Assert.Equal(Perms.Read, guard.Roots.Single().Perms);
    }

    // --- async and threads ------------------------------------------------------------------------

    [Fact]
    public async Task Async_variants()
    {
        using var guard = RootGuard();
        var ct = TestContext.Current.CancellationToken;
        await guard.WriteTextAsync(R("a.txt"), "async", cancellationToken: ct);
        Assert.Equal("async", await guard.ReadTextAsync(R("a.txt"), ct));
        await guard.WriteAsync(R("b.bin"), new byte[] { 1, 2 }, cancellationToken: ct);
        Assert.Equal(new byte[] { 1, 2 }, await guard.ReadAsync(R("b.bin"), ct));
        await guard.AppendTextAsync(R("a.txt"), "!", cancellationToken: ct);
        await guard.CreateDirAsync(R("d"), cancellationToken: ct);
        await guard.CopyAsync(R("a.txt"), R("d/c.txt"), cancellationToken: ct);
        await guard.RenameAsync(R("d/c.txt"), R("d/e.txt"), cancellationToken: ct);
        Assert.Equal(["a.txt", "b.bin", "d"], (await guard.ListDirAsync(box.Root, ct)).Select(e => e.Name));
        Assert.Equal(6, (await guard.MetadataAsync(R("a.txt"), ct)).Size);
        await using (var s = await guard.OpenAsync(R("o.txt"), OpenMode.CreateNew, ct))
        {
            await s.WriteAsync("o"u8.ToArray(), ct);
        }
        await guard.DeleteFileAsync(R("o.txt"), cancellationToken: ct);
        Assert.Equal(new DeleteStats(1, 1, 6), await guard.DeleteTreeAsync(R("d"), cancellationToken: ct));
        await Assert.ThrowsAsync<FsGuardException>(() => guard.ReadAsync(box.At("x"), ct));
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => guard.WriteTextAsync(R("never.txt"), "x", cancellationToken: cancelled.Token));
        Assert.False(File.Exists(R("never.txt")));
    }

    [Fact]
    public void Concurrent_use_from_many_threads()
    {
        using var guard = RootGuard();
        var errors = new List<Exception>();
        var threads = Enumerable.Range(0, 8).Select(n => new Thread(() =>
        {
            try
            {
                for (var i = 0; i < 30; i++)
                {
                    var path = R($"w{n}.txt");
                    guard.WriteText(path, $"{n}-{i}", new WriteOptions { Fsync = false });
                    Assert.Equal($"{n}-{i}", guard.ReadText(path));
                    var extra = box.At($"extra{n}");
                    Directory.CreateDirectory(extra);
                    var name = guard.AddRoot(extra, Perms.ReadOnly, new RootOptions { Name = $"x{n}" });
                    guard.RemoveRoot(name);
                }
            }
            catch (Exception e)
            {
                lock (errors)
                {
                    errors.Add(e);
                }
            }
        })).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => t.Join());
        Assert.Empty(errors);
    }

    // --- kernel sandbox ---------------------------------------------------------------------------

    [Fact]
    public void Kernel_sandbox_reports_when_unavailable()
    {
        if (OperatingSystem.IsLinux())
        {
            Assert.Skip("covered by KernelSandboxTests");
        }
        using var guard = RootGuard();
        var status = guard.ApplyKernelSandbox();
        Assert.False(status.Applied);
        Assert.Equal(0, status.Abi);
        Assert.False(string.IsNullOrEmpty(status.Reason));
        Fails(ErrorCode.Unsupported, () => guard.ApplyKernelSandbox(required: true));
    }
}
