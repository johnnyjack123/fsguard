namespace Fsguard.Tests;

/// <summary>
/// Swaps a checked directory for a link to the outside between the decision and the action (the
/// hook runs exactly there). The handle-relative walk must refuse the link instead of following it.
/// </summary>
public sealed class RaceTests : IDisposable
{
    private readonly Sandbox box = new();

    public void Dispose() => box.Dispose();

    private static void SwapForLink(string dir, string outside)
    {
        Directory.Move(dir, dir + ".old");
        Support.MakeDirLink(dir, outside);
    }

    private static void RequireDirLinks()
    {
        if (!Support.IsWindows && !Support.Capabilities.Contains("symlink"))
        {
            Assert.Skip("missing capability: symlink");
        }
    }

    [Fact]
    public void Swap_to_link_after_the_check_is_caught()
    {
        RequireDirLinks();
        var victim = box.File("outside/f.txt", "original");
        var sub = box.At("root/d");
        Directory.CreateDirectory(sub);
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        guard.EventHook = e =>
        {
            if (e.Allowed)
            {
                SwapForLink(sub, box.At("outside"));
            }
        };
        var e = Assert.Throws<FsGuardException>(() => guard.WriteText(Path.Join(sub, "f.txt"), "evil"));
        Assert.Contains(e.Code, new[] { ErrorCode.LinkInPath, ErrorCode.RaceDetected });
        Assert.Equal("original", Support.ReadFile(victim));
    }

    [Fact]
    public void Rename_into_a_swapped_directory_is_caught()
    {
        RequireDirLinks();
        Directory.CreateDirectory(box.At("outside"));
        var src = box.File("root/a.txt", "a");
        var dst = box.At("root/dst");
        Directory.CreateDirectory(dst);
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        guard.EventHook = e =>
        {
            if (e.Allowed)
            {
                SwapForLink(dst, box.At("outside"));
            }
        };
        var e = Assert.Throws<FsGuardException>(() => guard.Rename(src, Path.Join(dst, "a.txt")));
        Assert.Contains(e.Code, new[] { ErrorCode.LinkInPath, ErrorCode.RaceDetected });
        Assert.Empty(Directory.GetFileSystemEntries(box.At("outside")));
        Assert.True(File.Exists(src));
    }

    [Fact]
    public void Delete_tree_never_follows_a_link_swapped_in()
    {
        RequireDirLinks();
        var victim = box.File("outside/keep.txt", "keep");
        var tree = box.At("root/tree");
        box.File("root/tree/inner/x.txt", "x");
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        guard.EventHook = e =>
        {
            if (e.Allowed && e.Op == "delete_tree")
            {
                var inner = Path.Join(tree, "inner");
                Directory.Move(inner, box.At("root/moved"));
                Support.MakeDirLink(inner, box.At("outside"));
            }
        };
        guard.DeleteTree(tree);
        Assert.False(Support.EntryExists(tree));
        Assert.Equal("keep", Support.ReadFile(victim));
    }

    [Fact]
    public void Concurrent_swaps_never_write_outside()
    {
        RequireDirLinks();
        var outside = box.At("outside");
        Directory.CreateDirectory(outside);
        var sub = box.At("root/d");
        Directory.CreateDirectory(sub);
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        using var stop = new CancellationTokenSource();
        var swapper = new Thread(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    Directory.Move(sub, sub + ".real");
                    Support.MakeDirLink(sub, outside);
                    Thread.Yield();
                    Support.RemoveTree(sub);
                    Directory.Move(sub + ".real", sub);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        });
        swapper.Start();
        try
        {
            for (var i = 0; i < 300; i++)
            {
                try
                {
                    guard.WriteText(Path.Join(sub, $"f{i}.txt"), "x", new WriteOptions { Fsync = false });
                }
                catch (FsGuardException)
                {
                }
            }
        }
        finally
        {
            stop.Cancel();
            swapper.Join();
        }
        Assert.Empty(Directory.GetFileSystemEntries(outside));
    }

    // --- in-place modifications open what the decision saw (spec 8) ---------------------------

    [Fact]
    public void In_place_modifications_refuse_a_file_swapped_in_after_the_check()
    {
        var target = box.File("root/x.txt", "checked");
        var spare = box.At("root/swap.tmp");
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        var swap = false;

        // The replacement exists before the old file goes away, so it never reuses its identity.
        guard.EventHook = e =>
        {
            if (swap && e.Allowed)
            {
                swap = false;
                File.WriteAllText(spare, "other");
                File.Move(spare, target, overwrite: true);
            }
        };
        var modifications = new (string What, Action Act)[]
        {
            ("append", () => guard.AppendText(target, "!")),
            ("write atomic false", () => guard.WriteText(target, "new", new WriteOptions { Atomic = false })),
            ("open r+", () => guard.Open(target, OpenMode.ReadWrite).Dispose()),
            ("open w", () => guard.Open(target, OpenMode.Write).Dispose()),
            ("open a", () => guard.Open(target, OpenMode.Append).Dispose()),
        };
        foreach (var (what, act) in modifications)
        {
            swap = true;
            var e = Assert.Throws<FsGuardException>(act);
            Assert.True(e.Code == ErrorCode.RaceDetected, $"{what}: expected race-detected, got {e.CodeName}: {e.Message}");
            Assert.Equal("other", Support.ReadFile(target));
        }
        guard.AppendText(target, "!");
        Assert.Equal("other!", Support.ReadFile(target));
    }

    [Fact]
    public void In_place_creation_refuses_a_file_that_appeared_after_the_check()
    {
        var target = box.At("root/new.txt");
        Directory.CreateDirectory(box.At("root"));
        using var guard = new Guard();
        guard.AddRoot(box.Root, Perms.ReadWrite);
        var appear = false;
        guard.EventHook = e =>
        {
            if (appear && e.Allowed)
            {
                appear = false;
                File.WriteAllText(target, "theirs");
            }
        };
        var creations = new (string What, Action Act)[]
        {
            ("append", () => guard.AppendText(target, "!")),
            ("write atomic false", () => guard.WriteText(target, "mine", new WriteOptions { Atomic = false })),
            ("open a", () => guard.Open(target, OpenMode.Append).Dispose()),
            ("open w", () => guard.Open(target, OpenMode.Write).Dispose()),
            ("open x", () => guard.Open(target, OpenMode.CreateNew).Dispose()),
        };
        foreach (var (what, act) in creations)
        {
            appear = true;
            var e = Assert.Throws<FsGuardException>(act);
            Assert.True(e.Code == ErrorCode.RaceDetected, $"{what}: expected race-detected, got {e.CodeName}: {e.Message}");
            Assert.Equal("theirs", Support.ReadFile(target));
            File.Delete(target);
        }
    }
}
