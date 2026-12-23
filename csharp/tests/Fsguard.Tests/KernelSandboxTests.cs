namespace Fsguard.Tests;

/// <summary>
/// Landlock restricts the calling thread and threads it starts afterwards, so each case runs on a
/// fresh thread that ends with the test; the test runner's other threads stay unrestricted.
/// </summary>
public sealed class KernelSandboxTests : IDisposable
{
    private readonly Sandbox box = new();

    public void Dispose() => box.Dispose();

    private static void Escapes(string what, Action action, List<string> escaped)
    {
        try
        {
            action();
            escaped.Add(what);
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Landlock_enforces_the_policy(bool restrictReads)
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Landlock exists only on Linux");
        }
        string ro = box.At("ro"), rw = box.At("rw"), created = box.At("new");
        foreach (var dir in new[] { ro, rw, created })
        {
            Directory.CreateDirectory(dir);
        }
        box.File("ro/r.txt", "r");
        box.File("outside.txt", "o");
        SandboxStatus? status = null;
        Exception? failure = null;
        var escaped = new List<string>();
        bool? outsideRead = null;
        var worker = new Thread(() =>
        {
            try
            {
                using var guard = new Guard();
                guard.AddRoot(ro, Perms.ReadOnly);
                guard.AddRoot(rw, Perms.Read | Perms.Create | Perms.Modify);
                guard.AddRoot(created, Perms.Read | Perms.Create);
                if (restrictReads)
                {
                    // The runtime and its libraries must stay readable.
                    foreach (var extra in new[] { "/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev", AppContext.BaseDirectory, Path.GetDirectoryName(typeof(object).Assembly.Location)! })
                    {
                        if (Directory.Exists(extra))
                        {
                            try
                            {
                                guard.AddRoot(extra, Perms.ReadOnly);
                            }
                            catch (FsGuardException)
                            {
                            }
                        }
                    }
                }
                status = guard.ApplyKernelSandbox(restrictReads);
                if (!status.Applied)
                {
                    return;
                }

                // The guard keeps working inside the sandbox, also for create-only roots.
                guard.WriteText(Path.Join(rw, "a.txt"), "1");
                guard.WriteText(Path.Join(rw, "a.txt"), "2");
                guard.WriteText(Path.Join(created, "n.txt"), "n");
                guard.WriteText(Path.Join(created, "m.txt"), "m", new WriteOptions { Atomic = false });
                guard.CreateDir(Path.Join(created, "d"));
                using (var s = guard.Open(Path.Join(created, "o.txt"), OpenMode.Write))
                {
                    s.Write("o"u8);
                }
                using (var s = guard.Open(Path.Join(rw, "a.txt"), OpenMode.Write))
                {
                    s.Write("3"u8);
                }
                Assert.Equal("r", guard.ReadText(Path.Join(ro, "r.txt")));

                // Code that bypasses the guard is stopped by the kernel.
                Escapes("write ro", () => File.WriteAllText(Path.Join(ro, "x.txt"), "x"), escaped);
                Escapes("write base", () => File.WriteAllText(box.At("x.txt"), "x"), escaped);
                Escapes("unlink", () => File.Delete(Path.Join(ro, "r.txt")), escaped);
                try
                {
                    File.ReadAllText(box.At("outside.txt"));
                    outsideRead = true;
                }
                catch (UnauthorizedAccessException)
                {
                    outsideRead = false;
                }
                File.WriteAllText("/dev/null", "still allowed");
            }
            catch (Exception e)
            {
                failure = e;
            }
        });
        worker.Start();
        worker.Join();
        if (failure is not null)
        {
            throw new InvalidOperationException("sandboxed thread failed", failure);
        }
        Assert.NotNull(status);
        if (!status.Applied)
        {
            Assert.Skip($"Landlock unavailable: {status.Reason}");
        }
        Assert.Empty(escaped);
        Assert.Equal(!restrictReads, outsideRead);
        Assert.False(File.Exists(Path.Join(ro, "x.txt")));
        Assert.False(File.Exists(box.At("x.txt")));
        Assert.Equal("3", box.Read("rw/a.txt"));

        // Threads that existed before keep their rights: this one can still write anywhere.
        File.WriteAllText(box.At("after.txt"), "free");
    }
}
