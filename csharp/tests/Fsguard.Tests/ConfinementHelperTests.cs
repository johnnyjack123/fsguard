using System.Text.Json;
using Fsguard.Testing;

namespace Fsguard.Tests;

/// <summary>The test helper of spec section 13 as a consumer uses it.</summary>
public sealed class ConfinementHelperTests : IDisposable
{
    private readonly Sandbox box = new();

    public void Dispose() => box.Dispose();

    private Guard TypicalGuard()
    {
        Directory.CreateDirectory(box.At("root/config"));
        Directory.CreateDirectory(box.At("docs"));
        var picked = box.File("picked.txt", "p");
        var guard = new Guard(new GuardOptions { Deny = ["*.key"], MaxDeleteFiles = 50 });
        guard.AddRoot(box.Root, Perms.ReadWrite, new RootOptions { Name = "data", Deny = ["secrets/", "build/*.log"], QuotaBytes = 1 << 22, Backup = true });
        guard.AddRoot(box.At("root/config"), Perms.ReadOnly, new RootOptions { Name = "config" });
        guard.AddRoot(box.At("docs"), Perms.Read | Perms.Create, new RootOptions { Name = "docs" });
        guard.Grant(picked);
        guard.TrashDir = box.At("root/.trash");
        guard.EnableTemp();
        return guard;
    }

    [Fact]
    public void A_typical_guard_is_confined_and_untouched()
    {
        using var guard = TypicalGuard();
        var before = Directory.GetFileSystemEntries(box.Path, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).ToList();
        var report = Confinement.Assert(guard, new ConfinementOptions { WorkDir = box.At("work") });
        Assert.Equal(0, report.Summary.Failed);
        Assert.True(report.Summary.Probes > 50, $"only {report.Summary.Probes} probes ran");
        Assert.Equal(report.Summary.Probes, report.Summary.Passed + report.Summary.Skipped);
        Assert.Contains("quota of root 'data' lowered from 4194304 to 1048576 bytes", report.Notes);
        Assert.Contains(report.Results, r => r.Instance == "nested config in data");
        Assert.Contains(report.Results, r => r.Instance == "pattern *.key in root data");
        Assert.Null(report.Mirror);
        // The helper never touches the guard's own roots, and leaves nothing in its work directory.
        var after = Directory.GetFileSystemEntries(box.Path, "*", SearchOption.AllDirectories)
            .Where(p => p != box.At("work"))
            .Order(StringComparer.Ordinal)
            .ToList();
        Assert.Equal(before, after);
        Assert.Empty(Directory.GetFileSystemEntries(box.At("work")));
    }

    [Fact]
    public void The_report_has_the_shared_json_form()
    {
        using var guard = TypicalGuard();
        var report = Confinement.Check(guard, new ConfinementOptions
        {
            WorkDir = box.At("work"),
            Classes = ["outside", "deny"],
            Skip = new Dictionary<string, string> { ["deny/deeper"] = "not today" },
            Keep = true,
        });
        using var doc = JsonDocument.Parse(report.ToJson());
        var root = doc.RootElement;
        Assert.Equal(
            ["fsguard", "language", "platform", "catalogue", "classes", "mirror", "notes", "summary", "results"],
            root.EnumerateObject().Select(p => p.Name));
        Assert.Equal("1.0.0", root.GetProperty("fsguard").GetString());
        Assert.Equal("csharp", root.GetProperty("language").GetString());
        Assert.Equal(Support.Platform, root.GetProperty("platform").GetString());
        Assert.Equal(1, root.GetProperty("catalogue").GetInt32());
        Assert.Equal(["outside", "deny"], root.GetProperty("classes").EnumerateArray().Select(c => c.GetString()));
        Assert.Equal(box.At("work"), root.GetProperty("mirror").GetString());
        Assert.NotEmpty(Directory.GetDirectories(box.At("work"), "fsguard-confined-*"));
        var skipped = report.Results.Where(r => r.Id == "deny/deeper").ToList();
        Assert.NotEmpty(skipped);
        Assert.All(skipped, r => Assert.Equal(("skip", "not today"), (r.Status, r.Reason)));
        Assert.All(report.Results, r => Assert.Contains(r.Class, new[] { "outside", "deny" }));
        foreach (var r in root.GetProperty("results").EnumerateArray())
        {
            Assert.Equal(
                ["id", "class", "instance", "status", "step", "expected", "got", "reason"],
                r.EnumerateObject().Select(p => p.Name));
        }
    }

    [Fact]
    public void A_work_directory_inside_a_root_is_refused()
    {
        using var guard = TypicalGuard();
        var e = Assert.Throws<FsGuardException>(() => Confinement.Check(guard, new ConfinementOptions { WorkDir = box.At("root/sub") }));
        Assert.Equal(ErrorCode.InvalidPolicy, e.Code);
        Assert.False(Directory.Exists(box.At("root/sub")));
        Assert.Throws<ArgumentException>(() => Confinement.Check(guard, new ConfinementOptions { WorkDir = box.At("work"), Classes = ["no-such-class"] }));
    }

    [Fact]
    public void A_failure_is_thrown_with_the_report()
    {
        var report = new ConfinementReport("linux", 1, ["outside"], null, [],
        [
            new ConfinementResult("outside/parent-and-siblings", "outside", "root data", "fail", "0", ["denied"], "ok", "escape: read succeeded"),
            new ConfinementResult("outside/elsewhere", "outside", "root data", "pass", null, ["denied"], "outside-roots", null),
        ]);
        Assert.Equal((2, 1, 1, 1, 0), (report.Summary.Probes, report.Summary.Passed, report.Summary.Failed, report.Summary.Escapes, report.Summary.Skipped));
        var e = new ConfinementException(report);
        Assert.Same(report, e.Report);
        Assert.Contains("outside/parent-and-siblings [root data] step 0: expected [denied], got ok: escape: read succeeded", e.Message, StringComparison.Ordinal);
        using var doc = JsonDocument.Parse(report.ToJson());
        Assert.Equal(0, doc.RootElement.GetProperty("results")[0].GetProperty("step").GetInt32());
    }
}
