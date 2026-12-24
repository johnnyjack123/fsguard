using System.Text.Json;

namespace Fsguard.Tests;

/// <summary>The folding of spec Appendix B against <c>tools/unicode/fold-tests.json</c>, shared by every implementation.</summary>
public sealed class UnicodeFoldTests
{
    private static string FoldTestsFile()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Join(dir.FullName, "tools", "unicode", "fold-tests.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
        throw new InvalidOperationException("tools/unicode/fold-tests.json not found above " + AppContext.BaseDirectory);
    }

    // in_cps/out_cps carry lone surrogates, which are UTF-16 code units here as in every .NET string.
    private static string Units(JsonElement cps) => new(cps.EnumerateArray().Select(c => (char)c.GetInt32()).ToArray());

    [Fact]
    public void Fold_matches_every_shared_case()
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(FoldTestsFile()));
        var failures = new List<string>();
        var count = 0;
        foreach (var c in doc.RootElement.EnumerateArray())
        {
            var input = c.TryGetProperty("in", out var i) ? i.GetString()! : Units(c.GetProperty("in_cps"));
            var expected = c.TryGetProperty("out", out var o) ? o.GetString()! : Units(c.GetProperty("out_cps"));
            var got = UnicodeFold.Fold(input);
            count++;
            if (!string.Equals(got, expected, StringComparison.Ordinal))
            {
                var note = c.TryGetProperty("note", out var n) ? n.GetString() : null;
                failures.Add($"{Escape(input)} -> {Escape(got)}, expected {Escape(expected)} ({note})");
            }
        }
        Assert.True(count > 500, $"only {count} cases read");
        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }

    [Fact]
    public void Folding_is_idempotent_on_the_shared_cases()
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(FoldTestsFile()));
        foreach (var c in doc.RootElement.EnumerateArray())
        {
            var expected = c.TryGetProperty("out", out var o) ? o.GetString()! : Units(c.GetProperty("out_cps"));
            Assert.Equal(expected, UnicodeFold.Fold(expected));
        }
    }

    private static string Escape(string s) => string.Concat(s.Select(ch => ch is >= ' ' and <= '~' ? ch.ToString() : $"\\u{(int)ch:x4}"));
}
