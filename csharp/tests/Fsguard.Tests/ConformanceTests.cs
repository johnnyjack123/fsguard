using System.Text;
using System.Text.RegularExpressions;

namespace Fsguard.Tests;

/// <summary>
/// Runs the shared vectors in <c>conformance/vectors</c> against the .NET guard by the runner rules of
/// conformance/README.md. One line per vector,
/// <c>FSGUARD-CONFORMANCE &lt;STATUS&gt; csharp &lt;platform&gt; &lt;id&gt;[ &lt;reason&gt;]</c>, goes to the file
/// named by <c>FSGUARD_CONFORMANCE_LOG</c>, otherwise to stdout. CI sets the variable and prints the
/// file in the test step, because the test platform does not show the output of passing tests.
/// </summary>
/// <remarks>
/// <c>FSGUARD_CONFORMANCE_STRICT=1</c> fails instead of skipping when a capability that
/// capabilities.json expects on this platform is missing; <c>FSGUARD_CONFORMANCE_FILTER=&lt;regex&gt;</c>
/// runs only matching vector ids (and then skips the count check).
/// </remarks>
public sealed class ConformanceTests
{
    private static readonly Lazy<ConformanceSuite> Suite = new(() => ConformanceSuite.Load(ConformanceDir(), "csharp", Support.Platform));

    private static string ConformanceDir()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Join(dir.FullName, "conformance");
            if (Directory.Exists(Path.Join(candidate, "vectors")) && File.Exists(Path.Join(dir.FullName, "spec", "SPEC.md")))
            {
                return candidate;
            }
        }
        throw new InvalidOperationException("conformance/vectors not found above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void Suite_matches_suite_json_capabilities_and_expected_failures()
    {
        var problems = Suite.Value.Problems;
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void Every_vector_passes_or_is_skipped_for_a_reason()
    {
        var suite = Suite.Value;
        var strict = Environment.GetEnvironmentVariable("FSGUARD_CONFORMANCE_STRICT") == "1";
        var pattern = Environment.GetEnvironmentVariable("FSGUARD_CONFORMANCE_FILTER");
        var filter = string.IsNullOrEmpty(pattern) ? null : new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1));
        var tally = new Dictionary<string, int>(StringComparer.Ordinal) { ["PASS"] = 0, ["FAIL"] = 0, ["XFAIL"] = 0, ["XPASS"] = 0, ["SKIP"] = 0 };
        var failures = new List<string>();
        using (var log = new StatusLog())
        {
            foreach (var vector in suite.Vectors)
            {
                if (filter is not null && !filter.IsMatch(vector.Id))
                {
                    continue;
                }
                string status;
                string? reason;
                try
                {
                    (status, reason) = ConformanceRunner.Outcome(vector, suite, strict);
                }
                catch (Exception e)
                {
                    // Rule 4: one failing vector must not stop the others.
                    (status, reason) = ("FAIL", $"runner error: {e.GetType().Name}: {e.Message}");
                }
                tally[status]++;
                var line = ConformanceRunner.StatusLine(status, vector.Id, reason);
                log.WriteLine(line);
                if (status is "FAIL" or "XPASS")
                {
                    failures.Add(line);
                }
            }
            log.WriteLine(
                $"fsguard conformance (csharp, {Support.Platform}{(strict ? ", strict" : "")}): {tally["PASS"]} passed, {tally["FAIL"]} failed, "
                + $"{tally["XFAIL"]} expected failures, {tally["XPASS"]} unexpected passes, {tally["SKIP"]} skipped; "
                + $"capabilities: {string.Join(", ", Support.Capabilities.Order(StringComparer.Ordinal))}");
            if (filter is not null)
            {
                log.WriteLine("fsguard conformance: FSGUARD_CONFORMANCE_FILTER is set, the count check is skipped");
            }
        }
        var errors = new List<string>();
        var done = tally["PASS"] + tally["FAIL"] + tally["XFAIL"] + tally["XPASS"];
        if (filter is null && done + tally["SKIP"] != suite.Total)
        {
            errors.Add($"{done} vectors run and {tally["SKIP"]} skipped, but suite.json has {suite.Total}");
        }
        if (failures.Count > 0)
        {
            errors.Add($"{failures.Count} vectors failed (FAIL or XPASS):");
            errors.AddRange(failures.Take(50));
            if (failures.Count > 50)
            {
                errors.Add("...");
            }
        }
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
    }

    /// <summary>Where the status lines go: the file named by <c>FSGUARD_CONFORMANCE_LOG</c>, else stdout.</summary>
    private sealed class StatusLog : IDisposable
    {
        private readonly StreamWriter? file;

        public StatusLog()
        {
            var path = Environment.GetEnvironmentVariable("FSGUARD_CONFORMANCE_LOG");
            if (!string.IsNullOrEmpty(path))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                file = new StreamWriter(path, append: false, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
            }
        }

        public void WriteLine(string line)
        {
            if (file is null)
            {
                Console.Out.WriteLine(line);
            }
            else
            {
                file.WriteLine(line);
            }
        }

        public void Dispose() => file?.Dispose();
    }
}
