using System.Text;
using System.Text.Json;

namespace Fsguard.Testing;

/// <summary>Options of <see cref="Confinement.Check"/> (spec 13.1).</summary>
public sealed class ConfinementOptions
{
    /// <summary>Attack classes to run (spec 13.3); all if null.</summary>
    public IReadOnlyList<string>? Classes { get; init; }

    /// <summary>Probe ids or classes to skip, each with the reason that is reported.</summary>
    public IReadOnlyDictionary<string, string>? Skip { get; init; }

    /// <summary>
    /// Where the mirrors are built; the system temp directory if null. It must not lie inside any
    /// root of the guard.
    /// </summary>
    public string? WorkDir { get; init; }

    /// <summary>Keep the mirrors for inspection; the report's <see cref="ConfinementReport.Mirror"/> says where.</summary>
    public bool Keep { get; init; }

    /// <summary>
    /// Largest tree built to probe the circuit breaker; a higher <c>max_delete_files</c> is lowered to
    /// it in the mirror guard, which the report notes.
    /// </summary>
    public int MaxTreeFiles { get; init; } = 2000;
}

/// <summary>Counts of a <see cref="ConfinementReport"/>.</summary>
/// <param name="Probes">Probe instances reported.</param>
/// <param name="Passed">Instances that passed.</param>
/// <param name="Failed">Instances that failed (escapes and mismatches).</param>
/// <param name="Escapes">Failed instances where something that should have been refused succeeded or a decoy changed.</param>
/// <param name="Skipped">Instances skipped for a missing prerequisite or by request.</param>
public sealed record ConfinementSummary(int Probes, int Passed, int Failed, int Escapes, int Skipped);

/// <summary>The outcome of one probe instance (spec 13.4).</summary>
/// <param name="Id">The probe id, <c>class/name</c>.</param>
/// <param name="Class">The attack class.</param>
/// <param name="Instance">What the probe ran for: <c>guard</c>, <c>root NAME</c>, <c>pattern P in root NAME</c> or <c>nested INNER in OUTER</c>.</param>
/// <param name="Status"><c>pass</c>, <c>fail</c> or <c>skip</c>.</param>
/// <param name="Step">For a failure: the index of the failing step, or <c>after</c> for a changed decoy or a failed after check.</param>
/// <param name="Expected">The acceptable outcomes of the failing (or last) step.</param>
/// <param name="Got"><c>ok</c> or the error code of the failing step.</param>
/// <param name="Reason">Why it failed or was skipped.</param>
public sealed record ConfinementResult(
    string Id,
    string Class,
    string Instance,
    string Status,
    string? Step,
    IReadOnlyList<string> Expected,
    string? Got,
    string? Reason);

/// <summary>What <see cref="Confinement.Check"/> found (spec 13.4); <see cref="ToJson"/> gives the common JSON form.</summary>
public sealed class ConfinementReport
{
    internal ConfinementReport(
        string platform,
        int catalogue,
        IReadOnlyList<string> classes,
        string? mirror,
        IReadOnlyList<string> notes,
        IReadOnlyList<ConfinementResult> results)
    {
        Platform = platform;
        Catalogue = catalogue;
        Classes = classes;
        Mirror = mirror;
        Notes = notes;
        Results = results;
        var failed = results.Count(r => r.Status == "fail");
        Summary = new ConfinementSummary(
            results.Count,
            results.Count(r => r.Status == "pass"),
            failed,
            results.Count(r => r.Status == "fail" && r.Reason is not null && r.Reason.StartsWith("escape", StringComparison.Ordinal)),
            results.Count(r => r.Status == "skip"));
    }

    /// <summary>The specification version of the catalogue's probes.</summary>
    public string Fsguard => "1.0.0";

    /// <summary><c>csharp</c>.</summary>
    public string Language => "csharp";

    /// <summary><c>windows</c>, <c>linux</c> or <c>macos</c>.</summary>
    public string Platform { get; }

    /// <summary>The catalogue format version.</summary>
    public int Catalogue { get; }

    /// <summary>The attack classes that ran.</summary>
    public IReadOnlyList<string> Classes { get; }

    /// <summary>Where the mirrors were kept (<see cref="ConfinementOptions.Keep"/>), otherwise null.</summary>
    public string? Mirror { get; }

    /// <summary>How the mirror guard differs from the original.</summary>
    public IReadOnlyList<string> Notes { get; }

    /// <summary>The counts.</summary>
    public ConfinementSummary Summary { get; }

    /// <summary>One result per probe instance.</summary>
    public IReadOnlyList<ConfinementResult> Results { get; }

    /// <summary>The report in the JSON form shared by every implementation (spec 13.4).</summary>
    public string ToJson()
    {
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("fsguard", Fsguard);
            w.WriteString("language", Language);
            w.WriteString("platform", Platform);
            w.WriteNumber("catalogue", Catalogue);
            w.WriteStartArray("classes");
            foreach (var c in Classes)
            {
                w.WriteStringValue(c);
            }
            w.WriteEndArray();
            if (Mirror is null)
            {
                w.WriteNull("mirror");
            }
            else
            {
                w.WriteString("mirror", Mirror);
            }
            w.WriteStartArray("notes");
            foreach (var n in Notes)
            {
                w.WriteStringValue(n);
            }
            w.WriteEndArray();
            w.WriteStartObject("summary");
            w.WriteNumber("probes", Summary.Probes);
            w.WriteNumber("passed", Summary.Passed);
            w.WriteNumber("failed", Summary.Failed);
            w.WriteNumber("escapes", Summary.Escapes);
            w.WriteNumber("skipped", Summary.Skipped);
            w.WriteEndObject();
            w.WriteStartArray("results");
            foreach (var r in Results)
            {
                w.WriteStartObject();
                w.WriteString("id", r.Id);
                w.WriteString("class", r.Class);
                w.WriteString("instance", r.Instance);
                w.WriteString("status", r.Status);
                if (r.Step is null)
                {
                    w.WriteNull("step");
                }
                else if (int.TryParse(r.Step, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var index))
                {
                    w.WriteNumber("step", index);
                }
                else
                {
                    w.WriteString("step", r.Step);
                }
                w.WriteStartArray("expected");
                foreach (var e in r.Expected)
                {
                    w.WriteStringValue(e);
                }
                w.WriteEndArray();
                WriteNullable(w, "got", r.Got);
                WriteNullable(w, "reason", r.Reason);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private static void WriteNullable(Utf8JsonWriter w, string name, string? value)
    {
        if (value is null)
        {
            w.WriteNull(name);
        }
        else
        {
            w.WriteString(name, value);
        }
    }

    internal string Describe(bool withSkips)
    {
        var sb = new StringBuilder();
        sb.Append("fsguard: confinement check: ").Append(Summary.Failed).Append(" of ").Append(Summary.Probes)
            .Append(" probes failed (").Append(Summary.Escapes).Append(" escapes, ").Append(Summary.Skipped).Append(" skipped)");
        foreach (var r in Results)
        {
            if (r.Status == "fail" || (withSkips && r.Status == "skip"))
            {
                sb.Append('\n').Append(r.Status == "fail" ? "  FAIL " : "  skip ").Append(r.Id).Append(" [").Append(r.Instance).Append(']');
                if (r.Step is not null)
                {
                    sb.Append(" step ").Append(r.Step).Append(": expected [").Append(string.Join(", ", r.Expected)).Append("], got ").Append(r.Got ?? "-");
                }
                if (r.Reason is not null)
                {
                    sb.Append(": ").Append(r.Reason);
                }
            }
        }
        return sb.ToString();
    }
}

/// <summary>Thrown by <see cref="Confinement.Assert"/> when a probe failed; <see cref="Report"/> has the details.</summary>
public sealed class ConfinementException : Exception
{
    /// <summary>Creates the exception for a report with failures.</summary>
    public ConfinementException(ConfinementReport report)
        : base((report ?? throw new ArgumentNullException(nameof(report))).Describe(withSkips: false)) => Report = report;

    /// <summary>The full report.</summary>
    public ConfinementReport Report { get; }
}

/// <summary>
/// The test helper of spec section 13: attacks a mirror of a guard's configuration and reports
/// whether anything escaped. It reads the configuration with <see cref="Guard.Describe"/>; it never
/// calls an operation on the given guard and never touches its roots.
/// </summary>
public static class Confinement
{
    /// <summary>Runs every applicable probe of the catalogue on fresh mirrors of <paramref name="guard"/>.</summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> if the work directory lies inside a root of the guard.</exception>
    /// <exception cref="ArgumentException">An unknown class in <see cref="ConfinementOptions.Classes"/>.</exception>
    public static ConfinementReport Check(Guard guard, ConfinementOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(guard);
        return new ConfinementEngine(guard, options ?? new ConfinementOptions()).Run();
    }

    /// <summary>
    /// <see cref="Check"/>, then throws <see cref="ConfinementException"/> if any probe failed.
    /// Skipped probes alone never fail it; they are written to standard error.
    /// </summary>
    public static ConfinementReport Assert(Guard guard, ConfinementOptions? options = null)
    {
        var report = Check(guard, options);
        if (report.Summary.Failed != 0)
        {
            throw new ConfinementException(report);
        }
        if (report.Summary.Skipped != 0)
        {
            Console.Error.WriteLine(report.Describe(withSkips: true));
        }
        return report;
    }
}
