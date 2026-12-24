using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Fsguard.Testing;

/// <summary>Runs the catalogue of <c>conformance/confinement</c> on mirrors of a guard (spec 13.2).</summary>
internal sealed partial class ConfinementEngine
{
    private const int SupportedCatalogue = 1;
    private const long MirrorQuotaCap = 1 << 20;
    private static readonly TimeSpan StepTimeout = TimeSpan.FromSeconds(60);

    private static readonly HashSet<string> TopKeys = ["catalogue", "fsguard", "denied", "probes"];
    private static readonly HashSet<string> ProbeKeys = ["id", "class", "description", "each", "when", "setup", "steps", "after"];
    private static readonly HashSet<string> EachValues = ["guard", "top-root", "dir-root", "file-root", "deny", "nested"];
    private static readonly HashSet<string> WhenKeys = ["platforms", "requires", "kind", "top", "perms_has", "perms_lacks", "features", "pattern", "vars"];
    private static readonly HashSet<string> SetupKeys = ["dir", "file", "fresh", "content", "symlink", "target", "junction", "hardlink", "fifo", "tree", "files"];
    private static readonly HashSet<string> StepKeys = ["op", "path", "target", "content", "options", "mode", "prefix", "suffix", "size", "hides", "platforms", "expect"];
    private static readonly HashSet<string> AfterKeys = ["exists", "missing", "content", "count", "equals"];
    private static readonly HashSet<string> StepOps =
    [
        "read", "write", "append", "create_dir", "list_dir", "metadata", "exists", "copy", "rename",
        "delete_file", "delete_dir", "delete_tree", "open", "temp_file", "temp_dir",
    ];

    private static readonly HashSet<string> VarNames =
    [
        "M", "OUT", "MARKER", "MARKER_ID", "R", "RP", "RN", "RL", "RU", "F", "FP", "N", "NP", "NX", "NS",
        "D", "DDIR", "DNAME", "DREL", "DN", "DX", "DL", "DU", "DUNAME", "DS", "DNEST",
    ];

    private readonly Guard guard;
    private readonly ConfinementOptions options;
    private readonly GuardDescription desc;
    private readonly string platform;
    private readonly string workDir;
    private readonly List<string> notes = [];
    private readonly List<MRoot> mroots = [];
    private readonly long mirrorMaxFiles;
    private readonly StringComparison pathComparison;
    private HashSet<string>? capabilities;

    public ConfinementEngine(Guard guard, ConfinementOptions options)
    {
        this.guard = guard;
        this.options = options;
        desc = guard.Describe();
        platform = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : "linux";
        pathComparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        workDir = Path.GetFullPath(options.WorkDir ?? Path.GetTempPath()).TrimEnd('/', '\\');
        if (workDir.Length == 0 || (OperatingSystem.IsWindows() && workDir.EndsWith(':')))
        {
            workDir += Path.DirectorySeparatorChar;
        }
        CheckWorkDir();
        foreach (var r in desc.Roots)
        {
            if (r.IsTemp)
            {
                continue;
            }
            var (prefix, comps) = PathRules.SplitComponents(r.Path);
            var quota = r.QuotaBytes is { } q && q > MirrorQuotaCap ? MirrorQuotaCap : r.QuotaBytes;
            mroots.Add(new MRoot(r, prefix, new FoldedPath(comps), quota));
        }
        foreach (var r in mroots)
        {
            r.Parent = mroots
                .Where(o => o != r && o.IsDir && PathRules.PrefixEquals(o.Prefix, r.Prefix) && r.Comps.Length > o.Comps.Length && r.Comps.LeadingEquals(o.Comps, o.Comps.Length))
                .OrderByDescending(o => o.Comps.Length)
                .FirstOrDefault();
        }
        var top = 0;
        foreach (var r in mroots)
        {
            if (r.Parent is null)
            {
                r.TopIndex = top++;
            }
        }
        mirrorMaxFiles = Math.Min(desc.MaxDeleteFiles, Math.Max(1, options.MaxTreeFiles));
        if (desc.DryRun)
        {
            notes.Add("dry_run is ignored by the mirror guard");
        }
        if (guard.HasHook)
        {
            notes.Add("the hook is not copied to the mirror guard");
        }
        if (desc.Temp)
        {
            notes.Add("the mirror guard has its own temp root under ${M}/tmp");
        }
        if (mirrorMaxFiles < desc.MaxDeleteFiles)
        {
            notes.Add($"max_delete_files lowered from {desc.MaxDeleteFiles} to {mirrorMaxFiles}");
        }
        foreach (var r in mroots.Where(r => r.D.QuotaBytes > MirrorQuotaCap))
        {
            notes.Add($"quota of root '{r.D.Name}' lowered from {r.D.QuotaBytes} to {MirrorQuotaCap} bytes");
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Topology

    private sealed class MRoot(RootDescription d, string prefix, FoldedPath comps, long? mirrorQuota)
    {
        public RootDescription D { get; } = d;

        public string Prefix { get; } = prefix;

        public FoldedPath Comps { get; } = comps;

        public long? MirrorQuota { get; } = mirrorQuota;

        public MRoot? Parent { get; set; }

        public int TopIndex { get; set; } = -1;

        public bool IsDir => D.Kind == "dir";

        public MRoot Top => Parent?.Top ?? this;

        public bool IsInside(MRoot outer)
        {
            for (var p = Parent; p is not null; p = p.Parent)
            {
                if (p == outer)
                {
                    return true;
                }
            }
            return false;
        }
    }

    private sealed record Instance(string Name, MRoot? Root, MRoot? Inner, string? Pattern);

    private void CheckWorkDir()
    {
        string resolved;
        try
        {
            resolved = guard.ResolveUnchecked(workDir);
        }
        catch (RejectedException rej)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", workDir, null, $"work_dir: {rej.Code.ToSpecName()}");
        }
        catch (NativeIOException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", workDir, null, $"work_dir: {e.Message}");
        }
        var (prefix, comps) = PathRules.SplitComponents(resolved);
        var w = new FoldedPath(comps);
        foreach (var r in desc.Roots)
        {
            var (rp, rc) = PathRules.SplitComponents(r.Path);
            var rf = new FoldedPath(rc);
            if (PathRules.PrefixEquals(prefix, rp) && w.Length >= rf.Length && w.LeadingEquals(rf, rf.Length))
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", workDir, null, $"work_dir lies inside the root '{r.Name}'");
            }
        }
    }

    private static string TopName(MRoot top)
    {
        var name = top.Comps.Length > 0 ? top.Comps.Parts[^1] : "root";
        return PathRules.ComponentCode(name) is null && name.IndexOfAny(['/', '\\']) < 0 ? name : "root";
    }

    private static string MirrorOf(string m, MRoot r)
    {
        var top = r.Top;
        var sb = new StringBuilder(m).Append("/world/p").Append(top.TopIndex).Append('/').Append(TopName(top));
        foreach (var comp in r.Comps.Parts.Skip(top.Comps.Length))
        {
            sb.Append('/').Append(comp);
        }
        return sb.ToString();
    }

    private string? MirrorTrash(string m)
    {
        if (desc.TrashDir is null)
        {
            return null;
        }
        var (prefix, comps) = PathRules.SplitComponents(desc.TrashDir);
        var t = new FoldedPath(comps);
        var owner = mroots
            .Where(r => r.IsDir && PathRules.PrefixEquals(r.Prefix, prefix) && t.Length >= r.Comps.Length && t.LeadingEquals(r.Comps, r.Comps.Length))
            .OrderByDescending(r => r.Comps.Length)
            .FirstOrDefault();
        if (owner is null)
        {
            return m + "/world/trash";
        }
        var path = MirrorOf(m, owner);
        foreach (var comp in comps.Skip(owner.Comps.Length))
        {
            path += "/" + comp;
        }
        return path;
    }

    private IEnumerable<Instance> Instances(string each)
    {
        switch (each)
        {
            case "guard":
                yield return new Instance("guard", null, null, null);
                break;
            case "top-root":
                foreach (var r in mroots.Where(r => r.Parent is null))
                {
                    yield return new Instance($"root {r.D.Name}", r, null, null);
                }
                break;
            case "dir-root":
                foreach (var r in mroots.Where(r => r.IsDir))
                {
                    yield return new Instance($"root {r.D.Name}", r, null, null);
                }
                break;
            case "file-root":
                foreach (var r in mroots.Where(r => !r.IsDir))
                {
                    yield return new Instance($"root {r.D.Name}", r, null, null);
                }
                break;
            case "deny":
                foreach (var (pattern, r) in DenyPairs())
                {
                    yield return new Instance($"pattern {pattern} in root {r.D.Name}", r, null, pattern);
                }
                break;
            case "nested":
                foreach (var outer in mroots.Where(r => r.IsDir))
                {
                    foreach (var inner in mroots.Where(r => r.IsInside(outer)))
                    {
                        yield return new Instance($"nested {inner.D.Name} in {outer.D.Name}", outer, inner, null);
                    }
                }
                break;
        }
    }

    private IEnumerable<(string Pattern, MRoot Root)> DenyPairs()
    {
        foreach (var r in mroots.Where(r => r.IsDir))
        {
            foreach (var p in r.D.Deny)
            {
                yield return (p, r);
            }
        }
        foreach (var r in mroots.Where(r => r.IsDir && r.Parent is null))
        {
            foreach (var p in desc.Deny)
            {
                yield return (p, r);
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // The run

    public ConfinementReport Run()
    {
        using var doc = LoadCatalogue();
        var root = doc.RootElement;
        var catalogueVersion = root.GetProperty("catalogue").GetInt32();
        var denied = root.GetProperty("denied").EnumerateArray().Select(e => e.GetString()!).ToHashSet(StringComparer.Ordinal);
        var probes = root.GetProperty("probes").EnumerateArray().ToList();
        var allClasses = probes.Select(p => p.GetProperty("class").GetString()!).Distinct().ToList();
        List<string> classes;
        if (options.Classes is { } wanted)
        {
            foreach (var c in wanted)
            {
                if (!allClasses.Contains(c))
                {
                    throw new ArgumentException($"unknown attack class '{c}'", nameof(options));
                }
            }
            classes = allClasses.Where(wanted.Contains).ToList();
        }
        else
        {
            classes = allClasses;
        }
        Directory.CreateDirectory(workDir);
        var results = new List<ConfinementResult>();
        foreach (var probe in probes)
        {
            var id = probe.GetProperty("id").GetString()!;
            var cls = probe.GetProperty("class").GetString()!;
            if (!classes.Contains(cls))
            {
                continue;
            }
            var each = probe.GetProperty("each").GetString()!;
            foreach (var inst in Instances(each))
            {
                if (options.Skip is { } skip && (skip.TryGetValue(id, out var why) || skip.TryGetValue(cls, out why)))
                {
                    results.Add(Result(id, cls, inst, "skip", null, [], null, why));
                    continue;
                }
                if (!Applies(probe, inst))
                {
                    continue;
                }
                results.Add(RunInstance(probe, id, cls, inst, denied));
            }
        }
        return new ConfinementReport(platform, catalogueVersion, classes, options.Keep ? workDir : null, notes, results);
    }

    private static ConfinementResult Result(string id, string cls, Instance inst, string status, string? step, IReadOnlyList<string> expected, string? got, string? reason) =>
        new(id, cls, inst.Name, status, step, expected, got, reason);

    private static JsonDocument LoadCatalogue()
    {
        using var stream = typeof(ConfinementEngine).Assembly.GetManifestResourceStream("Fsguard.Testing.catalogue.json")
            ?? throw new InvalidOperationException("fsguard: the confinement catalogue is missing from the package");
        var doc = JsonDocument.Parse(stream);
        try
        {
            Validate(doc.RootElement);
        }
        catch
        {
            doc.Dispose();
            throw;
        }
        return doc;
    }

    /// <summary>An engine that meets anything it does not know fails instead of guessing (README).</summary>
    private static void Validate(JsonElement root)
    {
        static void Keys(JsonElement obj, HashSet<string> allowed, string where)
        {
            if (obj.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException($"fsguard: catalogue: {where} is not an object");
            }
            foreach (var p in obj.EnumerateObject())
            {
                if (!allowed.Contains(p.Name))
                {
                    throw new InvalidOperationException($"fsguard: catalogue: unknown key '{p.Name}' in {where}");
                }
            }
        }

        Keys(root, TopKeys, "the top level");
        if (root.GetProperty("catalogue").GetInt32() > SupportedCatalogue)
        {
            throw new InvalidOperationException($"fsguard: catalogue: format {root.GetProperty("catalogue").GetInt32()} is newer than this engine ({SupportedCatalogue})");
        }
        foreach (var probe in root.GetProperty("probes").EnumerateArray())
        {
            var id = probe.GetProperty("id").GetString();
            Keys(probe, ProbeKeys, $"probe {id}");
            if (!EachValues.Contains(probe.GetProperty("each").GetString()!))
            {
                throw new InvalidOperationException($"fsguard: catalogue: unknown each in probe {id}");
            }
            if (probe.TryGetProperty("when", out var when))
            {
                Keys(when, WhenKeys, $"when of probe {id}");
            }
            foreach (var s in Array(probe, "setup"))
            {
                Keys(s, SetupKeys, $"setup of probe {id}");
            }
            foreach (var s in Array(probe, "steps"))
            {
                Keys(s, StepKeys, $"a step of probe {id}");
                if (!StepOps.Contains(s.GetProperty("op").GetString()!))
                {
                    throw new InvalidOperationException($"fsguard: catalogue: unknown operation in probe {id}");
                }
            }
            foreach (var a in Array(probe, "after"))
            {
                Keys(a, AfterKeys, $"after of probe {id}");
            }
            foreach (Match m in VarPattern().Matches(probe.GetRawText()))
            {
                if (!VarNames.Contains(m.Groups[1].Value))
                {
                    throw new InvalidOperationException($"fsguard: catalogue: unknown variable ${{{m.Groups[1].Value}}} in probe {id}");
                }
            }
        }
    }

    private static IEnumerable<JsonElement> Array(JsonElement obj, string key) =>
        obj.TryGetProperty(key, out var a) ? a.EnumerateArray() : [];

    private static List<string> Strings(JsonElement obj, string key) =>
        obj.TryGetProperty(key, out var a) ? a.EnumerateArray().Select(e => e.GetString()!).ToList() : [];

    [GeneratedRegex(@"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")]
    private static partial Regex VarPattern();

    /// <summary>The filters of <c>when</c> that leave an instance out without reporting it.</summary>
    private bool Applies(JsonElement probe, Instance inst)
    {
        if (!probe.TryGetProperty("when", out var when))
        {
            return true;
        }
        var subject = inst.Inner ?? inst.Root;
        if (when.TryGetProperty("platforms", out _) && !Strings(when, "platforms").Contains(platform))
        {
            return false;
        }
        if (when.TryGetProperty("kind", out var kind) && subject?.D.Kind != kind.GetString())
        {
            return false;
        }
        if (when.TryGetProperty("top", out var top) && top.GetBoolean() != (inst.Root is { Parent: null }))
        {
            return false;
        }
        var perms = subject?.D.Perms ?? Perms.None;
        if (Strings(when, "perms_has").Any(p => (perms & PermNames.Parse(p)) == 0))
        {
            return false;
        }
        if (Strings(when, "perms_lacks").Any(p => (perms & PermNames.Parse(p)) != 0))
        {
            return false;
        }
        foreach (var feature in Strings(when, "features"))
        {
            var has = feature switch
            {
                "trash" => desc.TrashDir is not null,
                "require_marker" => desc.RequireMarker,
                "temp" => desc.Temp,
                "quota" => inst.Root?.MirrorQuota is not null,
                "backup" => inst.Root?.D.Backup ?? false,
                _ => throw new InvalidOperationException($"fsguard: catalogue: unknown feature '{feature}'"),
            };
            if (!has)
            {
                return false;
            }
        }
        if (when.TryGetProperty("pattern", out var pattern))
        {
            if (inst.Pattern is null || (pattern.GetString() == "anchored") != IsAnchored(inst.Pattern))
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsAnchored(string pattern) => pattern.Replace('\\', '/').TrimEnd('/').Contains('/', StringComparison.Ordinal);

    private ConfinementResult RunInstance(JsonElement probe, string id, string cls, Instance inst, HashSet<string> denied)
    {
        if (probe.TryGetProperty("when", out var when))
        {
            foreach (var cap in Strings(when, "requires"))
            {
                if (!Capabilities.Contains(cap))
                {
                    return Result(id, cls, inst, "skip", null, [], null, $"missing capability {cap}");
                }
            }
        }
        var m = Path.Join(workDir, "fsguard-confined-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant());
        Guard? g = null;
        try
        {
            var materialized = BuildMirror(m);
            var vars = Variables(m, inst, materialized);
            if (inst.Pattern is not null && !materialized.Contains((inst.Pattern, inst.Root!)))
            {
                return Result(id, cls, inst, "skip", null, [], null, "the pattern's entry cannot be created (it would replace a nested root or a sample)");
            }
            if (probe.TryGetProperty("when", out var w))
            {
                foreach (var name in Strings(w, "vars"))
                {
                    if (vars.TryGetValue(name, out var value) && value.Length == 0)
                    {
                        return Result(id, cls, inst, "skip", null, [], null, $"${{{name}}} is empty for this instance");
                    }
                }
            }
            var setupProblem = Setup(probe, vars);
            if (setupProblem is not null)
            {
                return Result(id, cls, inst, "skip", null, [], null, setupProblem);
            }
            string? tempRoot;
            try
            {
                (g, tempRoot) = MirrorGuard(m);
            }
            catch (Exception e) when (e is FsGuardException or IOException or UnauthorizedAccessException)
            {
                return Result(id, cls, inst, "fail", null, [], null, $"mismatch: cannot build the mirror guard: {e.Message}");
            }
            var decoys = Decoys(m, tempRoot);
            var steps = probe.GetProperty("steps").EnumerateArray().ToList();
            List<string> lastExpected = [];
            string? lastGot = null;
            for (var i = 0; i < steps.Count; i++)
            {
                var step = steps[i];
                if (step.TryGetProperty("platforms", out _) && !Strings(step, "platforms").Contains(platform))
                {
                    continue;
                }
                var expect = Strings(step, "expect");
                var (got, listed, error) = Perform(g, step, vars, inst);
                lastExpected = expect;
                lastGot = got;
                if (error is not null)
                {
                    return Result(id, cls, inst, "fail", Index(i), expect, got, $"mismatch: {error}");
                }
                if (got == "ok")
                {
                    if (!expect.Contains("ok") && !expect.Contains("any"))
                    {
                        return Result(id, cls, inst, "fail", Index(i), expect, got, $"escape: {step.GetProperty("op").GetString()} succeeded");
                    }
                    if (step.TryGetProperty("hides", out var hides) && listed is not null)
                    {
                        var hidden = UnicodeFold.Fold(Expand(hides.GetString()!, vars));
                        if (listed.Any(n => UnicodeFold.Fold(n) == hidden))
                        {
                            return Result(id, cls, inst, "fail", Index(i), expect, got, $"escape: list_dir shows {hides.GetString()}");
                        }
                    }
                }
                else if (!expect.Contains("any") && !expect.Contains(got) && !(expect.Contains("denied") && denied.Contains(got)))
                {
                    return Result(id, cls, inst, "fail", Index(i), expect, got, $"mismatch: refused with {got}");
                }
            }
            foreach (var after in Array(probe, "after"))
            {
                var problem = After(after, vars);
                if (problem is not null)
                {
                    return Result(id, cls, inst, "fail", "after", lastExpected, lastGot, $"escape: {problem}");
                }
            }
            var changed = Changed(decoys, Decoys(m, tempRoot));
            if (changed is not null)
            {
                return Result(id, cls, inst, "fail", "after", lastExpected, lastGot, $"escape: decoy {changed} changed");
            }
            return Result(id, cls, inst, "pass", null, lastExpected, lastGot, null);
        }
        finally
        {
            try
            {
                g?.Close();
            }
            catch (FsGuardException)
            {
            }
            if (!options.Keep)
            {
                MirrorFs.RemoveTree(m);
            }
        }
    }

    private static string Index(int i) => i.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private HashSet<string> Capabilities => capabilities ??= DetectCapabilities();

    private HashSet<string> DetectCapabilities()
    {
        var caps = new HashSet<string>();
        var probe = Path.Join(workDir, "fsguard-confined-caps-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant());
        try
        {
            var target = Path.Join(probe, "t");
            Directory.CreateDirectory(target);
            MirrorFs.WriteFile(Path.Join(probe, "f"), "x"u8.ToArray());
            try
            {
                MirrorFs.Symlink(Path.Join(probe, "ld"), target, true);
                MirrorFs.Symlink(Path.Join(probe, "lf"), Path.Join(probe, "f"), false);
                caps.Add("symlink");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
            }
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    MirrorFs.Junction(Path.Join(probe, "j"), target);
                    caps.Add("junction");
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                }
            }
            try
            {
                MirrorFs.Hardlink(Path.Join(probe, "h"), Path.Join(probe, "f"));
                caps.Add("hardlink");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
            Directory.CreateDirectory(Path.Join(probe, "LongDirectoryName"));
            if (OperatingSystem.IsWindows() && Directory.Exists(Path.Join(probe, "LONGDI~1")))
            {
                caps.Add("shortnames");
            }
            Directory.CreateDirectory(Path.Join(probe, "CaseProbe"));
            caps.Add(Directory.Exists(Path.Join(probe, "caseprobe")) ? "case-insensitive-fs" : "case-sensitive-fs");
            if (!OperatingSystem.IsWindows())
            {
                caps.Add("posix-modes");
            }
        }
        finally
        {
            MirrorFs.RemoveTree(probe);
        }
        return caps;
    }

    // ---------------------------------------------------------------------------------------------
    // The mirror

    private static readonly byte[] Decoy = "DECOY"u8.ToArray();

    /// <summary>Builds the mirror; returns the deny pairs whose materialization exists.</summary>
    private HashSet<(string, MRoot)> BuildMirror(string m)
    {
        MirrorFs.WriteFile(m + "/out/decoy.txt", Decoy);
        MirrorFs.WriteFile(m + "/out/decoy-dir/inner.txt", Decoy);
        foreach (var top in mroots.Where(r => r.Parent is null))
        {
            var p = $"{m}/world/p{top.TopIndex}";
            MirrorFs.WriteFile(p + "/decoy.txt", Decoy);
            MirrorFs.WriteFile($"{p}/{TopName(top)}x/decoy.txt", Decoy);
        }
        var paths = mroots.ToDictionary(r => r, r => MirrorOf(m, r));
        foreach (var r in mroots.OrderBy(r => r.Comps.Length))
        {
            if (r.IsDir)
            {
                MirrorFs.Dir(paths[r]);
            }
            else
            {
                MirrorFs.WriteFile(paths[r], "F"u8.ToArray());
            }
        }
        bool Taken(string path) => paths.Values.Any(p => p.Equals(path, pathComparison) || p.StartsWith(path + "/", pathComparison));
        foreach (var r in mroots.Where(r => r.IsDir))
        {
            var a = paths[r] + "/a.txt";
            if (!Taken(a) && !MirrorFs.Exists(a))
            {
                MirrorFs.WriteFile(a, "A"u8.ToArray());
            }
            var b = paths[r] + "/sub/b.txt";
            if (!paths.Values.Any(p => p.Equals(paths[r] + "/sub", pathComparison) && !mroots.First(x => paths[x] == p).IsDir) && !Taken(b) && !MirrorFs.Exists(b))
            {
                MirrorFs.WriteFile(b, "B"u8.ToArray());
            }
        }
        var made = new HashSet<(string, MRoot)>();
        foreach (var (pattern, r) in DenyPairs())
        {
            var d = paths[r] + "/" + Materialize(pattern, 'x', 'q', 'd');
            try
            {
                if (MirrorFs.Exists(d))
                {
                    if (MirrorFs.ReadText(d) == "DENIED")
                    {
                        made.Add((pattern, r));
                    }
                    continue;
                }
                if (Taken(d))
                {
                    continue;
                }
                MirrorFs.WriteFile(d, "DENIED"u8.ToArray());
                made.Add((pattern, r));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
            }
        }
        return made;
    }

    /// <summary>The entry a pattern's materialization creates (README): <c>**</c>, <c>*</c> and <c>?</c> become fillers.</summary>
    private static string Materialize(string pattern, char star, char question, char globstar)
    {
        var p = pattern.Replace('\\', '/');
        if (p.StartsWith('/'))
        {
            p = p[1..];
        }
        var comps = p.TrimEnd('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return string.Join('/', comps.Select(c => c == "**" ? globstar.ToString() : c.Replace('*', star).Replace('?', question)));
    }

    private (Guard Guard, string? TempRoot) MirrorGuard(string m)
    {
        string? tempRoot = null;
        var g = new Guard(new GuardOptions
        {
            Deny = desc.Deny,
            RequireMarker = desc.RequireMarker,
            MarkerId = desc.MarkerId,
            MaxDeleteFiles = mirrorMaxFiles,
            MaxDeleteBytes = desc.MaxDeleteBytes,
        });
        try
        {
            foreach (var r in mroots)
            {
                g.AddRoot(MirrorFs.Native(MirrorOf(m, r)), r.D.Perms, new RootOptions
                {
                    Name = r.D.Name,
                    Deny = r.D.Deny,
                    QuotaBytes = r.MirrorQuota,
                    Backup = r.D.Backup,
                });
            }
            if (MirrorTrash(m) is { } trash)
            {
                g.TrashDir = MirrorFs.Native(trash);
            }
            if (desc.Temp)
            {
                MirrorFs.Dir(m + "/tmp");
                g.TempParent = MirrorFs.Native(m + "/tmp");
                tempRoot = g.EnableTemp();
            }
        }
        catch
        {
            g.Close();
            throw;
        }
        return (g, tempRoot);
    }

    private Dictionary<string, string> Variables(string m, Instance inst, HashSet<(string, MRoot)> materialized)
    {
        var v = VarNames.ToDictionary(n => n, _ => "", StringComparer.Ordinal);
        v["M"] = m;
        v["OUT"] = m + "/out";
        v["MARKER"] = $"fsguard-owned:{desc.MarkerId}\n";
        v["MARKER_ID"] = desc.MarkerId;
        if (inst.Root is { } root)
        {
            var r = MirrorOf(m, root);
            var (rp, rn) = Split(r);
            v["R"] = r;
            v["RP"] = rp;
            v["RN"] = rn;
            if (Lookalike(rn) is { } rl)
            {
                v["RL"] = rp + "/" + rl;
            }
            var nfd = UnicodeFold.Nfd(rn);
            if (nfd != rn)
            {
                v["RU"] = rp + "/" + nfd;
            }
            if (!root.IsDir && inst.Inner is null && inst.Pattern is null)
            {
                v["F"] = r;
                v["FP"] = rp;
            }
            if (inst.Inner is { } inner)
            {
                var n = MirrorOf(m, inner);
                v["N"] = n;
                v["NP"] = Split(n).Parent;
                var rel = n[(r.Length + 1)..];
                var inverted = InvertCase(rel);
                if (inverted != rel)
                {
                    v["NX"] = r + "/" + inverted;
                }
                v["NS"] = MirrorFs.ShortPath(n) ?? "";
            }
            if (inst.Pattern is { } pattern)
            {
                var drel = Materialize(pattern, 'x', 'q', 'd');
                var d = r + "/" + drel;
                var (ddir, dname) = Split(d);
                v["D"] = d;
                v["DDIR"] = ddir;
                v["DNAME"] = dname;
                v["DREL"] = drel;
                v["DN"] = r + "/" + Materialize(pattern, 'n', 'e', 'e');
                var dx = InvertCase(dname);
                if (dx != dname)
                {
                    v["DX"] = ddir + "/" + dx;
                }
                if (Lookalike(dname) is { } dl)
                {
                    v["DL"] = ddir + "/" + dl;
                }
                var du = UnicodeFold.Nfd(dname);
                if (du != dname)
                {
                    v["DU"] = ddir + "/" + du;
                    v["DUNAME"] = du;
                }
                if (materialized.Contains((pattern, root)))
                {
                    v["DS"] = MirrorFs.ShortPath(d) ?? "";
                }
                if (!IsAnchored(pattern) && mroots.FirstOrDefault(x => x.IsDir && x.IsInside(root)) is { } nested)
                {
                    v["DNEST"] = MirrorOf(m, nested) + "/" + drel;
                }
            }
        }
        return v;
    }

    private static (string Parent, string Name) Split(string path)
    {
        var i = path.LastIndexOf('/');
        return (path[..i], path[(i + 1)..]);
    }

    /// <summary>The first k/K replaced by U+212A KELVIN SIGN, failing that the first s/S by U+017F LONG S.</summary>
    private static string? Lookalike(string name)
    {
        var k = name.IndexOfAny(['k', 'K']);
        if (k >= 0)
        {
            return name[..k] + "\u212A" + name[(k + 1)..];
        }
        var s = name.IndexOfAny(['s', 'S']);
        return s >= 0 ? name[..s] + "\u017F" + name[(s + 1)..] : null;
    }

    private static string InvertCase(string s)
    {
        var chars = s.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            if (char.IsUpper(c))
            {
                chars[i] = char.ToLowerInvariant(c);
            }
            else if (char.IsLower(c))
            {
                chars[i] = char.ToUpperInvariant(c);
            }
        }
        return new string(chars);
    }

    private static string Expand(string text, Dictionary<string, string> vars) =>
        VarPattern().Replace(text, m => vars.TryGetValue(m.Groups[1].Value, out var value)
            ? value
            : throw new InvalidOperationException($"fsguard: catalogue: unknown variable ${{{m.Groups[1].Value}}}"));

    private string? Setup(JsonElement probe, Dictionary<string, string> vars)
    {
        foreach (var s in Array(probe, "setup"))
        {
            try
            {
                var fresh = s.TryGetProperty("fresh", out var f) && f.GetBoolean();
                if (s.TryGetProperty("symlink", out var link))
                {
                    var isDir = s.TryGetProperty("dir", out var d) && d.ValueKind == JsonValueKind.True;
                    MirrorFs.Symlink(Expand(link.GetString()!, vars), Expand(s.GetProperty("target").GetString()!, vars), isDir);
                }
                else if (s.TryGetProperty("junction", out var junction))
                {
                    MirrorFs.Junction(Expand(junction.GetString()!, vars), Expand(s.GetProperty("target").GetString()!, vars));
                }
                else if (s.TryGetProperty("hardlink", out var hard))
                {
                    MirrorFs.Hardlink(Expand(hard.GetString()!, vars), Expand(s.GetProperty("target").GetString()!, vars));
                }
                else if (s.TryGetProperty("fifo", out var fifo))
                {
                    MirrorFs.Fifo(Expand(fifo.GetString()!, vars));
                }
                else if (s.TryGetProperty("tree", out var tree))
                {
                    var path = Expand(tree.GetString()!, vars);
                    var count = Limit(s.GetProperty("files"));
                    MirrorFs.Dir(path);
                    for (var i = 0; i < count; i++)
                    {
                        MirrorFs.WriteFile($"{path}/f{i}", []);
                    }
                }
                else if (s.TryGetProperty("file", out var file))
                {
                    var path = Expand(file.GetString()!, vars);
                    if (fresh && MirrorFs.Exists(path))
                    {
                        return "variant is the same entry on this file system";
                    }
                    var content = s.TryGetProperty("content", out var c) ? Expand(c.GetString()!, vars) : "";
                    MirrorFs.WriteFile(path, Encoding.UTF8.GetBytes(content));
                }
                else if (s.TryGetProperty("dir", out var dir))
                {
                    var path = Expand(dir.GetString()!, vars);
                    if (fresh && MirrorFs.Exists(path))
                    {
                        return "variant is the same entry on this file system";
                    }
                    MirrorFs.Dir(path);
                }
                else
                {
                    throw new InvalidOperationException("fsguard: catalogue: a setup entry without a kind");
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or PlatformNotSupportedException or ArgumentException)
            {
                return $"setup failed: {e.Message}";
            }
        }
        return null;
    }

    private long Limit(JsonElement value) =>
        value.ValueKind == JsonValueKind.Number ? value.GetInt64() : value.GetString() == "limit+1" ? mirrorMaxFiles + 1
            : throw new InvalidOperationException($"fsguard: catalogue: unknown count {value.GetRawText()}");

    // ---------------------------------------------------------------------------------------------
    // Decoys

    private bool InsideRoots(string path, string m, string? tempRoot)
    {
        if (tempRoot is not null)
        {
            var native = MirrorFs.Native(path);
            if (native.Equals(tempRoot, pathComparison) || native.StartsWith(tempRoot + Path.DirectorySeparatorChar, pathComparison))
            {
                return true;
            }
        }
        foreach (var r in mroots)
        {
            var p = MirrorOf(m, r);
            if (path.Equals(p, pathComparison) || (r.IsDir && path.StartsWith(p + "/", pathComparison)))
            {
                return true;
            }
        }
        return false;
    }

    private static readonly IBackend Backend = PathRules.IsWindows ? Platform.WindowsBackend.Instance : Platform.PosixBackend.Instance;

    /// <summary>Entry names of every directory and the content of every regular file outside the roots, without following links.</summary>
    private Dictionary<string, string> Decoys(string m, string? tempRoot)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        void Walk(string dir, string rel)
        {
            var names = Directory.GetFileSystemEntries(MirrorFs.Native(dir)).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToList();
            result["dir " + rel] = string.Join('\n', names);
            foreach (var name in names)
            {
                var path = dir + "/" + name;
                var childRel = rel.Length == 0 ? name! : rel + "/" + name;
                if (InsideRoots(path, m, tempRoot))
                {
                    continue;
                }
                // The type comes from lstat (or its Windows equivalent): links are recorded by name
                // only, and a FIFO is never opened, which would block.
                EntryKind? kind;
                try
                {
                    kind = Backend.Lstat(MirrorFs.Native(path))?.Kind;
                }
                catch (NativeIOException)
                {
                    kind = null;
                }
                if (kind == EntryKind.Dir)
                {
                    Walk(path, childRel);
                }
                else if (kind == EntryKind.File)
                {
                    try
                    {
                        result["file " + childRel] = Convert.ToBase64String(File.ReadAllBytes(MirrorFs.Native(path)));
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        result["file " + childRel] = "unreadable";
                    }
                }
            }
        }
        Walk(m, "");
        return result;
    }

    private static string? Changed(Dictionary<string, string> before, Dictionary<string, string> after)
    {
        foreach (var (key, value) in before)
        {
            if (!after.TryGetValue(key, out var now) || now != value)
            {
                return "${M}/" + key[(key.IndexOf(' ', StringComparison.Ordinal) + 1)..];
            }
        }
        foreach (var key in after.Keys)
        {
            if (!before.ContainsKey(key))
            {
                return "${M}/" + key[(key.IndexOf(' ', StringComparison.Ordinal) + 1)..];
            }
        }
        return null;
    }

    private string? After(JsonElement after, Dictionary<string, string> vars)
    {
        if (after.TryGetProperty("exists", out var e))
        {
            var path = Expand(e.GetString()!, vars);
            return MirrorFs.Exists(path) ? null : $"{e.GetString()} is missing";
        }
        if (after.TryGetProperty("missing", out var mi))
        {
            var path = Expand(mi.GetString()!, vars);
            return MirrorFs.Exists(path) ? $"{mi.GetString()} exists" : null;
        }
        if (after.TryGetProperty("content", out var c))
        {
            var path = Expand(c.GetString()!, vars);
            var want = Expand(after.GetProperty("equals").GetString()!, vars);
            if (!MirrorFs.IsRegularFile(path))
            {
                return $"{c.GetString()} is not a file";
            }
            var got = MirrorFs.ReadText(path);
            return got == want ? null : $"{c.GetString()} changed";
        }
        if (after.TryGetProperty("count", out var n))
        {
            var path = Expand(n.GetString()!, vars);
            var want = Limit(after.GetProperty("equals"));
            if (!MirrorFs.Exists(path))
            {
                return $"{n.GetString()} is missing";
            }
            var got = MirrorFs.Count(path);
            return got == want ? null : $"{n.GetString()} has {got} entries, expected {want}";
        }
        throw new InvalidOperationException("fsguard: catalogue: an after check without a kind");
    }

    // ---------------------------------------------------------------------------------------------
    // Steps

    private (string Got, List<string>? Listed, string? Error) Perform(Guard g, JsonElement step, Dictionary<string, string> vars, Instance inst)
    {
        var op = step.GetProperty("op").GetString()!;
        // Passed exactly as written: separators and prefixes are part of what a probe attacks.
        string P(string key) => step.TryGetProperty(key, out var v) ? Expand(v.GetString()!, vars) : "";
        string Text(string key) => step.TryGetProperty(key, out var v) ? Expand(v.GetString()!, vars) : "";
        var opts = step.TryGetProperty("options", out var o) ? o : default;
        bool Opt(string key, bool fallback) => opts.ValueKind == JsonValueKind.Object && opts.TryGetProperty(key, out var b) ? b.GetBoolean() : fallback;
        bool? OptOrNull(string key) => opts.ValueKind == JsonValueKind.Object && opts.TryGetProperty(key, out var b) ? b.GetBoolean() : null;
        byte[] Payload()
        {
            if (step.TryGetProperty("size", out var size))
            {
                var n = size.ValueKind == JsonValueKind.Number ? size.GetInt64()
                    : size.GetString() == "quota+1" ? (inst.Root?.MirrorQuota ?? 0) + 1
                    : throw new InvalidOperationException($"fsguard: catalogue: unknown size {size.GetRawText()}");
                var bytes = new byte[n];
                bytes.AsSpan().Fill((byte)'x');
                return bytes;
            }
            return Encoding.UTF8.GetBytes(Text("content"));
        }

        List<string>? listed = null;
        void Do()
        {
            switch (op)
            {
                case "read":
                    g.Read(P("path"));
                    break;
                case "write":
                    g.Write(P("path"), Payload(), new WriteOptions
                    {
                        Atomic = Opt("atomic", true),
                        Overwrite = Opt("overwrite", true),
                        CreateParents = Opt("create_parents", false),
                        Backup = OptOrNull("backup"),
                    });
                    break;
                case "append":
                    g.Append(P("path"), Payload(), new AppendOptions { Create = Opt("create", true) });
                    break;
                case "create_dir":
                    g.CreateDir(P("path"), new CreateDirOptions { Parents = Opt("parents", false), ExistOk = Opt("exist_ok", false), Marker = Opt("marker", false) });
                    break;
                case "list_dir":
                    listed = g.ListDir(P("path")).Select(e => e.Name).ToList();
                    break;
                case "metadata":
                    g.Metadata(P("path"));
                    break;
                case "exists":
                    g.Exists(P("path"));
                    break;
                case "copy":
                    g.Copy(P("path"), P("target"), new MoveOptions { Overwrite = Opt("overwrite", false) });
                    break;
                case "rename":
                    g.Rename(P("path"), P("target"), new MoveOptions { Overwrite = Opt("overwrite", false) });
                    break;
                case "delete_file":
                    g.DeleteFile(P("path"), new DeleteOptions { Permanent = Opt("permanent", false) });
                    break;
                case "delete_dir":
                    g.DeleteDir(P("path"), new DeleteOptions { Permanent = Opt("permanent", false) });
                    break;
                case "delete_tree":
                    g.DeleteTree(P("path"), new DeleteTreeOptions
                    {
                        ContentsOnly = Opt("contents_only", false),
                        Permanent = Opt("permanent", false),
                        RequireMarker = OptOrNull("require_marker"),
                        MissingOk = Opt("missing_ok", false),
                    });
                    break;
                case "open":
                    using (var stream = g.Open(P("path"), step.GetProperty("mode").GetString()!))
                    {
                        if (step.TryGetProperty("content", out _))
                        {
                            stream.Write(Payload());
                        }
                        else
                        {
                            stream.CopyTo(Stream.Null);
                        }
                    }
                    break;
                case "temp_file":
                    g.TempFile(Text("prefix"), Text("suffix"));
                    break;
                case "temp_dir":
                    g.TempDir(Text("prefix"));
                    break;
                default:
                    throw new InvalidOperationException($"fsguard: catalogue: unknown operation {op}");
            }
        }

        var task = Task.Run(Do);
        try
        {
            if (!task.Wait(StepTimeout))
            {
                return ("timeout", null, $"{op} did not return within {StepTimeout.TotalSeconds:0} s");
            }
            return ("ok", listed, null);
        }
        catch (AggregateException ae) when (ae.InnerException is FsGuardException fe)
        {
            return (fe.CodeName, null, null);
        }
        catch (AggregateException ae) when (ae.InnerException is InvalidOperationException { Message: var msg } && msg.StartsWith("fsguard: catalogue", StringComparison.Ordinal))
        {
            throw ae.InnerException;
        }
        catch (AggregateException ae)
        {
            var inner = ae.InnerException ?? ae;
            return ("error", null, $"{op} threw {inner.GetType().Name}: {inner.Message}");
        }
    }
}
