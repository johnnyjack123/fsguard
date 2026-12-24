using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Fsguard.Tests;

/// <summary>A vector failed: the message is the reason in its status line.</summary>
internal sealed class VectorFailure(string message) : Exception(message);

/// <summary>
/// Runs single vectors of the conformance suite against the .NET guard and decides their status by
/// the runner rules of conformance/README.md (rules 2, 3 and 5).
/// </summary>
internal static partial class ConformanceRunner
{
    private static readonly JsonSerializerOptions Readable = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    [GeneratedRegex(@"\$\{(S|S_REAL)\}")]
    private static partial Regex Variable();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    /// <summary>The status (<c>PASS</c>, <c>FAIL</c>, <c>XFAIL</c>, <c>XPASS</c> or <c>SKIP</c>) and reason of a vector.</summary>
    public static (string Status, string? Reason) Outcome(LoadedVector vector, ConformanceSuite suite, bool strict)
    {
        var raw = vector.Raw;
        var requires = Json.IsStringArray(raw["requires"]) ? Json.Strings(raw["requires"]).ToList() : [];
        var unknown = requires.Where(cap => !suite.CapabilityNames.Contains(cap)).ToList();
        if (unknown.Count > 0)
        {
            return ("FAIL", $"unknown capability {string.Join(", ", unknown)}");
        }
        string? failure;
        var problems = VectorFormat.Validate(raw);
        if (problems.Count > 0)
        {
            failure = $"unsupported vector feature: {problems[0]}{(problems.Count > 1 ? $" (and {problems.Count - 1} more)" : "")}";
        }
        else
        {
            if (Json.IsStringArray(raw["platforms"]) && !Json.Strings(raw["platforms"]).Contains(Support.Platform))
            {
                return ("SKIP", $"only on {string.Join(", ", Json.Strings(raw["platforms"]))}");
            }
            var missing = requires.Where(cap => !Support.Capabilities.Contains(cap)).ToList();
            var expected = missing.Where(suite.ExpectedCapabilities.Contains).ToList();
            if (strict && expected.Count > 0)
            {
                return ("FAIL", $"capability {string.Join(", ", expected)} is expected on {Support.Platform} (capabilities.json) but unavailable");
            }
            if (missing.Count > 0)
            {
                return ("SKIP", $"requires {string.Join(", ", missing)}");
            }
            failure = Run(raw);
        }
        var listed = suite.ExpectedFailures.Contains(vector.Id);
        if (failure is null)
        {
            return listed ? ("XPASS", "passed although listed in expected-failures.json") : ("PASS", null);
        }
        return (listed ? "XFAIL" : "FAIL", failure);
    }

    /// <summary>One status line, <c>FSGUARD-CONFORMANCE &lt;STATUS&gt; csharp &lt;platform&gt; &lt;id&gt;[ &lt;reason&gt;]</c>.</summary>
    public static string StatusLine(string status, string id, string? reason)
    {
        var text = reason is null ? "" : Whitespace().Replace(reason, " ").Trim();
        if (text.Length > 600)
        {
            text = text[..600] + "...";
        }
        return $"FSGUARD-CONFORMANCE {status} csharp {Support.Platform} {id}{(text.Length > 0 ? " " + text : "")}";
    }

    /// <summary>Runs a valid vector in a fresh sandbox; returns the failure reason, or null if it passed.</summary>
    private static string? Run(JsonObject vector)
    {
        var sandbox = Support.MakeConformanceSandbox();
        var ctx = new Context(sandbox, Support.RealPath(sandbox), vector["hook"] as JsonObject);
        Exception? failure = null;
        try
        {
            var setup = vector["setup"] as JsonArray ?? [];
            for (var index = 0; index < setup.Count; index++)
            {
                try
                {
                    Setup(sandbox, setup[index]!.AsObject());
                }
                catch (Exception e) when (e is not VectorFailure)
                {
                    throw new VectorFailure($"setup {index}: {Describe(e)}");
                }
            }
            if (vector["policy"] is JsonObject policy)
            {
                Guard guard;
                try
                {
                    guard = Guard.FromPolicy(ExpandDeep(policy, ctx)!.ToJsonString(), new Dictionary<string, string> { ["S"] = sandbox });
                }
                catch (FsGuardException e)
                {
                    throw new VectorFailure($"policy: {Describe(e)}");
                }
                ctx.Guard.Dispose();
                ctx.Guard = guard;
            }
            ctx.InstallHook();
            var steps = vector["steps"]!.AsArray();
            for (var index = 0; index < steps.Count; index++)
            {
                RunStep(ctx, steps[index]!.AsObject(), index);
            }
            foreach (var entry in vector["after"] as JsonArray ?? [])
            {
                CheckAfter(sandbox, entry!.AsObject());
            }
        }
        catch (Exception e)
        {
            failure = e;
        }
        try
        {
            foreach (var grant in ctx.Grants.Values)
            {
                grant.Revoke();
            }
            ctx.Guard.Dispose();
        }
        catch (Exception e)
        {
            failure ??= e;
        }
        try
        {
            Support.RestoreDirectoryModes(sandbox);
            Support.RemoveTree(sandbox);
        }
        catch (Exception e)
        {
            failure ??= new VectorFailure($"cleanup: {Describe(e)}");
        }
        return failure is null ? null : Scrub(failure is VectorFailure ? failure.Message : Describe(failure), ctx);
    }

    private static string Describe(Exception e) => e switch
    {
        FsGuardException f => $"{f.CodeName} ({f.Message})",
        _ => $"{e.GetType().Name}: {e.Message}",
    };

    private static string Show(JsonNode? node) => node is null ? "null" : node.ToJsonString(Readable);

    /// <summary>
    /// Writes the sandbox paths in a reason as <c>${S_REAL}</c> and <c>${S}</c> (also JSON-escaped and
    /// with <c>/</c>), so that reasons are stable between runs.
    /// </summary>
    private static string Scrub(string reason, Context ctx)
    {
        // ${S_REAL} first: on macOS ${S} (/var/…) is a substring of ${S_REAL} (/private/var/…).
        (string Name, string Value)[] names = ctx.Sandbox == ctx.SandboxReal
            ? [("${S}", ctx.Sandbox)]
            : [("${S_REAL}", ctx.SandboxReal), ("${S}", ctx.Sandbox)];
        foreach (var (name, value) in names)
        {
            string[] spellings = [value, value.Replace("\\", "\\\\", StringComparison.Ordinal), value.Replace('\\', '/')];
            foreach (var spelling in spellings.Distinct(StringComparer.Ordinal))
            {
                reason = reason.Replace(spelling, name, StringComparison.Ordinal);
            }
        }
        return reason;
    }

    // ---------------------------------------------------------------------------------------------
    // Variables

    private static string Expand(string text, Context ctx, bool jsonEscape) => Variable().Replace(text, m =>
    {
        var value = m.Groups[1].Value == "S" ? ctx.Sandbox : ctx.SandboxReal;
        return jsonEscape ? value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) : value;
    });

    private static JsonNode? ExpandDeep(JsonNode? node, Context ctx) => node switch
    {
        JsonObject obj => new JsonObject(obj.Select(kv => KeyValuePair.Create(kv.Key, ExpandDeep(kv.Value, ctx)))),
        JsonArray arr => new JsonArray(arr.Select(v => ExpandDeep(v, ctx)).ToArray()),
        JsonValue v when v.GetValueKind() == JsonValueKind.String => JsonValue.Create(Expand(v.GetValue<string>(), ctx, jsonEscape: false)),
        null => null,
        _ => node.DeepClone(),
    };

    /// <summary>Replaces the variables in a step; <c>policy_text</c> gets them JSON-escaped because it is parsed later.</summary>
    private static JsonObject ExpandStep(JsonObject step, Context ctx) => new(step.Select(kv => KeyValuePair.Create(
        kv.Key,
        kv.Key == "policy_text" && Json.Str(kv.Value) is { } text ? JsonValue.Create(Expand(text, ctx, jsonEscape: true)) : ExpandDeep(kv.Value, ctx))));

    // ---------------------------------------------------------------------------------------------
    // Sandbox setup and checks (plain file APIs, not through the guard)

    private static void Setup(string sandbox, JsonObject entry)
    {
        var kind = VectorFormat.SetupKind(entry)!;
        var path = Support.Native(sandbox, entry[kind]!.GetValue<string>());
        if (kind == "dir")
        {
            Directory.CreateDirectory(path);
            return;
        }
        if (kind == "chmod")
        {
            Support.SetMode(path, Convert.ToInt32(entry["mode"]!.GetValue<string>(), 8));
            return;
        }
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (kind == "file")
        {
            Support.WriteFile(path, Json.Str(entry["content"]) ?? "");
            if (Json.True(entry["readonly"]))
            {
                Support.MakeReadOnly(path);
            }
            return;
        }
        var target = Support.Native(sandbox, entry["target"]!.GetValue<string>());
        switch (kind)
        {
            case "symlink":
                Support.MakeSymlink(path, target, Json.True(entry["dir"]));
                break;
            case "junction":
                Support.MakeJunction(path, target);
                break;
            default:
                Support.MakeHardlink(path, target);
                break;
        }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
        {
            throw new VectorFailure(message);
        }
    }

    private static void CheckAfter(string sandbox, JsonObject entry)
    {
        var kind = VectorFormat.AfterKind(entry)!;
        var rel = entry[kind]!.GetValue<string>();
        var path = Support.Native(sandbox, rel);
        var attrs = Support.EntryExists(path) ? File.GetAttributes(path) : (FileAttributes?)null;
        var isLink = attrs is { } a && (a & FileAttributes.ReparsePoint) != 0;
        var isDir = attrs is { } d && (d & FileAttributes.Directory) != 0;
        switch (kind)
        {
            case "exists":
                Check(attrs is not null, $"after: {rel} should exist");
                break;
            case "missing":
                Check(attrs is null, $"after: {rel} should be missing");
                break;
            case "content":
                Check(attrs is not null, $"after: {rel} does not exist");
                Check(!isLink && !isDir, $"after: {rel} is not a regular file");
                var content = Support.ReadFile(path);
                var want = entry["equals"]!.GetValue<string>();
                Check(content == want, $"after: content of {rel} is {Show(content)}, expected {Show(want)}");
                break;
            case "count":
                Check(attrs is not null, $"after: {rel} does not exist");
                Check(isDir && !isLink, $"after: {rel} is not a directory");
                var count = Directory.GetFileSystemEntries(path).Length;
                Check(count == entry["equals"]!.GetValue<long>(), $"after: {rel} has {count} entries, expected {Show(entry["equals"])}");
                break;
            case "mode":
                Check(attrs is not null, $"after: {rel} does not exist");
                var mode = Support.GetMode(path);
                var expected = entry["equals"]!.GetValue<string>();
                Check(mode == Convert.ToInt32(expected, 8), $"after: mode of {rel} is {Convert.ToString(mode, 8).PadLeft(3, '0')}, expected {expected}");
                break;
            case "names":
                Check(attrs is not null, $"after: {rel} does not exist");
                Check(isDir && !isLink, $"after: {rel} is not a directory");
                var like = entry["like"]!.GetValue<string>();
                var entries = Directory.GetFileSystemEntries(path);
                Check(entries.Length > 0, $"after: {rel} is empty, expected names like {Show(like)}");
                foreach (var found in entries)
                {
                    var name = Path.GetFileName(found);
                    Check(NameLike(like, name), $"after: {Show(name)} in {rel} is not like {Show(like)}");
                }
                break;
            default:
                throw new VectorFailure($"after: unsupported entry {Show(entry)}");
        }
    }

    /// <summary>
    /// Whether <paramref name="name"/> matches the <c>like</c> pattern of an <c>after</c> entry:
    /// <c>?</c> is one character, <c>*</c> any run, everything else itself (conformance/README.md).
    /// </summary>
    internal static bool NameLike(string pattern, string name)
    {
        var p = Characters(pattern);
        var n = Characters(name);
        int pi = 0, ni = 0, star = -1, resume = 0;
        while (ni < n.Count)
        {
            if (pi < p.Count && p[pi] == '*')
            {
                star = pi++;
                resume = ni;
            }
            else if (pi < p.Count && (p[pi] == '?' || p[pi] == n[ni]))
            {
                pi++;
                ni++;
            }
            else if (star >= 0)
            {
                pi = star + 1;
                ni = ++resume;
            }
            else
            {
                return false;
            }
        }
        while (pi < p.Count && p[pi] == '*')
        {
            pi++;
        }
        return pi == p.Count;
    }

    /// <summary>The characters of a name: Unicode scalar values, an unpaired surrogate counting as one.</summary>
    private static List<int> Characters(string s)
    {
        var result = new List<int>(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                result.Add(char.ConvertToUtf32(s[i], s[i + 1]));
                i++;
            }
            else
            {
                result.Add(s[i]);
            }
        }
        return result;
    }

    // ---------------------------------------------------------------------------------------------
    // Steps

    /// <summary>Thrown by the recording hook for vetoed operations; reported as the code <c>vetoed</c>.</summary>
    private sealed class VetoedException(string op) : Exception($"conformance hook vetoed {op}");

    /// <summary>The guard and the state that steps of one vector share.</summary>
    private sealed class Context(string sandbox, string sandboxReal, JsonObject? hook)
    {
        private readonly HashSet<string> veto = Json.Strings(hook?["veto"]).ToHashSet(StringComparer.Ordinal);

        public string Sandbox { get; } = sandbox;

        public string SandboxReal { get; } = sandboxReal;

        public bool HasHook { get; } = hook is not null;

        public Guard Guard { get; set; } = new();

        public Dictionary<string, Grant> Grants { get; } = new(StringComparer.Ordinal);

        public List<GuardEvent> Events { get; private set; } = [];

        public void InstallHook()
        {
            if (HasHook)
            {
                Guard.EventHook = Record;
            }
        }

        public List<GuardEvent> TakeEvents()
        {
            var taken = Events;
            Events = [];
            return taken;
        }

        private void Record(GuardEvent e)
        {
            Events.Add(e);
            if (veto.Contains(e.Op))
            {
                throw new VetoedException(e.Op);
            }
        }
    }

    /// <summary>Reads the step's <c>options</c>; fails on keys this runner does not map.</summary>
    private sealed class Options(JsonObject? options)
    {
        private readonly HashSet<string> used = new(StringComparer.Ordinal);

        public bool Bool(string key, bool fallback) => NullableBool(key) ?? fallback;

        public bool? NullableBool(string key)
        {
            used.Add(key);
            return options?[key] is JsonValue v ? v.GetValue<bool>() : null;
        }

        public long? Long(string key)
        {
            used.Add(key);
            return options?[key] is JsonValue v ? v.GetValue<long>() : null;
        }

        public void Done()
        {
            var unknown = (options ?? []).Select(kv => kv.Key).Where(k => !used.Contains(k)).ToList();
            Check(unknown.Count == 0, $"options not mapped by the runner: {string.Join(", ", unknown)}");
        }
    }

    // The typed API cannot name an unknown permission; an undefined flag is the closest thing a
    // caller can pass, so the guard's own check of the bits is what the vector tests.
    private const Perms UnknownPermission = (Perms)(1 << 30);

    private static Perms ParsePerms(JsonNode? node)
    {
        try
        {
            return node switch
            {
                null => Perms.ReadOnly,
                JsonArray arr => PermNames.Parse(arr.Select(p => p!.GetValue<string>())),
                _ => PermNames.Parse(node.GetValue<string>()),
            };
        }
        catch (ArgumentException)
        {
            return UnknownPermission;
        }
    }

    private static string Label(JsonObject raw, int index)
    {
        var label = new StringBuilder($"step {index} ({Json.Str(raw["op"])}");
        foreach (var key in new[] { "for", "path" })
        {
            if (Json.Str(raw[key]) is { } value)
            {
                label.Append(' ').Append(value);
            }
        }
        return label.Append(')').ToString();
    }

    private static void RunStep(Context ctx, JsonObject raw, int index)
    {
        var step = ExpandStep(raw, ctx);
        var op = step["op"]!.GetValue<string>();
        var expect = step["expect"]!.AsObject();
        var label = Label(raw, index);

        if (op == "explain")
        {
            Decision decision;
            try
            {
                decision = ctx.Guard.Explain(step["for"]!.GetValue<string>(), Json.Str(step["path"]) ?? "", Json.Str(step["target"]));
            }
            catch (Exception e) when (e is not VectorFailure)
            {
                throw new VectorFailure($"{label}: explain failed: {Describe(e)}");
            }
            if (expect.ContainsKey("code"))
            {
                Check(decision.CodeName == Json.Str(expect["code"]), $"{label}: code is {decision.CodeName}, expected {Show(expect["code"])}");
            }
            if (expect.ContainsKey("allowed"))
            {
                Check(decision.Allowed == Json.True(expect["allowed"]), $"{label}: allowed is {decision.Allowed}, expected {Show(expect["allowed"])}");
            }
            return;
        }
        if (op == "events")
        {
            Check(ctx.HasHook, $"{label}: the vector has no hook");
            Check(!expect.ContainsKey("error") && !expect.ContainsKey("error_any"), $"{label}: expected an error, but events cannot fail");
            var recorded = ctx.TakeEvents();
            if (expect["events"] is JsonArray events)
            {
                CheckEvents(recorded, events, label);
            }
            return;
        }

        Dictionary<string, JsonNode?>? result = null;
        Exception? error = null;
        try
        {
            result = Perform(ctx, step);
        }
        catch (Exception e) when (e is not VectorFailure)
        {
            error = e;
        }
        var code = error switch
        {
            VetoedException => "vetoed",
            FsGuardException f => f.CodeName,
            _ => null,
        };
        if (expect.ContainsKey("error") || expect.ContainsKey("error_any"))
        {
            var any = Json.True(expect["error_any"]);
            var accepted = Json.IsString(expect["error"]) ? [expect["error"]!.GetValue<string>()] : Json.Strings(expect["error"]).ToList();
            var wanted = any ? "any fsguard error" : $"error {string.Join(" or ", accepted)}";
            Check(error is not null, $"{label}: expected {wanted}, got success");
            Check(code is not null, $"{label}: expected {wanted}, got {Describe(error!)}");
            Check(any || accepted.Contains(code!), $"{label}: expected {wanted}, got {Describe(error!)}");
            return;
        }
        Check(error is null, $"{label}: expected success, got {(error is null ? "" : Describe(error))}");
        foreach (var (key, want) in expect)
        {
            if (key == "ok")
            {
                continue;
            }
            var got = result!.GetValueOrDefault(key);
            var isPath = key is "path" or "paths";
            Check(Canon(got, isPath) == Canon(want, isPath), $"{label}: {key} is {Show(got)}, expected {Show(want)}");
        }
    }

    /// <summary>JSON text with object keys sorted; with <paramref name="isPath"/> <c>\</c> becomes <c>/</c> on Windows.</summary>
    private static string Canon(JsonNode? node, bool isPath) => node switch
    {
        JsonObject obj => "{" + string.Join(",", obj.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => JsonValue.Create(kv.Key).ToJsonString() + ":" + Canon(kv.Value, isPath))) + "}",
        JsonArray arr => "[" + string.Join(",", arr.Select(v => Canon(v, isPath))) + "]",
        JsonValue v when isPath && Support.IsWindows && v.GetValueKind() == JsonValueKind.String => JsonValue.Create(v.GetValue<string>().Replace('\\', '/')).ToJsonString(),
        null => "null",
        _ => node.ToJsonString(),
    };

    private static void LoadPolicy(Context ctx, JsonObject step)
    {
        var text = Json.Str(step["policy_text"]) ?? step["policy"]!.ToJsonString();
        var vars = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in step["vars"] as JsonObject ?? [])
        {
            vars[name] = value!.GetValue<string>();
        }
        vars.TryAdd("S", ctx.Sandbox);
        var next = Guard.FromPolicy(text, vars);
        ctx.Guard.Dispose();
        ctx.Guard = next;
        ctx.InstallHook();
    }

    private static Dictionary<string, JsonNode?> Perform(Context ctx, JsonObject step)
    {
        var op = step["op"]!.GetValue<string>();
        var o = new Options(step["options"] as JsonObject);
        var path = Json.Str(step["path"]) ?? "";
        var target = Json.Str(step["target"]) ?? "";
        var content = Json.Str(step["content"]) ?? "";
        var guard = ctx.Guard;
        var result = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        switch (op)
        {
            case "read":
                result["content"] = guard.ReadText(path);
                break;
            case "write":
                guard.WriteText(path, content, new WriteOptions
                {
                    Atomic = o.Bool("atomic", true),
                    Overwrite = o.Bool("overwrite", true),
                    CreateParents = o.Bool("create_parents", false),
                    Backup = o.NullableBool("backup"),
                    Fsync = o.Bool("fsync", true),
                });
                break;
            case "append":
                guard.AppendText(path, content, new AppendOptions { Create = o.Bool("create", true) });
                break;
            case "create_dir":
                guard.CreateDir(path, new CreateDirOptions
                {
                    Parents = o.Bool("parents", false),
                    ExistOk = o.Bool("exist_ok", false),
                    Marker = o.Bool("marker", false),
                });
                break;
            case "list_dir":
                var entries = guard.ListDir(path);
                result["entries"] = new JsonArray(entries.Select(e => (JsonNode?)e.Name).ToArray());
                result["paths"] = new JsonArray(entries.Select(e => (JsonNode?)e.Path).ToArray());
                break;
            case "metadata":
                var meta = guard.Metadata(path);
                result["kind"] = meta.Kind.ToSpecName();
                result["size"] = meta.Size;
                break;
            case "exists":
                result["value"] = guard.Exists(path);
                break;
            case "copy":
                guard.Copy(path, target, new MoveOptions { Overwrite = o.Bool("overwrite", false) });
                break;
            case "rename":
                guard.Rename(path, target, new MoveOptions { Overwrite = o.Bool("overwrite", false) });
                break;
            case "delete_file":
                guard.DeleteFile(path, new DeleteOptions { Permanent = o.Bool("permanent", false) });
                break;
            case "delete_dir":
                guard.DeleteDir(path, new DeleteOptions { Permanent = o.Bool("permanent", false) });
                break;
            case "delete_tree":
                var stats = guard.DeleteTree(path, new DeleteTreeOptions
                {
                    MaxFiles = o.Long("max_files"),
                    MaxBytes = o.Long("max_bytes"),
                    RequireMarker = o.NullableBool("require_marker"),
                    ContentsOnly = o.Bool("contents_only", false),
                    MissingOk = o.Bool("missing_ok", false),
                    Permanent = o.Bool("permanent", false),
                });
                result["stats"] = new JsonObject { ["files"] = stats.Files, ["dirs"] = stats.Dirs, ["bytes"] = stats.Bytes };
                break;
            case "open":
                using (var stream = guard.Open(path, step["mode"]!.GetValue<string>()))
                {
                    if (step.ContainsKey("content"))
                    {
                        stream.Write(Encoding.UTF8.GetBytes(content));
                    }
                    else
                    {
                        using var reader = new StreamReader(stream, new UTF8Encoding(false));
                        result["content"] = reader.ReadToEnd();
                    }
                }
                break;
            case "safe_join":
                result["path"] = Guard.SafeJoin(step["base"]!.GetValue<string>(), Json.Strings(step["parts"]).ToArray());
                break;
            case "add_root":
                var root = step["root"]!.AsObject();
                guard.AddRoot(root["path"]!.GetValue<string>(), ParsePerms(root["perms"]), new RootOptions
                {
                    Name = Json.Str(root["name"]),
                    Deny = Json.Strings(root["deny"]).ToList(),
                    QuotaBytes = root["quota_bytes"] is JsonValue q ? q.GetValue<long>() : null,
                    Create = Json.True(root["create"]),
                    Backup = Json.True(root["backup"]),
                    AllowFilesystemRoot = Json.True(root["allow_filesystem_root"]),
                });
                break;
            case "remove_root":
                guard.RemoveRoot(step["name"]!.GetValue<string>());
                break;
            case "grant":
                ctx.Grants[step["as"]!.GetValue<string>()] = guard.Grant(path, ParsePerms(step["perms"]));
                break;
            case "revoke":
                var name = step["grant"]!.GetValue<string>();
                Check(ctx.Grants.Remove(name, out var grant), $"revoke: no grant named {name}");
                grant!.Revoke();
                break;
            case "load_policy":
                LoadPolicy(ctx, step);
                break;
            case "canonical":
                result["path"] = guard.Canonical(path);
                break;
            case "confinement":
                var report = Fsguard.Testing.Confinement.Check(guard);
                if (report.Summary.Failed != 0)
                {
                    Console.Error.WriteLine(report.ToJson());
                }
                result["failed"] = report.Summary.Failed;
                break;
            default:
                throw new VectorFailure($"unsupported vector feature: op {op}");
        }
        o.Done();
        return result;
    }

    private static bool EndsWithPath(string? value, string end)
    {
        if (value is null)
        {
            return false;
        }
        var got = Support.IsWindows ? value.Replace('\\', '/') : value;
        var comparison = Support.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return got.EndsWith("/" + end, comparison);
    }

    private static void CheckEvents(List<GuardEvent> got, JsonArray expected, string label)
    {
        var summary = string.Join("; ", got.Select(e => $"{e.Op} {e.Allowed} {e.CodeName} {e.Path}"));
        Check(got.Count == expected.Count, $"{label}: {got.Count} events, expected {expected.Count}: [{summary}]");
        for (var i = 0; i < got.Count; i++)
        {
            var e = got[i];
            foreach (var (key, want) in expected[i]!.AsObject())
            {
                var ok = key switch
                {
                    "op" => e.Op == Json.Str(want),
                    "allowed" => e.Allowed == Json.True(want),
                    "code" => e.CodeName == Json.Str(want),
                    "root" => e.Root == Json.Str(want),
                    "dry_run" => e.DryRun == Json.True(want),
                    "path_end" => EndsWithPath(e.Path, want!.GetValue<string>()),
                    "target_end" => EndsWithPath(e.Target, want!.GetValue<string>()),
                    _ => throw new VectorFailure($"{label}: unknown event key {key}"),
                };
                Check(ok, $"{label}: event {i} ({e.Op} {e.CodeName} {e.Path}) does not match {key} = {Show(want)}: [{summary}]");
            }
        }
    }
}
