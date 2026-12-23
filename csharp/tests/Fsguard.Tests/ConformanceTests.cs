using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Fsguard.Tests;

/// <summary>Runs the shared vectors in <c>conformance/vectors</c> of this repository against the .NET guard.</summary>
public sealed class ConformanceTests
{
    private static readonly Lazy<Dictionary<string, JsonObject>> Loaded = new(Load);

    public static TheoryData<string> VectorIds => new(Loaded.Value.Keys);

    private static string VectorDir()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Join(dir.FullName, "conformance", "vectors");
            if (Directory.Exists(candidate) && File.Exists(Path.Join(dir.FullName, "spec", "SPEC.md")))
            {
                return candidate;
            }
        }
        throw new InvalidOperationException("conformance/vectors not found above " + AppContext.BaseDirectory);
    }

    private static Dictionary<string, JsonObject> Load()
    {
        var vectors = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var file in Directory.GetFiles(VectorDir(), "*.json").Order(StringComparer.Ordinal))
        {
            var doc = JsonNode.Parse(File.ReadAllText(file, Encoding.UTF8))!.AsObject();
            foreach (var vector in doc["vectors"]!.AsArray())
            {
                var obj = vector!.AsObject();
                vectors.Add((string)obj["id"]!, obj);
            }
        }
        return vectors;
    }

    [Fact]
    public void All_vectors_are_loaded()
    {
        Assert.True(Loaded.Value.Count >= 86, $"only {Loaded.Value.Count} vectors");
    }

    [Theory]
    [MemberData(nameof(VectorIds))]
    public void Vector(string id)
    {
        var vector = Loaded.Value[id];
        if (vector["platforms"] is JsonArray platforms && !platforms.Any(p => (string)p! == Support.Platform))
        {
            Assert.Skip($"only on {string.Join(", ", platforms.Select(p => (string)p!))}");
        }
        var missing = (vector["requires"] as JsonArray ?? []).Select(r => (string)r!).Where(r => !Support.Capabilities.Contains(r)).ToList();
        if (missing.Count > 0)
        {
            Assert.Skip($"missing capability: {string.Join(", ", missing)}");
        }
        var sandbox = Support.MakeSandbox();
        Guard? guard = null;
        var grants = new Dictionary<string, Grant>();
        var recorder = vector["hook"] is JsonObject hook ? new Recorder(hook) : null;
        var vars = new Dictionary<string, string> { ["S"] = sandbox };
        try
        {
            Setup(sandbox, vector["setup"] as JsonArray ?? []);
            guard = vector["policy"] is JsonNode policy ? Guard.FromPolicy(policy.ToJsonString(), vars) : new Guard();
            if (recorder is not null)
            {
                guard.EventHook = recorder.Record;
            }
            var steps = vector["steps"]!.AsArray();
            for (var index = 0; index < steps.Count; index++)
            {
                var raw = steps[index]!.AsObject();
                var policyDoc = raw["policy"];
                var step = (JsonObject)Subst(raw, sandbox, skipPolicy: true)!;
                var expect = step["expect"]!.AsObject();
                var where = $"{id} step {index} ({(string)raw["op"]!} {(string?)raw["path"] ?? ""})";
                if ((string)step["op"]! == "events")
                {
                    CheckEvents(recorder, expect["events"]!.AsArray(), where);
                    continue;
                }
                Dictionary<string, JsonNode?> result;
                try
                {
                    var previous = guard;
                    (guard, result) = RunStep(guard, step, policyDoc, vars, grants);
                    if (!ReferenceEquals(guard, previous) && recorder is not null)
                    {
                        guard.EventHook = recorder.Record;
                    }
                }
                catch (VetoedException)
                {
                    Assert.True((string?)expect["error"] == "vetoed", $"{where}: unexpected veto");
                    continue;
                }
                catch (FsGuardException e)
                {
                    Assert.True(expect.ContainsKey("error"), $"{where}: unexpected error {e.CodeName}: {e.Message}");
                    Assert.True((string?)expect["error"] == e.CodeName, $"{where}: got {e.CodeName}: {e.Message}");
                    continue;
                }
                Assert.False(expect.ContainsKey("error"), $"{where}: expected {expect["error"]}, got {Show(result)}");
                foreach (var (key, want) in expect)
                {
                    if (key == "ok")
                    {
                        continue;
                    }
                    Assert.True(result.TryGetValue(key, out var got), $"{where}: no result field {key}");
                    var wantText = Canon(want);
                    var gotText = Canon(got);
                    if (key == "path")
                    {
                        wantText = NormSep(wantText);
                        gotText = NormSep(gotText);
                    }
                    Assert.True(wantText == gotText, $"{where}: {key} = {gotText}, expected {wantText}");
                }
            }
            CheckAfter(sandbox, vector["after"] as JsonArray ?? []);
        }
        finally
        {
            foreach (var grant in grants.Values)
            {
                grant.Revoke();
            }
            guard?.Dispose();
            Support.RemoveTree(sandbox);
        }
    }

    private static string Show(Dictionary<string, JsonNode?> result) =>
        "{" + string.Join(", ", result.Select(kv => $"{kv.Key}: {kv.Value?.ToJsonString()}")) + "}";

    /// <summary>JSON text with object keys sorted, so field order does not matter.</summary>
    private static string Canon(JsonNode? node) => node switch
    {
        JsonObject obj => "{" + string.Join(",", obj.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => JsonValue.Create(kv.Key).ToJsonString() + ":" + Canon(kv.Value))) + "}",
        JsonArray arr => "[" + string.Join(",", arr.Select(Canon)) + "]",
        null => "null",
        _ => node.ToJsonString(),
    };

    private static string? NormSep(string? value) => Support.IsWindows ? value?.Replace(@"\\", "/", StringComparison.Ordinal) : value;

    private static JsonNode? Subst(JsonNode? node, string sandbox, bool skipPolicy = false) => node switch
    {
        JsonObject obj => new JsonObject(obj
            .Where(kv => !(skipPolicy && kv.Key == "policy"))
            .Select(kv => KeyValuePair.Create(kv.Key, Subst(kv.Value, sandbox)))),
        JsonArray arr => new JsonArray(arr.Select(v => Subst(v, sandbox)).ToArray()),
        JsonValue v when v.GetValueKind() == JsonValueKind.String => JsonValue.Create(((string)v!).Replace("${S}", sandbox, StringComparison.Ordinal)),
        null => null,
        _ => node.DeepClone(),
    };

    private static void Setup(string sandbox, JsonArray entries)
    {
        foreach (var node in entries)
        {
            var entry = node!.AsObject();
            string Parent(string key)
            {
                var path = Support.Native(sandbox, (string)entry[key]!);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                return path;
            }
            if (entry.ContainsKey("dir") && !entry.ContainsKey("symlink"))
            {
                Directory.CreateDirectory(Support.Native(sandbox, (string)entry["dir"]!));
            }
            else if (entry.ContainsKey("file"))
            {
                var path = Parent("file");
                Support.WriteFile(path, (string?)entry["content"] ?? "");
                if (entry["readonly"] is JsonValue ro && ro.GetValue<bool>())
                {
                    Support.MakeReadOnly(path);
                }
            }
            else if (entry.ContainsKey("symlink"))
            {
                var isDir = entry["dir"] is JsonValue d && d.GetValueKind() == JsonValueKind.True;
                Support.MakeSymlink(Parent("symlink"), Support.Native(sandbox, (string)entry["target"]!), isDir);
            }
            else if (entry.ContainsKey("junction"))
            {
                Support.MakeJunction(Parent("junction"), Support.Native(sandbox, (string)entry["target"]!));
            }
            else if (entry.ContainsKey("hardlink"))
            {
                Support.MakeHardlink(Parent("hardlink"), Support.Native(sandbox, (string)entry["target"]!));
            }
            else
            {
                Assert.Fail($"unknown setup entry {entry.ToJsonString()}");
            }
        }
    }

    /// <summary>Reads the step's <c>options</c> and fails on keys the runner does not know.</summary>
    private sealed class Options(JsonObject? options)
    {
        private readonly HashSet<string> used = [];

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
            Assert.True(unknown.Count == 0, $"unhandled options {string.Join(", ", unknown)}");
        }
    }

    private static Perms ParsePerms(JsonNode? node) => node switch
    {
        null => Perms.ReadOnly,
        JsonArray arr => PermNames.Parse(arr.Select(p => (string)p!)),
        _ => PermNames.Parse((string)node!),
    };

    private static (Guard Guard, Dictionary<string, JsonNode?> Result) RunStep(
        Guard guard, JsonObject step, JsonNode? policyDoc, Dictionary<string, string> vars, Dictionary<string, Grant> grants)
    {
        var op = (string)step["op"]!;
        var o = new Options(step["options"] as JsonObject);
        var path = (string?)step["path"] ?? "";
        var target = (string?)step["target"] ?? "";
        var content = (string?)step["content"] ?? "";
        var result = new Dictionary<string, JsonNode?>();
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
                result["entries"] = new JsonArray(guard.ListDir(path).Select(e => e.Name).Order(StringComparer.Ordinal).Select(n => (JsonNode?)n).ToArray());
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
                using (var stream = guard.Open(path, (string)step["mode"]!))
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
            case "explain":
                var decision = guard.Explain((string)step["for"]!, path, target.Length > 0 ? target : null);
                result["allowed"] = decision.Allowed;
                result["code"] = decision.CodeName;
                break;
            case "safe_join":
                result["path"] = Guard.SafeJoin((string)step["base"]!, step["parts"]!.AsArray().Select(p => (string)p!).ToArray());
                break;
            case "add_root":
                var root = step["root"]!.AsObject();
                var known = new HashSet<string> { "path", "perms", "name", "deny", "quota_bytes", "create", "backup" };
                Assert.True(root.All(kv => known.Contains(kv.Key)), $"unhandled root keys in {root.ToJsonString()}");
                guard.AddRoot((string)root["path"]!, ParsePerms(root["perms"]), new RootOptions
                {
                    Name = (string?)root["name"],
                    Deny = (root["deny"] as JsonArray ?? []).Select(p => (string)p!).ToList(),
                    QuotaBytes = root["quota_bytes"] is JsonValue q ? q.GetValue<long>() : null,
                    Create = root["create"] is JsonValue c && c.GetValue<bool>(),
                    Backup = root["backup"] is JsonValue b && b.GetValue<bool>(),
                });
                break;
            case "remove_root":
                guard.RemoveRoot((string)step["name"]!);
                break;
            case "grant":
                grants[(string)step["as"]!] = guard.Grant(path, ParsePerms(step["perms"]));
                break;
            case "revoke":
                var name = (string)step["grant"]!;
                grants[name].Revoke();
                grants.Remove(name);
                break;
            case "load_policy":
                var next = Guard.FromPolicy(policyDoc!.ToJsonString(), vars);
                guard.Dispose();
                o.Done();
                return (next, result);
            default:
                Assert.Fail($"unknown op {op}");
                break;
        }
        o.Done();
        return (guard, result);
    }

    private static void CheckAfter(string sandbox, JsonArray checks)
    {
        foreach (var node in checks)
        {
            var check = node!.AsObject();
            if (check["exists"] is JsonNode e)
            {
                Assert.True(Support.EntryExists(Support.Native(sandbox, (string)e!)), $"after: {e} should exist");
            }
            else if (check["missing"] is JsonNode m)
            {
                Assert.False(Support.EntryExists(Support.Native(sandbox, (string)m!)), $"after: {m} should be missing");
            }
            else if (check["content"] is JsonNode c)
            {
                Assert.Equal((string)check["equals"]!, Support.ReadFile(Support.Native(sandbox, (string)c!)));
            }
            else if (check["count"] is JsonNode n)
            {
                Assert.Equal(check["equals"]!.GetValue<int>(), Directory.GetFileSystemEntries(Support.Native(sandbox, (string)n!)).Length);
            }
            else
            {
                Assert.Fail($"unknown after check {check.ToJsonString()}");
            }
        }
    }

    private static bool EndsWith(string? value, string end)
    {
        if (value is null)
        {
            return false;
        }
        var got = Support.IsWindows ? value.Replace('\\', '/') : value;
        var comparison = Support.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return got.EndsWith("/" + end, comparison);
    }

    private static void CheckEvents(Recorder? recorder, JsonArray expected, string where)
    {
        Assert.True(recorder is not null, $"{where}: vector has no hook");
        var got = recorder.TakeEvents();
        var summary = string.Join("; ", got.Select(e => $"{e.Op} {e.Allowed} {e.CodeName} {e.Path}"));
        Assert.True(got.Count == expected.Count, $"{where}: events [{summary}], expected {expected.ToJsonString()}");
        for (var i = 0; i < got.Count; i++)
        {
            var e = got[i];
            foreach (var (key, want) in expected[i]!.AsObject())
            {
                var ok = key switch
                {
                    "op" => e.Op == (string)want!,
                    "allowed" => e.Allowed == want!.GetValue<bool>(),
                    "code" => e.CodeName == (string)want!,
                    "root" => e.Root == (string?)want,
                    "dry_run" => e.DryRun == want!.GetValue<bool>(),
                    "path_end" => EndsWith(e.Path, (string)want!),
                    "target_end" => EndsWith(e.Target, (string)want!),
                    _ => throw new InvalidOperationException($"unknown event key {key}"),
                };
                Assert.True(ok, $"{where}: event {i} {e} does not match {key} = {want?.ToJsonString()}");
            }
        }
    }

    private sealed class VetoedException(string op) : Exception($"vetoed {op}");

    /// <summary>Records every event; vetoes the listed operations by throwing.</summary>
    private sealed class Recorder(JsonObject spec)
    {
        private readonly HashSet<string> veto = (spec["veto"] as JsonArray ?? []).Select(v => (string)v!).ToHashSet();
        private List<GuardEvent> events = [];

        public void Record(GuardEvent e)
        {
            events.Add(e);
            if (veto.Contains(e.Op))
            {
                throw new VetoedException(e.Op);
            }
        }

        public List<GuardEvent> TakeEvents()
        {
            var taken = events;
            events = [];
            return taken;
        }
    }
}
