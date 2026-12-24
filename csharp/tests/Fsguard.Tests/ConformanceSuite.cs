using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Fsguard.Tests;

/// <summary>One vector with the file it came from.</summary>
internal sealed record LoadedVector(string Id, string File, JsonObject Raw);

/// <summary>
/// The conformance suite, checked the way conformance/README.md requires of every runner: the vector
/// files against suite.json (rule 1), capabilities.json (rule 3) and expected-failures.json (rule 5).
/// Problems are collected, not thrown, so that every vector still runs.
/// </summary>
internal sealed class ConformanceSuite
{
    public static readonly string[] Platforms = ["windows", "linux", "macos"];

    private ConformanceSuite()
    {
    }

    public List<LoadedVector> Vectors { get; } = [];

    /// <summary>Suite-level failures: files and counts, duplicate ids, bad expected failures.</summary>
    public List<string> Problems { get; } = [];

    /// <summary>The total of suite.json, if it could be read.</summary>
    public long? Total { get; private set; }

    /// <summary>Capability names defined in capabilities.json.</summary>
    public HashSet<string> CapabilityNames { get; } = new(StringComparer.Ordinal);

    /// <summary>Capabilities that CI runners of the current platform must have.</summary>
    public HashSet<string> ExpectedCapabilities { get; } = new(StringComparer.Ordinal);

    /// <summary>Vector ids listed in expected-failures.json for this language and platform.</summary>
    public HashSet<string> ExpectedFailures { get; } = new(StringComparer.Ordinal);

    private static JsonNode? ReadJson(string path) => JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8));

    public static ConformanceSuite Load(string confDir, string language, string platform)
    {
        var suite = new ConformanceSuite();
        suite.LoadVectors(confDir);
        suite.LoadCapabilities(confDir, platform);
        suite.LoadExpectedFailures(confDir, language, platform);
        return suite;
    }

    private void LoadVectors(string confDir)
    {
        Dictionary<string, long>? listed = null;
        try
        {
            var doc = ReadJson(Path.Join(confDir, "suite.json"));
            if (doc is not JsonObject root || root["files"] is not JsonObject files || !Json.IsInteger(root["total"]))
            {
                Problems.Add("suite.json must have an object \"files\" and a number \"total\"");
            }
            else
            {
                listed = new Dictionary<string, long>(StringComparer.Ordinal);
                foreach (var (name, count) in files)
                {
                    if (Json.IsInteger(count))
                    {
                        listed[name] = count!.GetValue<long>();
                    }
                    else
                    {
                        Problems.Add($"suite.json: the count of {name} is not a number");
                    }
                }
                Total = root["total"]!.GetValue<long>();
                var sum = listed.Values.Sum();
                if (sum != Total)
                {
                    Problems.Add($"suite.json: total {Total} differs from the sum of the file counts ({sum})");
                }
            }
        }
        catch (Exception e) when (e is IOException or JsonException)
        {
            Problems.Add($"cannot read suite.json: {e.Message}");
        }

        var vectorsDir = Path.Join(confDir, "vectors");
        var onDisk = Directory.GetFiles(vectorsDir, "*.json").Select(f => Path.GetFileName(f)).Order(StringComparer.Ordinal).ToList();
        if (listed is not null)
        {
            foreach (var name in listed.Keys.Where(name => !onDisk.Contains(name)))
            {
                Problems.Add($"vectors/{name} is listed in suite.json but missing");
            }
        }
        var seen = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in onDisk)
        {
            JsonNode? doc;
            try
            {
                doc = ReadJson(Path.Join(vectorsDir, name));
            }
            catch (Exception e) when (e is IOException or JsonException)
            {
                Problems.Add($"cannot read vectors/{name}: {e.Message}");
                continue;
            }
            if (doc is not JsonObject top || top["vectors"] is not JsonArray list)
            {
                Problems.Add($"vectors/{name}: the top level must be {{\"vectors\": [...]}}");
                continue;
            }
            if (top.Count != 1)
            {
                Problems.Add($"vectors/{name}: the top level must be {{\"vectors\": [...]}}");
            }
            if (listed is not null && !listed.TryGetValue(name, out _))
            {
                Problems.Add($"vectors/{name} is not listed in suite.json");
            }
            else if (listed is not null && listed[name] != list.Count)
            {
                Problems.Add($"vectors/{name} has {list.Count} vectors, suite.json says {listed[name]}");
            }
            for (var index = 0; index < list.Count; index++)
            {
                if (list[index] is not JsonObject raw || Json.Str(raw["id"]) is not { Length: > 0 } id)
                {
                    Problems.Add($"vectors/{name}: vector {index} has no id");
                    continue;
                }
                if (seen.TryGetValue(id, out var other))
                {
                    Problems.Add($"vectors/{name}: duplicate id {id} (also in {other})");
                }
                seen[id] = name;
                Vectors.Add(new LoadedVector(id, name, raw));
            }
        }
    }

    private void LoadCapabilities(string confDir, string platform)
    {
        try
        {
            var doc = ReadJson(Path.Join(confDir, "capabilities.json"));
            if (doc is not JsonObject root || root["capabilities"] is not JsonObject names
                || root["expected"] is not JsonObject expected || !Json.IsStringArray(expected[platform]))
            {
                Problems.Add($"capabilities.json needs \"capabilities\" and a list \"expected.{platform}\"");
                return;
            }
            foreach (var (name, _) in names)
            {
                CapabilityNames.Add(name);
            }
            foreach (var name in Json.Strings(expected[platform]))
            {
                if (!CapabilityNames.Contains(name))
                {
                    Problems.Add($"capabilities.json: unknown capability {name} in expected.{platform}");
                }
                ExpectedCapabilities.Add(name);
            }
        }
        catch (Exception e) when (e is IOException or JsonException)
        {
            Problems.Add($"cannot read capabilities.json: {e.Message}");
        }
    }

    private void LoadExpectedFailures(string confDir, string language, string platform)
    {
        try
        {
            var doc = ReadJson(Path.Join(confDir, "expected-failures.json"));
            if (doc is not JsonObject root || (root.ContainsKey(language) && root[language] is not JsonObject))
            {
                Problems.Add($"expected-failures.json needs an object \"{language}\"");
                return;
            }
            if (root[language] is not JsonObject entries)
            {
                return;
            }
            var ids = Vectors.Select(v => v.Id).ToHashSet(StringComparer.Ordinal);
            foreach (var (id, platforms) in entries)
            {
                if (!ids.Contains(id))
                {
                    Problems.Add($"expected-failures.json: {language}: unknown vector id {id}");
                }
                if (!Json.IsStringArray(platforms) || Json.Strings(platforms).Any(p => !Platforms.Contains(p)))
                {
                    Problems.Add($"expected-failures.json: {language}: {id}: platforms must be a list of {string.Join(", ", Platforms)}");
                }
                else if (Json.Strings(platforms).Contains(platform))
                {
                    ExpectedFailures.Add(id);
                }
            }
        }
        catch (Exception e) when (e is IOException or JsonException)
        {
            Problems.Add($"cannot read expected-failures.json: {e.Message}");
        }
    }
}

/// <summary>Type tests on parsed JSON; a JSON <c>null</c> is a C# <see langword="null"/> node.</summary>
internal static class Json
{
    public static bool IsString(JsonNode? node) => node is JsonValue v && v.GetValueKind() == JsonValueKind.String;

    public static bool IsBool(JsonNode? node) => node is JsonValue v && v.GetValueKind() is JsonValueKind.True or JsonValueKind.False;

    public static bool IsInteger(JsonNode? node) => node is JsonValue v && v.GetValueKind() == JsonValueKind.Number && v.TryGetValue<long>(out _);

    public static bool IsNumber(JsonNode? node) => node is JsonValue v && v.GetValueKind() == JsonValueKind.Number;

    public static bool IsStringArray(JsonNode? node) => node is JsonArray a && a.All(IsString);

    public static string? Str(JsonNode? node) => IsString(node) ? node!.GetValue<string>() : null;

    public static bool True(JsonNode? node) => node is JsonValue v && v.GetValueKind() == JsonValueKind.True;

    public static IEnumerable<string> Strings(JsonNode? node) => (node as JsonArray ?? []).Select(n => n!.GetValue<string>());
}

/// <summary>
/// Strict format check (runner rule 2), the same check as <c>lint_vector</c> in tools/conformance.py.
/// Everything conformance/README.md does not define is rejected, so that a vector can never pass
/// because the runner ignored part of it.
/// </summary>
internal static class VectorFormat
{
    private static readonly string[] TopKeys = ["id", "description", "platforms", "requires", "setup", "policy", "hook", "steps", "after"];

    /// <summary>Setup kinds in the order in which their key decides the kind (<c>dir</c> is also a symlink field).</summary>
    private static readonly (string Kind, string[] Fields)[] SetupKinds =
    [
        ("symlink", ["symlink", "target", "dir"]),
        ("junction", ["junction", "target"]),
        ("hardlink", ["hardlink", "target"]),
        ("chmod", ["chmod", "mode"]),
        ("file", ["file", "content", "readonly"]),
        ("dir", ["dir"]),
    ];

    private static readonly (string Kind, string[] Fields)[] AfterKinds =
    [
        ("exists", ["exists"]),
        ("missing", ["missing"]),
        ("content", ["content", "equals"]),
        ("count", ["count", "equals"]),
        ("mode", ["mode", "equals"]),
        ("names", ["names", "like"]),
    ];

    private static readonly string[] CommonStep = ["op", "path", "expect"];

    /// <summary>Fields a step may have besides <see cref="CommonStep"/>, per operation.</summary>
    private static readonly Dictionary<string, string[]> Ops = new(StringComparer.Ordinal)
    {
        ["read"] = [],
        ["write"] = ["content", "options"],
        ["append"] = ["content", "options"],
        ["create_dir"] = ["options"],
        ["list_dir"] = [],
        ["metadata"] = [],
        ["exists"] = [],
        ["copy"] = ["target", "options"],
        ["rename"] = ["target", "options"],
        ["delete_file"] = ["options"],
        ["delete_dir"] = ["options"],
        ["delete_tree"] = ["options"],
        ["open"] = ["mode", "content"],
        ["explain"] = ["for", "target"],
        ["canonical"] = [],
        ["safe_join"] = ["base", "parts"],
        ["add_root"] = ["root"],
        ["remove_root"] = ["name"],
        ["load_policy"] = ["policy", "policy_text", "vars"],
        ["grant"] = ["perms", "as"],
        ["revoke"] = ["grant"],
        ["events"] = [],
        ["confinement"] = [],
    };

    private static readonly Dictionary<string, string[]> SuccessFields = new(StringComparer.Ordinal)
    {
        ["read"] = ["content"],
        ["list_dir"] = ["entries", "paths"],
        ["metadata"] = ["kind", "size"],
        ["exists"] = ["value"],
        ["delete_tree"] = ["stats"],
        ["open"] = ["content"],
        ["canonical"] = ["path"],
        ["safe_join"] = ["path"],
        ["events"] = ["events"],
        ["confinement"] = ["failed"],
    };

    /// <summary>The spec's snake_case option names the runner maps to the .NET option classes, per operation.</summary>
    private static readonly Dictionary<string, string[]> Options = new(StringComparer.Ordinal)
    {
        ["write"] = ["atomic", "overwrite", "create_parents", "backup", "fsync"],
        ["append"] = ["create"],
        ["create_dir"] = ["parents", "exist_ok", "marker"],
        ["copy"] = ["overwrite"],
        ["rename"] = ["overwrite"],
        ["delete_file"] = ["permanent"],
        ["delete_dir"] = ["permanent"],
        ["delete_tree"] = ["max_files", "max_bytes", "require_marker", "contents_only", "missing_ok", "permanent"],
    };

    /// <summary>The fields of a policy root (spec section 2), usable in <c>add_root</c>.</summary>
    private static readonly string[] RootKeys = ["path", "perms", "name", "deny", "quota_bytes", "create", "backup", "allow_filesystem_root"];

    private static readonly string[] EventKeys = ["op", "allowed", "code", "root", "dry_run", "path_end", "target_end"];

    private static readonly string[] StatsKeys = ["files", "dirs", "bytes"];

    private static readonly string[] StringFields = ["path", "target", "content", "mode", "for", "base", "name", "as", "grant", "policy_text"];

    /// <summary>The kind of a setup entry, decided as in tools/conformance.py.</summary>
    public static string? SetupKind(JsonObject entry)
    {
        foreach (var (kind, _) in SetupKinds)
        {
            if (entry.ContainsKey(kind))
            {
                return kind;
            }
        }
        return null;
    }

    /// <summary>The kind of an <c>after</c> entry.</summary>
    public static string? AfterKind(JsonObject entry)
    {
        foreach (var (kind, _) in AfterKinds)
        {
            if (entry.ContainsKey(kind))
            {
                return kind;
            }
        }
        return null;
    }

    /// <summary>Whether <paramref name="mode"/> is an octal permission string such as <c>640</c>.</summary>
    public static bool IsOctal(JsonNode? mode) =>
        Json.Str(mode) is { Length: 3 or 4 } text && text.All(c => c is >= '0' and <= '7');

    private static List<string> UnknownKeys(JsonObject obj, IEnumerable<string> allowed)
    {
        var known = allowed.ToHashSet(StringComparer.Ordinal);
        return obj.Select(kv => kv.Key).Where(key => !known.Contains(key)).ToList();
    }

    /// <summary>
    /// Every format problem of a vector (empty if it only uses what conformance/README.md defines).
    /// Unknown capability names are not reported here: rule 3 fails them unconditionally.
    /// </summary>
    public static List<string> Validate(JsonObject vector)
    {
        var problems = new List<string>();
        var where = "";
        void Bad(string message) => problems.Add(where + message);

        foreach (var key in UnknownKeys(vector, TopKeys))
        {
            Bad($"unknown top-level key {key}");
        }
        if (vector.ContainsKey("description") && !Json.IsString(vector["description"]))
        {
            Bad("description must be a string");
        }
        if (vector.ContainsKey("platforms"))
        {
            if (!Json.IsStringArray(vector["platforms"]))
            {
                Bad("platforms must be a list of strings");
            }
            else
            {
                foreach (var name in Json.Strings(vector["platforms"]).Where(name => !ConformanceSuite.Platforms.Contains(name)))
                {
                    Bad($"unknown platform {name}");
                }
            }
        }
        if (vector.ContainsKey("requires") && !Json.IsStringArray(vector["requires"]))
        {
            Bad("requires must be a list of strings");
        }
        var needsModes = Json.IsStringArray(vector["requires"]) && Json.Strings(vector["requires"]).Contains("posix-modes");

        if (vector.ContainsKey("setup") && vector["setup"] is not JsonArray)
        {
            Bad("setup must be a list");
        }
        var setup = vector["setup"] as JsonArray ?? [];
        for (var index = 0; index < setup.Count; index++)
        {
            where = $"setup {index}: ";
            var kind = setup[index] is JsonObject o ? SetupKind(o) : null;
            var fields = SetupKinds.Where(k => k.Kind == kind).Select(k => k.Fields).FirstOrDefault();
            if (setup[index] is not JsonObject entry || kind is null || fields is null || UnknownKeys(entry, fields).Count > 0)
            {
                Bad($"unsupported setup entry {Show(setup[index])}");
                continue;
            }
            foreach (var key in new[] { kind, "target", "content" }.Where(k => entry.ContainsKey(k) && !Json.IsString(entry[k])))
            {
                Bad($"{key} must be a string");
            }
            if (kind == "symlink" && entry.ContainsKey("dir") && !Json.IsBool(entry["dir"]))
            {
                Bad("dir must be a boolean");
            }
            if (entry.ContainsKey("readonly") && !Json.IsBool(entry["readonly"]))
            {
                Bad("readonly must be a boolean");
            }
            if (kind is "symlink" or "junction" or "hardlink" && !Json.IsString(entry["target"]))
            {
                Bad($"{kind} needs a target");
            }
            if (kind == "chmod")
            {
                if (!IsOctal(entry["mode"]))
                {
                    Bad("chmod needs an octal mode string");
                }
                if (!needsModes)
                {
                    Bad("chmod setup needs requires: posix-modes");
                }
            }
        }
        where = "";

        if (vector.ContainsKey("policy") && vector["policy"] is not JsonObject)
        {
            Bad("policy must be an object");
        }
        if (vector.ContainsKey("hook")
            && (vector["hook"] is not JsonObject hook || UnknownKeys(hook, ["veto"]).Count > 0 || (hook.ContainsKey("veto") && !Json.IsStringArray(hook["veto"]))))
        {
            Bad("unsupported hook");
        }

        if (vector["steps"] is not JsonArray { Count: > 0 } steps)
        {
            Bad("missing steps");
        }
        else
        {
            for (var index = 0; index < steps.Count; index++)
            {
                where = $"step {index}: ";
                CheckStep(steps[index], Bad);
            }
        }
        where = "";

        if (vector.ContainsKey("after") && vector["after"] is not JsonArray)
        {
            Bad("after must be a list");
        }
        var after = vector["after"] as JsonArray ?? [];
        for (var index = 0; index < after.Count; index++)
        {
            where = $"after {index}: ";
            var kind = after[index] is JsonObject o ? AfterKind(o) : null;
            var fields = AfterKinds.Where(k => k.Kind == kind).Select(k => k.Fields).FirstOrDefault();
            if (after[index] is not JsonObject entry || kind is null || fields is null || entry.Count != fields.Length || UnknownKeys(entry, fields).Count > 0)
            {
                Bad($"unsupported after entry {Show(after[index])}");
                continue;
            }
            if (!Json.IsString(entry[kind]))
            {
                Bad($"{kind} must be a string");
            }
            if (kind == "content" && !Json.IsString(entry["equals"]))
            {
                Bad("content needs a string in equals");
            }
            if (kind == "count" && !Json.IsInteger(entry["equals"]))
            {
                Bad("count needs an integer in equals");
            }
            if (kind == "names" && !Json.IsString(entry["like"]))
            {
                Bad("names needs a string pattern in like");
            }
            if (kind == "mode")
            {
                if (!IsOctal(entry["equals"]))
                {
                    Bad("mode needs an octal string in equals");
                }
                if (!needsModes)
                {
                    Bad("mode check needs requires: posix-modes");
                }
            }
        }
        return problems;
    }

    private static void CheckStep(JsonNode? node, Action<string> bad)
    {
        if (node is not JsonObject step)
        {
            bad("a step must be an object");
            return;
        }
        var op = Json.Str(step["op"]);
        if (op is null || !Ops.TryGetValue(op, out var fields))
        {
            bad($"unknown op {Show(step["op"])}");
            return;
        }
        foreach (var key in UnknownKeys(step, CommonStep.Concat(fields)))
        {
            bad($"unknown field {key} for {op}");
        }
        foreach (var key in StringFields.Where(k => step.ContainsKey(k) && !Json.IsString(step[k])))
        {
            bad($"{key} must be a string");
        }
        if (step.ContainsKey("parts") && !Json.IsStringArray(step["parts"]))
        {
            bad("parts must be a list of strings");
        }
        if (step.ContainsKey("perms") && !Json.IsString(step["perms"]) && !Json.IsStringArray(step["perms"]))
        {
            bad("perms must be a string or a list of strings");
        }
        if (step.ContainsKey("options"))
        {
            if (step["options"] is not JsonObject options)
            {
                bad("options must be an object");
            }
            else
            {
                foreach (var key in UnknownKeys(options, Options.GetValueOrDefault(op, [])))
                {
                    bad($"unknown option {key} for {op}");
                }
            }
        }
        if (step.ContainsKey("root"))
        {
            if (step["root"] is not JsonObject root || !Json.IsString(root["path"]))
            {
                bad("root must be an object with a path");
            }
            else
            {
                foreach (var key in UnknownKeys(root, RootKeys))
                {
                    bad($"unknown root key {key}");
                }
            }
        }
        if (op == "load_policy")
        {
            if (step.ContainsKey("policy") == step.ContainsKey("policy_text"))
            {
                bad("load_policy needs exactly one of policy, policy_text");
            }
            if (step.ContainsKey("policy") && step["policy"] is not JsonObject)
            {
                bad("policy must be an object");
            }
            if (step.ContainsKey("vars") && (step["vars"] is not JsonObject vars || !vars.All(kv => Json.IsString(kv.Value))))
            {
                bad("vars must map names to strings");
            }
        }
        CheckExpect(op, step["expect"], bad);
    }

    private static void CheckExpect(string op, JsonNode? node, Action<string> bad)
    {
        if (node is not JsonObject { Count: > 0 } expect)
        {
            bad("missing expect");
            return;
        }
        if (op == "explain")
        {
            if (UnknownKeys(expect, ["allowed", "code"]).Count > 0)
            {
                bad($"explain expects only allowed/code, got {string.Join(", ", expect.Select(kv => kv.Key))}");
            }
            if (expect.ContainsKey("allowed") && !Json.IsBool(expect["allowed"]))
            {
                bad("explain: allowed must be a boolean");
            }
            if (expect.ContainsKey("code") && !Json.IsString(expect["code"]))
            {
                bad("explain: code must be a string");
            }
            return;
        }
        if (expect.ContainsKey("ok"))
        {
            var extra = UnknownKeys(expect, SuccessFields.GetValueOrDefault(op, []).Append("ok"));
            if (!Json.True(expect["ok"]) || extra.Count > 0)
            {
                bad($"unsupported success fields for {op}: {(extra.Count > 0 ? string.Join(", ", extra) : "ok must be true")}");
            }
            foreach (var key in new[] { "entries", "paths" }.Where(k => expect.ContainsKey(k) && !Json.IsStringArray(expect[k])))
            {
                bad($"{key} must be a list of strings");
            }
            foreach (var key in new[] { "content", "kind", "path" }.Where(k => expect.ContainsKey(k) && !Json.IsString(expect[k])))
            {
                bad($"{key} must be a string");
            }
            foreach (var key in new[] { "size", "failed" }.Where(k => expect.ContainsKey(k) && !Json.IsNumber(expect[k])))
            {
                bad($"{key} must be a number");
            }
            if (expect.ContainsKey("value") && !Json.IsBool(expect["value"]))
            {
                bad("value must be a boolean");
            }
            if (expect.ContainsKey("stats") && (expect["stats"] is not JsonObject stats || UnknownKeys(stats, StatsKeys).Count > 0))
            {
                bad($"stats may only have {string.Join(", ", StatsKeys)}");
            }
            if (expect.ContainsKey("events"))
            {
                if (expect["events"] is not JsonArray events)
                {
                    bad("events must be a list");
                }
                else
                {
                    foreach (var e in events)
                    {
                        if (e is not JsonObject ev)
                        {
                            bad("every expected event must be an object");
                        }
                        else if (UnknownKeys(ev, EventKeys) is { Count: > 0 } unknown)
                        {
                            bad($"unknown event keys {string.Join(", ", unknown)}");
                        }
                    }
                }
            }
            return;
        }
        if (expect.ContainsKey("error"))
        {
            var codes = expect["error"];
            var valid = Json.IsString(codes) || (Json.IsStringArray(codes) && codes!.AsArray().Count > 0);
            if (expect.Count != 1 || !valid)
            {
                bad("malformed error expectation");
            }
            return;
        }
        if (expect.Count != 1 || !Json.True(expect["error_any"]))
        {
            bad($"malformed expect {Show(expect)}");
        }
    }

    private static string Show(JsonNode? node) => node?.ToJsonString() ?? "null";
}
