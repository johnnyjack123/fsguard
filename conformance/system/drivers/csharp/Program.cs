// Tier-2 driver for fsguard (C#): runs a JSON request of operations, prints JSON results.
// Protocol: conformance/system/README.md ("Drivers"). `Prep` and the sync files deliberately use
// System.IO: they belong to the harness, not to the code under test.
using System.Text;
using System.Text.Json.Nodes;
using Fsguard;

static void Prep(JsonNode? cmds)
{
    if (cmds is not JsonArray a) return;
    foreach (var c in a)
    {
        try
        {
            if (c!["mkdir"] is JsonNode m) Directory.CreateDirectory((string)m!);
            else if (c["file"] is JsonNode f) File.WriteAllText((string)f!, (string?)c["content"] ?? "");
            else if (c["remove"] is JsonNode r) File.Delete((string)r!);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

// Pause protocol with the attacker: no swap is in flight while Prep runs.
static void SyncPause(string? d, long i)
{
    if (d is null) return;
    File.WriteAllText(Path.Combine(d, "pause." + i), "");
    var sw = System.Diagnostics.Stopwatch.StartNew();
    while (!File.Exists(Path.Combine(d, "paused." + i)) && sw.Elapsed.TotalSeconds < 10) Thread.Sleep(0);
}

static void SyncResume(string? d, long i)
{
    if (d is null) return;
    foreach (var n in new[] { "paused." + i, "pause." + i })
    {
        try { File.Delete(Path.Combine(d, n)); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

static string? ModeOf(string p) => OperatingSystem.IsWindows() ? null : "0o" + Convert.ToString((int)File.GetUnixFileMode(p), 8);

static bool B(JsonObject o, string k, bool d) => o[k] is JsonNode n ? (bool)n : d;
static bool? BN(JsonObject o, string k) => o[k] is JsonNode n ? (bool)n : null;
static long? LN(JsonObject o, string k) => o[k] is JsonNode n ? (long)n : null;

static JsonObject Perform(Guard g, JsonObject st)
{
    string op = (string)st["op"]!;
    string path = (string?)st["path"] ?? "";
    string? target = (string?)st["target"];
    string content = (string?)st["content"] ?? "";
    var o = st["options"] as JsonObject ?? new JsonObject();
    switch (op)
    {
        case "read": return new JsonObject { ["content"] = Encoding.UTF8.GetString(g.Read(path)) };
        case "write":
            g.WriteText(path, content, new WriteOptions { Atomic = B(o, "atomic", true), Overwrite = B(o, "overwrite", true), CreateParents = B(o, "create_parents", false), Backup = BN(o, "backup"), Fsync = B(o, "fsync", false) });
            return new JsonObject();
        case "append": g.AppendText(path, content, new AppendOptions { Create = B(o, "create", true) }); return new JsonObject();
        case "create_dir": g.CreateDir(path, new CreateDirOptions { Parents = B(o, "parents", false), ExistOk = B(o, "exist_ok", false), Marker = B(o, "marker", false) }); return new JsonObject();
        case "list_dir":
        {
            var entries = g.ListDir(path);
            var kinds = new JsonObject();
            foreach (var e in entries) kinds[e.Name] = e.Kind.ToSpecName();
            return new JsonObject
            {
                ["entries"] = new JsonArray(entries.Select(e => (JsonNode)JsonValue.Create(e.Name)!).ToArray()),
                ["kinds"] = kinds,
            };
        }
        case "metadata": { var m = g.Metadata(path); return new JsonObject { ["kind"] = m.Kind.ToSpecName(), ["size"] = m.Size }; }
        case "exists": return new JsonObject { ["value"] = g.Exists(path) };
        case "copy": g.Copy(path, target!, new MoveOptions { Overwrite = B(o, "overwrite", false) }); return new JsonObject();
        case "rename": g.Rename(path, target!, new MoveOptions { Overwrite = B(o, "overwrite", false) }); return new JsonObject();
        case "delete_file": g.DeleteFile(path, new DeleteOptions { Permanent = B(o, "permanent", false) }); return new JsonObject();
        case "delete_dir": g.DeleteDir(path, new DeleteOptions { Permanent = B(o, "permanent", false) }); return new JsonObject();
        case "delete_tree":
        {
            var s = g.DeleteTree(path, new DeleteTreeOptions { MaxFiles = LN(o, "max_files"), MaxBytes = LN(o, "max_bytes"), RequireMarker = BN(o, "require_marker"), ContentsOnly = B(o, "contents_only", false), MissingOk = B(o, "missing_ok", false), Permanent = B(o, "permanent", false) });
            return new JsonObject { ["stats"] = new JsonObject { ["files"] = s.Files, ["dirs"] = s.Dirs, ["bytes"] = s.Bytes } };
        }
        case "open":
        {
            using var f = g.Open(path, (string)st["mode"]!);
            if (st.ContainsKey("content")) { var bytes = Encoding.UTF8.GetBytes(content); f.Write(bytes, 0, bytes.Length); return new JsonObject(); }
            using var r = new StreamReader(f);
            return new JsonObject { ["content"] = r.ReadToEnd() };
        }
        case "temp_file": { g.EnableTemp(); var p = g.TempFile("t", ".tmp"); return new JsonObject { ["path"] = p, ["mode"] = ModeOf(p), ["parent_mode"] = ModeOf(Path.GetDirectoryName(p)!) }; }
        case "temp_dir": { g.EnableTemp(); var p = g.TempDir("d"); return new JsonObject { ["path"] = p, ["mode"] = ModeOf(p), ["parent_mode"] = ModeOf(Path.GetDirectoryName(p)!) }; }
        case "close": g.Close(); return new JsonObject();
        case "explain": { var d = g.Explain((string)st["for"]!, path, target); return new JsonObject { ["allowed"] = d.Allowed, ["code"] = d.CodeName, ["path"] = d.Path }; }
    }
    throw new ArgumentException("bad op " + op);
}

static JsonObject Run(Guard g, JsonObject st)
{
    try { return new JsonObject { ["ok"] = true, ["value"] = Perform(g, st) }; }
    catch (FsGuardException e) { return new JsonObject { ["error"] = e.Code.ToSpecName(), ["msg"] = e.Message }; }
    catch (Exception e) { return new JsonObject { ["error"] = "exception:" + e.GetType().Name, ["msg"] = e.Message }; }
}

var req = JsonNode.Parse(File.ReadAllText(args[0]))!.AsObject();
Guard g;
try { g = Guard.FromPolicy(req["policy"]!.ToJsonString()); }
catch (FsGuardException e) { Console.WriteLine(new JsonObject { ["policy_error"] = e.Code.ToSpecName(), ["msg"] = e.Message }.ToJsonString()); return; }
var outArr = new JsonArray();
foreach (var stNode in req["steps"]!.AsArray())
{
    var st = stNode!.AsObject();
    long repeat = st["repeat"] is JsonNode rn ? (long)rn : 1;
    string? until = (string?)st["until_file"];
    if (repeat == 1 && until is null) { Prep(st["prep"]); outArr.Add(Run(g, st)); continue; }
    var counts = new SortedDictionary<string, long>();
    var msgs = new SortedDictionary<string, string?>();
    long i = 0;
    while ((until is null || !File.Exists(until)) && i < repeat)
    {
        SyncPause((string?)st["sync"], i);
        Prep(st["prep"]);
        SyncResume((string?)st["sync"], i);
        var r = Run(g, st);
        string k = r["ok"] is not null
            ? (r["value"]?["content"] is JsonNode cn ? "ok:" + new string(((string)cn!).Take(16).ToArray()) : "ok")
            : (string)r["error"]!;
        if (r["ok"] is null && !msgs.ContainsKey(k)) msgs[k] = (string?)r["msg"];
        counts[k] = counts.GetValueOrDefault(k) + 1;
        i++;
    }
    var c = new JsonObject();
    foreach (var kv in counts) c[kv.Key] = kv.Value;
    var m2 = new JsonObject();
    foreach (var kv in msgs) m2[kv.Key] = kv.Value;
    outArr.Add(new JsonObject { ["counts"] = c, ["msgs"] = m2, ["iterations"] = i });
}
g.Dispose();
// JsonNode escapes non-ASCII by default, so the console code page cannot garble the output.
Console.WriteLine(outArr.ToJsonString());
