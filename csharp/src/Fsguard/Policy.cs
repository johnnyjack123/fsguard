using System.Globalization;
using System.Text;

namespace Fsguard;

/// <summary>A root as written in a policy document, after validation and variable expansion.</summary>
internal sealed class RootSpec
{
    public required string Path { get; init; }

    public Perms Perms { get; set; } = Perms.ReadOnly;

    public string? Name { get; set; }

    public List<string> Deny { get; set; } = [];

    public long? QuotaBytes { get; set; }

    public bool Create { get; set; }

    public bool Backup { get; set; }

    public bool AllowFilesystemRoot { get; set; }

    public RootOptions ToOptions() => new()
    {
        Name = Name,
        Deny = Deny,
        QuotaBytes = QuotaBytes,
        Create = Create,
        Backup = Backup,
        AllowFilesystemRoot = AllowFilesystemRoot,
    };
}

/// <summary>A whole policy document (spec 10.7).</summary>
internal sealed class PolicySpec
{
    public List<RootSpec> Roots { get; } = [];

    public List<string> Deny { get; set; } = [];

    public long? MaxDeleteFiles { get; set; }

    public long? MaxDeleteBytes { get; set; }

    public bool RequireMarker { get; set; }

    public string? MarkerId { get; set; }

    public bool DryRun { get; set; }

    public string? TrashDir { get; set; }

    public bool Temp { get; set; }
}

internal sealed class PolicyInvalidException(string message) : Exception(message);

/// <summary>Validation against <c>spec/policy.schema.json</c> and the rules of spec 10.7.</summary>
internal static class PolicyParser
{
    private static readonly HashSet<string> TopKeys =
    [
        "$schema", "version", "roots", "deny", "max_delete_files", "max_delete_bytes", "require_marker", "marker_id",
        "dry_run", "trash_dir", "temp",
    ];

    private static readonly HashSet<string> RootKeys = ["path", "name", "perms", "deny", "quota_bytes", "create", "backup", "allow_filesystem_root"];

    /// <summary>Whether a marker id has 1 to 64 characters from <c>A–Z a–z 0–9 . _ -</c> (spec 10.2).</summary>
    public static bool IsValidMarkerId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 64)
        {
            return false;
        }
        foreach (var c in id)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            {
                return false;
            }
        }
        return true;
    }

    private static string? Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    private static string? Home() => Env(OperatingSystem.IsWindows() ? "USERPROFILE" : "HOME");

    private static string? Builtin(string name)
    {
        switch (name)
        {
            case "HOME":
                return Home();
            case "CWD":
                return Environment.CurrentDirectory;
            case "TEMP":
                if (OperatingSystem.IsWindows())
                {
                    var t = Path.GetTempPath();
                    var trimmed = t.TrimEnd('\\', '/');
                    return trimmed.Length == 0 || trimmed.EndsWith(':') ? t : trimmed;
                }
                return Env("TMPDIR") ?? "/tmp";
        }
        if (OperatingSystem.IsWindows())
        {
            return name is "APPDATA" or "LOCALAPPDATA" or "PROGRAMDATA" ? Env(name) : null;
        }
        var fallback = name switch
        {
            "XDG_CONFIG_HOME" => ".config",
            "XDG_DATA_HOME" => ".local/share",
            "XDG_CACHE_HOME" => ".cache",
            "XDG_STATE_HOME" => ".local/state",
            _ => null,
        };
        if (fallback is null)
        {
            return null;
        }
        var value = Env(name);
        if (value is not null && value.StartsWith('/'))
        {
            return value;
        }
        var home = Home();
        return home is null ? null : home.TrimEnd('/') + "/" + fallback;
    }

    private static bool IsVariableName(string name)
    {
        if (name.Length == 0 || !(char.IsAsciiLetter(name[0]) || name[0] == '_'))
        {
            return false;
        }
        foreach (var c in name)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                return false;
            }
        }
        return true;
    }

    private static void CheckValue(string name, string value)
    {
        if (value.Length == 0)
        {
            throw new PolicyInvalidException($"variable '{name}' is empty");
        }
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new PolicyInvalidException($"variable '{name}' contains NUL");
        }
        foreach (var comp in value.Split('/', '\\'))
        {
            if (comp == "..")
            {
                throw new PolicyInvalidException($"variable '{name}' contains a '..' component");
            }
        }
    }

    /// <summary>
    /// Expands <c>${NAME}</c> and <c>${env:NAME}</c> once; unknown, unset and empty variables,
    /// values with NUL or a <c>..</c> component and malformed references are errors.
    /// </summary>
    public static string Expand(string value, IReadOnlyDictionary<string, string> variables)
    {
        var sb = new StringBuilder();
        var i = 0;
        while (i < value.Length)
        {
            var c = value[i];
            if (c != '$' || i + 1 >= value.Length || value[i + 1] != '{')
            {
                sb.Append(c);
                i++;
                continue;
            }
            var close = value.IndexOf('}', i + 2);
            if (close < 0)
            {
                throw new PolicyInvalidException("'${' without a closing '}'");
            }
            var reference = value[(i + 2)..close];
            string name;
            string? resolved;
            if (reference.StartsWith("env:", StringComparison.Ordinal))
            {
                name = reference[4..];
                if (!IsVariableName(name))
                {
                    throw new PolicyInvalidException($"invalid variable name in '${{{reference}}}'");
                }
                resolved = Environment.GetEnvironmentVariable(name)
                    ?? throw new PolicyInvalidException($"environment variable '{name}' is not set");
            }
            else
            {
                name = reference;
                if (!IsVariableName(name))
                {
                    throw new PolicyInvalidException($"invalid variable name in '${{{reference}}}'");
                }
                resolved = variables.TryGetValue(name, out var given) ? given : Builtin(name);
                if (resolved is null)
                {
                    throw new PolicyInvalidException($"unknown or unset variable '{name}'");
                }
            }
            CheckValue(name, resolved);
            sb.Append(resolved);
            i = close + 1;
        }
        return sb.ToString();
    }

    private static bool IsRelative(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            // Drive-relative (C:x) and rooted (\x) forms are not relative to the policy file; the
            // guard rejects them as ambiguous.
            if (path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':')
            {
                return false;
            }
            return !(path.StartsWith('\\') || path.StartsWith('/'));
        }
        return !path.StartsWith('/');
    }

    private static string ResolvePath(string raw, IReadOnlyDictionary<string, string> variables, string? baseDir, string what)
    {
        var path = Expand(raw, variables);
        if (path.Length == 0)
        {
            throw new PolicyInvalidException($"{what} is empty after expansion");
        }
        if (!IsRelative(path))
        {
            return path;
        }
        if (baseDir is null)
        {
            throw new PolicyInvalidException($"{what} '{path}' is relative; only a policy file may use relative paths");
        }
        return Path.Join(baseDir, path);
    }

    private static List<string> StringList(JNode v, string what)
    {
        if (v is not JArray arr)
        {
            throw new PolicyInvalidException($"{what} must be a list of non-empty strings");
        }
        var list = new List<string>();
        foreach (var item in arr.Items)
        {
            if (item is not JString { Value.Length: > 0 } s)
            {
                throw new PolicyInvalidException($"{what} must be a list of non-empty strings");
            }
            list.Add(s.Value);
        }
        return list;
    }

    private static long NonNegative(JNode v, string what) =>
        StrictJson.TryInteger(v, out var n) ? n : throw new PolicyInvalidException($"{what} must be an integer from 0 to 2^53-1 written without sign, fraction or exponent");

    private static bool Bool(JNode v, string what) =>
        v is JBool b ? b.Value : throw new PolicyInvalidException($"{what} must be true or false");

    private static Perms ParsePerms(JNode v, string what)
    {
        if (v is JString s)
        {
            return s.Value switch
            {
                "read-only" => Perms.ReadOnly,
                "read-write" => Perms.ReadWrite,
                var other => throw new PolicyInvalidException($"{what}: perms '{other}' is neither 'read-only', 'read-write' nor a list"),
            };
        }
        if (v is JArray arr)
        {
            var names = new List<string>();
            foreach (var item in arr.Items)
            {
                if (item is not JString name)
                {
                    throw new PolicyInvalidException($"{what}: perms must be a list of unique permission names");
                }
                names.Add(name.Value);
            }
            if (names.Distinct(StringComparer.Ordinal).Count() != names.Count)
            {
                throw new PolicyInvalidException($"{what}: perms must be a list of unique permission names");
            }
            try
            {
                return PermNames.Parse(names);
            }
            catch (ArgumentException e)
            {
                throw new PolicyInvalidException($"{what}: {e.Message}");
            }
        }
        throw new PolicyInvalidException($"{what}: perms must be 'read-only', 'read-write' or a list of names");
    }

    private static void CheckKeys(JObject obj, HashSet<string> allowed, string what)
    {
        var unknown = obj.Members.Select(m => m.Key).Where(k => !allowed.Contains(k)).Order(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new PolicyInvalidException($"{what}unknown keys {string.Join(", ", unknown)}");
        }
    }

    public static RootSpec ParseRoot(JNode raw, IReadOnlyDictionary<string, string> variables, string? baseDir, string index = "")
    {
        var what = $"root {index}".TrimEnd();
        if (raw is not JObject obj)
        {
            throw new PolicyInvalidException($"{what} must be an object");
        }
        CheckKeys(obj, RootKeys, what + ": ");
        if (obj.Get("path") is not JString { Value.Length: > 0 } pathNode)
        {
            throw new PolicyInvalidException($"{what}: path must be a non-empty string");
        }
        var spec = new RootSpec { Path = ResolvePath(pathNode.Value, variables, baseDir, what + ": path") };
        foreach (var (key, value) in obj.Members)
        {
            switch (key)
            {
                case "perms":
                    spec.Perms = ParsePerms(value, what);
                    break;
                case "name":
                    spec.Name = value is JString { Value.Length: > 0 } n ? n.Value : throw new PolicyInvalidException($"{what}: name must be a non-empty string");
                    break;
                case "deny":
                    spec.Deny = StringList(value, $"{what}: deny");
                    break;
                case "quota_bytes":
                    spec.QuotaBytes = NonNegative(value, $"{what}: quota_bytes");
                    break;
                case "create":
                    spec.Create = Bool(value, $"{what}: create");
                    break;
                case "backup":
                    spec.Backup = Bool(value, $"{what}: backup");
                    break;
                case "allow_filesystem_root":
                    spec.AllowFilesystemRoot = Bool(value, $"{what}: allow_filesystem_root");
                    break;
            }
        }
        return spec;
    }

    public static PolicySpec Parse(JNode doc, IReadOnlyDictionary<string, string> variables, string? baseDir)
    {
        if (doc is not JObject obj)
        {
            throw new PolicyInvalidException("the policy must be a JSON object");
        }
        CheckKeys(obj, TopKeys, "");
        if (obj.Get("$schema") is { } and not JString)
        {
            throw new PolicyInvalidException("$schema must be a string");
        }
        if (obj.Get("version") is not { } version || !StrictJson.TryInteger(version, out var v) || v != 1)
        {
            throw new PolicyInvalidException("version must be the integer 1");
        }
        if (obj.Get("roots") is not JArray roots)
        {
            throw new PolicyInvalidException("roots must be a list");
        }
        var spec = new PolicySpec();
        for (var i = 0; i < roots.Items.Count; i++)
        {
            spec.Roots.Add(ParseRoot(roots.Items[i], variables, baseDir, i.ToString(CultureInfo.InvariantCulture)));
        }
        var names = spec.Roots.Where(r => r.Name is not null).Select(r => r.Name!).ToList();
        if (names.Distinct(StringComparer.Ordinal).Count() != names.Count)
        {
            throw new PolicyInvalidException("root names must be unique");
        }
        foreach (var (key, value) in obj.Members)
        {
            switch (key)
            {
                case "deny":
                    spec.Deny = StringList(value, "deny");
                    break;
                case "max_delete_files":
                    spec.MaxDeleteFiles = NonNegative(value, "max_delete_files");
                    break;
                case "max_delete_bytes":
                    spec.MaxDeleteBytes = NonNegative(value, "max_delete_bytes");
                    break;
                case "require_marker":
                    spec.RequireMarker = Bool(value, "require_marker");
                    break;
                case "marker_id":
                    spec.MarkerId = value is JString id && IsValidMarkerId(id.Value)
                        ? id.Value
                        : throw new PolicyInvalidException("marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -");
                    break;
                case "dry_run":
                    spec.DryRun = Bool(value, "dry_run");
                    break;
                case "trash_dir":
                    spec.TrashDir = value is JString { Value.Length: > 0 } t
                        ? ResolvePath(t.Value, variables, baseDir, "trash_dir")
                        : throw new PolicyInvalidException("trash_dir must be a non-empty string");
                    break;
                case "temp":
                    spec.Temp = Bool(value, "temp");
                    break;
            }
        }
        return spec;
    }
}
