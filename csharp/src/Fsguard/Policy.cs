using System.Text.Json;
using System.Text.RegularExpressions;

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

    public RootOptions ToOptions() => new()
    {
        Name = Name,
        Deny = Deny,
        QuotaBytes = QuotaBytes,
        Create = Create,
        Backup = Backup,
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

    public bool DryRun { get; set; }

    public string? TrashDir { get; set; }

    public bool Temp { get; set; }
}

internal sealed class PolicyInvalidException(string message) : Exception(message);

/// <summary>Validation against <c>spec/policy.schema.json</c> and variable expansion.</summary>
internal static partial class PolicyParser
{
    private static readonly HashSet<string> TopKeys =
    [
        "$schema", "version", "roots", "deny", "max_delete_files", "max_delete_bytes", "require_marker", "dry_run", "trash_dir", "temp",
    ];

    private static readonly HashSet<string> RootKeys = ["path", "name", "perms", "deny", "quota_bytes", "create", "backup"];

    [GeneratedRegex(@"\$\{([^}]*)\}", RegexOptions.CultureInvariant)]
    private static partial Regex VariableRegex();

    private static Dictionary<string, string> BuiltinVariables()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var temp = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var vars = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["HOME"] = home,
            ["TEMP"] = temp.Length == 0 ? Path.GetTempPath() : temp,
            ["CWD"] = Environment.CurrentDirectory,
        };
        if (OperatingSystem.IsWindows())
        {
            foreach (var name in new[] { "APPDATA", "LOCALAPPDATA", "PROGRAMDATA" })
            {
                var value = Environment.GetEnvironmentVariable(name);
                if (!string.IsNullOrEmpty(value))
                {
                    vars[name] = value;
                }
            }
        }
        else
        {
            var defaults = new Dictionary<string, string>
            {
                ["XDG_CONFIG_HOME"] = Path.Join(home, ".config"),
                ["XDG_DATA_HOME"] = Path.Join(home, ".local", "share"),
                ["XDG_CACHE_HOME"] = Path.Join(home, ".cache"),
                ["XDG_STATE_HOME"] = Path.Join(home, ".local", "state"),
            };
            foreach (var (name, fallback) in defaults)
            {
                var value = Environment.GetEnvironmentVariable(name);
                vars[name] = string.IsNullOrEmpty(value) ? fallback : value;
            }
        }
        return vars;
    }

    /// <summary>Expands <c>${NAME}</c> and <c>${env:NAME}</c>; unknown or unset variables are errors.</summary>
    public static string Expand(string value, IReadOnlyDictionary<string, string> variables)
    {
        Dictionary<string, string>? builtins = null;
        return VariableRegex().Replace(value, m =>
        {
            var name = m.Groups[1].Value;
            if (name.StartsWith("env:", StringComparison.Ordinal))
            {
                var envName = name[4..];
                return Environment.GetEnvironmentVariable(envName)
                    ?? throw new PolicyInvalidException($"environment variable '{envName}' is not set");
            }
            if (variables.TryGetValue(name, out var given))
            {
                return given;
            }
            builtins ??= BuiltinVariables();
            return builtins.TryGetValue(name, out var builtin) ? builtin : throw new PolicyInvalidException($"unknown variable '{name}'");
        });
    }

    private static string ResolveAgainst(string path, string baseDir)
    {
        // Rooted and drive-relative forms are left for the guard to reject or accept.
        if (path.StartsWith('/') || (OperatingSystem.IsWindows() && (path.StartsWith('\\') || (path.Length >= 2 && path[1] == ':' && char.IsAsciiLetter(path[0])))))
        {
            return path;
        }
        return Path.Join(baseDir, path);
    }

    private static List<string> StringList(JsonElement v, string what)
    {
        if (v.ValueKind != JsonValueKind.Array)
        {
            throw new PolicyInvalidException($"{what} must be a list of non-empty strings");
        }
        var list = new List<string>();
        foreach (var item in v.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(item.GetString()))
            {
                throw new PolicyInvalidException($"{what} must be a list of non-empty strings");
            }
            list.Add(item.GetString()!);
        }
        return list;
    }

    private static long NonNegative(JsonElement v, string what)
    {
        if (v.ValueKind != JsonValueKind.Number || !v.TryGetInt64(out var n) || n < 0)
        {
            throw new PolicyInvalidException($"{what} must be a non-negative integer");
        }
        return n;
    }

    private static bool Bool(JsonElement v, string what) => v.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => throw new PolicyInvalidException($"{what} must be true or false"),
    };

    internal static Perms ParsePerms(JsonElement v)
    {
        if (v.ValueKind == JsonValueKind.String)
        {
            return v.GetString() switch
            {
                "read-only" => Perms.ReadOnly,
                "read-write" => Perms.ReadWrite,
                var other => throw new PolicyInvalidException($"perms '{other}' is neither 'read-only', 'read-write' nor a list"),
            };
        }
        if (v.ValueKind == JsonValueKind.Array)
        {
            var names = new List<string>();
            foreach (var item in v.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String)
                {
                    throw new PolicyInvalidException("perms must be a list of unique permission names");
                }
                names.Add(item.GetString()!);
            }
            if (names.Distinct(StringComparer.Ordinal).Count() != names.Count)
            {
                throw new PolicyInvalidException("perms must be a list of unique permission names");
            }
            try
            {
                return PermNames.Parse(names);
            }
            catch (ArgumentException e)
            {
                throw new PolicyInvalidException(e.Message);
            }
        }
        throw new PolicyInvalidException("perms must be 'read-only', 'read-write' or a list of names");
    }

    public static RootSpec ParseRoot(JsonElement raw, IReadOnlyDictionary<string, string> variables, string baseDir, string index = "")
    {
        if (raw.ValueKind != JsonValueKind.Object)
        {
            throw new PolicyInvalidException($"root {index} must be an object");
        }
        var unknown = raw.EnumerateObject().Select(p => p.Name).Where(n => !RootKeys.Contains(n)).Order(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new PolicyInvalidException($"root {index}: unknown keys {string.Join(", ", unknown)}");
        }
        if (!raw.TryGetProperty("path", out var pathElement) || pathElement.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(pathElement.GetString()))
        {
            throw new PolicyInvalidException($"root {index}: path must be a non-empty string");
        }
        var spec = new RootSpec { Path = ResolveAgainst(Expand(pathElement.GetString()!, variables), baseDir) };
        if (raw.TryGetProperty("perms", out var perms))
        {
            spec.Perms = ParsePerms(perms);
        }
        if (raw.TryGetProperty("name", out var name))
        {
            if (name.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(name.GetString()))
            {
                throw new PolicyInvalidException($"root {index}: name must be a non-empty string");
            }
            spec.Name = name.GetString();
        }
        if (raw.TryGetProperty("deny", out var deny))
        {
            spec.Deny = StringList(deny, $"root {index}: deny");
        }
        if (raw.TryGetProperty("quota_bytes", out var quota))
        {
            spec.QuotaBytes = NonNegative(quota, $"root {index}: quota_bytes");
        }
        if (raw.TryGetProperty("create", out var create))
        {
            spec.Create = Bool(create, $"root {index}: create");
        }
        if (raw.TryGetProperty("backup", out var backup))
        {
            spec.Backup = Bool(backup, $"root {index}: backup");
        }
        return spec;
    }

    public static PolicySpec Parse(JsonElement doc, IReadOnlyDictionary<string, string> variables, string baseDir)
    {
        if (doc.ValueKind != JsonValueKind.Object)
        {
            throw new PolicyInvalidException("the policy must be a JSON object");
        }
        var unknown = doc.EnumerateObject().Select(p => p.Name).Where(n => !TopKeys.Contains(n)).Order(StringComparer.Ordinal).ToList();
        if (unknown.Count > 0)
        {
            throw new PolicyInvalidException($"unknown keys {string.Join(", ", unknown)}");
        }
        if (doc.TryGetProperty("$schema", out var schema) && schema.ValueKind != JsonValueKind.String)
        {
            throw new PolicyInvalidException("$schema must be a string");
        }
        if (!doc.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number
            || !version.TryGetInt64(out var v) || v != 1 || version.GetRawText().Contains('.', StringComparison.Ordinal))
        {
            throw new PolicyInvalidException("version must be 1");
        }
        if (!doc.TryGetProperty("roots", out var roots) || roots.ValueKind != JsonValueKind.Array)
        {
            throw new PolicyInvalidException("roots must be a list");
        }
        var spec = new PolicySpec();
        var i = 0;
        foreach (var root in roots.EnumerateArray())
        {
            spec.Roots.Add(ParseRoot(root, variables, baseDir, i.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            i++;
        }
        if (doc.TryGetProperty("deny", out var deny))
        {
            spec.Deny = StringList(deny, "deny");
        }
        if (doc.TryGetProperty("max_delete_files", out var maxFiles))
        {
            spec.MaxDeleteFiles = NonNegative(maxFiles, "max_delete_files");
        }
        if (doc.TryGetProperty("max_delete_bytes", out var maxBytes))
        {
            spec.MaxDeleteBytes = NonNegative(maxBytes, "max_delete_bytes");
        }
        if (doc.TryGetProperty("require_marker", out var marker))
        {
            spec.RequireMarker = Bool(marker, "require_marker");
        }
        if (doc.TryGetProperty("dry_run", out var dryRun))
        {
            spec.DryRun = Bool(dryRun, "dry_run");
        }
        if (doc.TryGetProperty("trash_dir", out var trash))
        {
            if (trash.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(trash.GetString()))
            {
                throw new PolicyInvalidException("trash_dir must be a non-empty string");
            }
            spec.TrashDir = ResolveAgainst(Expand(trash.GetString()!, variables), baseDir);
        }
        if (doc.TryGetProperty("temp", out var temp))
        {
            spec.Temp = Bool(temp, "temp");
        }
        return spec;
    }
}
