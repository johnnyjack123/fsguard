using System.Text;

namespace Fsguard;

/// <summary>
/// Shape validation, lexical normalization, safe joining (spec 4.1, 4.2, 6.6). Nothing here touches
/// the file system except reading the current directory.
/// </summary>
internal static class PathRules
{
    public static readonly bool IsWindows = OperatingSystem.IsWindows();
    public static readonly bool IsLinux = OperatingSystem.IsLinux();
    public static readonly bool IsMacOS = OperatingSystem.IsMacOS();
    public static readonly char Sep = IsWindows ? '\\' : '/';
    public static readonly string SepString = IsWindows ? "\\" : "/";

    public const string MarkerName = ".fsguard-owned";

    private static readonly HashSet<string> DeviceNames = BuildDeviceNames();

    private static HashSet<string> BuildDeviceNames()
    {
        var names = new HashSet<string>(StringComparer.Ordinal) { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$" };
        foreach (var c in "0123456789\u00b9\u00b2\u00b3")
        {
            names.Add("COM" + c);
            names.Add("LPT" + c);
        }
        return names;
    }

    /// <summary>Case-folds for Windows path-string comparisons (drive letters, UNC prefixes, 8.3 lookups).</summary>
    public static string Fold(string s) => UnicodeFold.Fold(s);

    /// <summary>Checks one name against the Windows rules (spec 4.1 rule 2.6).</summary>
    public static ErrorCode? ComponentCode(string comp)
    {
        if (comp.Length > 255)
        {
            return ErrorCode.InvalidPath;
        }
        foreach (var ch in comp)
        {
            if (ch < 0x20 || ch is '<' or '>' or '"' or '|' or '?' or '*')
            {
                return ErrorCode.InvalidPath;
            }
        }
        if (comp.Contains(':', StringComparison.Ordinal))
        {
            return ErrorCode.AlternateDataStream;
        }
        if (comp.EndsWith('.') || comp.EndsWith(' '))
        {
            return ErrorCode.TrailingDotOrSpace;
        }
        var dot = comp.IndexOf('.', StringComparison.Ordinal);
        var stem = (dot < 0 ? comp : comp[..dot]).TrimEnd(' ').ToUpperInvariant();
        return DeviceNames.Contains(stem) ? ErrorCode.DeviceName : null;
    }

    /// <summary>Whether a POSIX component is longer than 255 bytes in UTF-8.</summary>
    private static bool TooLongUtf8(string comp) => comp.Length > 85 && Encoding.UTF8.GetByteCount(comp) > 255;

    private static bool IsDrive(string p) => p.Length >= 2 && p[1] == ':' && char.IsAsciiLetter(p[0]);

    private static bool IsSep(char c) => c is '\\' or '/';

    /// <summary>
    /// A device prefix (spec 4.1 rule 2.1): two separators in any mix followed by <c>.</c> or
    /// <c>?</c> and a separator, or <c>\??\</c>.
    /// </summary>
    private static bool HasDevicePrefix(string p) =>
        (p.Length >= 4 && IsSep(p[0]) && IsSep(p[1]) && p[2] is '.' or '?' && IsSep(p[3]))
        || (p.Length >= 4 && IsSep(p[0]) && p[1] == '?' && p[2] == '?' && IsSep(p[3]));

    private static (string Prefix, string[] Parts)? SplitWindows(string p)
    {
        if (IsDrive(p) && p.Length >= 3 && p[2] == '\\')
        {
            return (char.ToUpperInvariant(p[0]) + ":\\", p[3..].Split('\\'));
        }
        if (p.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var segs = p[2..].Split('\\');
            if (segs.Length < 2 || segs[0].Length == 0 || segs[1].Length == 0)
            {
                return null;
            }
            return (@"\\" + segs[0] + "\\" + segs[1], segs[2..]);
        }
        return null;
    }

    private static string NormalizeWindows(string path)
    {
        var p = path;
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            // Only the exact verbatim prefix is unwrapped, and only once.
            var rest = p[4..];
            if (IsDrive(rest) && rest.Length >= 3 && rest[2] == '\\')
            {
                p = rest;
            }
            else if (rest.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
            {
                p = @"\\" + rest[4..];
            }
            else
            {
                throw new RejectedException(ErrorCode.DeviceNamespace);
            }
            if (HasDevicePrefix(p))
            {
                throw new RejectedException(ErrorCode.DeviceNamespace);
            }
        }
        else if (HasDevicePrefix(p))
        {
            throw new RejectedException(ErrorCode.DeviceNamespace);
        }
        p = p.Replace('/', '\\');
        if (p.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new RejectedException(ErrorCode.DeviceNamespace);
        }
        string prefix;
        string[] user;
        string[] baseParts;
        if (IsDrive(p))
        {
            if (p.Length == 2 || p[2] != '\\')
            {
                throw new RejectedException(ErrorCode.AmbiguousPath);
            }
            (prefix, user) = SplitWindows(p)!.Value;
            baseParts = [];
        }
        else if (p.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var server = p[2..].Split('\\')[0];
            if (server is "." or "?")
            {
                throw new RejectedException(ErrorCode.DeviceNamespace);
            }
            var split = SplitWindows(p) ?? throw new RejectedException(ErrorCode.InvalidPath, "a UNC path needs a server and a share");
            (prefix, user) = split;
            baseParts = [];
        }
        else if (p.StartsWith('\\'))
        {
            throw new RejectedException(ErrorCode.AmbiguousPath);
        }
        else
        {
            var cwd = StripVerbatim(Environment.CurrentDirectory).Replace('/', '\\');
            var split = SplitWindows(cwd) ?? throw new RejectedException(ErrorCode.InvalidPath, "the current directory has an unexpected form");
            (prefix, baseParts) = split;
            user = p.Split('\\');
        }
        foreach (var comp in user)
        {
            if (comp is "" or "." or "..")
            {
                continue;
            }
            if (ComponentCode(comp) is { } code)
            {
                throw new RejectedException(code, $"component '{(comp.Length > 40 ? comp[..40] + "..." : comp)}'");
            }
        }
        var normalized = JoinParts(prefix, Collapse(baseParts.Concat(user)));
        var verbatim = normalized.StartsWith(@"\\", StringComparison.Ordinal) ? 8 + normalized.Length - 2 : 4 + normalized.Length;
        if (verbatim > 32767)
        {
            throw new RejectedException(ErrorCode.InvalidPath, "the path is longer than 32767 UTF-16 code units");
        }
        return normalized;
    }

    private static List<string> Collapse(IEnumerable<string> comps)
    {
        var parts = new List<string>();
        foreach (var comp in comps)
        {
            if (comp is "" or ".")
            {
                continue;
            }
            if (comp == "..")
            {
                if (parts.Count > 0)
                {
                    parts.RemoveAt(parts.Count - 1);
                }
                continue;
            }
            parts.Add(comp);
        }
        return parts;
    }

    private static string NormalizePosix(string path)
    {
        foreach (var comp in path.Split('/'))
        {
            if (TooLongUtf8(comp))
            {
                throw new RejectedException(ErrorCode.InvalidPath, "a component is longer than 255 bytes");
            }
        }
        if (!path.StartsWith('/'))
        {
            path = Environment.CurrentDirectory + "/" + path;
        }
        var normalized = "/" + string.Join('/', Collapse(path.Split('/')));
        if (normalized.Length > 1365 && Encoding.UTF8.GetByteCount(normalized) > 4095)
        {
            throw new RejectedException(ErrorCode.InvalidPath, "the path is longer than 4095 bytes");
        }
        return normalized;
    }

    /// <summary>Validates the shape of a path and returns its lexically normalized absolute form.</summary>
    public static string Normalize(string path)
    {
        if (string.IsNullOrEmpty(path) || path.Contains('\0', StringComparison.Ordinal))
        {
            throw new RejectedException(ErrorCode.InvalidPath);
        }
        return IsWindows ? NormalizeWindows(path) : NormalizePosix(path);
    }

    public static string JoinParts(string prefix, IReadOnlyList<string> parts)
    {
        if (parts.Count == 0)
        {
            return prefix;
        }
        var joined = string.Join(Sep, parts);
        return prefix.EndsWith(Sep) ? prefix + joined : prefix + Sep + joined;
    }

    /// <summary>Splits a normalized absolute path into its prefix (<c>/</c>, <c>C:\</c>, <c>\\server\share</c>) and components.</summary>
    public static (string Prefix, string[] Comps) SplitComponents(string path)
    {
        if (!IsWindows)
        {
            return ("/", path.Split('/', StringSplitOptions.RemoveEmptyEntries));
        }
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var segs = path[2..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length >= 2)
            {
                return (@"\\" + segs[0] + "\\" + segs[1], segs[2..]);
            }
            return (path, []);
        }
        if (path.Length >= 2 && path[1] == ':')
        {
            return (char.ToUpperInvariant(path[0]) + ":\\", path[2..].Split('\\', StringSplitOptions.RemoveEmptyEntries));
        }
        return ("", path.Split('\\', StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>Compares two path prefixes; drive letters, servers and shares are case-insensitive on Windows.</summary>
    public static bool PrefixEquals(string a, string b) =>
        string.Equals(a, b, StringComparison.Ordinal) || (IsWindows && UnicodeFold.Fold(a) == UnicodeFold.Fold(b));

    /// <summary>Whether a normalized path names a file-system root (<c>/</c>, <c>X:\</c>, a UNC share).</summary>
    public static bool IsFilesystemRoot(string path) => SplitComponents(path).Comps.Length == 0;

    /// <summary>Joins a canonical directory path with plain names.</summary>
    public static string Join(string basePath, params string[] names)
    {
        if (names.Length == 0)
        {
            return basePath;
        }
        var joined = string.Join(Sep, names);
        return basePath.EndsWith(Sep) ? basePath + joined : basePath + Sep + joined;
    }

    /// <summary>Splits a normalized absolute path into parent and last component (null for a volume root).</summary>
    public static (string Parent, string? Name) SplitParent(string path)
    {
        if (IsWindows)
        {
            if (path.Length == 3 && path.EndsWith(":\\", StringComparison.Ordinal))
            {
                return (path, null);
            }
            if (path.StartsWith(@"\\", StringComparison.Ordinal) && path.Count(c => c == '\\') == 3)
            {
                return (path, null);
            }
            var i = path.LastIndexOf('\\');
            var parent = path[..i];
            if (parent.Length == 2 && parent[1] == ':')
            {
                parent += "\\";
            }
            return (parent, path[(i + 1)..]);
        }
        if (path == "/")
        {
            return (path, null);
        }
        var j = path.LastIndexOf('/');
        return (j == 0 ? "/" : path[..j], path[(j + 1)..]);
    }

    /// <summary>The components of <paramref name="path"/> below <paramref name="root"/>, or null outside.</summary>
    public static string[]? Within(string path, string root)
    {
        var (p, r) = IsWindows ? (Fold(path), Fold(root)) : (path, root);
        if (p == r)
        {
            return [];
        }
        var prefix = r.EndsWith(Sep) ? r : r + Sep;
        if (p.StartsWith(prefix, StringComparison.Ordinal))
        {
            var rest = path[prefix.Length..];
            return rest.Length == 0 ? [] : rest.Split(Sep);
        }
        return null;
    }

    public static bool SamePath(string a, string b) => IsWindows ? Fold(a) == Fold(b) : a == b;

    public static bool IsProc(string path) => path == "/proc" || path.StartsWith("/proc/", StringComparison.Ordinal);

    public static string StripVerbatim(string p)
    {
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + p[8..];
        }
        return p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p[4..] : p;
    }

    /// <summary>The form handed to Windows: verbatim, which lifts the 260-character limit.</summary>
    public static string Ext(string path)
    {
        if (!IsWindows || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path;
        }
        return path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..] : @"\\?\" + path;
    }

    /// <summary>Joins untrusted relative names below <paramref name="basePath"/> (spec 6.6).</summary>
    public static string SafeJoin(string basePath, IReadOnlyList<string> parts)
    {
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(parts);
        var comps = new List<string>();
        try
        {
            if (parts.Count == 0)
            {
                throw new RejectedException(ErrorCode.InvalidPath, "nothing to join");
            }
            foreach (var part in parts)
            {
                if (string.IsNullOrEmpty(part))
                {
                    throw new RejectedException(ErrorCode.InvalidPath, "empty name");
                }
                var p = part.Replace('\\', '/');
                if (p.StartsWith('/') || IsDrive(p))
                {
                    throw new RejectedException(ErrorCode.AbsolutePath, $"'{part}'");
                }
                foreach (var comp in p.Split('/'))
                {
                    if (comp is "" or ".")
                    {
                        continue;
                    }
                    if (comp == "..")
                    {
                        throw new RejectedException(ErrorCode.ParentReference, $"'{part}'");
                    }
                    if (ComponentCode(comp) is { } code)
                    {
                        throw new RejectedException(code, $"'{part}'");
                    }
                    if (Encoding.UTF8.GetByteCount(comp) > 255)
                    {
                        throw new RejectedException(ErrorCode.InvalidPath, "a component is longer than 255 bytes in UTF-8");
                    }
                    comps.Add(comp);
                }
            }
            if (comps.Count == 0)
            {
                throw new RejectedException(ErrorCode.InvalidPath, "no name left after removing '.'");
            }
        }
        catch (RejectedException rej)
        {
            throw new FsGuardException(rej.Code, "safe_join", basePath, null, rej.Detail);
        }
        return System.IO.Path.Join([basePath, .. comps]);
    }
}
