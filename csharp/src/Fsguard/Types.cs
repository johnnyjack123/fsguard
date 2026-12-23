namespace Fsguard;

/// <summary>What a directory entry is. A link is never followed, so it is reported as <see cref="Link"/>.</summary>
public enum EntryKind
{
    /// <summary>A regular file.</summary>
    File,

    /// <summary>A directory.</summary>
    Dir,

    /// <summary>A symbolic link, junction or other name-surrogate reparse point.</summary>
    Link,

    /// <summary>Anything else (devices, FIFOs, sockets).</summary>
    Other,
}

/// <summary>Spec names of <see cref="EntryKind"/>.</summary>
public static class EntryKinds
{
    /// <summary><c>file</c>, <c>dir</c>, <c>link</c> or <c>other</c>.</summary>
    public static string ToSpecName(this EntryKind kind) => kind switch
    {
        EntryKind.File => "file",
        EntryKind.Dir => "dir",
        EntryKind.Link => "link",
        _ => "other",
    };
}

/// <summary>Modes of <see cref="Guard.Open(string, OpenMode)"/> (spec 6.5).</summary>
public enum OpenMode
{
    /// <summary><c>r</c>: read; the file must exist.</summary>
    Read,

    /// <summary><c>w</c>: truncate an existing file or create a new one.</summary>
    Write,

    /// <summary><c>a</c>: append; create the file if it is missing.</summary>
    Append,

    /// <summary><c>x</c>: create a new file; fails if it exists.</summary>
    CreateNew,

    /// <summary><c>r+</c>: read and write; the file must exist.</summary>
    ReadWrite,
}

/// <summary>Spec names of <see cref="OpenMode"/>.</summary>
public static class OpenModes
{
    /// <summary><c>r</c>, <c>w</c>, <c>a</c>, <c>x</c> or <c>r+</c>.</summary>
    public static string ToSpecName(this OpenMode mode) => mode switch
    {
        OpenMode.Read => "r",
        OpenMode.Write => "w",
        OpenMode.Append => "a",
        OpenMode.CreateNew => "x",
        _ => "r+",
    };

    /// <summary>Parses <c>r</c>, <c>w</c>, <c>a</c>, <c>x</c>, <c>r+</c> and their <c>b</c>/<c>t</c> spellings.</summary>
    public static bool TryParse(string value, out OpenMode mode)
    {
        ArgumentNullException.ThrowIfNull(value);
        var core = value.Replace("b", "", StringComparison.Ordinal).Replace("t", "", StringComparison.Ordinal);
        switch (core)
        {
            case "r": mode = OpenMode.Read; return true;
            case "w": mode = OpenMode.Write; return true;
            case "a": mode = OpenMode.Append; return true;
            case "x": mode = OpenMode.CreateNew; return true;
            case "r+" or "+r": mode = OpenMode.ReadWrite; return true;
            default: mode = default; return false;
        }
    }
}

/// <summary>One entry of <see cref="Guard.ListDir"/>.</summary>
/// <param name="Name">The entry's name.</param>
/// <param name="Path">The entry's full (canonical) path.</param>
/// <param name="Kind">What the entry is; links are not followed.</param>
public sealed record DirEntry(string Name, string Path, EntryKind Kind);

/// <summary>Result of <see cref="Guard.Metadata"/>; a final link is reported as <see cref="EntryKind.Link"/>.</summary>
/// <param name="Kind">What the entry is.</param>
/// <param name="Size">Size of a regular file in bytes, 0 for anything else.</param>
/// <param name="Modified">Last modification time (UTC).</param>
/// <param name="ReadOnly">Whether the entry is marked read-only.</param>
public sealed record FileMetadata(EntryKind Kind, long Size, DateTimeOffset Modified, bool ReadOnly);

/// <summary>What <see cref="Guard.DeleteTree"/> deleted, or would delete in a dry run.</summary>
/// <param name="Files">Non-directory entries.</param>
/// <param name="Dirs">Directories, including the top one unless only its contents were deleted.</param>
/// <param name="Bytes">Sizes of the regular files.</param>
public readonly record struct DeleteStats(long Files, long Dirs, long Bytes);

/// <summary>Result of <see cref="Guard.Explain"/>.</summary>
/// <param name="Allowed">Whether the operation would be allowed.</param>
/// <param name="Code"><see cref="ErrorCode.Allowed"/> or the error code.</param>
/// <param name="Op">The operation as asked (<c>write</c>, <c>open:r</c> …).</param>
/// <param name="Path">The resolved path, or the path as given when it was rejected before resolution.</param>
/// <param name="Target">The resolved second path of copy and rename.</param>
/// <param name="Root">Name of the matching root.</param>
/// <param name="Required">Permission names the operation needs.</param>
/// <param name="Granted">Permission names the matching root grants.</param>
/// <param name="Message">A readable explanation.</param>
public sealed record Decision(
    bool Allowed,
    ErrorCode Code,
    string Op,
    string? Path,
    string? Target,
    string? Root,
    IReadOnlyList<string> Required,
    IReadOnlyList<string> Granted,
    string Message)
{
    /// <summary>The spec name of <see cref="Code"/>.</summary>
    public string CodeName => Code.ToSpecName();
}

/// <summary>Passed to the audit hook once per operation, after the decision and before any change.</summary>
/// <param name="Op">The spec name of the operation.</param>
/// <param name="Path">The resolved path, or the path as given when it was rejected before resolution.</param>
/// <param name="Target">The second path of copy and rename.</param>
/// <param name="Allowed">Whether the policy allows the operation.</param>
/// <param name="Code"><see cref="ErrorCode.Allowed"/> or the reason for the denial.</param>
/// <param name="Root">Name of the matching root, if any.</param>
/// <param name="DryRun">Whether the guard is in dry-run mode.</param>
public sealed record GuardEvent(string Op, string? Path, string? Target, bool Allowed, ErrorCode Code, string? Root, bool DryRun)
{
    /// <summary>The spec name of <see cref="Code"/>.</summary>
    public string CodeName => Code.ToSpecName();
}

/// <summary>Result of <see cref="Guard.ApplyKernelSandbox"/>.</summary>
/// <param name="Applied">Whether the kernel now enforces the policy.</param>
/// <param name="Abi">The Landlock ABI version, 0 if not applied.</param>
/// <param name="Reason">Why it was not applied, or a caveat when it was.</param>
public sealed record SandboxStatus(bool Applied, int Abi, string Reason);

/// <summary>A registered root as reported by <see cref="Guard.Roots"/>.</summary>
/// <param name="Name">The root's unique name.</param>
/// <param name="Path">Its canonical path.</param>
/// <param name="Perms">The permissions it grants.</param>
/// <param name="IsFile">Whether it covers a single file.</param>
public sealed record RootInfo(string Name, string Path, Perms Perms, bool IsFile);

/// <summary>Options of <see cref="Guard.AddRoot(string, Perms, RootOptions?)"/> (spec section 2).</summary>
public sealed class RootOptions
{
    /// <summary>Unique name for errors, events and <see cref="Guard.RemoveRoot"/>; default: the canonical path.</summary>
    public string? Name { get; init; }

    /// <summary>Deny patterns relative to the root (spec section 5), for example <c>.git</c> or <c>*.key</c>.</summary>
    public IReadOnlyList<string> Deny { get; init; } = [];

    /// <summary>Upper bound for the total size of regular files below the root.</summary>
    public long? QuotaBytes { get; init; }

    /// <summary>Create the directory (and missing parents) at registration.</summary>
    public bool Create { get; init; }

    /// <summary>Keep a <c>.bak</c> copy of a file before <c>Write</c> overwrites it.</summary>
    public bool Backup { get; init; }
}

/// <summary>Guard-wide options.</summary>
public sealed class GuardOptions
{
    /// <summary>Check and report operations without changing the file system (spec 9.2).</summary>
    public bool DryRun { get; init; }

    /// <summary><see cref="Guard.DeleteTree"/> deletes only directories that carry the ownership marker.</summary>
    public bool RequireMarker { get; init; }

    /// <summary>Circuit breaker: most non-directory entries one recursive delete may delete.</summary>
    public long MaxDeleteFiles { get; init; } = Guard.DefaultMaxDeleteFiles;

    /// <summary>Circuit breaker: most bytes one recursive delete may delete.</summary>
    public long MaxDeleteBytes { get; init; } = Guard.DefaultMaxDeleteBytes;

    /// <summary>Deny patterns added to every root.</summary>
    public IReadOnlyList<string> Deny { get; init; } = [];

    /// <summary>The audit hook (spec 9.1); throwing from it vetoes the operation.</summary>
    public Action<GuardEvent>? EventHook { get; init; }
}

/// <summary>Options of <see cref="Guard.Write(string, ReadOnlySpan{byte}, WriteOptions?)"/> (spec 6.2).</summary>
public sealed class WriteOptions
{
    /// <summary>Write a temporary file and rename it over the target (default true).</summary>
    public bool Atomic { get; init; } = true;

    /// <summary>Replace an existing file (default true); false gives <c>already-exists</c>.</summary>
    public bool Overwrite { get; init; } = true;

    /// <summary>Create missing parent directories, each requiring <c>create</c>.</summary>
    public bool CreateParents { get; init; }

    /// <summary>Keep a <c>.bak</c> copy; default: the root's setting.</summary>
    public bool? Backup { get; init; }

    /// <summary>Flush data to the disk before returning (default true).</summary>
    public bool Fsync { get; init; } = true;
}

/// <summary>Options of <see cref="Guard.Append(string, ReadOnlySpan{byte}, AppendOptions?)"/>.</summary>
public sealed class AppendOptions
{
    /// <summary>Create a missing file (default true); false gives <c>not-found</c>.</summary>
    public bool Create { get; init; } = true;
}

/// <summary>Options of <see cref="Guard.CreateDir"/>.</summary>
public sealed class CreateDirOptions
{
    /// <summary>Create missing parents.</summary>
    public bool Parents { get; init; }

    /// <summary>Accept an existing directory.</summary>
    public bool ExistOk { get; init; }

    /// <summary>Write the ownership marker into the new directory (spec 10.2).</summary>
    public bool Marker { get; init; }
}

/// <summary>Options of <see cref="Guard.Copy"/> and <see cref="Guard.Rename"/>.</summary>
public sealed class MoveOptions
{
    /// <summary>Replace an existing destination file (default false).</summary>
    public bool Overwrite { get; init; }
}

/// <summary>Options of <see cref="Guard.DeleteFile"/> and <see cref="Guard.DeleteDir"/>.</summary>
public sealed class DeleteOptions
{
    /// <summary>Delete for real even when a trash directory is configured.</summary>
    public bool Permanent { get; init; }
}

/// <summary>Options of <see cref="Guard.DeleteTree"/> (spec 6.4).</summary>
public sealed class DeleteTreeOptions
{
    /// <summary>Circuit breaker for this call; default: the guard's limit.</summary>
    public long? MaxFiles { get; init; }

    /// <summary>Circuit breaker for this call; default: the guard's limit.</summary>
    public long? MaxBytes { get; init; }

    /// <summary>Require the ownership marker in the top directory; default: the guard's setting.</summary>
    public bool? RequireMarker { get; init; }

    /// <summary>Delete the children and keep the directory.</summary>
    public bool ContentsOnly { get; init; }

    /// <summary>A missing path returns zeros instead of <c>not-found</c>.</summary>
    public bool MissingOk { get; init; }

    /// <summary>Delete for real even when a trash directory is configured.</summary>
    public bool Permanent { get; init; }
}
