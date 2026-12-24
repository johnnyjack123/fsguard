namespace Fsguard;

/// <summary>
/// Stable codes of the specification (section 7). <see cref="ErrorCode.Allowed"/> only appears in
/// <see cref="Decision"/> and <see cref="GuardEvent"/>; every other value names a failure.
/// </summary>
public enum ErrorCode
{
    /// <summary>The operation is allowed (decisions and events only).</summary>
    Allowed,

    /// <summary>The path lies outside every registered root.</summary>
    OutsideRoots,

    /// <summary>The matching root lacks a required permission.</summary>
    PermissionMissing,

    /// <summary>The path matches a deny pattern.</summary>
    DeniedByPattern,

    /// <summary>The last component is a link where the operation needs content.</summary>
    LinkInPath,

    /// <summary>The last component is a FIFO, socket or device file where the operation needs content.</summary>
    SpecialFile,

    /// <summary>In-place change of a file with several hard links.</summary>
    HardLink,

    /// <summary>A path through <c>/proc</c> on Linux.</summary>
    ProcPath,

    /// <summary>The operation would delete or move a registered root.</summary>
    RootProtected,

    /// <summary>Empty path, NUL or forbidden characters.</summary>
    InvalidPath,

    /// <summary>Drive-relative (<c>C:foo</c>) or rooted path without a drive (<c>\foo</c>).</summary>
    AmbiguousPath,

    /// <summary>A Windows device namespace path such as <c>\\.\</c>.</summary>
    DeviceNamespace,

    /// <summary>An NTFS alternate data stream such as <c>a.txt:s</c>.</summary>
    AlternateDataStream,

    /// <summary>A component ends with a dot or a space.</summary>
    TrailingDotOrSpace,

    /// <summary>A reserved Windows device name such as <c>CON</c>.</summary>
    DeviceName,

    /// <summary>An absolute path where a relative name is required (safe join).</summary>
    AbsolutePath,

    /// <summary>A <c>..</c> where a plain name is required (safe join).</summary>
    ParentReference,

    /// <summary>The root's quota would be exceeded.</summary>
    QuotaExceeded,

    /// <summary>A recursive delete would exceed its file or byte limit.</summary>
    DeleteLimitExceeded,

    /// <summary>The directory lacks the ownership marker.</summary>
    MarkerMissing,

    /// <summary>The entry does not exist.</summary>
    NotFound,

    /// <summary>The entry already exists.</summary>
    AlreadyExists,

    /// <summary>The entry is a directory.</summary>
    IsADirectory,

    /// <summary>The entry is not a directory.</summary>
    NotADirectory,

    /// <summary>The directory is not empty.</summary>
    DirectoryNotEmpty,

    /// <summary>Source and destination lie on different volumes.</summary>
    CrossDevice,

    /// <summary>Any other operating-system error.</summary>
    IoError,

    /// <summary>The file system changed between the check and the use.</summary>
    RaceDetected,

    /// <summary>An invalid policy, root registration or argument.</summary>
    InvalidPolicy,

    /// <summary>The operation is not supported on this platform.</summary>
    Unsupported,

    /// <summary>
    /// A hook vetoed the operation. A synchronous hook that throws vetoes with its own exception,
    /// which propagates unchanged; this code is raised when a synchronous operation meets an
    /// asynchronous hook (spec 9.1), which only the <c>…Async</c> methods can await.
    /// </summary>
    Vetoed,
}

/// <summary>Groups of codes (spec section 7).</summary>
public enum ErrorCategory
{
    /// <summary>No error.</summary>
    None,

    /// <summary>Denied by the policy.</summary>
    Policy,

    /// <summary>The path itself is invalid.</summary>
    InvalidPath,

    /// <summary>A limit was hit.</summary>
    Limit,

    /// <summary>An error reported by the file system.</summary>
    FileSystem,

    /// <summary>Races, invalid policies, unsupported operations and vetoes.</summary>
    Other,
}

/// <summary>Conversions between <see cref="ErrorCode"/> and the spec's kebab-case names.</summary>
public static class ErrorCodes
{
    private static readonly string[] Names =
    [
        "allowed",
        "outside-roots",
        "permission-missing",
        "denied-by-pattern",
        "link-in-path",
        "special-file",
        "hard-link",
        "proc-path",
        "root-protected",
        "invalid-path",
        "ambiguous-path",
        "device-namespace",
        "alternate-data-stream",
        "trailing-dot-or-space",
        "device-name",
        "absolute-path",
        "parent-reference",
        "quota-exceeded",
        "delete-limit-exceeded",
        "marker-missing",
        "not-found",
        "already-exists",
        "is-a-directory",
        "not-a-directory",
        "directory-not-empty",
        "cross-device",
        "io-error",
        "race-detected",
        "invalid-policy",
        "unsupported",
        "vetoed",
    ];

    /// <summary>The spec name, for example <c>outside-roots</c>.</summary>
    public static string ToSpecName(this ErrorCode code) => Names[(int)code];

    /// <summary>Parses a spec name.</summary>
    public static bool TryParse(string name, out ErrorCode code)
    {
        var index = Array.IndexOf(Names, name);
        code = index < 0 ? default : (ErrorCode)index;
        return index >= 0;
    }

    /// <summary>The category of a code.</summary>
    public static ErrorCategory Category(this ErrorCode code) => code switch
    {
        ErrorCode.Allowed => ErrorCategory.None,
        >= ErrorCode.OutsideRoots and <= ErrorCode.RootProtected => ErrorCategory.Policy,
        >= ErrorCode.InvalidPath and <= ErrorCode.ParentReference => ErrorCategory.InvalidPath,
        >= ErrorCode.QuotaExceeded and <= ErrorCode.MarkerMissing => ErrorCategory.Limit,
        >= ErrorCode.NotFound and <= ErrorCode.IoError => ErrorCategory.FileSystem,
        _ => ErrorCategory.Other,
    };

    internal static string Reason(ErrorCode code) => code switch
    {
        ErrorCode.Allowed => "allowed",
        ErrorCode.OutsideRoots => "outside the registered roots",
        ErrorCode.PermissionMissing => "permission missing",
        ErrorCode.DeniedByPattern => "matches a deny pattern",
        ErrorCode.LinkInPath => "a link is in the way",
        ErrorCode.SpecialFile => "a FIFO, socket or device file is in the way",
        ErrorCode.HardLink => "in-place change of a file with several hard links",
        ErrorCode.ProcPath => "paths through /proc are not allowed",
        ErrorCode.RootProtected => "a registered root cannot be deleted or moved",
        ErrorCode.InvalidPath => "invalid path",
        ErrorCode.AmbiguousPath => "drive-relative or rooted path without a drive",
        ErrorCode.DeviceNamespace => "device namespace paths are not allowed",
        ErrorCode.AlternateDataStream => "NTFS alternate data streams are not allowed",
        ErrorCode.TrailingDotOrSpace => "a component ends with a dot or a space",
        ErrorCode.DeviceName => "reserved device name",
        ErrorCode.AbsolutePath => "absolute path where a relative name is required",
        ErrorCode.ParentReference => "parent reference ('..') where a plain name is required",
        ErrorCode.QuotaExceeded => "the root's quota would be exceeded",
        ErrorCode.DeleteLimitExceeded => "the delete limit would be exceeded",
        ErrorCode.MarkerMissing => "the directory has no ownership marker",
        ErrorCode.NotFound => "not found",
        ErrorCode.AlreadyExists => "already exists",
        ErrorCode.IsADirectory => "is a directory",
        ErrorCode.NotADirectory => "not a directory",
        ErrorCode.DirectoryNotEmpty => "directory not empty",
        ErrorCode.CrossDevice => "source and destination are on different volumes",
        ErrorCode.IoError => "I/O error",
        ErrorCode.RaceDetected => "the file system changed between check and use",
        ErrorCode.InvalidPolicy => "invalid policy",
        ErrorCode.Unsupported => "not supported",
        ErrorCode.Vetoed => "vetoed by the audit hook",
        _ => code.ToString(),
    };
}

/// <summary>
/// The one error type of fsguard (spec section 7). It derives from <see cref="IOException"/>, so
/// existing <c>catch (IOException)</c> blocks still see it; <see cref="Code"/> says what happened.
/// </summary>
public sealed class FsGuardException : IOException
{
    /// <summary>Creates an error; normally only the guard does this.</summary>
    public FsGuardException(ErrorCode code, string op, string? path, string? target = null, string? detail = null, Exception? inner = null)
        : base(Format(code, op, path, target, detail), inner)
    {
        Code = code;
        Op = op;
        Path = path;
        Target = target;
        Detail = detail;
    }

    /// <summary>The code.</summary>
    public ErrorCode Code { get; }

    /// <summary>The spec name of the code, for example <c>outside-roots</c>.</summary>
    public string CodeName => Code.ToSpecName();

    /// <summary>The category of the code.</summary>
    public ErrorCategory Category => Code.Category();

    /// <summary>The spec name of the operation, for example <c>write</c>.</summary>
    public string Op { get; }

    /// <summary>The (resolved, where known) path the operation acted on.</summary>
    public string? Path { get; }

    /// <summary>The second path of <c>copy</c> and <c>rename</c>.</summary>
    public string? Target { get; }

    /// <summary>Additional detail, if any.</summary>
    public string? Detail { get; }

    private static string Format(ErrorCode code, string op, string? path, string? target, string? detail)
    {
        var where = path ?? "";
        if (target is not null)
        {
            where += " -> " + target;
        }
        var reason = ErrorCodes.Reason(code);
        if (!string.IsNullOrEmpty(detail))
        {
            reason += ": " + detail;
        }
        return $"fsguard: {op} {where}: {reason} [{code.ToSpecName()}]";
    }
}
