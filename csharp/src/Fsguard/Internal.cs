namespace Fsguard;

/// <summary>A decision or late check refused the operation; turned into <see cref="FsGuardException"/>.</summary>
internal sealed class RejectedException(ErrorCode code, string? detail = null, string? path = null) : Exception(detail ?? code.ToSpecName())
{
    public ErrorCode Code { get; } = code;

    public string? Detail { get; } = detail;

    public string? RejectedPath { get; } = path;
}

/// <summary>What an operating-system error means for the spec.</summary>
internal enum OsErrorKind
{
    Other,
    NotFound,
    Exists,
    IsDirectory,
    NotDirectory,
    NotEmpty,
    CrossDevice,
    Loop,
}

/// <summary>An operating-system error with its native code (errno or Win32 error).</summary>
internal sealed class NativeIOException(OsErrorKind kind, int native, string message) : IOException(message)
{
    public OsErrorKind Kind { get; } = kind;

    public int Native { get; } = native;

    public ErrorCode ToCode() => Kind switch
    {
        OsErrorKind.NotFound => ErrorCode.NotFound,
        OsErrorKind.Exists => ErrorCode.AlreadyExists,
        OsErrorKind.IsDirectory => ErrorCode.IsADirectory,
        OsErrorKind.NotDirectory => ErrorCode.NotADirectory,
        OsErrorKind.NotEmpty => ErrorCode.DirectoryNotEmpty,
        OsErrorKind.CrossDevice => ErrorCode.CrossDevice,
        _ => ErrorCode.IoError,
    };

    public static NativeIOException Of(OsErrorKind kind, string message) => new(kind, 0, message);
}

/// <summary>Status of one entry, read without following a final link.</summary>
internal readonly record struct EntryStat(EntryKind Kind, long Size, long Nlink, DateTimeOffset Modified, bool ReadOnly, uint Mode, ulong Dev, ulong Ino);

/// <summary>One raw entry of a directory listing.</summary>
internal readonly record struct RawEntry(string Name, EntryKind Kind, long Size);

/// <summary>How to open a file below a directory handle.</summary>
[Flags]
internal enum FileFlags
{
    Read = 1,
    Write = 2,
    Append = 4,

    // Always used together with Exclusive: new files are created exclusively, never truncated.
    Create = 8,
    Exclusive = 16,
    Truncate = 32,
}

/// <summary>A directory opened without following links whose location was verified.</summary>
internal interface IDirHandle : IDisposable
{
    string Path { get; }

    List<RawEntry> Entries();

    IDirHandle OpenDir(string name);

    EntryStat? Stat(string name);

    Microsoft.Win32.SafeHandles.SafeFileHandle OpenFile(string name, FileFlags flags, uint mode);

    void Mkdir(string name);

    void Unlink(string name);

    void Rmdir(string name);

    void Rename(string name, IDirHandle destination, string destinationName, bool replace);

    void Fsync();
}

/// <summary>Path-based primitives of one platform.</summary>
internal interface IBackend
{
    string Platform { get; }

    EntryStat? Lstat(string path);

    EntryStat? StatFollow(string path);

    /// <summary>Resolves every link and 8.3 name of an existing path.</summary>
    string Canonical(string path);

    /// <summary>The stored spelling of an existing entry; a final link is not followed.</summary>
    string CanonicalEntry(string path);

    IDirHandle OpenTrustedDir(string path);

    Microsoft.Win32.SafeHandles.SafeFileHandle OpenNullDevice(bool write);

    /// <summary>Sets POSIX permission bits; a no-op on Windows.</summary>
    void SetMode(Microsoft.Win32.SafeHandles.SafeFileHandle handle, uint mode);
}
