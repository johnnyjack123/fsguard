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

/// <summary>
/// Status of one entry, read without following a final link. <see cref="Dev"/>, <see cref="Ino"/>
/// and <see cref="InoHi"/> are its identity (spec 4.4): device and inode on POSIX, volume serial
/// number and the 128-bit file id on Windows. <see cref="MountRoot"/> is Linux's
/// <c>STATX_ATTR_MOUNT_ROOT</c>.
/// </summary>
internal readonly record struct EntryStat(
    EntryKind Kind,
    long Size,
    long Nlink,
    DateTimeOffset Modified,
    bool ReadOnly,
    uint Mode,
    ulong Dev,
    ulong Ino,
    ulong InoHi = 0,
    bool MountRoot = false)
{
    public bool SameObject(in EntryStat other) => Dev == other.Dev && Ino == other.Ino && InoHi == other.InoHi;
}

/// <summary>One raw entry of a directory listing; <see cref="St"/> is null where the platform gives no identity.</summary>
internal readonly record struct RawEntry(string Name, EntryKind Kind, long Size, EntryStat? St = null);

/// <summary>How to open a file below a directory handle.</summary>
[Flags]
internal enum FileFlags
{
    Read = 1,
    Write = 2,
    Append = 4,

    // Always used together with Exclusive: new files are created exclusively. Nothing is
    // truncated at open; truncation follows the type and link-count checks on the handle.
    Create = 8,
    Exclusive = 16,

    // Windows: a writing open keeps FILE_SHARE_DELETE. Only for temporary files of atomic writes,
    // which modify nothing in place; every other writing open denies delete sharing (spec 8).
    ShareDelete = 32,
}

/// <summary>A directory opened without following links whose location was verified.</summary>
internal interface IDirHandle : IDisposable
{
    string Path { get; }

    /// <summary>Status of the opened directory itself, for identity checks.</summary>
    EntryStat Self();

    List<RawEntry> Entries();

    IDirHandle OpenDir(string name);

    EntryStat? Stat(string name);

    /// <summary>
    /// Opens a regular file below this directory without following a link and without blocking;
    /// <paramref name="st"/> is the status of the opened handle. A FIFO, socket or device is
    /// <c>special-file</c>, a directory <c>is-a-directory</c>.
    /// </summary>
    Microsoft.Win32.SafeHandles.SafeFileHandle OpenFile(string name, FileFlags flags, uint mode, out EntryStat st);

    /// <summary>
    /// Whether <paramref name="file"/>, opened through <paramref name="name"/> below this directory,
    /// still has that name (spec 8, "Hard links on POSIX"): Linux takes the directory's lock and
    /// compares the <c>/proc/self/fd</c> paths (skipped without <c>/proc</c>), macOS compares
    /// <c>F_GETPATH</c> and looks the name up again. Windows keeps an opened name in place by
    /// denying delete sharing, so it
    /// always answers true.
    /// </summary>
    bool StillNamed(string name, Microsoft.Win32.SafeHandles.SafeFileHandle file);

    void Mkdir(string name, uint mode);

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

    /// <summary>Resolves every link and 8.3 name of an existing path, with the stored name of every component.</summary>
    string Canonical(string path);

    /// <summary>The name stored in canonical directory <paramref name="dir"/> for the existing entry <paramref name="name"/> (not followed); null if missing.</summary>
    string? StoredName(string dir, string name);

    /// <summary>Opens a directory by path; it must have the identity <paramref name="expected"/> if given, otherwise <c>race-detected</c>.</summary>
    IDirHandle OpenTrustedDir(string path, EntryStat? expected = null);

    Microsoft.Win32.SafeHandles.SafeFileHandle OpenNullDevice(bool write);

    /// <summary>Sets POSIX permission bits; a no-op on Windows.</summary>
    void SetMode(Microsoft.Win32.SafeHandles.SafeFileHandle handle, uint mode);

    /// <summary>Status of an open file handle.</summary>
    EntryStat StatHandle(Microsoft.Win32.SafeHandles.SafeFileHandle handle);
}
