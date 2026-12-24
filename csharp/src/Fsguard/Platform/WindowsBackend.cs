using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Fsguard.Platform;

/// <summary>
/// Windows backend (level "verified"). Below a root every entry is opened with NtCreateFile relative
/// to the handle of its parent directory, one component at a time and without following reparse
/// points, so a directory swapped for a junction after the check cannot redirect the operation.
/// Reads, writes, deletes and renames act through the verified handle; renames name their target
/// relative to the destination directory handle. GetFinalPathNameByHandleW confirms each handle is
/// where the decision expected it.
/// </summary>
internal sealed unsafe partial class WindowsBackend : IBackend
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint Delete = 0x00010000;
    private const uint Synchronize = 0x00100000;
    private const uint FileReadAttributes = 0x80;
    private const uint FileListDirectory = 0x1;
    private const uint ShareAll = 0x1 | 0x2 | 0x4;
    private const uint ShareReadWrite = 0x1 | 0x2;
    private const uint OpenExisting = 3;
    private const uint FlagBackupSemantics = 0x02000000;
    private const uint FlagOpenReparsePoint = 0x00200000;
    private const uint AttrReadOnly = 0x1;
    private const uint AttrDirectory = 0x10;
    private const uint AttrReparsePoint = 0x400;
    private const uint NameSurrogate = 0x20000000;

    private const uint ObjCaseInsensitive = 0x40;
    private const uint FileOpen = 1;
    private const uint FileCreate = 2;
    private const nuint FileCreated = 2;
    private const uint FileDirectoryFile = 0x1;
    private const uint FileSynchronousIoNonAlert = 0x20;
    private const uint FileOpenForBackupIntent = 0x4000;
    private const uint FileOpenReparsePointOption = 0x00200000;
    private const uint FileAttributeNormal = 0x80;

    private const int FileDispositionInfo = 4;
    private const int FileAttributeTagInfo = 9;
    private const int FileFullDirectoryInfo = 14;
    private const int FileFullDirectoryRestartInfo = 15;
    private const int FileDispositionInfoEx = 21;
    private const int FileIdInfo = 18;
    private const int FileRenameInformation = 10;
    private const int FileRenameInformationEx = 65;

    private const int ErrorNoMoreFiles = 18;

    public static readonly WindowsBackend Instance = new();

    public string Platform => "windows";

    // ---------------------------------------------------------------------------------------------
    // Native declarations

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public char* Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public uint Length;
        public nint RootDirectory;
        public UnicodeString* ObjectName;
        public uint Attributes;
        public void* SecurityDescriptor;
        public void* SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock
    {
        public nint Status;
        public nuint Information;
    }

    // FILETIME is two DWORDs, so the times sit at 4-byte offsets (4, 12, 20).
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFile(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    private static partial uint GetFinalPathNameByHandle(SafeFileHandle handle, char* buffer, uint length, uint flags);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    private static partial int GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, void* buffer, uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    private static partial int GetFileInformationByHandle(SafeFileHandle handle, ByHandleFileInformation* info);

    [LibraryImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    private static partial int SetFileInformationByHandle(SafeFileHandle handle, int infoClass, void* buffer, uint size);

    [LibraryImport("ntdll.dll", EntryPoint = "NtCreateFile")]
    private static partial int NtCreateFile(nint* handle, uint access, ObjectAttributes* attributes, IoStatusBlock* status, long* allocationSize, uint fileAttributes, uint share, uint disposition, uint options, void* eaBuffer, uint eaLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtSetInformationFile")]
    private static partial int NtSetInformationFile(SafeFileHandle handle, IoStatusBlock* status, void* info, uint length, int infoClass);

    [LibraryImport("ntdll.dll", EntryPoint = "RtlNtStatusToDosError")]
    private static partial uint RtlNtStatusToDosError(int status);

    // ---------------------------------------------------------------------------------------------
    // Errors

    internal static OsErrorKind KindOf(int win32) => win32 switch
    {
        2 or 3 or 161 => OsErrorKind.NotFound,
        80 or 183 => OsErrorKind.Exists,
        145 => OsErrorKind.NotEmpty,
        17 => OsErrorKind.CrossDevice,
        267 => OsErrorKind.NotDirectory,
        _ => OsErrorKind.Other,
    };

    private static NativeIOException Error(int win32, string? path)
    {
        var message = new System.ComponentModel.Win32Exception(win32).Message;
        return new NativeIOException(KindOf(win32), win32, path is null ? message : $"{message} ({path})");
    }

    private static NativeIOException LastError(string? path = null) => Error(Marshal.GetLastPInvokeError(), path);

    private static NativeIOException NtError(int status, string? path) => Error((int)RtlNtStatusToDosError(status), path);

    // ---------------------------------------------------------------------------------------------
    // Path-based primitives (used for roots, their parents and resolution)

    private static SafeFileHandle Open(string path, uint access, uint flags)
    {
        var h = CreateFile(PathRules.Ext(path), access, ShareAll, 0, OpenExisting, flags, 0);
        if (h.IsInvalid)
        {
            var err = LastError(path);
            h.Dispose();
            throw err;
        }
        return h;
    }

    internal static string? FinalPath(SafeFileHandle h)
    {
        var buffer = new char[1024];
        while (true)
        {
            uint n;
            fixed (char* p = buffer)
            {
                n = GetFinalPathNameByHandle(h, p, (uint)buffer.Length, 0);
            }
            if (n == 0)
            {
                return null;
            }
            if (n < buffer.Length)
            {
                return PathRules.StripVerbatim(new string(buffer, 0, (int)n));
            }
            buffer = new char[n + 1];
        }
    }

    private static (uint Attributes, uint Tag) Tag(SafeFileHandle h)
    {
        uint* info = stackalloc uint[2];
        if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, info, 8) == 0)
        {
            throw LastError();
        }
        return (info[0], info[1]);
    }

    private static bool IsSurrogate(uint attributes, uint tag) => (attributes & AttrReparsePoint) != 0 && (tag & NameSurrogate) != 0;

    private static EntryKind KindFrom(uint attributes, uint tag)
    {
        if (IsSurrogate(attributes, tag))
        {
            return EntryKind.Link;
        }
        return (attributes & AttrDirectory) != 0 ? EntryKind.Dir : EntryKind.File;
    }

    private static EntryStat StatOf(SafeFileHandle h)
    {
        ByHandleFileInformation info;
        if (GetFileInformationByHandle(h, &info) == 0)
        {
            throw LastError();
        }
        var (attributes, tag) = Tag(h);
        var kind = KindFrom(attributes, tag);
        var size = kind == EntryKind.File ? ((long)info.FileSizeHigh << 32) | info.FileSizeLow : 0;
        var modified = DateTimeOffset.FromFileTime(info.LastWriteTime).ToUniversalTime();
        ulong dev = info.VolumeSerialNumber;
        var ino = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
        ulong inoHi = 0;

        // FILE_ID_INFO { ULONGLONG VolumeSerialNumber; FILE_ID_128 FileId; }: the 128-bit id that
        // ReFS needs; nFileIndex where the file system does not support it (FAT).
        var idInfo = stackalloc ulong[3];
        if (GetFileInformationByHandleEx(h, FileIdInfo, idInfo, 24) != 0)
        {
            dev = idInfo[0];
            ino = idInfo[1];
            inoHi = idInfo[2];
        }
        return new EntryStat(kind, size, info.NumberOfLinks, modified, (attributes & AttrReadOnly) != 0, 0, dev, ino, inoHi);
    }

    public EntryStat StatHandle(SafeFileHandle handle) => StatOf(handle);

    private static bool Missing(NativeIOException e) => e.Kind is OsErrorKind.NotFound or OsErrorKind.NotDirectory || e.Native == 123;

    public EntryStat? Lstat(string path)
    {
        try
        {
            using var h = Open(path, FileReadAttributes, FlagBackupSemantics | FlagOpenReparsePoint);
            return StatOf(h);
        }
        catch (NativeIOException e) when (Missing(e))
        {
            return null;
        }
    }

    public EntryStat? StatFollow(string path)
    {
        try
        {
            using var h = Open(path, FileReadAttributes, FlagBackupSemantics);
            return StatOf(h);
        }
        catch (NativeIOException e) when (Missing(e) || e.Native is 1920 or 1921 or 4390 or 4392 or 4393)
        {
            // Unresolvable links (loops, unreachable targets) count as missing.
            return null;
        }
    }

    public string Canonical(string path)
    {
        using var h = Open(path, FileReadAttributes, FlagBackupSemantics);
        return FinalPath(h) ?? throw NativeIOException.Of(OsErrorKind.Other, $"cannot resolve {path}");
    }

    public string? StoredName(string dir, string name)
    {
        var path = PathRules.Join(dir, name);
        SafeFileHandle h;
        try
        {
            h = Open(path, FileReadAttributes, FlagBackupSemantics | FlagOpenReparsePoint);
        }
        catch (NativeIOException e) when (Missing(e))
        {
            return null;
        }
        catch (NativeIOException)
        {
            return name;
        }
        using (h)
        {
            // The final path of a handle opened without following carries the stored name of the
            // entry itself (8.3 aliases expanded, the stored letter case).
            var final = FinalPath(h);
            if (final is null)
            {
                return name;
            }
            var (parent, stored) = PathRules.SplitParent(final);
            return stored is not null && PathRules.SamePath(parent, dir) ? stored : name;
        }
    }

    public IDirHandle OpenTrustedDir(string path, EntryStat? expected = null)
    {
        var h = Open(path, FileListDirectory | FileReadAttributes | Synchronize, FlagBackupSemantics | FlagOpenReparsePoint);
        try
        {
            var (attributes, tag) = Tag(h);
            if (IsSurrogate(attributes, tag))
            {
                throw new RejectedException(ErrorCode.LinkInPath, $"{path} is a link");
            }
            if ((attributes & AttrDirectory) == 0)
            {
                throw NativeIOException.Of(OsErrorKind.NotDirectory, $"not a directory ({path})");
            }
            Verify(h, path);
            if (expected is { } want && !StatOf(h).SameObject(want))
            {
                throw new RejectedException(ErrorCode.RaceDetected, $"{path} is no longer the registered directory");
            }
        }
        catch
        {
            h.Dispose();
            throw;
        }
        return new Dir(h, path);
    }

    public SafeFileHandle OpenNullDevice(bool write)
    {
        var h = CreateFile(@"\\.\NUL", write ? GenericRead | GenericWrite : GenericRead, ShareAll, 0, OpenExisting, 0, 0);
        if (h.IsInvalid)
        {
            var err = LastError("NUL");
            h.Dispose();
            throw err;
        }
        return h;
    }

    public void SetMode(SafeFileHandle handle, uint mode)
    {
    }

    private static void Verify(SafeFileHandle h, string expected)
    {
        var actual = FinalPath(h);
        // Some file systems cannot report a final path; the open already refused a final link.
        if (actual is not null && !PathRules.SamePath(actual, expected))
        {
            throw new RejectedException(ErrorCode.RaceDetected, $"opened {actual}");
        }
    }

    private static void DeleteThrough(SafeFileHandle h)
    {
        // DELETE | POSIX_SEMANTICS, first with IGNORE_READONLY_ATTRIBUTE: like unlink on POSIX, a
        // read-only file (git objects, for example) is deleted like any other (spec 6.4). File
        // systems that reject a flag get the next variant.
        foreach (var variant in (ReadOnlySpan<uint>)[0x1 | 0x2 | 0x10, 0x1 | 0x2])
        {
            var flags = variant;
            if (SetFileInformationByHandle(h, FileDispositionInfoEx, &flags, 4) != 0)
            {
                return;
            }
            var err = Marshal.GetLastPInvokeError();
            if (err is not (1 or 50 or 87 or 124))
            {
                throw Error(err, null);
            }
        }
        byte flag = 1;
        if (SetFileInformationByHandle(h, FileDispositionInfo, &flag, 1) == 0)
        {
            throw LastError();
        }
    }

    /// <summary>Opens <paramref name="name"/> inside <paramref name="parent"/> without following a reparse point.</summary>
    private static SafeFileHandle NtOpen(SafeFileHandle parent, string name, uint access, uint disposition, uint options, out bool created, uint share = ShareAll)
    {
        var added = false;
        parent.DangerousAddRef(ref added);
        try
        {
            fixed (char* chars = name)
            {
                var us = new UnicodeString
                {
                    Length = checked((ushort)(name.Length * 2)),
                    MaximumLength = checked((ushort)(name.Length * 2)),
                    Buffer = chars,
                };
                var oa = new ObjectAttributes
                {
                    Length = (uint)sizeof(ObjectAttributes),
                    RootDirectory = parent.DangerousGetHandle(),
                    ObjectName = &us,
                    Attributes = ObjCaseInsensitive,
                };
                IoStatusBlock iosb;
                nint raw;
                var status = NtCreateFile(
                    &raw,
                    access | Synchronize | FileReadAttributes,
                    &oa,
                    &iosb,
                    null,
                    FileAttributeNormal,
                    share,
                    disposition,
                    options | FileSynchronousIoNonAlert | FileOpenForBackupIntent | FileOpenReparsePointOption,
                    null,
                    0);
                if (status < 0)
                {
                    throw NtError(status, name);
                }
                created = iosb.Information == FileCreated;
                return new SafeFileHandle(raw, ownsHandle: true);
            }
        }
        finally
        {
            if (added)
            {
                parent.DangerousRelease();
            }
        }
    }

    private static void RenameThrough(SafeFileHandle h, SafeFileHandle destinationDir, string name, bool replace)
    {
        var nameBytes = name.Length * 2;
        // FILE_RENAME_INFORMATION: ULONG flags (or BOOLEAN), HANDLE root, ULONG length, WCHAR name[].
        var headerSize = IntPtr.Size == 8 ? 20 : 12;
        var buffer = new byte[headerSize + nameBytes + 2];
        var added = false;
        destinationDir.DangerousAddRef(ref added);
        try
        {
            fixed (byte* b = buffer)
            {
                var root = destinationDir.DangerousGetHandle();
                var rootOffset = IntPtr.Size == 8 ? 8 : 4;
                *(nint*)(b + rootOffset) = root;
                *(uint*)(b + rootOffset + IntPtr.Size) = (uint)nameBytes;
                fixed (char* n = name)
                {
                    Buffer.MemoryCopy(n, b + headerSize, nameBytes, nameBytes);
                }
                *(uint*)b = (replace ? 0x1u : 0u) | 0x2u; // REPLACE_IF_EXISTS, POSIX_SEMANTICS
                IoStatusBlock iosb;
                // kernel32's SetFileInformationByHandle rejects a RootDirectory; the NT call accepts it.
                var status = NtSetInformationFile(h, &iosb, b, (uint)buffer.Length, FileRenameInformationEx);
                if ((uint)status is 0xC0000003 or 0xC000000D or 0xC00000BB)
                {
                    *(uint*)b = replace ? 1u : 0u;
                    status = NtSetInformationFile(h, &iosb, b, (uint)buffer.Length, FileRenameInformation);
                }
                if (status < 0)
                {
                    throw NtError(status, name);
                }
            }
        }
        finally
        {
            if (added)
            {
                destinationDir.DangerousRelease();
            }
        }
    }

    /// <summary>A directory handle whose location was verified.</summary>
    private sealed class Dir(SafeFileHandle handle, string path) : IDirHandle
    {
        public string Path { get; } = path;

        public SafeFileHandle Handle { get; } = handle;

        public void Dispose() => Handle.Dispose();

        public EntryStat Self() => StatOf(Handle);

        public List<RawEntry> Entries()
        {
            var entries = new List<RawEntry>();
            var buffer = new byte[64 * 1024];
            var infoClass = FileFullDirectoryRestartInfo;
            fixed (byte* b = buffer)
            {
                while (true)
                {
                    if (GetFileInformationByHandleEx(Handle, infoClass, b, (uint)buffer.Length) == 0)
                    {
                        var err = Marshal.GetLastPInvokeError();
                        if (err == ErrorNoMoreFiles)
                        {
                            break;
                        }
                        throw Error(err, Path);
                    }
                    infoClass = FileFullDirectoryInfo;
                    var offset = 0;
                    while (true)
                    {
                        var entry = b + offset;
                        var next = *(uint*)entry;
                        var size = *(long*)(entry + 40);
                        var attributes = *(uint*)(entry + 56);
                        var nameLength = *(uint*)(entry + 60);
                        var tag = *(uint*)(entry + 64); // EaSize holds the reparse tag for reparse points.
                        var name = new string((char*)(entry + 68), 0, (int)nameLength / 2);
                        if (name is not "." and not "..")
                        {
                            var kind = KindFrom(attributes, tag);
                            entries.Add(new RawEntry(name, kind, kind == EntryKind.File ? size : 0));
                        }
                        if (next == 0)
                        {
                            break;
                        }
                        offset += (int)next;
                    }
                }
            }
            return entries;
        }

        /// <summary>Opens a child relative to this handle and verifies where it landed.</summary>
        private SafeFileHandle Child(string name, uint access, uint disposition, uint options, out bool created, out uint attributes, out uint tag, uint share = ShareAll)
        {
            var h = NtOpen(Handle, name, access, disposition, options, out created, share);
            try
            {
                (attributes, tag) = Tag(h);
                if (!IsSurrogate(attributes, tag))
                {
                    Verify(h, PathRules.Join(Path, name));
                }
            }
            catch
            {
                if (created)
                {
                    try
                    {
                        DeleteThrough(h);
                    }
                    catch (IOException)
                    {
                    }
                }
                h.Dispose();
                throw;
            }
            return h;
        }

        public IDirHandle OpenDir(string name)
        {
            var path = PathRules.Join(Path, name);
            var h = Child(name, FileListDirectory, FileOpen, 0, out _, out var attributes, out var tag);
            if (IsSurrogate(attributes, tag))
            {
                h.Dispose();
                throw new RejectedException(ErrorCode.RaceDetected, $"{path} became a link");
            }
            if ((attributes & AttrDirectory) == 0)
            {
                h.Dispose();
                throw NativeIOException.Of(OsErrorKind.NotDirectory, $"not a directory ({path})");
            }
            return new Dir(h, path);
        }

        public EntryStat? Stat(string name)
        {
            SafeFileHandle h;
            try
            {
                h = NtOpen(Handle, name, 0, FileOpen, 0, out _);
            }
            catch (NativeIOException e) when (Missing(e))
            {
                return null;
            }
            catch (NativeIOException e) when (e.Native is 5 or 32)
            {
                // Access denied or a sharing violation: fall back to asking by path.
                return Instance.Lstat(PathRules.Join(Path, name));
            }
            using (h)
            {
                return StatOf(h);
            }
        }

        public SafeFileHandle OpenFile(string name, FileFlags flags, uint mode, out EntryStat st)
        {
            var path = PathRules.Join(Path, name);
            uint access = 0;
            if ((flags & FileFlags.Read) != 0)
            {
                access |= GenericRead;
            }
            if ((flags & (FileFlags.Write | FileFlags.Append)) != 0)
            {
                access |= GenericWrite;
            }
            var create = (flags & FileFlags.Create) != 0;
            var disposition = create ? FileCreate : FileOpen;
            if (create)
            {
                // Lets a file created here be removed again through its handle if it turns out wrong.
                access |= Delete;
            }
            // Without delete sharing nobody can remove or rename the opened name while the handle is
            // open: removing a hard link right after the open would otherwise lower the link count
            // read below to 1 while the file keeps its name outside the root (spec 8). NTFS checks
            // delete sharing per name, so the file's other names stay removable; that only leaves
            // the file with this one.
            var inPlace = (flags & (FileFlags.Write | FileFlags.Append)) != 0 && (flags & FileFlags.ShareDelete) == 0;
            var h = Child(name, access, disposition, 0, out var created, out var attributes, out var tag, inPlace ? ShareReadWrite : ShareAll);
            try
            {
                if (IsSurrogate(attributes, tag))
                {
                    throw new RejectedException(ErrorCode.RaceDetected, $"{path} became a link");
                }
                if ((attributes & AttrDirectory) != 0)
                {
                    throw NativeIOException.Of(OsErrorKind.IsDirectory, $"is a directory ({path})");
                }
                st = StatOf(h);
            }
            catch
            {
                if (created)
                {
                    try
                    {
                        DeleteThrough(h);
                    }
                    catch (IOException)
                    {
                    }
                }
                h.Dispose();
                throw;
            }
            return h;
        }

        // In-place opens deny delete sharing, so the name cannot go away while the handle is open.
        public bool StillNamed(string name, SafeFileHandle file) => true;

        public void Mkdir(string name, uint mode)
        {
            using var h = Child(name, FileListDirectory | Delete, FileCreate, FileDirectoryFile, out _, out _, out _);
        }

        public void Unlink(string name)
        {
            using var h = Child(name, Delete, FileOpen, 0, out _, out var attributes, out var tag);
            if ((attributes & AttrDirectory) != 0 && !IsSurrogate(attributes, tag))
            {
                throw NativeIOException.Of(OsErrorKind.IsDirectory, $"is a directory ({PathRules.Join(Path, name)})");
            }
            DeleteThrough(h);
        }

        public void Rmdir(string name)
        {
            using var h = Child(name, Delete, FileOpen, 0, out _, out var attributes, out var tag);
            if ((attributes & AttrDirectory) == 0 || IsSurrogate(attributes, tag))
            {
                throw NativeIOException.Of(OsErrorKind.NotDirectory, $"not a directory ({PathRules.Join(Path, name)})");
            }
            DeleteThrough(h);
        }

        public void Rename(string name, IDirHandle destination, string destinationName, bool replace)
        {
            using var h = Child(name, Delete, FileOpen, 0, out _, out _, out _);
            RenameThrough(h, ((Dir)destination).Handle, destinationName, replace);
        }

        public void Fsync()
        {
            // NTFS has no directory fsync; the rename is journaled.
        }
    }
}
