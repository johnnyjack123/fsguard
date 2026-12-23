using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Fsguard.Platform;

/// <summary>Flag values and errno numbers, which differ between Linux, its architectures and macOS.</summary>
internal sealed class PosixConstants
{
    public static readonly PosixConstants Current = Create();

    public int OCreat, OExcl, OTrunc, OAppend, ODirectory, ONoFollow, OCloexec, OPath, OSymlink, OEvtOnly;
    public int AtFdCwd, AtSymlinkNoFollow, AtRemoveDir, AtEmptyPath;
    public int ENoEnt = 2, EExist = 17, EXDev = 18, ENotDir = 20, EIsDir = 21, EInval = 22, EMLink = 31;
    public int ENotEmpty, ELoop, ENoSys, ENotSup, EOpNotSupp;

    private static PosixConstants Create()
    {
        if (OperatingSystem.IsMacOS())
        {
            return new PosixConstants
            {
                OCreat = 0x200,
                OExcl = 0x800,
                OTrunc = 0x400,
                OAppend = 0x8,
                ODirectory = 0x100000,
                ONoFollow = 0x100,
                OCloexec = 0x1000000,
                OSymlink = 0x200000,
                OEvtOnly = 0x8000,
                AtFdCwd = -2,
                AtSymlinkNoFollow = 0x20,
                AtRemoveDir = 0x80,
                ENotEmpty = 66,
                ELoop = 62,
                ENoSys = 78,
                ENotSup = 45,
                EOpNotSupp = 102,
            };
        }
        // Linux: arm, arm64 and powerpc override O_DIRECTORY/O_NOFOLLOW from the generic values.
        var arch = RuntimeInformation.ProcessArchitecture;
        var armLike = arch is Architecture.Arm or Architecture.Arm64 or Architecture.Armv6 or Architecture.Ppc64le;
        return new PosixConstants
        {
            OCreat = 0x40,
            OExcl = 0x80,
            OTrunc = 0x200,
            OAppend = 0x400,
            ODirectory = armLike ? 0x4000 : 0x10000,
            ONoFollow = armLike ? 0x8000 : 0x20000,
            OCloexec = 0x80000,
            OPath = 0x200000,
            AtFdCwd = -100,
            AtSymlinkNoFollow = 0x100,
            AtRemoveDir = 0x200,
            AtEmptyPath = 0x1000,
            ENotEmpty = 39,
            ELoop = 40,
            ENoSys = 38,
            ENotSup = 95,
            EOpNotSupp = 95,
        };
    }
}

/// <summary>libc entry points. The library name is mapped per OS by the resolver in the static constructor.</summary>
internal static unsafe partial class Libc
{
    private const string Lib = "fsguard-libc";

    private static readonly bool MacX64 = OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.X64;

    static Libc()
    {
        NativeLibrary.SetDllImportResolver(typeof(Libc).Assembly, Resolve);
    }

    private static nint Resolve(string name, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (name != Lib)
        {
            return 0;
        }
        if (OperatingSystem.IsMacOS())
        {
            return NativeLibrary.Load("/usr/lib/libSystem.B.dylib");
        }
        foreach (var candidate in new[] { "libc.so.6", "libc.so" })
        {
            if (NativeLibrary.TryLoad(candidate, out var handle))
            {
                return handle;
            }
        }
        return 0;
    }

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int openat(int dirfd, byte* path, int flags, uint mode);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int close(int fd);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int dup(int fd);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial long lseek(int fd, long offset, int whence);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int mkdirat(int dirfd, byte* path, uint mode);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int unlinkat(int dirfd, byte* path, int flags);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int renameat(int olddirfd, byte* oldpath, int newdirfd, byte* newpath);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int renameat2(int olddirfd, byte* oldpath, int newdirfd, byte* newpath, uint flags);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int renameatx_np(int olddirfd, byte* oldpath, int newdirfd, byte* newpath, uint flags);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int linkat(int olddirfd, byte* oldpath, int newdirfd, byte* newpath, int flags);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int fsync(int fd);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int fchmod(int fd, uint mode);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial uint umask(uint mask);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial byte* realpath(byte* path, byte* resolved);

    [LibraryImport(Lib)]
    public static partial void free(void* p);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int statx(int dirfd, byte* path, int flags, uint mask, byte* buffer);

    [LibraryImport(Lib, EntryPoint = "fstatat", SetLastError = true)]
    private static partial int fstatat_arm(int dirfd, byte* path, byte* buffer, int flags);

    [LibraryImport(Lib, EntryPoint = "fstatat$INODE64", SetLastError = true)]
    private static partial int fstatat_x64(int dirfd, byte* path, byte* buffer, int flags);

    public static int fstatat(int dirfd, byte* path, byte* buffer, int flags) =>
        MacX64 ? fstatat_x64(dirfd, path, buffer, flags) : fstatat_arm(dirfd, path, buffer, flags);

    [LibraryImport(Lib, EntryPoint = "fstat", SetLastError = true)]
    private static partial int fstat_arm(int fd, byte* buffer);

    [LibraryImport(Lib, EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static partial int fstat_x64(int fd, byte* buffer);

    public static int fstat(int fd, byte* buffer) => MacX64 ? fstat_x64(fd, buffer) : fstat_arm(fd, buffer);

    [LibraryImport(Lib, EntryPoint = "fdopendir", SetLastError = true)]
    private static partial nint fdopendir_std(int fd);

    [LibraryImport(Lib, EntryPoint = "fdopendir$INODE64", SetLastError = true)]
    private static partial nint fdopendir_x64(int fd);

    public static nint fdopendir(int fd) => MacX64 ? fdopendir_x64(fd) : fdopendir_std(fd);

    [LibraryImport(Lib, EntryPoint = "readdir", SetLastError = true)]
    private static partial byte* readdir_std(nint dir);

    [LibraryImport(Lib, EntryPoint = "readdir$INODE64", SetLastError = true)]
    private static partial byte* readdir_x64(nint dir);

    public static byte* readdir(nint dir) => MacX64 ? readdir_x64(dir) : readdir_std(dir);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int closedir(nint dir);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int getattrlist(byte* path, void* attrList, void* attrBuf, nuint attrBufSize, uint options);

    // syscall and prctl are variadic; Linux passes variadic integers in registers, so a fixed
    // signature works there. They are only used on Linux.
    [LibraryImport(Lib, SetLastError = true)]
    public static partial nint syscall(nint number, nint a1, nint a2, nint a3);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int prctl(int option, nuint a2, nuint a3, nuint a4, nuint a5);

    public static int Errno => Marshal.GetLastPInvokeError();

    /// <summary>A NUL-terminated UTF-8 copy of a string for the native calls.</summary>
    public static byte[] Z(string s)
    {
        var bytes = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, 0, s.Length, bytes, 0);
        return bytes;
    }

    public static string FromZ(byte* p)
    {
        var len = 0;
        while (p[len] != 0)
        {
            len++;
        }
        return Encoding.UTF8.GetString(p, len);
    }
}

/// <summary>
/// POSIX backend (level "race-free"): every operation acts relative to directory descriptors opened
/// from the root one component at a time with O_NOFOLLOW, so no link can redirect it.
/// </summary>
internal sealed unsafe class PosixBackend : IBackend
{
    public static readonly PosixBackend Instance = new();

    private static readonly PosixConstants C = PosixConstants.Current;
    private static readonly bool MacArm = OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
    private static readonly Lazy<uint> Umask = new(ReadUmask);

    public string Platform => OperatingSystem.IsMacOS() ? "macos" : "linux";

    private static uint ReadUmask()
    {
        var old = Libc.umask(0x12);
        Libc.umask(old);
        return old;
    }

    internal static NativeIOException Error(int errno, string? path)
    {
        var kind = OsErrorKind.Other;
        if (errno == C.ENoEnt)
        {
            kind = OsErrorKind.NotFound;
        }
        else if (errno == C.EExist)
        {
            kind = OsErrorKind.Exists;
        }
        else if (errno == C.EIsDir)
        {
            kind = OsErrorKind.IsDirectory;
        }
        else if (errno == C.ENotDir)
        {
            kind = OsErrorKind.NotDirectory;
        }
        else if (errno == C.ENotEmpty)
        {
            kind = OsErrorKind.NotEmpty;
        }
        else if (errno == C.EXDev)
        {
            kind = OsErrorKind.CrossDevice;
        }
        else if (errno == C.ELoop)
        {
            kind = OsErrorKind.Loop;
        }
        var message = Marshal.GetPInvokeErrorMessage(errno);
        return new NativeIOException(kind, errno, path is null ? message : $"{message} ({path})");
    }

    private static NativeIOException LastError(string? path = null) => Error(Libc.Errno, path);

    // ---------------------------------------------------------------------------------------------
    // stat

    private static EntryStat ParseStat(byte* b)
    {
        uint mode;
        long size, nlink, sec, nsec;
        ulong dev, ino;
        if (OperatingSystem.IsMacOS())
        {
            // struct stat with 64-bit inodes: dev i32 @0, mode u16 @4, nlink u16 @6, ino u64 @8,
            // mtimespec @48, size @96.
            dev = (ulong)*(int*)b;
            mode = *(ushort*)(b + 4);
            nlink = *(ushort*)(b + 6);
            ino = *(ulong*)(b + 8);
            sec = *(long*)(b + 48);
            nsec = *(long*)(b + 56);
            size = *(long*)(b + 96);
        }
        else
        {
            // struct statx: nlink u32 @16, mode u16 @28, ino u64 @32, size u64 @40, mtime @112,
            // dev_major @136, dev_minor @140. The layout is the same on every architecture.
            nlink = *(uint*)(b + 16);
            mode = *(ushort*)(b + 28);
            ino = *(ulong*)(b + 32);
            size = *(long*)(b + 40);
            sec = *(long*)(b + 112);
            nsec = *(uint*)(b + 120);
            dev = ((ulong)*(uint*)(b + 136) << 32) | *(uint*)(b + 140);
        }
        var kind = (mode & 0xF000) switch
        {
            0x8000 => EntryKind.File,
            0x4000 => EntryKind.Dir,
            0xA000 => EntryKind.Link,
            _ => EntryKind.Other,
        };
        var modified = DateTimeOffset.FromUnixTimeSeconds(sec).AddTicks(nsec / 100);
        return new EntryStat(kind, kind == EntryKind.File ? size : 0, nlink, modified, (mode & 0x80) == 0, mode, dev, ino);
    }

    private const int StatBufferSize = 512;

    /// <summary>fstatat/statx of <paramref name="name"/> relative to <paramref name="dirfd"/>; null if missing.</summary>
    internal static EntryStat? StatAt(int dirfd, string name, bool follow)
    {
        var buffer = stackalloc byte[StatBufferSize];
        var z = Libc.Z(name);
        int rc;
        fixed (byte* p = z)
        {
            if (OperatingSystem.IsMacOS())
            {
                rc = Libc.fstatat(dirfd, p, buffer, follow ? 0 : C.AtSymlinkNoFollow);
            }
            else
            {
                rc = Libc.statx(dirfd, p, follow ? 0 : C.AtSymlinkNoFollow, 0x7ff, buffer);
            }
        }
        if (rc != 0)
        {
            var errno = Libc.Errno;
            if (errno == C.ENoEnt || errno == C.ENotDir || (follow && errno == C.ELoop))
            {
                return null;
            }
            throw Error(errno, name);
        }
        return ParseStat(buffer);
    }

    internal static EntryStat StatFd(int fd)
    {
        var buffer = stackalloc byte[StatBufferSize];
        int rc;
        if (OperatingSystem.IsMacOS())
        {
            rc = Libc.fstat(fd, buffer);
        }
        else
        {
            var empty = stackalloc byte[1];
            empty[0] = 0;
            rc = Libc.statx(fd, empty, C.AtEmptyPath | C.AtSymlinkNoFollow, 0x7ff, buffer);
        }
        if (rc != 0)
        {
            throw LastError();
        }
        return ParseStat(buffer);
    }

    public EntryStat? Lstat(string path) => StatAt(C.AtFdCwd, path, follow: false);

    public EntryStat? StatFollow(string path) => StatAt(C.AtFdCwd, path, follow: true);

    // ---------------------------------------------------------------------------------------------
    // Canonical paths

    public string Canonical(string path)
    {
        var z = Libc.Z(path);
        string resolved;
        fixed (byte* p = z)
        {
            var r = Libc.realpath(p, null);
            if (r == null)
            {
                throw LastError(path);
            }
            try
            {
                resolved = Libc.FromZ(r);
            }
            finally
            {
                Libc.free(r);
            }
        }
        if (!OperatingSystem.IsMacOS())
        {
            return resolved;
        }
        // Take the stored spelling of every component: the default macOS volumes ignore case.
        var parts = resolved.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var current = "";
        foreach (var part in parts)
        {
            var candidate = current + "/" + part;
            current = current + "/" + (StoredName(candidate) ?? part);
        }
        return current.Length == 0 ? "/" : current;
    }

    public string CanonicalEntry(string path)
    {
        if (!OperatingSystem.IsMacOS())
        {
            return path;
        }
        var (parent, _) = PathRules.SplitParent(path);
        var stored = StoredName(path);
        return stored is null ? path : PathRules.Join(parent, stored);
    }

    /// <summary>macOS: the name stored in the directory for an entry, without following a final link.</summary>
    private static string? StoredName(string path)
    {
        // struct attrlist { u16 bitmapcount; u16 reserved; u32 common, vol, dir, file, fork; }
        var attrList = stackalloc uint[6];
        attrList[0] = 5; // bitmapcount = ATTR_BIT_MAP_COUNT, reserved = 0
        attrList[1] = 0x1; // ATTR_CMN_NAME
        attrList[2] = attrList[3] = attrList[4] = attrList[5] = 0;
        var buffer = stackalloc byte[4096];
        var z = Libc.Z(path);
        fixed (byte* p = z)
        {
            if (Libc.getattrlist(p, attrList, buffer, 4096, 0x1 /* FSOPT_NOFOLLOW */) != 0)
            {
                return null;
            }
        }
        // u32 length, then attrreference_t { i32 offset; u32 length } relative to itself.
        var reference = buffer + 4;
        var offset = *(int*)reference;
        var length = *(uint*)(reference + 4);
        if (length == 0)
        {
            return null;
        }
        var name = reference + offset;
        var n = (int)length;
        while (n > 0 && name[n - 1] == 0)
        {
            n--;
        }
        return Encoding.UTF8.GetString(name, n);
    }

    public IDirHandle OpenTrustedDir(string path)
    {
        var z = Libc.Z(path);
        int fd;
        fixed (byte* p = z)
        {
            fd = Libc.openat(C.AtFdCwd, p, C.ODirectory | C.OCloexec, 0);
        }
        if (fd < 0)
        {
            throw LastError(path);
        }
        return new Dir(fd, path);
    }

    public SafeFileHandle OpenNullDevice(bool write)
    {
        var z = Libc.Z("/dev/null");
        int fd;
        fixed (byte* p = z)
        {
            fd = Libc.openat(C.AtFdCwd, p, (write ? 2 : 0) | C.OCloexec, 0);
        }
        if (fd < 0)
        {
            throw LastError("/dev/null");
        }
        return new SafeFileHandle(fd, ownsHandle: true);
    }

    public void SetMode(SafeFileHandle handle, uint mode)
    {
        var added = false;
        handle.DangerousAddRef(ref added);
        try
        {
            if (Libc.fchmod((int)handle.DangerousGetHandle(), mode & 0xFFF) != 0)
            {
                throw LastError();
            }
        }
        finally
        {
            if (added)
            {
                handle.DangerousRelease();
            }
        }
    }

    private static bool IsLinkAt(int dirfd, string name)
    {
        try
        {
            return StatAt(dirfd, name, follow: false) is { Kind: EntryKind.Link };
        }
        catch (NativeIOException)
        {
            return false;
        }
    }

    /// <summary>An opened directory reached without following links.</summary>
    private sealed class Dir(int fd, string path) : IDirHandle
    {
        private int fd = fd;

        public string Path { get; } = path;

        public int Fd => fd;

        public void Dispose()
        {
            var f = Interlocked.Exchange(ref fd, -1);
            if (f >= 0)
            {
                Libc.close(f);
            }
        }

        public List<RawEntry> Entries()
        {
            var entries = new List<RawEntry>();
            var copy = Libc.dup(fd);
            if (copy < 0)
            {
                throw LastError(Path);
            }

            // A dup shares the file offset, so an earlier listing through this handle would leave
            // the new stream at the end of the directory.
            if (Libc.lseek(copy, 0, 0) < 0)
            {
                var err = LastError(Path);
                Libc.close(copy);
                throw err;
            }
            var dir = Libc.fdopendir(copy);
            if (dir == 0)
            {
                var err = LastError(Path);
                Libc.close(copy);
                throw err;
            }
            try
            {
                // d_name follows d_ino, d_off/d_seekoff, d_reclen (and on macOS d_namlen) and d_type.
                var nameOffset = OperatingSystem.IsMacOS() ? 21 : 19;
                var names = new List<string>();
                while (true)
                {
                    var entry = Libc.readdir(dir);
                    if (entry == null)
                    {
                        var errno = Libc.Errno;
                        if (errno != 0)
                        {
                            throw Error(errno, Path);
                        }
                        break;
                    }
                    var name = Libc.FromZ(entry + nameOffset);
                    if (name is not "." and not "..")
                    {
                        names.Add(name);
                    }
                }
                foreach (var name in names)
                {
                    var st = StatAt(fd, name, follow: false);
                    if (st is { } s)
                    {
                        entries.Add(new RawEntry(name, s.Kind, s.Kind == EntryKind.File ? s.Size : 0));
                    }
                }
            }
            finally
            {
                Libc.closedir(dir);
            }
            return entries;
        }

        public IDirHandle OpenDir(string name)
        {
            var z = Libc.Z(name);
            int child;
            fixed (byte* p = z)
            {
                child = Libc.openat(fd, p, C.ODirectory | C.OCloexec | C.ONoFollow, 0);
            }
            if (child < 0)
            {
                var errno = Libc.Errno;
                if ((errno == C.ELoop || errno == C.ENotDir || errno == C.EMLink) && IsLinkAt(fd, name))
                {
                    throw new RejectedException(ErrorCode.RaceDetected, $"{PathRules.Join(Path, name)} became a link");
                }
                throw Error(errno, PathRules.Join(Path, name));
            }
            return new Dir(child, PathRules.Join(Path, name));
        }

        public EntryStat? Stat(string name) => StatAt(fd, name, follow: false);

        public SafeFileHandle OpenFile(string name, FileFlags flags, uint mode)
        {
            var path = PathRules.Join(Path, name);
            var create = (flags & FileFlags.Create) != 0;
            if (!create)
            {
                // Refuse FIFOs and devices before opening, so the open cannot block on them.
                var before = StatAt(fd, name, follow: false);
                if (before is { Kind: EntryKind.Dir })
                {
                    throw NativeIOException.Of(OsErrorKind.IsDirectory, $"is a directory ({path})");
                }
                if (before is { Kind: EntryKind.Other })
                {
                    throw new RejectedException(ErrorCode.IoError, "not a regular file");
                }
            }
            var read = (flags & FileFlags.Read) != 0;
            var write = (flags & (FileFlags.Write | FileFlags.Append)) != 0;
            var native = read && write ? 2 : write ? 1 : 0;
            if ((flags & FileFlags.Append) != 0)
            {
                native |= C.OAppend;
            }
            if (create)
            {
                native |= C.OCreat | C.OExcl;
            }
            // O_TRUNC only on existing files: Landlock checks it as TRUNCATE even on a new file.
            if ((flags & FileFlags.Truncate) != 0 && !create)
            {
                native |= C.OTrunc;
            }
            native |= C.ONoFollow | C.OCloexec;
            var z = Libc.Z(name);
            int file;
            fixed (byte* p = z)
            {
                file = Libc.openat(fd, p, native, mode);
            }
            if (file < 0)
            {
                var errno = Libc.Errno;
                if ((errno == C.ELoop || errno == C.EMLink || errno == C.EExist) && IsLinkAt(fd, name))
                {
                    throw new RejectedException(ErrorCode.RaceDetected, $"{path} became a link");
                }
                throw Error(errno, path);
            }
            var handle = new SafeFileHandle(file, ownsHandle: true);
            try
            {
                var st = StatFd(file);
                if (st.Kind == EntryKind.Dir)
                {
                    throw NativeIOException.Of(OsErrorKind.IsDirectory, $"is a directory ({path})");
                }
                if (st.Kind != EntryKind.File)
                {
                    throw new RejectedException(ErrorCode.IoError, "not a regular file");
                }
                if (create && MacArm)
                {
                    // Apple's arm64 ABI passes variadic arguments on the stack, so openat could
                    // not see the mode; set it explicitly on the new file.
                    Libc.fchmod(file, mode & ~Umask.Value & 0xFFF);
                }
            }
            catch
            {
                handle.Dispose();
                throw;
            }
            return handle;
        }

        public void Mkdir(string name)
        {
            var z = Libc.Z(name);
            fixed (byte* p = z)
            {
                if (Libc.mkdirat(fd, p, 0x1FF) != 0)
                {
                    throw LastError(PathRules.Join(Path, name));
                }
            }
        }

        public void Unlink(string name)
        {
            var z = Libc.Z(name);
            fixed (byte* p = z)
            {
                if (Libc.unlinkat(fd, p, 0) != 0)
                {
                    var errno = Libc.Errno;
                    // Linux reports EISDIR, macOS EPERM for a directory.
                    if (errno != C.EIsDir && StatAt(fd, name, follow: false) is { Kind: EntryKind.Dir })
                    {
                        throw Error(C.EIsDir, PathRules.Join(Path, name));
                    }
                    throw Error(errno, PathRules.Join(Path, name));
                }
            }
        }

        public void Rmdir(string name)
        {
            var z = Libc.Z(name);
            fixed (byte* p = z)
            {
                if (Libc.unlinkat(fd, p, C.AtRemoveDir) != 0)
                {
                    var errno = Libc.Errno;
                    if (errno == C.EExist)
                    {
                        errno = C.ENotEmpty;
                    }
                    throw Error(errno, PathRules.Join(Path, name));
                }
            }
        }

        public void Rename(string name, IDirHandle destination, string destinationName, bool replace)
        {
            var dst = (Dir)destination;
            var src = Libc.Z(name);
            var dn = Libc.Z(destinationName);
            fixed (byte* s = src)
            fixed (byte* d = dn)
            {
                if (replace)
                {
                    if (Libc.renameat(fd, s, dst.fd, d) != 0)
                    {
                        throw LastError(PathRules.Join(dst.Path, destinationName));
                    }
                    return;
                }
                RenameNoReplace(fd, s, name, dst.fd, d, destinationName, dst.Path);
            }
        }

        public void Fsync()
        {
            // Some file systems refuse fsync on directories; the data itself is already synced.
            Libc.fsync(fd);
        }
    }

    private static void RenameNoReplace(int srcFd, byte* src, string srcName, int dstFd, byte* dst, string dstName, string dstDir)
    {
        var target = PathRules.Join(dstDir, dstName);
        int rc;
        try
        {
            rc = OperatingSystem.IsMacOS()
                ? Libc.renameatx_np(srcFd, src, dstFd, dst, 0x4 /* RENAME_EXCL */)
                : Libc.renameat2(srcFd, src, dstFd, dst, 0x1 /* RENAME_NOREPLACE */);
        }
        catch (EntryPointNotFoundException)
        {
            rc = -1;
            Marshal.SetLastPInvokeError(C.ENoSys);
        }
        if (rc == 0)
        {
            return;
        }
        var errno = Libc.Errno;
        if (errno != C.EInval && errno != C.ENoSys && errno != C.ENotSup && errno != C.EOpNotSupp)
        {
            throw Error(errno, target);
        }
        // No atomic primitive: a hard link fails if the target exists, which keeps files safe.
        var st = StatAt(srcFd, srcName, follow: false) ?? throw Error(C.ENoEnt, srcName);
        if (st.Kind != EntryKind.Dir)
        {
            if (Libc.linkat(srcFd, src, dstFd, dst, 0) == 0)
            {
                if (Libc.unlinkat(srcFd, src, 0) != 0)
                {
                    throw LastError(srcName);
                }
                return;
            }
            if (Libc.Errno == C.EExist)
            {
                throw Error(C.EExist, target);
            }
        }
        if (StatAt(dstFd, dstName, follow: false) is not null)
        {
            throw Error(C.EExist, target);
        }
        if (Libc.renameat(srcFd, src, dstFd, dst) != 0)
        {
            throw LastError(target);
        }
    }

    /// <summary>Opens a path with O_PATH for Landlock rules; -1 if it cannot be opened.</summary>
    internal static int OpenPath(string path)
    {
        var z = Libc.Z(path);
        fixed (byte* p = z)
        {
            return Libc.openat(C.AtFdCwd, p, C.OPath | C.OCloexec, 0);
        }
    }
}
