using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Fsguard.Platform;

/// <summary>Flag values and errno numbers, which differ between Linux, its architectures and macOS.</summary>
internal sealed class PosixConstants
{
    public static readonly PosixConstants Current = Create();

    public int OCreat, OExcl, OTrunc, OAppend, ODirectory, ONoFollow, OCloexec, OPath, OSymlink, OEvtOnly, ONonBlock;
    public int AtFdCwd, AtSymlinkNoFollow, AtRemoveDir, AtEmptyPath;
    public int ENoEnt = 2, ENxio = 6, EExist = 17, EXDev = 18, ENotDir = 20, EIsDir = 21, EInval = 22, EMLink = 31;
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
                ONonBlock = 0x4,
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
            ONonBlock = 0x800,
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
    public static partial nint readlink(byte* path, byte* buffer, nuint size);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int fsync(int fd);

    [LibraryImport(Lib, SetLastError = true)]
    public static partial int mkfifo(byte* path, uint mode);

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

    [LibraryImport(Lib, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int fcntl_ptr(int fd, int cmd, byte* arg);

    // Apple's arm64 ABI passes variadic arguments on the stack while a fixed signature passes them
    // in registers: six padding arguments fill x2..x7, so the real argument lands in the first
    // stack slot, where fcntl's va_arg reads it.
    [LibraryImport(Lib, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int fcntl_ptr_apple_arm64(int fd, int cmd, nint p2, nint p3, nint p4, nint p5, nint p6, nint p7, byte* arg);

    public static int fcntl(int fd, int cmd, byte* arg) =>
        OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? fcntl_ptr_apple_arm64(fd, cmd, 0, 0, 0, 0, 0, 0, arg)
            : fcntl_ptr(fd, cmd, arg);

    [LibraryImport(Lib, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int fcntl_int(int fd, int cmd, nint arg);

    [LibraryImport(Lib, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int fcntl_int_apple_arm64(int fd, int cmd, nint p2, nint p3, nint p4, nint p5, nint p6, nint p7, nint arg);

    public static int FcntlInt(int fd, int cmd, int arg) =>
        OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? fcntl_int_apple_arm64(fd, cmd, 0, 0, 0, 0, 0, 0, arg)
            : fcntl_int(fd, cmd, arg);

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
        var mountRoot = false;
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
            // struct statx: attributes u64 @8, nlink u32 @16, mode u16 @28, ino u64 @32, size u64
            // @40, attributes_mask u64 @56, mtime @112, dev_major @136, dev_minor @140. The layout
            // is the same on every architecture.
            var attributes = *(ulong*)(b + 8);
            var attributesMask = *(ulong*)(b + 56);
            mountRoot = (attributesMask & StatxAttrMountRoot) != 0 && (attributes & StatxAttrMountRoot) != 0;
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
        return new EntryStat(kind, kind == EntryKind.File ? size : 0, nlink, modified, (mode & 0x80) == 0, mode, dev, ino, 0, mountRoot);
    }

    private const ulong StatxAttrMountRoot = 0x2000;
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

    public EntryStat StatHandle(SafeFileHandle handle)
    {
        var added = false;
        handle.DangerousAddRef(ref added);
        try
        {
            return StatFd((int)handle.DangerousGetHandle());
        }
        finally
        {
            if (added)
            {
                handle.DangerousRelease();
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Canonical paths and stored names

    private static string RealPath(string path)
    {
        var z = Libc.Z(path);
        fixed (byte* p = z)
        {
            var r = Libc.realpath(p, null);
            if (r == null)
            {
                throw LastError(path);
            }
            try
            {
                return Libc.FromZ(r);
            }
            finally
            {
                Libc.free(r);
            }
        }
    }

    /// <summary>
    /// macOS: <c>fcntl(F_GETPATH)</c> on a non-blocking descriptor, which also maps firmlinked
    /// paths such as <c>/System/Volumes/Data/private/var/…</c> to <c>/private/var/…</c> (spec 4.3).
    /// </summary>
    private static string? GetPath(string path)
    {
        var z = Libc.Z(path);
        int fd;
        fixed (byte* p = z)
        {
            fd = Libc.openat(C.AtFdCwd, p, C.ONonBlock | C.OCloexec, 0);
        }
        if (fd < 0)
        {
            return null;
        }
        try
        {
            var buffer = stackalloc byte[1024 + 1];
            buffer[1024] = 0;
            return Libc.fcntl(fd, 50 /* F_GETPATH */, buffer) == 0 ? Libc.FromZ(buffer) : null;
        }
        finally
        {
            Libc.close(fd);
        }
    }

    public string Canonical(string path)
    {
        if (OperatingSystem.IsMacOS())
        {
            var resolved = GetPath(path) ?? RealPath(path);
            // F_GETPATH keeps the spelling the vnode was first looked up with; take the stored
            // spelling of every component (directories have no hard links, so ATTR_CMN_NAME is
            // the one name of each).
            var parts = resolved.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var current = "";
            foreach (var part in parts)
            {
                var candidate = current + "/" + part;
                current = current + "/" + (AttrName(candidate) ?? part);
            }
            return current.Length == 0 ? "/" : current;
        }
        var real = RealPath(path);
        var comps = real.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var dir = "/";
        foreach (var comp in comps)
        {
            var stored = StoredName(dir, comp) ?? comp;
            dir = dir == "/" ? "/" + stored : dir + "/" + stored;
        }
        return dir;
    }

    public string? StoredName(string dir, string name)
    {
        var path = dir == "/" ? "/" + name : dir + "/" + name;
        EntryStat st;
        try
        {
            if (Lstat(path) is not { } s)
            {
                return null;
            }
            st = s;
        }
        catch (NativeIOException)
        {
            return null;
        }
        if (OperatingSystem.IsLinux() && !MayAlias(dir, name, st))
        {
            // A case- and normalization-sensitive directory reaches an entry only by its own name.
            return name;
        }
        return FindStored(dir, name, st) ?? name;
    }

    /// <summary>
    /// Linux: whether the directory reaches entries through other spellings (casefold directories,
    /// vfat, exfat, cifs …), probed by looking up a case or normalization variant of the name.
    /// </summary>
    private static bool MayAlias(string dir, string name, EntryStat st)
    {
        var variants = new List<string>();
        var toggled = ToggleCase(name);
        if (toggled is not null)
        {
            variants.Add(toggled);
        }
        var nfd = UnicodeFold.Nfd(name);
        if (nfd != name)
        {
            variants.Add(nfd);
        }
        var nfc = UnicodeFold.Nfc(name);
        if (nfc != name)
        {
            variants.Add(nfc);
        }
        if (variants.Count == 0)
        {
            // No variant to probe with; only names outside ASCII can still have aliases (full case
            // foldings such as ligatures), so look those up in the directory.
            return name.Any(c => c >= 0x80);
        }
        foreach (var variant in variants)
        {
            try
            {
                if (StatAt(C.AtFdCwd, (dir == "/" ? "/" : dir + "/") + variant, follow: false) is { } v && v.SameObject(st))
                {
                    return true;
                }
            }
            catch (NativeIOException)
            {
            }
        }
        return false;
    }

    private static string? ToggleCase(string name)
    {
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            var upper = char.ToUpperInvariant(c);
            var lower = char.ToLowerInvariant(c);
            if (upper != c || lower != c)
            {
                var chars = name.ToCharArray();
                chars[i] = upper != c ? upper : lower;
                return new string(chars);
            }
        }
        return null;
    }

    /// <summary>The directory entry that is the same object as <paramref name="st"/>, preferring a leniently equal name.</summary>
    private static string? FindStored(string dir, string name, EntryStat st)
    {
        int fd;
        var z = Libc.Z(dir);
        fixed (byte* p = z)
        {
            fd = Libc.openat(C.AtFdCwd, p, C.ODirectory | C.OCloexec | C.ONonBlock, 0);
        }
        if (fd < 0)
        {
            return null;
        }
        try
        {
            using var d = new Dir(fd, dir);
            fd = -1;
            var names = d.Names();
            var folded = UnicodeFold.Fold(name);
            string? byInode = null;
            foreach (var entry in names)
            {
                var lenient = entry == name || UnicodeFold.Fold(entry) == folded;
                if (!lenient && byInode is not null)
                {
                    continue;
                }
                EntryStat? es;
                try
                {
                    es = StatAt(d.Fd, entry, follow: false);
                }
                catch (NativeIOException)
                {
                    continue;
                }
                if (es is { } e && e.SameObject(st))
                {
                    if (lenient)
                    {
                        return entry;
                    }
                    byInode ??= entry;
                }
            }
            return byInode;
        }
        finally
        {
            if (fd >= 0)
            {
                Libc.close(fd);
            }
        }
    }

    /// <summary>macOS: the name stored in the directory for a directory, without following a final link.</summary>
    private static string? AttrName(string path)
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

    public IDirHandle OpenTrustedDir(string path, EntryStat? expected = null)
    {
        var z = Libc.Z(path);
        int fd;
        fixed (byte* p = z)
        {
            fd = Libc.openat(C.AtFdCwd, p, C.ODirectory | C.OCloexec | C.ONonBlock, 0);
        }
        if (fd < 0)
        {
            throw LastError(path);
        }
        var dir = new Dir(fd, path);
        if (expected is { } want)
        {
            try
            {
                if (!StatFd(fd).SameObject(want))
                {
                    throw new RejectedException(ErrorCode.RaceDetected, $"{path} is no longer the registered directory");
                }
            }
            catch
            {
                dir.Dispose();
                throw;
            }
        }
        return dir;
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

    // ---------------------------------------------------------------------------------------------
    // Opened names (spec 8, "Hard links on POSIX")

    /// <summary>
    /// Linux: whether <paramref name="filefd"/> still has the name <paramref name="name"/> in
    /// <paramref name="dirfd"/>. True without <c>/proc</c> (reading it fails with <c>ENOENT</c> and
    /// <c>/proc/self/fd</c> itself does not exist), where the check cannot be made; false for any
    /// other failure.
    /// </summary>
    private static bool NamedOnLinux(int dirfd, int filefd, string name)
    {
        static bool ProcMissing()
        {
            try
            {
                return StatAt(C.AtFdCwd, "/proc/self/fd", follow: false) is null;
            }
            catch (NativeIOException)
            {
                return false;
            }
        }

        // Removing a name that does not exist takes the directory's lock, which the kernel also
        // holds while it removes a name until the name is gone from its cache; an unlink that
        // already lowered the link count has then also dropped the name that /proc reports.
        var probe = Libc.Z(".fsguard-lock-" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)).ToLowerInvariant());
        fixed (byte* p = probe)
        {
            if (Libc.unlinkat(dirfd, p, 0) == 0 || Libc.Errno != C.ENoEnt)
            {
                return false;
            }
        }
        if (ReadLink($"/proc/self/fd/{dirfd}", out var dirError) is not { } dir)
        {
            // Only a missing /proc skips the check. Any other failure fails closed: renaming the
            // directory's ancestors can push its path past PATH_MAX (ENAMETOOLONG).
            return dirError == C.ENoEnt && ProcMissing();
        }

        // A renamed name reads its new path, a removed one "<path> (deleted)".
        if (ReadLink($"/proc/self/fd/{filefd}", out _) is not { } file)
        {
            return false;
        }
        var parentLength = dir.Length == 1 && dir[0] == (byte)'/' ? 0 : dir.Length;
        if (file.Length <= parentLength + 1
            || !new ReadOnlySpan<byte>(file, 0, parentLength).SequenceEqual(new ReadOnlySpan<byte>(dir, 0, parentLength))
            || file[parentLength] != (byte)'/')
        {
            return false;
        }
        var component = new ReadOnlySpan<byte>(file, parentLength + 1, file.Length - parentLength - 1);
        if (component.IndexOf((byte)'/') >= 0)
        {
            return false;
        }

        // The component itself is not compared: a casefold directory reports the spelling the
        // dentry was first looked up with. Only the marker of a removed name counts, unless the
        // opened name really ends that way.
        var z = Libc.Z(name);
        var own = new ReadOnlySpan<byte>(z, 0, z.Length - 1);
        return !component.EndsWith(" (deleted)"u8) || component.SequenceEqual(own);
    }

    /// <summary>
    /// macOS: whether <paramref name="filefd"/> still has the name <paramref name="name"/> in
    /// <paramref name="dirfd"/>. Which name <c>F_GETPATH</c> reports once the opened name was
    /// removed is not documented (APFS: <c>ENOENT</c> while another name exists, another of the
    /// file's names, or the old path once it has none), so the name is also looked up again and
    /// must be the file's only name. The last component of <c>F_GETPATH</c> is not compared, as
    /// APFS may report another spelling of it.
    /// </summary>
    private static bool NamedOnMac(int dirfd, int filefd, string name)
    {
        if (FdPath(filefd) is not { } file || FdPath(dirfd) is not { } dir)
        {
            return false;
        }
        var slash = Array.LastIndexOf(file, (byte)'/');
        if (slash < 0)
        {
            return false;
        }
        var parent = new ReadOnlySpan<byte>(file, 0, slash == 0 ? 1 : slash);
        return parent.SequenceEqual(new ReadOnlySpan<byte>(dir))
            && StatAt(dirfd, name, follow: false) is { Nlink: 1 } named
            && named.SameObject(StatFd(filefd));
    }

    /// <summary>
    /// The target of a link as raw bytes; null if it cannot be read in full, with the error in
    /// <paramref name="errno"/> (0 for a target that does not fit).
    /// </summary>
    private static byte[]? ReadLink(string path, out int errno)
    {
        var z = Libc.Z(path);
        var buffer = new byte[4096];
        nint n;
        fixed (byte* p = z)
        fixed (byte* b = buffer)
        {
            n = Libc.readlink(p, b, (nuint)buffer.Length);
        }
        errno = n < 0 ? Libc.Errno : 0;
        return n < 0 || n >= buffer.Length ? null : new ReadOnlySpan<byte>(buffer, 0, (int)n).ToArray();
    }

    /// <summary>macOS: <c>fcntl(F_GETPATH)</c> of a descriptor as raw bytes; null if it fails.</summary>
    private static byte[]? FdPath(int fd)
    {
        var buffer = stackalloc byte[1024 + 1];
        buffer[1024] = 0;
        if (Libc.fcntl(fd, 50 /* F_GETPATH */, buffer) != 0)
        {
            return null;
        }
        var n = 0;
        while (n < 1024 && buffer[n] != 0)
        {
            n++;
        }
        return new ReadOnlySpan<byte>(buffer, n).ToArray();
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

        public EntryStat Self() => StatFd(fd);

        public List<string> Names()
        {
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
                    Marshal.SetLastPInvokeError(0);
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
                return names;
            }
            finally
            {
                Libc.closedir(dir);
            }
        }

        public List<RawEntry> Entries()
        {
            var entries = new List<RawEntry>();
            foreach (var name in Names())
            {
                var st = StatAt(fd, name, follow: false);
                if (st is { } s)
                {
                    entries.Add(new RawEntry(name, s.Kind, s.Kind == EntryKind.File ? s.Size : 0, s));
                }
            }
            return entries;
        }

        public IDirHandle OpenDir(string name)
        {
            var z = Libc.Z(name);
            int child;
            fixed (byte* p = z)
            {
                child = Libc.openat(fd, p, C.ODirectory | C.OCloexec | C.ONoFollow | C.ONonBlock, 0);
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

        public SafeFileHandle OpenFile(string name, FileFlags flags, uint mode, out EntryStat st)
        {
            var path = PathRules.Join(Path, name);
            var create = (flags & FileFlags.Create) != 0;
            if (!create)
            {
                var before = StatAt(fd, name, follow: false);
                if (before is { Kind: EntryKind.Dir })
                {
                    throw NativeIOException.Of(OsErrorKind.IsDirectory, $"is a directory ({path})");
                }
                if (before is { Kind: EntryKind.Other })
                {
                    throw new RejectedException(ErrorCode.SpecialFile, "a FIFO, socket or device file", path);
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

            // O_NONBLOCK: a FIFO swapped in after the check must not block the open. It has no
            // effect on regular files, which is all the handle can be after the type check below.
            // Truncation happens after that check (never O_TRUNC), so a special file or a hard link
            // is never truncated, and Landlock never sees O_TRUNC on a new file.
            native |= C.ONoFollow | C.OCloexec | C.ONonBlock;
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
                if ((errno == C.ENxio || errno == C.EOpNotSupp || errno == C.ENotSup) && StatAt(fd, name, follow: false) is { Kind: EntryKind.Other })
                {
                    throw new RejectedException(ErrorCode.SpecialFile, "a FIFO, socket or device file", path);
                }
                throw Error(errno, path);
            }
            var handle = new SafeFileHandle(file, ownsHandle: true);
            try
            {
                st = StatFd(file);
                if (st.Kind == EntryKind.Dir)
                {
                    throw NativeIOException.Of(OsErrorKind.IsDirectory, $"is a directory ({path})");
                }
                if (st.Kind != EntryKind.File)
                {
                    throw new RejectedException(ErrorCode.SpecialFile, "a FIFO, socket or device file", path);
                }
                // The handle is a regular file now; later reads and writes must block as usual.
                var fl = Libc.FcntlInt(file, 3 /* F_GETFL */, 0);
                if (fl >= 0)
                {
                    Libc.FcntlInt(file, 4 /* F_SETFL */, fl & ~C.ONonBlock);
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
                if (create)
                {
                    // The open created this entry, so it is ours to remove again.
                    fixed (byte* p = z)
                    {
                        Libc.unlinkat(fd, p, 0);
                    }
                }
                throw;
            }
            return handle;
        }

        public bool StillNamed(string name, SafeFileHandle file)
        {
            var added = false;
            file.DangerousAddRef(ref added);
            try
            {
                var filefd = (int)file.DangerousGetHandle();
                if (OperatingSystem.IsLinux())
                {
                    return NamedOnLinux(fd, filefd, name);
                }
                return !OperatingSystem.IsMacOS() || NamedOnMac(fd, filefd, name);
            }
            finally
            {
                if (added)
                {
                    file.DangerousRelease();
                }
            }
        }

        public void Mkdir(string name, uint mode)
        {
            var z = Libc.Z(name);
            fixed (byte* p = z)
            {
                if (Libc.mkdirat(fd, p, mode) != 0)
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
