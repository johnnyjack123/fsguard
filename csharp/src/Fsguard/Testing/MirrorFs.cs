using System.Runtime.InteropServices;
using System.Text;
using Fsguard.Platform;
using Microsoft.Win32.SafeHandles;

namespace Fsguard.Testing;

/// <summary>
/// Plain file-system access for building and inspecting mirrors: the one place where the test
/// helper bypasses a guard (spec 13.2). It only ever touches the mirror directory.
/// </summary>
internal static unsafe partial class MirrorFs
{
    public static string Native(string path) => OperatingSystem.IsWindows() ? path.Replace('/', '\\') : path;

    /// <summary>Whether an entry exists without following a final link (a dangling link exists).</summary>
    public static bool Exists(string path)
    {
        try
        {
            File.GetAttributes(Native(path));
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Whether a regular file (not a directory, not a link) exists at the path.</summary>
    public static bool IsRegularFile(string path)
    {
        try
        {
            var attrs = File.GetAttributes(Native(path));
            return (attrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) == 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static void Dir(string path) => Directory.CreateDirectory(Native(path));

    public static void WriteFile(string path, byte[] content)
    {
        var native = Native(path);
        var parent = Path.GetDirectoryName(native);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }
        File.WriteAllBytes(native, content);
    }

    public static string? ReadText(string path)
    {
        try
        {
            return Encoding.UTF8.GetString(File.ReadAllBytes(Native(path)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static int Count(string path) => Directory.GetFileSystemEntries(Native(path)).Length;

    private static void Parent(string native)
    {
        var parent = Path.GetDirectoryName(native);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }
    }

    public static void Symlink(string link, string target, bool isDir)
    {
        var native = Native(link);
        Parent(native);
        if (isDir)
        {
            Directory.CreateSymbolicLink(native, Native(target));
        }
        else
        {
            File.CreateSymbolicLink(native, Native(target));
        }
    }

    public static void Junction(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("junctions exist only on Windows");
        }
        var full = Path.GetFullPath(Native(target));
        var substitute = Encoding.Unicode.GetBytes(@"\??\" + full);
        var print = Encoding.Unicode.GetBytes(full);
        var dataLength = 8 + substitute.Length + 2 + print.Length + 2;
        var buffer = new byte[8 + dataLength];
        BitConverter.TryWriteBytes(buffer.AsSpan(0), 0xA0000003u); // IO_REPARSE_TAG_MOUNT_POINT
        BitConverter.TryWriteBytes(buffer.AsSpan(4), (ushort)dataLength);
        BitConverter.TryWriteBytes(buffer.AsSpan(10), (ushort)substitute.Length);
        BitConverter.TryWriteBytes(buffer.AsSpan(12), (ushort)(substitute.Length + 2));
        BitConverter.TryWriteBytes(buffer.AsSpan(14), (ushort)print.Length);
        substitute.CopyTo(buffer, 16);
        print.CopyTo(buffer, 16 + substitute.Length + 2);
        var native = Native(link);
        Parent(native);
        Directory.CreateDirectory(native);
        try
        {
            using var handle = CreateFileW(native, 0x40000000, 0, 0, 3, 0x02000000 | 0x00200000, 0);
            if (handle.IsInvalid)
            {
                throw new IOException($"cannot open {link}", Marshal.GetLastPInvokeError());
            }
            fixed (byte* p = buffer)
            {
                if (!DeviceIoControl(handle, 0x000900A4 /* FSCTL_SET_REPARSE_POINT */, p, buffer.Length, 0, 0, out _, 0))
                {
                    throw new IOException($"cannot create the junction {link}", Marshal.GetLastPInvokeError());
                }
            }
        }
        catch
        {
            Directory.Delete(native);
            throw;
        }
    }

    public static void Hardlink(string link, string target)
    {
        var native = Native(link);
        Parent(native);
        if (OperatingSystem.IsWindows())
        {
            if (!CreateHardLinkW(native, Native(target), 0))
            {
                throw new IOException($"cannot create the hard link {link}", Marshal.GetLastPInvokeError());
            }
            return;
        }
        var c = PosixConstants.Current;
        fixed (byte* t = Libc.Z(target))
        fixed (byte* l = Libc.Z(native))
        {
            if (Libc.linkat(c.AtFdCwd, t, c.AtFdCwd, l, 0) != 0)
            {
                throw new IOException($"cannot create the hard link {link}: errno {Marshal.GetLastPInvokeError()}");
            }
        }
    }

    public static void Fifo(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("FIFOs need a POSIX system");
        }
        var native = Native(path);
        Parent(native);
        fixed (byte* p = Libc.Z(native))
        {
            if (Libc.mkfifo(p, 0x1B6) != 0)
            {
                throw new IOException($"cannot create the FIFO {path}: errno {Marshal.GetLastPInvokeError()}");
            }
        }
    }

    /// <summary>Windows: the 8.3 form of an existing path; null if there is none or it equals the path.</summary>
    public static string? ShortPath(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }
        var native = Native(path);
        var buffer = new char[32768];
        uint n;
        fixed (char* b = buffer)
        {
            n = GetShortPathNameW(native, b, (uint)buffer.Length);
        }
        if (n == 0 || n >= buffer.Length)
        {
            return null;
        }
        var shortPath = new string(buffer, 0, (int)n);
        return string.Equals(shortPath, native, StringComparison.Ordinal) ? null : shortPath.Replace('\\', '/');
    }

    /// <summary>Deletes a tree without following links (junctions and symlinks are removed as links).</summary>
    public static void RemoveTree(string path)
    {
        var native = Native(path);
        FileAttributes attrs;
        try
        {
            attrs = File.GetAttributes(native);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return;
        }
        try
        {
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(native, attrs & ~FileAttributes.ReadOnly);
            }
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                if (OperatingSystem.IsWindows() && (attrs & FileAttributes.Directory) != 0)
                {
                    Directory.Delete(native);
                }
                else
                {
                    File.Delete(native);
                }
                return;
            }
            if ((attrs & FileAttributes.Directory) != 0)
            {
                if (!OperatingSystem.IsWindows())
                {
                    // A probe may have made a directory read-only; the mirror must still go.
                    File.SetUnixFileMode(native, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
                foreach (var entry in Directory.GetFileSystemEntries(native))
                {
                    RemoveTree(entry);
                }
                Directory.Delete(native);
                return;
            }
            File.Delete(native);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(SafeFileHandle handle, uint code, byte* input, int inputSize, nint output, int outputSize, out int returned, nint overlapped);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateHardLinkW(string link, string existing, nint security);

    [LibraryImport("kernel32.dll", EntryPoint = "GetShortPathNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetShortPathNameW(string longPath, char* shortPath, uint length);
}
