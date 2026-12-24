using System.Runtime.InteropServices;
using System.Text;
using Fsguard.Platform;
using Microsoft.Win32.SafeHandles;

namespace Fsguard.Tests;

/// <summary>Sandboxes, link creation and a cleanup that never follows links.</summary>
internal static unsafe partial class Support
{
    public static readonly bool IsWindows = OperatingSystem.IsWindows();

    public static readonly string Platform = IsWindows ? "windows" : OperatingSystem.IsMacOS() ? "macos" : "linux";

    private static readonly Lazy<HashSet<string>> Caps = new(Detect);

    public static IReadOnlySet<string> Capabilities => Caps.Value;

    public static string MakeSandbox(string prefix = "fsguard-conf-") => Directory.CreateTempSubdirectory(prefix).FullName;

    /// <summary>
    /// A sandbox for a conformance vector, spelled with the temp directory exactly as the environment
    /// gives it. On Windows <see cref="Path.GetTempPath"/> and <see cref="Path.GetFullPath(string)"/>
    /// expand 8.3 names, but <c>${S}</c> must keep aliases such as <c>C:\Users\RUNNER~1</c> so that
    /// the vectors exercise them (conformance/README.md, "Variables").
    /// </summary>
    public static string MakeConformanceSandbox()
    {
        var created = MakeSandbox();
        if (!IsWindows)
        {
            return created;
        }
        // GetTempPath2W takes TMP first, then TEMP.
        var raw = Environment.GetEnvironmentVariable("TMP") is { Length: > 0 } tmp ? tmp : Environment.GetEnvironmentVariable("TEMP");
        if (string.IsNullOrEmpty(raw) || !Path.IsPathFullyQualified(raw))
        {
            return created;
        }
        // The name check keeps the temp directory itself from ever becoming the sandbox (and being deleted).
        var name = Path.GetFileName(created);
        var spelled = Path.Join(raw, name);
        return name.StartsWith("fsguard-conf-", StringComparison.Ordinal) && Directory.Exists(spelled) ? spelled : created;
    }

    public static string Native(string sandbox, string rel) => Path.Join([sandbox, .. rel.Split('/')]);

    public static void WriteFile(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(content));
    }

    public static string ReadFile(string path) => Encoding.UTF8.GetString(File.ReadAllBytes(path));

    /// <summary>The read-only attribute on Windows, mode 0444 elsewhere; <see cref="RemoveTree"/> clears it.</summary>
    public static void MakeReadOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
        }
        else
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }
    }

    /// <summary>Sets the POSIX permission bits (Linux, macOS).</summary>
    public static void SetMode(string path, int mode)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("POSIX modes exist only on Linux and macOS");
        }
        File.SetUnixFileMode(path, (UnixFileMode)mode);
    }

    /// <summary>The POSIX permission bits, <c>st_mode &amp; 0o777</c> (Linux, macOS).</summary>
    public static int GetMode(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("POSIX modes exist only on Linux and macOS");
        }
        return (int)File.GetUnixFileMode(path) & 0x1FF;
    }

    /// <summary>
    /// POSIX: gives every directory at or below <paramref name="path"/> mode 0700 again, without
    /// following links, so that <see cref="RemoveTree"/> can delete what a test made unreadable.
    /// </summary>
    public static void RestoreDirectoryModes(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var attrs = File.GetAttributes(path);
        if ((attrs & FileAttributes.ReparsePoint) != 0 || (attrs & FileAttributes.Directory) == 0)
        {
            return;
        }
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        foreach (var entry in Directory.GetFileSystemEntries(path))
        {
            RestoreDirectoryModes(entry);
        }
    }

    /// <summary>
    /// The canonical form of an existing path: every link resolved, 8.3 names expanded and the stored
    /// letter case (Windows: <c>GetFinalPathNameByHandleW</c> without the <c>\\?\</c> prefix; POSIX:
    /// <c>realpath</c>). This is the variable <c>${S_REAL}</c> of the conformance vectors.
    /// </summary>
    public static string RealPath(string path)
    {
        if (IsWindows)
        {
            // FILE_FLAG_BACKUP_SEMANTICS opens directories; no access rights are needed for the name.
            using var handle = CreateFileW(path, 0, 7, 0, 3, 0x02000000, 0);
            if (handle.IsInvalid)
            {
                throw new IOException($"cannot open {path}", Marshal.GetLastPInvokeError());
            }
            var buffer = new char[32768];
            uint length;
            fixed (char* p = buffer)
            {
                length = GetFinalPathNameByHandleW(handle, p, (uint)buffer.Length, 0);
            }
            if (length == 0 || length >= buffer.Length)
            {
                throw new IOException($"cannot resolve {path}", Marshal.GetLastPInvokeError());
            }
            var final = new string(buffer, 0, (int)length);
            if (final.StartsWith(@"\\?\UNC\", StringComparison.Ordinal))
            {
                return @"\\" + final[8..];
            }
            return final.StartsWith(@"\\?\", StringComparison.Ordinal) ? final[4..] : final;
        }
        fixed (byte* p = Libc.Z(path))
        {
            var resolved = Libc.realpath(p, null);
            if (resolved == null)
            {
                throw new IOException($"cannot resolve {path}: errno {Marshal.GetLastPInvokeError()}");
            }
            try
            {
                return Libc.FromZ(resolved);
            }
            finally
            {
                Libc.free(resolved);
            }
        }
    }

    /// <summary>Whether an entry exists without following a final link (a dangling link exists).</summary>
    public static bool EntryExists(string path)
    {
        try
        {
            File.GetAttributes(path);
            return true;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }

    /// <summary>Deletes <paramref name="path"/> recursively; links (also junctions) are removed, never followed.</summary>
    public static void RemoveTree(string path)
    {
        FileAttributes attrs;
        try
        {
            attrs = File.GetAttributes(path);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return;
        }
        if ((attrs & FileAttributes.ReadOnly) != 0)
        {
            File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
        }
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            if (IsWindows && (attrs & FileAttributes.Directory) != 0)
            {
                Directory.Delete(path);
            }
            else
            {
                File.Delete(path);
            }
            return;
        }
        if ((attrs & FileAttributes.Directory) != 0)
        {
            foreach (var entry in Directory.GetFileSystemEntries(path))
            {
                RemoveTree(entry);
            }
            Directory.Delete(path);
            return;
        }
        File.Delete(path);
    }

    public static void MakeSymlink(string link, string target, bool isDir)
    {
        if (isDir)
        {
            Directory.CreateSymbolicLink(link, target);
        }
        else
        {
            File.CreateSymbolicLink(link, target);
        }
    }

    /// <summary>A directory link: a junction on Windows (needs no privilege), a symlink elsewhere.</summary>
    public static void MakeDirLink(string link, string target)
    {
        if (IsWindows)
        {
            MakeJunction(link, target);
        }
        else
        {
            Directory.CreateSymbolicLink(link, target);
        }
    }

    public static void MakeJunction(string link, string target)
    {
        if (!IsWindows)
        {
            throw new PlatformNotSupportedException("junctions exist only on Windows");
        }
        target = Path.GetFullPath(target);
        var substitute = Encoding.Unicode.GetBytes(@"\??\" + target);
        var print = Encoding.Unicode.GetBytes(target);
        var dataLength = 8 + substitute.Length + 2 + print.Length + 2;
        var buffer = new byte[8 + dataLength];
        BitConverter.TryWriteBytes(buffer.AsSpan(0), 0xA0000003u);
        BitConverter.TryWriteBytes(buffer.AsSpan(4), (ushort)dataLength);
        BitConverter.TryWriteBytes(buffer.AsSpan(8), (ushort)0);
        BitConverter.TryWriteBytes(buffer.AsSpan(10), (ushort)substitute.Length);
        BitConverter.TryWriteBytes(buffer.AsSpan(12), (ushort)(substitute.Length + 2));
        BitConverter.TryWriteBytes(buffer.AsSpan(14), (ushort)print.Length);
        substitute.CopyTo(buffer, 16);
        print.CopyTo(buffer, 16 + substitute.Length + 2);
        Directory.CreateDirectory(link);
        try
        {
            using var handle = CreateFileW(link, 0x40000000, 0, 0, 3, 0x02000000 | 0x00200000, 0);
            if (handle.IsInvalid)
            {
                throw new IOException($"cannot open {link}", Marshal.GetLastPInvokeError());
            }
            fixed (byte* p = buffer)
            {
                if (!DeviceIoControl(handle, 0x000900A4, p, buffer.Length, 0, 0, out _, 0))
                {
                    throw new IOException($"cannot create the junction {link}", Marshal.GetLastPInvokeError());
                }
            }
        }
        catch
        {
            Directory.Delete(link);
            throw;
        }
    }

    public static void MakeHardlink(string link, string target)
    {
        if (IsWindows)
        {
            if (!CreateHardLinkW(link, target, 0))
            {
                throw new IOException($"cannot create the hard link {link}", Marshal.GetLastPInvokeError());
            }
            return;
        }
        var c = PosixConstants.Current;
        fixed (byte* t = Libc.Z(target))
        fixed (byte* l = Libc.Z(link))
        {
            if (Libc.linkat(c.AtFdCwd, t, c.AtFdCwd, l, 0) != 0)
            {
                throw new IOException($"cannot create the hard link {link}: errno {Marshal.GetLastPInvokeError()}");
            }
        }
    }

    private static HashSet<string> Detect()
    {
        var caps = new HashSet<string>();
        var probe = MakeSandbox("fsguard-probe-");
        try
        {
            var target = Path.Join(probe, "t");
            Directory.CreateDirectory(target);
            WriteFile(Path.Join(probe, "f"), "x");
            try
            {
                MakeSymlink(Path.Join(probe, "ld"), target, true);
                MakeSymlink(Path.Join(probe, "lf"), Path.Join(probe, "f"), false);
                caps.Add("symlink");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
            if (IsWindows)
            {
                try
                {
                    MakeJunction(Path.Join(probe, "j"), target);
                    caps.Add("junction");
                }
                catch (IOException)
                {
                }
            }
            try
            {
                MakeHardlink(Path.Join(probe, "h"), Path.Join(probe, "f"));
                caps.Add("hardlink");
            }
            catch (IOException)
            {
            }
            Directory.CreateDirectory(Path.Join(probe, "LongDirectoryName"));
            if (IsWindows && Directory.Exists(Path.Join(probe, "LONGDI~1")))
            {
                caps.Add("shortnames");
            }
            Directory.CreateDirectory(Path.Join(probe, "CaseProbe"));
            caps.Add(Directory.Exists(Path.Join(probe, "caseprobe")) ? "case-insensitive-fs" : "case-sensitive-fs");
            if (!OperatingSystem.IsWindows())
            {
                const UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
                try
                {
                    File.SetUnixFileMode(Path.Join(probe, "f"), mode);
                    if ((File.GetUnixFileMode(Path.Join(probe, "f")) & (UnixFileMode)0x1FF) == mode)
                    {
                        caps.Add("posix-modes");
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                }
            }

            // Set but empty, as the policy parser sees it (an unset variable is null).
            if (Environment.GetEnvironmentVariable("FSGUARD_CONFORMANCE_EMPTY") is { Length: 0 })
            {
                caps.Add("env-empty");
            }
        }
        finally
        {
            RemoveTree(probe);
        }
        return caps;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(SafeFileHandle handle, uint code, byte* input, int inputSize, nint output, int outputSize, out int returned, nint overlapped);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateHardLinkW(string link, string existing, nint security);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    private static partial uint GetFinalPathNameByHandleW(SafeFileHandle handle, char* buffer, uint length, uint flags);
}

/// <summary>A temporary directory with a <c>root</c> subdirectory, removed without following links.</summary>
internal sealed class Sandbox : IDisposable
{
    public Sandbox()
    {
        Path = Support.MakeSandbox("fsguard-test-");
        Root = System.IO.Path.Join(Path, "root");
        Directory.CreateDirectory(Root);
    }

    public string Path { get; }

    public string Root { get; }

    public string At(string rel) => Support.Native(Path, rel);

    public string File(string rel, string content)
    {
        var path = At(rel);
        Support.WriteFile(path, content);
        return path;
    }

    public string Read(string rel) => Support.ReadFile(At(rel));

    public void Dispose() => Support.RemoveTree(Path);
}
