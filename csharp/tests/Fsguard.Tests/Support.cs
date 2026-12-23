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
