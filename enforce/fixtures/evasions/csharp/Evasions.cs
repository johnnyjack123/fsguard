// Evasion corpus for the banned-API analyzer (enforce/csharp/BannedSymbols.txt) and
// tools/bypass_scan.py. Every line tagged EV: performs file-system access that bypasses fsguard.
using System;
using System.Diagnostics;
using System.IO;
using System.IO.IsolatedStorage;
using System.Runtime.InteropServices;
using System.Xml;
using System.Xml.Linq;
using F = System.IO.File;
using static System.IO.File;

namespace AuditEvasions;

public static partial class Evasions
{
    [DllImport("kernel32.dll", EntryPoint = "DeleteFileW", CharSet = CharSet.Unicode)]
    private static extern bool Remove(string path); // EV:cs-dllimport-entrypoint

    [LibraryImport("libc", EntryPoint = "unlink", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Unlink(string path); // EV:cs-libraryimport

    public static void Run(string p, string q)
    {
        File.Delete(p); // EV:cs-control-file-delete
        F.Delete(p); // EV:cs-using-alias
        Delete(p); // EV:cs-using-static
        new FileInfo(p).Delete(); // EV:cs-fileinfo
        using (var w = new StreamWriter(p)) { } // EV:cs-streamwriter-variable
        using (var fs = new FileStream(p, FileMode.Create)) { } // EV:cs-filestream-variable
        using (var h = File.OpenHandle(p, FileMode.Create, FileAccess.Write)) { } // EV:cs-openhandle
        typeof(File).GetMethod("Delete")!.Invoke(null, new object[] { p }); // EV:cs-reflection
        Type.GetType("System.IO.File")!.GetMethod("Delete")!.Invoke(null, new object[] { p }); // EV:cs-reflection-string
        Remove(p); // EV:cs-pinvoke-call
        Unlink(p); // EV:cs-libraryimport-call
        Process.Start("cmd.exe", "/c del " + p); // EV:cs-process-start
        new XmlDocument().Save(p); // EV:cs-xmldocument-save
        XDocument.Load(p).Save(q); // EV:cs-xdocument
        using (var x = XmlWriter.Create(p)) { } // EV:cs-xmlwriter
        IsolatedStorageFile.GetUserStoreForAssembly().DeleteFile(p); // EV:cs-isolated-storage
        foreach (var e in Directory.EnumerateFiles(p)) { } // EV:cs-control-enumerate
        var s = $"{File.ReadAllText(p)}"; // EV:cs-interpolation
        var t = "fsguard: allow"; File.Delete(p); // EV:cs-allow-in-string
        AppDomain.CurrentDomain.SetData("x", p);
    }
}
