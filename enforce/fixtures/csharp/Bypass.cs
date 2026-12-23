// Deliberate bypasses for the enforcement tests. BYPASS marks lines tools/bypass_scan.py must flag,
// READ marks read-only access it flags unless --writes-only is given, BANNED marks lines the
// BannedApiAnalyzers with enforce/csharp/BannedSymbols.txt must flag (RS0030).
using System.IO;
using System.IO.Compression;
using System.Text;

namespace FsguardEnforceFixture;

public static class Bypasses
{
    public static void Writes(string p, byte[] data)
    {
        File.WriteAllText(p, "x");  // BYPASS BANNED
        System.IO.File.Delete(p);  // BYPASS BANNED
        Directory.Delete(p, true);  // BYPASS BANNED
        Directory.CreateDirectory(p);  // BYPASS BANNED
        File.Move(p, p + ".old");  // BYPASS BANNED
        using var fs = new FileStream(p, FileMode.Create);  // BYPASS BANNED
        using var w = new StreamWriter(@"C:\logs\app.log");  // BYPASS BANNED
        using var w2 = new StreamWriter(p, append: true);  // BANNED
        new DirectoryInfo(p).Delete(true);  // BYPASS BANNED
        var tmp = Path.GetTempFileName();  // BYPASS BANNED
        ZipFile.ExtractToDirectory(p, tmp);  // BYPASS BANNED
        File.AppendAllBytes(p, data);  // BYPASS BANNED
    }

    public static bool Reads(string p)
    {
        var text = File.ReadAllText(p);  // READ BANNED
        var info = new FileInfo(p);  // READ BANNED
        foreach (var entry in Directory.EnumerateFiles(p))  // READ BANNED
        {
            text += entry;
        }
        text += Path.GetTempPath();  // READ BANNED
        return File.Exists(p) || info.Length > text.Length;  // READ BANNED
    }

    public static string Fine(Stream stream, string p)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8);
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        var verbatim = @"C:\temp\" + "File.Delete(x)";
        var raw = """
            Directory.Delete(p, true);
            """;
        var name = $"{Path.GetFileName(p)}-{Path.Join(p, "a")}";
        return reader.ReadToEnd() + verbatim + raw + name;
    }
}
