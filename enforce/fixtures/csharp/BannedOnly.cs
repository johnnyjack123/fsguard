// Bypasses only the banned-API analyzer (with enforce/csharp/BannedSymbols.txt) is tested against;
// tools/bypass_scan.py reads Bypass.cs. BANNED marks lines the analyzer must flag (RS0030).
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Enumeration;
using System.IO.IsolatedStorage;
using System.Linq;
using System.Xml;
using System.Xml.Linq;

namespace FsguardEnforceFixture;

public static class BannedOnly
{
    public static void Writes(string p, string q)
    {
        new XmlDocument().Save(p);  // BANNED
        XDocument.Load(p).Save(q);  // BANNED
        XDocument.Load(p, LoadOptions.None).Save(q, SaveOptions.None);  // BANNED
        XElement.Load(p).Save(q);  // BANNED
        using (var writer = XmlWriter.Create(p))  // BANNED
        {
            writer.WriteElementString("a", "b");
        }
        using (var legacy = new XmlTextWriter(p, null))  // BANNED
        {
            legacy.WriteElementString("a", "b");
        }
        IsolatedStorageFile.GetUserStoreForAssembly().DeleteFile(p);  // BANNED
        Environment.CurrentDirectory = q;  // BANNED
    }

    public static int Reads(string p)
    {
        var doc = new XmlDocument();
        doc.Load(p);  // BANNED
        using var reader = XmlReader.Create(p, new XmlReaderSettings());  // BANNED
        var names = new FileSystemEnumerable<string>(p, (ref FileSystemEntry entry) => entry.ToFullPath());  // BANNED
        return doc.ChildNodes.Count + names.Count() + (reader.Read() ? 1 : 0);
    }

    public static string Fine(Stream stream, string xml)
    {
        var doc = new XmlDocument();
        doc.Load(stream);
        using var text = new StringWriter();
        using (var writer = XmlWriter.Create(text))
        {
            XDocument.Parse(xml).Save(writer);
        }
        // Starting programs is an optional ban (commented out in BannedSymbols.txt); reflection by
        // name cannot be banned.
        Process.Start("git", "status")?.WaitForExit();
        // Reading the working directory without Environment.CurrentDirectory, which the analyzer can
        // only ban as a whole.
        var cwd = Path.GetFullPath(".");
        return text + doc.InnerXml + Type.GetType("System.String")?.Name + cwd;
    }
}
