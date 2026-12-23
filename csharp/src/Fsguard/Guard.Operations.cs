using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Fsguard;

public sealed partial class Guard
{
    private const uint NewFileMode = 0x1B6; // 0o666, reduced by the umask
    private static readonly WriteOptions DefaultWrite = new();
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private static NativeIOException Fs(OsErrorKind kind, string what) => NativeIOException.Of(kind, what);

    // ---------------------------------------------------------------------------------------------
    // Opening directories on the checked location

    private (IDirHandle Dir, string Name) OpenParent(Target t)
    {
        if (t.Rel.Length > 0)
        {
            var d = backend.OpenTrustedDir(t.Root.Path);
            try
            {
                foreach (var comp in t.Rel[..^1])
                {
                    var next = d.OpenDir(comp);
                    d.Dispose();
                    d = next;
                }
            }
            catch
            {
                d.Dispose();
                throw;
            }
            return (d, t.Rel[^1]);
        }
        var (parent, name) = PathRules.SplitParent(t.Root.Path);
        if (name is null)
        {
            throw new RejectedException(ErrorCode.IoError, "cannot act on a volume root itself");
        }
        return (backend.OpenTrustedDir(parent), name);
    }

    private IDirHandle OpenAsDir(Target t)
    {
        if (t.Rel.Length == 0 && !t.Root.IsFile)
        {
            return backend.OpenTrustedDir(t.Root.Path);
        }
        var (d, name) = OpenParent(t);
        using (d)
        {
            return d.OpenDir(name);
        }
    }

    private void MakeParents(Target t)
    {
        if (!t.Root.IsFile && t.Rel.Length >= 2)
        {
            EnsureRel(t.Root, t.Rel[..^1]);
        }
    }

    /// <summary>Creates the directories <paramref name="rel"/> below a root, walking without following links.</summary>
    private void EnsureRel(RootEntry root, string[] rel)
    {
        var d = backend.OpenTrustedDir(root.Path);
        try
        {
            foreach (var comp in rel)
            {
                if (d.Stat(comp) is null)
                {
                    try
                    {
                        d.Mkdir(comp);
                    }
                    catch (NativeIOException e) when (e.Kind == OsErrorKind.Exists)
                    {
                    }
                }
                var next = d.OpenDir(comp);
                d.Dispose();
                d = next;
            }
        }
        finally
        {
            d.Dispose();
        }
    }

    private static FileStream Stream(SafeFileHandle handle, FileAccess access, int bufferSize = 1)
    {
        try
        {
            return new FileStream(handle, access, bufferSize);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private long AtomicWrite(IDirHandle d, string name, Action<Stream> writer, bool replace, bool fsync, EntryStat? modeFrom)
    {
        var tmp = $".{name}.fsguard-{RandomHex(4)}.tmp";
        var handle = d.OpenFile(tmp, FileFlags.Write | FileFlags.Create | FileFlags.Exclusive, NewFileMode);
        var done = false;
        long written;
        try
        {
            using (var fs = Stream(handle, FileAccess.Write))
            {
                writer(fs);
                written = fs.Length;
                if (modeFrom is { } from && !PathRules.IsWindows)
                {
                    backend.SetMode(handle, from.Mode & 0xFFF);
                }
                fs.Flush(flushToDisk: fsync);
            }
            d.Rename(tmp, d, name, replace);
            done = true;
        }
        finally
        {
            if (!done)
            {
                try
                {
                    d.Unlink(tmp);
                }
                catch (Exception e) when (e is IOException or RejectedException)
                {
                }
            }
        }
        if (fsync)
        {
            d.Fsync();
        }
        return written;
    }

    private static void WriteInPlace(IDirHandle d, string name, Action<Stream> writer, bool exists, bool fsync)
    {
        // Only existing files are truncated; Landlock checks O_TRUNC as TRUNCATE even on a new file.
        var flags = FileFlags.Write | (exists ? FileFlags.Truncate : FileFlags.Create | FileFlags.Exclusive);
        using var fs = Stream(d.OpenFile(name, flags, NewFileMode), FileAccess.Write);
        writer(fs);
        fs.Flush(flushToDisk: fsync);
    }

    private long CopyBetween(IDirHandle sd, string sname, IDirHandle dd, string dname, bool replace, bool fsync)
    {
        using var src = Stream(sd.OpenFile(sname, FileFlags.Read, 0), FileAccess.Read);
        return AtomicWrite(dd, dname, s => src.CopyTo(s), replace, fsync, null);
    }

    // ---------------------------------------------------------------------------------------------
    // Reading

    /// <summary>Reads a whole file (spec 6.1).</summary>
    public byte[] Read(string path)
    {
        var plan = Authorize("read", path, null, null);
        var t = plan.Src!;
        return Act(plan, () =>
        {
            if (t.Kind == EntryKind.Dir)
            {
                throw Fs(OsErrorKind.IsDirectory, "is a directory");
            }
            var (d, name) = OpenParent(t);
            SafeFileHandle handle;
            using (d)
            {
                handle = d.OpenFile(name, FileFlags.Read, 0);
            }
            using var fs = Stream(handle, FileAccess.Read);
            using var ms = new MemoryStream();
            fs.CopyTo(ms);
            return ms.ToArray();
        });
    }

    /// <summary>Reads a whole file as UTF-8 text; line endings are returned unchanged.</summary>
    public string ReadText(string path) => Utf8.GetString(Read(path));

    /// <summary>Entries of a directory, sorted by name, without denied entries and without the marker.</summary>
    public IReadOnlyList<DirEntry> ListDir(string path)
    {
        var plan = Authorize("list_dir", path, null, null);
        var t = plan.Src!;
        var current = roots;
        var raw = Act(plan, () =>
        {
            if (!t.Exists)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (t.Kind != EntryKind.Dir)
            {
                throw Fs(OsErrorKind.NotDirectory, "not a directory");
            }
            using var d = OpenAsDir(t);
            return d.Entries();
        });
        var result = new List<DirEntry>();
        foreach (var entry in raw)
        {
            if (entry.Name == MarkerName && entry.Kind == EntryKind.File)
            {
                continue;
            }
            var child = PathRules.Join(t.Path, entry.Name);
            if (Match(child, current) is { } m && Denied(m.Root, m.Rel))
            {
                continue;
            }
            result.Add(new DirEntry(entry.Name, child, entry.Kind));
        }
        result.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return result;
    }

    /// <summary>Kind, size, modification time and read-only flag; a final link is not followed.</summary>
    public FileMetadata Metadata(string path)
    {
        var plan = Authorize("metadata", path, null, null);
        var t = plan.Src!;
        var st = Act(plan, () =>
        {
            EntryStat? s;
            if (t.Rel.Length > 0 || t.Root.IsFile)
            {
                var (d, name) = OpenParent(t);
                using (d)
                {
                    s = d.Stat(name);
                }
            }
            else
            {
                s = backend.Lstat(t.Path);
            }
            return s ?? throw Fs(OsErrorKind.NotFound, "not found");
        });
        return new FileMetadata(st.Kind, st.Kind == EntryKind.File ? st.Size : 0, st.Modified, st.ReadOnly);
    }

    /// <summary>Whether an entry exists (a dangling link does). A path outside the roots is an error.</summary>
    public bool Exists(string path) => Authorize("exists", path, null, null).Src!.Exists;

    // ---------------------------------------------------------------------------------------------
    // Writing

    /// <summary>Writes a whole file, atomically by default (spec 6.2).</summary>
    public void Write(string path, ReadOnlySpan<byte> data, WriteOptions? options = null) => WriteCore(path, data.ToArray(), options);

    /// <summary>Writes a whole file as UTF-8 text (no byte-order mark), atomically by default.</summary>
    public void WriteText(string path, string text, WriteOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        WriteCore(path, Utf8.GetBytes(text), options);
    }

    private void WriteCore(string path, byte[] payload, WriteOptions? options)
    {
        var o = options ?? DefaultWrite;
        var plan = Authorize("write", path, null, new CheckArgs { Overwrite = o.Overwrite, Atomic = o.Atomic, Size = payload.Length, Backup = o.Backup });
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
        Act(plan, () =>
        {
            if (t.Kind == EntryKind.Dir)
            {
                throw Fs(OsErrorKind.IsDirectory, "is a directory");
            }
            if (t.Exists && !o.Overwrite)
            {
                throw Fs(OsErrorKind.Exists, "already exists");
            }
            if (o.CreateParents)
            {
                MakeParents(t);
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                var current = d.Stat(name);
                if (current is not null && !o.Overwrite)
                {
                    throw Fs(OsErrorKind.Exists, "already exists");
                }
                if (t.Root.IsFile || !o.Atomic)
                {
                    WriteInPlace(d, name, s => s.Write(payload), current is not null, o.Fsync);
                }
                else
                {
                    var useBackup = o.Backup ?? t.Root.Backup;
                    if (useBackup && current is { Kind: EntryKind.File })
                    {
                        CopyBetween(d, name, d, name + ".bak", replace: true, fsync: o.Fsync);
                    }
                    var mayModify = (t.Root.Perms & Perms.Modify) != 0;
                    var replace = o.Overwrite && (current is not null || mayModify);
                    AtomicWrite(d, name, s => s.Write(payload), replace, o.Fsync, current);
                }
            }
        });
        ApplyQuota(plan);
    }

    /// <summary>Appends to a file, creating it unless <see cref="AppendOptions.Create"/> is false (spec 6.2).</summary>
    public void Append(string path, ReadOnlySpan<byte> data, AppendOptions? options = null) => AppendCore(path, data.ToArray(), options);

    /// <summary>Appends UTF-8 text to a file.</summary>
    public void AppendText(string path, string text, AppendOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        AppendCore(path, Utf8.GetBytes(text), options);
    }

    private void AppendCore(string path, byte[] payload, AppendOptions? options)
    {
        var create = options?.Create ?? true;
        var plan = Authorize("append", path, null, new CheckArgs { Size = payload.Length });
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
        Act(plan, () =>
        {
            if (t.Kind == EntryKind.Dir)
            {
                throw Fs(OsErrorKind.IsDirectory, "is a directory");
            }
            if (!t.Exists && !create)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            var flags = FileFlags.Write | FileFlags.Append;
            if (!t.Exists)
            {
                flags |= FileFlags.Create | FileFlags.Exclusive;
            }
            var (d, name) = OpenParent(t);
            SafeFileHandle handle;
            using (d)
            {
                handle = d.OpenFile(name, flags, NewFileMode);
            }
            using var fs = Stream(handle, FileAccess.Write);
            fs.Seek(0, SeekOrigin.End);
            fs.Write(payload);
        });
        ApplyQuota(plan);
    }

    /// <summary>Creates a directory (spec 6.2); <see cref="CreateDirOptions.Marker"/> drops the ownership marker into it.</summary>
    public void CreateDir(string path, CreateDirOptions? options = null)
    {
        var o = options ?? new CreateDirOptions();
        var plan = Authorize("create_dir", path, null, null);
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
        Act(plan, () =>
        {
            if (t.Exists)
            {
                if (t.Kind == EntryKind.Dir && o.ExistOk)
                {
                    return;
                }
                throw Fs(OsErrorKind.Exists, "already exists");
            }
            if (o.Parents)
            {
                MakeParents(t);
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                try
                {
                    d.Mkdir(name);
                }
                catch (NativeIOException e) when (e.Kind == OsErrorKind.Exists)
                {
                    if (o.ExistOk && d.Stat(name) is { Kind: EntryKind.Dir })
                    {
                        return;
                    }
                    throw;
                }
                if (o.Marker)
                {
                    using var nd = d.OpenDir(name);
                    nd.OpenFile(MarkerName, FileFlags.Write | FileFlags.Create | FileFlags.Exclusive, NewFileMode).Dispose();
                }
            }
        });
    }

    /// <summary>Copies a regular file; the destination is written atomically (spec 6.3).</summary>
    public void Copy(string source, string destination, MoveOptions? options = null)
    {
        var overwrite = options?.Overwrite ?? false;
        var plan = Authorize("copy", source, destination, new CheckArgs { Overwrite = overwrite });
        var s = plan.Src!;
        var t = plan.Dst!;
        if (DryRun)
        {
            return;
        }
        Act(plan, () =>
        {
            if (!s.Exists)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (s.Kind == EntryKind.Dir || t.Kind == EntryKind.Dir)
            {
                throw Fs(OsErrorKind.IsDirectory, "is a directory");
            }
            if (t.Exists && !overwrite)
            {
                throw Fs(OsErrorKind.Exists, "already exists");
            }
            var (sd, sname) = OpenParent(s);
            using (sd)
            {
                var (dd, dname) = OpenParent(t);
                using (dd)
                {
                    if (t.Root.IsFile)
                    {
                        using var src = Stream(sd.OpenFile(sname, FileFlags.Read, 0), FileAccess.Read);
                        WriteInPlace(dd, dname, w => src.CopyTo(w), dd.Stat(dname) is not null, true);
                    }
                    else
                    {
                        var replace = overwrite && (t.Exists || (t.Root.Perms & Perms.Modify) != 0);
                        CopyBetween(sd, sname, dd, dname, replace, fsync: true);
                    }
                }
            }
        });
        ApplyQuota(plan);
    }

    /// <summary>Moves a file, link or directory; never copies across volumes (spec 6.3).</summary>
    public void Rename(string source, string destination, MoveOptions? options = null)
    {
        var overwrite = options?.Overwrite ?? false;
        var plan = Authorize("rename", source, destination, new CheckArgs { Overwrite = overwrite });
        var s = plan.Src!;
        var t = plan.Dst!;
        if (DryRun)
        {
            return;
        }
        Act(plan, () =>
        {
            if (!s.Exists)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (t.Exists)
            {
                if (!overwrite)
                {
                    throw Fs(OsErrorKind.Exists, "already exists");
                }
                if (t.Kind == EntryKind.Dir)
                {
                    throw Fs(OsErrorKind.IsDirectory, "is a directory");
                }
                if (s.Kind == EntryKind.Dir)
                {
                    throw Fs(OsErrorKind.Exists, "a directory cannot replace a file");
                }
            }
            var (sd, sname) = OpenParent(s);
            using (sd)
            {
                var (dd, dname) = OpenParent(t);
                using (dd)
                {
                    var replace = overwrite && (t.Exists || (t.Root.Perms & Perms.Modify) != 0);
                    sd.Rename(sname, dd, dname, replace);
                }
            }
        });
        if (s.Kind == EntryKind.Dir)
        {
            ForgetUsage(s.Path, t.Path);
        }
        else
        {
            ApplyQuota(plan);
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Deleting

    private static string TrashName(string name) =>
        $"{DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture)}-{RandomHex(3)}-{name}";

    private IDirHandle OpenTrash()
    {
        var t = Resolve(trash!, roots);
        if ((t.Root.Perms & Perms.Create) == 0)
        {
            throw new RejectedException(ErrorCode.PermissionMissing, "trash_dir", t.Path);
        }
        if (!t.Exists)
        {
            EnsureRel(t.Root, t.Rel);
        }
        return OpenAsDir(t);
    }

    private void MoveToTrash(IDirHandle d, string name)
    {
        using var trashDir = OpenTrash();
        d.Rename(name, trashDir, TrashName(name), false);
    }

    private bool UseTrash(bool permanent) => trash is not null && !permanent;

    /// <summary>Deletes a file or link (spec 6.4); with a trash directory it is moved there instead.</summary>
    public void DeleteFile(string path, DeleteOptions? options = null)
    {
        var permanent = options?.Permanent ?? false;
        var plan = Authorize("delete_file", path, null, null);
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
        var toTrash = UseTrash(permanent);
        Act(plan, () =>
        {
            if (!t.Exists)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (t.Kind == EntryKind.Dir)
            {
                throw Fs(OsErrorKind.IsDirectory, "is a directory");
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                if (toTrash)
                {
                    MoveToTrash(d, name);
                }
                else
                {
                    d.Unlink(name);
                }
            }
        });
        if (toTrash)
        {
            ForgetUsage(t.Path, trash);
        }
        else
        {
            UsageDelta(t.Path, -t.Size);
        }
    }

    /// <summary>Deletes an empty directory; one holding only the ownership marker counts as empty.</summary>
    public void DeleteDir(string path, DeleteOptions? options = null)
    {
        var permanent = options?.Permanent ?? false;
        var plan = Authorize("delete_dir", path, null, new CheckArgs { Permanent = permanent });
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
        var toTrash = UseTrash(permanent);
        Act(plan, () =>
        {
            if (!t.Exists)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (t.Kind != EntryKind.Dir)
            {
                throw Fs(OsErrorKind.NotDirectory, "not a directory");
            }
            using (var sub = OpenAsDir(t))
            {
                var entries = sub.Entries();
                var others = entries.Count(e => !(e.Name == MarkerName && e.Kind == EntryKind.File));
                if (others > 0)
                {
                    throw Fs(OsErrorKind.NotEmpty, "directory not empty");
                }
                if (entries.Count != others && !toTrash)
                {
                    sub.Unlink(MarkerName);
                }
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                if (toTrash)
                {
                    MoveToTrash(d, name);
                }
                else
                {
                    d.Rmdir(name);
                }
            }
        });
    }

    /// <summary>
    /// Deletes recursively without following links, all-or-nothing by policy (spec 6.4): every entry is
    /// checked against its own root first, a circuit breaker caps files and bytes, and an ownership
    /// marker can be required.
    /// </summary>
    public DeleteStats DeleteTree(string path, DeleteTreeOptions? options = null)
    {
        var o = options ?? new DeleteTreeOptions();
        var plan = Authorize("delete_tree", path, null, new CheckArgs { ContentsOnly = o.ContentsOnly, Permanent = o.Permanent });
        var t = plan.Src!;
        var limitFiles = o.MaxFiles ?? MaxDeleteFiles;
        var limitBytes = o.MaxBytes ?? MaxDeleteBytes;
        var needMarker = o.RequireMarker ?? RequireMarker;
        var current = roots;
        var toTrash = UseTrash(o.Permanent);
        var dryRun = DryRun;
        var stats = Act(plan, () =>
        {
            if (!t.Exists)
            {
                if (o.MissingOk)
                {
                    return new DeleteStats(0, 0, 0);
                }
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (t.Kind != EntryKind.Dir)
            {
                var single = new DeleteStats(1, 0, t.Size);
                if (single.Files > limitFiles || single.Bytes > limitBytes)
                {
                    throw new RejectedException(ErrorCode.DeleteLimitExceeded, null, t.Path);
                }
                if (dryRun)
                {
                    return single;
                }
                var (pd, pname) = OpenParent(t);
                using (pd)
                {
                    if (toTrash)
                    {
                        MoveToTrash(pd, pname);
                    }
                    else
                    {
                        pd.Unlink(pname);
                    }
                }
                return single;
            }

            void CheckEntry(string entry, EntryKind kind, long size, ref long files, ref long dirs, ref long bytes)
            {
                var m = Match(entry, current) ?? throw new RejectedException(ErrorCode.OutsideRoots, null, entry);
                if (Denied(m.Root, m.Rel))
                {
                    throw new RejectedException(ErrorCode.DeniedByPattern, null, entry);
                }
                if ((m.Root.Perms & Perms.Delete) == 0)
                {
                    throw new RejectedException(ErrorCode.PermissionMissing, null, entry);
                }
                if (kind == EntryKind.Dir)
                {
                    dirs++;
                }
                else
                {
                    files++;
                    bytes += size;
                }
                if (files > limitFiles || bytes > limitBytes)
                {
                    throw new RejectedException(ErrorCode.DeleteLimitExceeded, $"more than {limitFiles} files or {limitBytes} bytes", t.Path);
                }
            }

            void Walk(IDirHandle d, string at, bool delete, ref long files, ref long dirs, ref long bytes)
            {
                foreach (var entry in d.Entries())
                {
                    var child = PathRules.Join(at, entry.Name);
                    CheckEntry(child, entry.Kind, entry.Size, ref files, ref dirs, ref bytes);
                    if (entry.Kind == EntryKind.Dir)
                    {
                        using (var sub = d.OpenDir(entry.Name))
                        {
                            Walk(sub, child, delete, ref files, ref dirs, ref bytes);
                        }
                        if (delete)
                        {
                            d.Rmdir(entry.Name);
                        }
                    }
                    else if (delete)
                    {
                        d.Unlink(entry.Name);
                    }
                }
            }

            DeleteStats result;
            using (var top = OpenAsDir(t))
            {
                if (needMarker && top.Stat(MarkerName) is not { Kind: EntryKind.File })
                {
                    throw new RejectedException(ErrorCode.MarkerMissing, null, t.Path);
                }
                long files = 0, dirs = o.ContentsOnly ? 0 : 1, bytes = 0;
                Walk(top, t.Path, false, ref files, ref dirs, ref bytes);
                result = new DeleteStats(files, dirs, bytes);
                if (dryRun)
                {
                    return result;
                }
                if (toTrash)
                {
                    if (o.ContentsOnly)
                    {
                        foreach (var entry in top.Entries())
                        {
                            MoveToTrash(top, entry.Name);
                        }
                    }
                }
                else
                {
                    long doneFiles = 0, doneDirs = o.ContentsOnly ? 0 : 1, doneBytes = 0;
                    Walk(top, t.Path, true, ref doneFiles, ref doneDirs, ref doneBytes);
                    result = new DeleteStats(doneFiles, doneDirs, doneBytes);
                }
            }
            if (!o.ContentsOnly)
            {
                var (pd, pname) = OpenParent(t);
                using (pd)
                {
                    if (toTrash)
                    {
                        MoveToTrash(pd, pname);
                    }
                    else
                    {
                        pd.Rmdir(pname);
                    }
                }
            }
            return result;
        });
        if (!dryRun)
        {
            ForgetUsage(t.Path, toTrash ? trash : null);
        }
        return stats;
    }

    // ---------------------------------------------------------------------------------------------
    // Streams

    /// <summary>
    /// Opens a file through the guard (spec 6.5). The handle was opened without following links and
    /// verified, so the stream acts on exactly the checked file.
    /// </summary>
    public FileStream Open(string path, OpenMode mode = OpenMode.Read)
    {
        var spec = mode.ToSpecName();
        var plan = Authorize("open", path, null, new CheckArgs { Mode = spec });
        var t = plan.Src!;
        var access = mode switch
        {
            OpenMode.Read => FileAccess.Read,
            OpenMode.ReadWrite => FileAccess.ReadWrite,
            _ => FileAccess.Write,
        };
        if (DryRun && mode != OpenMode.Read)
        {
            return Act(plan, () => Stream(backend.OpenNullDevice(true), access, 4096));
        }
        return Act(plan, () =>
        {
            if (t.Kind == EntryKind.Dir)
            {
                throw Fs(OsErrorKind.IsDirectory, "is a directory");
            }
            if (mode is OpenMode.Read or OpenMode.ReadWrite && !t.Exists)
            {
                throw Fs(OsErrorKind.NotFound, "not found");
            }
            if (mode == OpenMode.CreateNew && t.Exists)
            {
                throw Fs(OsErrorKind.Exists, "already exists");
            }
            var flags = mode switch
            {
                OpenMode.Read => FileFlags.Read,
                OpenMode.Write => FileFlags.Write,
                OpenMode.Append => FileFlags.Write | FileFlags.Append,
                OpenMode.CreateNew => FileFlags.Write,
                _ => FileFlags.Read | FileFlags.Write,
            };
            if (mode == OpenMode.CreateNew || (mode is OpenMode.Write or OpenMode.Append && !t.Exists))
            {
                flags |= FileFlags.Create | FileFlags.Exclusive;
            }
            else if (mode == OpenMode.Write)
            {
                flags |= FileFlags.Truncate;
            }
            var (d, name) = OpenParent(t);
            SafeFileHandle handle;
            using (d)
            {
                handle = d.OpenFile(name, flags, NewFileMode);
            }
            var fs = Stream(handle, access, 4096);
            if (mode == OpenMode.Append)
            {
                fs.Seek(0, SeekOrigin.End);
            }
            return fs;
        });
    }

    /// <summary>Opens a file with a mode string: <c>r</c>, <c>w</c>, <c>a</c>, <c>x</c>, <c>r+</c> (a <c>b</c> is accepted).</summary>
    public FileStream Open(string path, string mode)
    {
        if (!OpenModes.TryParse(mode, out var parsed))
        {
            throw new ArgumentException($"unsupported mode '{mode}'; use r, w, a, x or r+", nameof(mode));
        }
        return Open(path, parsed);
    }
}
