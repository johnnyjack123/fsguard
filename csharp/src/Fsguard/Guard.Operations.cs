using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Fsguard;

public sealed partial class Guard
{
    private const uint NewFileMode = 0x1B6; // 0o666, reduced by the umask
    private const uint PrivateFileMode = 0x180; // 0o600
    private const uint NewDirMode = 0x1FF; // 0o777, reduced by the umask
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private static NativeIOException Fs(OsErrorKind kind, string what) => NativeIOException.Of(kind, what);

    private byte[] MarkerContent => Encoding.ASCII.GetBytes($"fsguard-owned:{MarkerId}\n");

    // ---------------------------------------------------------------------------------------------
    // Opening directories on the checked location

    /// <summary>Opens the governing root's directory, pinned to the identity it had at registration.</summary>
    private IDirHandle OpenRoot(RootEntry root) =>
        root.IsFile ? backend.OpenTrustedDir(root.ParentPath, root.Identity) : backend.OpenTrustedDir(root.Path, root.Identity);

    /// <summary>The directory that holds the target, reached from its root without following links, and the target's name.</summary>
    private (IDirHandle Dir, string Name) OpenParent(Target t)
    {
        var root = t.Root;
        if (root.IsFile)
        {
            return (OpenRoot(root), root.StoredName);
        }
        var rel = t.Rel;
        if (rel.Length == 0)
        {
            var (parent, name) = PathRules.SplitParent(root.Path);
            if (name is null)
            {
                throw new RejectedException(ErrorCode.RootProtected, "cannot act on a volume root itself");
            }
            return (backend.OpenTrustedDir(parent), name);
        }
        var d = OpenRoot(root);
        try
        {
            foreach (var comp in rel[..^1])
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
        return (d, rel[^1]);
    }

    private IDirHandle OpenAsDir(Target t)
    {
        if (t.IsDirRootItself)
        {
            return OpenRoot(t.Root);
        }
        var (d, name) = OpenParent(t);
        using (d)
        {
            return d.OpenDir(name);
        }
    }

    /// <summary>Creates the missing directories between the target's root and the target, without following links.</summary>
    private void EnsureParents(Target t)
    {
        if (t.Root.IsFile || t.Rel.Length < 2)
        {
            return;
        }
        var d = OpenRoot(t.Root);
        try
        {
            foreach (var comp in t.Rel[..^1])
            {
                if (d.Stat(comp) is null)
                {
                    try
                    {
                        d.Mkdir(comp, NewDirMode);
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

    /// <summary>
    /// Writes a temporary file next to <paramref name="name"/> and renames it over the target. With
    /// <paramref name="mode"/> (replacing a file, copies, backups) the temporary file is created 0600
    /// and set to that mode before the rename, so it is never more readable than intended.
    /// </summary>
    private void AtomicWrite(IDirHandle d, string name, Action<Stream> writer, bool replace, bool fsync, uint? mode)
    {
        var stem = name.Length <= 64 ? name : name[..(char.IsHighSurrogate(name[63]) ? 63 : 64)];
        var tmp = $".{stem}.fsguard-{RandomHex(4)}.tmp";
        var handle = d.OpenFile(tmp, FileFlags.Write | FileFlags.Create | FileFlags.Exclusive | FileFlags.ShareDelete, mode is null ? NewFileMode : PrivateFileMode, out _);
        var done = false;
        try
        {
            using (var fs = Stream(handle, FileAccess.Write))
            {
                writer(fs);
                if (mode is { } m)
                {
                    backend.SetMode(handle, m & 0x1FF);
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
    }

    /// <summary>
    /// Opens <paramref name="name"/> below <paramref name="d"/> for an in-place modification (spec 8).
    /// The file the decision saw (<paramref name="seen"/>) is opened without creating, and the
    /// handle must be that file, with one link and its name still in place; a missing file is
    /// created exclusively, and one that appeared after the check is never opened. Nothing is
    /// truncated here.
    /// </summary>
    private static SafeFileHandle OpenInPlace(IDirHandle d, string name, FileFlags flags, EntryStat? seen, uint createMode = NewFileMode)
    {
        if (seen is not { } want)
        {
            try
            {
                return d.OpenFile(name, flags | FileFlags.Create | FileFlags.Exclusive, createMode, out _);
            }
            catch (NativeIOException e) when (e.Kind == OsErrorKind.Exists)
            {
                throw new RejectedException(ErrorCode.RaceDetected, $"{name} appeared after the check");
            }
        }
        var handle = d.OpenFile(name, flags & ~(FileFlags.Create | FileFlags.Exclusive), 0, out var st);
        try
        {
            if (st.Nlink > 1)
            {
                throw new RejectedException(ErrorCode.HardLink, $"the file has {st.Nlink} links");
            }
            if (!st.SameObject(want))
            {
                throw new RejectedException(ErrorCode.RaceDetected, $"{name} is no longer the file that was checked");
            }
            if (!d.StillNamed(name, handle))
            {
                throw new RejectedException(ErrorCode.RaceDetected, $"{name} lost its name in the directory after it was opened");
            }
        }
        catch
        {
            handle.Dispose();
            throw;
        }
        return handle;
    }

    /// <summary>
    /// Writes in place (spec 6.2): opened as <see cref="OpenInPlace"/> describes, and only then
    /// truncated and written. An existing file keeps its mode; a copy or backup that creates its
    /// file root passes the source's <paramref name="mode"/> (spec 6.3, 10.3): the file is created
    /// with 0600 and gets that mode before the first byte, so it is never more readable than its
    /// source, not even for a moment.
    /// </summary>
    private void WriteInPlace(IDirHandle d, string name, Action<Stream> writer, EntryStat? seen, bool fsync, uint? mode = null)
    {
        var handle = OpenInPlace(d, name, FileFlags.Write, seen, mode is null ? NewFileMode : PrivateFileMode);
        using var fs = Stream(handle, FileAccess.Write);
        // A file created just now is empty; truncating it anyway would need Landlock's truncate
        // right, which a create-only root does not grant.
        if (seen is not null)
        {
            fs.SetLength(0);
        }
        else if (mode is { } m)
        {
            backend.SetMode(handle, m & 0x1FF);
        }
        writer(fs);
        fs.Flush(flushToDisk: fsync);
    }

    private static bool MayModify(RootEntry root) => (root.Perms & Perms.Modify) != 0;

    /// <summary>
    /// A valid marker of this guard directly inside <paramref name="d"/> (spec 10.2);
    /// <paramref name="nameListed"/> says the caller found the exact stored name in a listing.
    /// </summary>
    private bool IsValidMarker(IDirHandle d, bool nameListed = false)
    {
        if (d.Stat(MarkerName) is not { Kind: EntryKind.File, Nlink: 1 } st || st.Size > 128)
        {
            return false;
        }

        // A case-insensitive volume finds ".FSGUARD-OWNED" under the marker's name; only the exact
        // stored name is a marker.
        if (!nameListed && !d.Entries().Exists(e => e.Name == MarkerName))
        {
            return false;
        }
        var expected = MarkerContent;
        SafeFileHandle h;
        try
        {
            h = d.OpenFile(MarkerName, FileFlags.Read, 0, out var opened);
            if (opened.Nlink != 1)
            {
                h.Dispose();
                return false;
            }
        }
        catch (Exception e) when (e is IOException or RejectedException)
        {
            return false;
        }
        using var fs = Stream(h, FileAccess.Read);
        var buffer = new byte[expected.Length + 1];
        var total = 0;
        int n;
        while (total < buffer.Length && (n = fs.Read(buffer, total, buffer.Length - total)) > 0)
        {
            total += n;
        }
        return total == expected.Length && buffer.AsSpan(0, total).SequenceEqual(expected);
    }

    // ---------------------------------------------------------------------------------------------
    // Reading (spec 6.1)

    /// <summary>Reads a whole file (spec 6.1).</summary>
    public byte[] Read(string path) => Sync(Decide("read", path, null, DefaultArgs), ReadAct);

    /// <summary>Asynchronous <see cref="Read"/>.</summary>
    public Task<byte[]> ReadAsync(string path, CancellationToken cancellationToken = default) =>
        Async(() => Decide("read", path, null, DefaultArgs), ReadAct, cancellationToken);

    /// <summary>Reads a whole file as UTF-8 text; line endings are returned unchanged.</summary>
    public string ReadText(string path) => Utf8.GetString(Read(path));

    /// <summary>Asynchronous <see cref="ReadText"/>.</summary>
    public async Task<string> ReadTextAsync(string path, CancellationToken cancellationToken = default) =>
        Utf8.GetString(await ReadAsync(path, cancellationToken).ConfigureAwait(false));

    private byte[] ReadAct(Plan plan)
    {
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
                handle = d.OpenFile(name, FileFlags.Read, 0, out _);
            }
            using var fs = Stream(handle, FileAccess.Read);
            using var ms = new MemoryStream();
            fs.CopyTo(ms);
            return ms.ToArray();
        });
    }

    /// <summary>
    /// Entries of a directory, sorted by name, without denied entries and without entries named like
    /// the ownership marker. Each <see cref="DirEntry.Path"/> is <paramref name="path"/> exactly as
    /// passed, joined with the stored name.
    /// </summary>
    public IReadOnlyList<DirEntry> ListDir(string path) => Sync(Decide("list_dir", path, null, DefaultArgs), ListDirAct);

    /// <summary>Asynchronous <see cref="ListDir"/>.</summary>
    public Task<IReadOnlyList<DirEntry>> ListDirAsync(string path, CancellationToken cancellationToken = default) =>
        Async(() => Decide("list_dir", path, null, DefaultArgs), ListDirAct, cancellationToken);

    private IReadOnlyList<DirEntry> ListDirAct(Plan plan)
    {
        var t = plan.Src!;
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
        var given = plan.Given;
        var endsWithSep = given.EndsWith('/') || (PathRules.IsWindows && given.EndsWith('\\'));
        var result = new List<DirEntry>();
        foreach (var entry in raw)
        {
            if (IsMarkerName(entry.Name) || t.Within.Any(w => PatternsMatch(w.Root, w.Rel.Append(entry.Name))))
            {
                continue;
            }
            result.Add(new DirEntry(entry.Name, endsWithSep ? given + entry.Name : given + PathRules.Sep + entry.Name, entry.Kind));
        }
        result.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return result;
    }

    /// <summary>Kind, size, modification time and read-only flag; a final link is not followed.</summary>
    public FileMetadata Metadata(string path) => Sync(Decide("metadata", path, null, DefaultArgs), MetadataAct);

    /// <summary>Asynchronous <see cref="Metadata"/>.</summary>
    public Task<FileMetadata> MetadataAsync(string path, CancellationToken cancellationToken = default) =>
        Async(() => Decide("metadata", path, null, DefaultArgs), MetadataAct, cancellationToken);

    private FileMetadata MetadataAct(Plan plan)
    {
        var t = plan.Src!;
        var st = Act(plan, () =>
        {
            if (t.IsDirRootItself)
            {
                using var root = OpenRoot(t.Root);
                return root.Self();
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                return d.Stat(name) ?? throw Fs(OsErrorKind.NotFound, "not found");
            }
        });
        return new FileMetadata(st.Kind, st.Kind == EntryKind.File ? st.Size : 0, st.Modified, st.ReadOnly);
    }

    /// <summary>Whether an entry exists (a dangling link does). A path outside the roots is an error.</summary>
    public bool Exists(string path) => Sync(Decide("exists", path, null, DefaultArgs), p => p.Src!.Exists);

    /// <summary>Asynchronous <see cref="Exists"/>.</summary>
    public Task<bool> ExistsAsync(string path, CancellationToken cancellationToken = default) =>
        Async(() => Decide("exists", path, null, DefaultArgs), p => p.Src!.Exists, cancellationToken);

    // ---------------------------------------------------------------------------------------------
    // Writing (spec 6.2)

    private static CheckArgs WriteArgs(WriteOptions o, int size) =>
        new() { Overwrite = o.Overwrite, Atomic = o.Atomic, Size = size, Backup = o.Backup };

    /// <summary>Writes a whole file, atomically by default (spec 6.2).</summary>
    public void Write(string path, ReadOnlySpan<byte> data, WriteOptions? options = null)
    {
        var payload = data.ToArray();
        var o = options ?? new WriteOptions();
        Sync(Decide("write", path, null, WriteArgs(o, payload.Length)), p => WriteAct(p, payload, o));
    }

    /// <summary>Writes a whole file as UTF-8 text (no byte-order mark), atomically by default.</summary>
    public void WriteText(string path, string text, WriteOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        Write(path, Utf8.GetBytes(text), options);
    }

    /// <summary>Asynchronous <see cref="Write(string, ReadOnlySpan{byte}, WriteOptions?)"/>.</summary>
    public Task WriteAsync(string path, ReadOnlyMemory<byte> data, WriteOptions? options = null, CancellationToken cancellationToken = default)
    {
        var payload = data.ToArray();
        var o = options ?? new WriteOptions();
        return Async(() => Decide("write", path, null, WriteArgs(o, payload.Length)), p => WriteAct(p, payload, o), cancellationToken);
    }

    /// <summary>Asynchronous <see cref="WriteText"/>.</summary>
    public Task WriteTextAsync(string path, string text, WriteOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);
        return WriteAsync(path, Utf8.GetBytes(text), options, cancellationToken);
    }

    private void WriteAct(Plan plan, byte[] payload, WriteOptions o)
    {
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
                EnsureParents(t);
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                var current = d.Stat(name);
                switch (current)
                {
                    case { Kind: EntryKind.Dir }:
                        throw Fs(OsErrorKind.IsDirectory, "is a directory");
                    case { Kind: EntryKind.Other }:
                        throw new RejectedException(ErrorCode.SpecialFile, "a FIFO, socket or device file");
                    case not null when !o.Overwrite:
                        throw Fs(OsErrorKind.Exists, "already exists");
                }
                if (plan.Backup is { } backup && current is { Kind: EntryKind.File })
                {
                    WriteBackup(d, name, backup, o.Fsync);
                }
                if (t.Root.IsFile || !o.Atomic)
                {
                    WriteInPlace(d, name, s => s.Write(payload), t.St, o.Fsync);
                }
                else
                {
                    var replace = current is not null || MayModify(t.Root);
                    uint? mode = current is { Kind: EntryKind.File } existing && !PathRules.IsWindows ? existing.Mode & 0x1FF : null;
                    AtomicWrite(d, name, s => s.Write(payload), replace, o.Fsync, mode);
                }
            }
        });
        ApplyQuota(plan);
    }

    /// <summary>Copies the target to its checked backup target (spec 10.3), atomically unless the backup's governing root is a file root.</summary>
    private void WriteBackup(IDirHandle d, string name, Target backup, bool fsync)
    {
        using var src = Stream(d.OpenFile(name, FileFlags.Read, 0, out var srcSt), FileAccess.Read);
        var (bd, bname) = OpenParent(backup);
        using (bd)
        {
            var current = bd.Stat(bname);
            if (current is { Kind: EntryKind.Dir })
            {
                throw Fs(OsErrorKind.IsDirectory, "the backup target is a directory");
            }
            if (current is { Kind: EntryKind.Other })
            {
                throw new RejectedException(ErrorCode.SpecialFile, "the backup target is a FIFO, socket or device file");
            }
            if (backup.Root.IsFile)
            {
                // A file root is modified in place and keeps its identity and its own mode; one
                // created here gets the source's (spec 10.3).
                WriteInPlace(bd, bname, s => src.CopyTo(s), backup.St, fsync, srcSt.Mode);
            }
            else
            {
                var replace = current is not null || MayModify(backup.Root);
                AtomicWrite(bd, bname, s => src.CopyTo(s), replace, fsync, PathRules.IsWindows ? null : srcSt.Mode & 0x1FF);
            }
        }
    }

    /// <summary>Appends to a file, creating it unless <see cref="AppendOptions.Create"/> is false (spec 6.2).</summary>
    public void Append(string path, ReadOnlySpan<byte> data, AppendOptions? options = null)
    {
        var payload = data.ToArray();
        var create = options?.Create ?? true;
        Sync(Decide("append", path, null, new CheckArgs { Size = payload.Length }), p => AppendAct(p, payload, create));
    }

    /// <summary>Appends UTF-8 text to a file.</summary>
    public void AppendText(string path, string text, AppendOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        Append(path, Utf8.GetBytes(text), options);
    }

    /// <summary>Asynchronous <see cref="Append(string, ReadOnlySpan{byte}, AppendOptions?)"/>.</summary>
    public Task AppendAsync(string path, ReadOnlyMemory<byte> data, AppendOptions? options = null, CancellationToken cancellationToken = default)
    {
        var payload = data.ToArray();
        var create = options?.Create ?? true;
        return Async(() => Decide("append", path, null, new CheckArgs { Size = payload.Length }), p => AppendAct(p, payload, create), cancellationToken);
    }

    /// <summary>Asynchronous <see cref="AppendText"/>.</summary>
    public Task AppendTextAsync(string path, string text, AppendOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);
        return AppendAsync(path, Utf8.GetBytes(text), options, cancellationToken);
    }

    private void AppendAct(Plan plan, byte[] payload, bool create)
    {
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
            var (d, name) = OpenParent(t);
            SafeFileHandle handle;
            using (d)
            {
                handle = OpenInPlace(d, name, FileFlags.Write | FileFlags.Append, t.St);
            }
            using var fs = Stream(handle, FileAccess.Write);
            fs.Seek(0, SeekOrigin.End);
            fs.Write(payload);
        });
        ApplyQuota(plan);
    }

    /// <summary>Creates a directory (spec 6.2); <see cref="CreateDirOptions.Marker"/> writes the ownership marker into it.</summary>
    public void CreateDir(string path, CreateDirOptions? options = null)
    {
        var o = options ?? new CreateDirOptions();
        Sync(Decide("create_dir", path, null, DefaultArgs), p => CreateDirAct(p, o));
    }

    /// <summary>Asynchronous <see cref="CreateDir"/>.</summary>
    public Task CreateDirAsync(string path, CreateDirOptions? options = null, CancellationToken cancellationToken = default)
    {
        var o = options ?? new CreateDirOptions();
        return Async(() => Decide("create_dir", path, null, DefaultArgs), p => CreateDirAct(p, o), cancellationToken);
    }

    private void CreateDirAct(Plan plan, CreateDirOptions o)
    {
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
                EnsureParents(t);
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                try
                {
                    d.Mkdir(name, NewDirMode);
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
                    using var fs = Stream(nd.OpenFile(MarkerName, FileFlags.Write | FileFlags.Create | FileFlags.Exclusive, NewFileMode, out _), FileAccess.Write);
                    fs.Write(MarkerContent);
                    fs.Flush(flushToDisk: true);
                }
            }
        });
    }

    // ---------------------------------------------------------------------------------------------
    // Copy and rename (spec 6.3)

    /// <summary>
    /// Copies a regular file (spec 6.3): atomically with the source's mode, or in place when the
    /// destination's governing root is a file root, which keeps its identity and mode.
    /// </summary>
    public void Copy(string source, string destination, MoveOptions? options = null)
    {
        var overwrite = options?.Overwrite ?? false;
        Sync(Decide("copy", source, destination, new CheckArgs { Overwrite = overwrite }), p => CopyAct(p, overwrite));
    }

    /// <summary>Asynchronous <see cref="Copy"/>.</summary>
    public Task CopyAsync(string source, string destination, MoveOptions? options = null, CancellationToken cancellationToken = default)
    {
        var overwrite = options?.Overwrite ?? false;
        return Async(() => Decide("copy", source, destination, new CheckArgs { Overwrite = overwrite }), p => CopyAct(p, overwrite), cancellationToken);
    }

    private void CopyAct(Plan plan, bool overwrite)
    {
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
            FileStream src;
            EntryStat srcSt;
            using (sd)
            {
                src = Stream(sd.OpenFile(sname, FileFlags.Read, 0, out srcSt), FileAccess.Read);
            }
            using (src)
            {
                var (dd, dname) = OpenParent(t);
                using (dd)
                {
                    var current = dd.Stat(dname);
                    switch (current)
                    {
                        case { Kind: EntryKind.Dir }:
                            throw Fs(OsErrorKind.IsDirectory, "is a directory");
                        case { Kind: EntryKind.Other }:
                            throw new RejectedException(ErrorCode.SpecialFile, "a FIFO, socket or device file");
                        case not null when !overwrite:
                            throw Fs(OsErrorKind.Exists, "already exists");
                    }
                    if (t.Root.IsFile)
                    {
                        WriteInPlace(dd, dname, w => src.CopyTo(w), t.St, true, srcSt.Mode);
                    }
                    else
                    {
                        var replace = overwrite && (current is not null || MayModify(t.Root));
                        AtomicWrite(dd, dname, w => src.CopyTo(w), replace, fsync: true, PathRules.IsWindows ? null : srcSt.Mode & 0x1FF);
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
        Sync(Decide("rename", source, destination, new CheckArgs { Overwrite = overwrite }), p => RenameAct(p, overwrite));
    }

    /// <summary>Asynchronous <see cref="Rename"/>.</summary>
    public Task RenameAsync(string source, string destination, MoveOptions? options = null, CancellationToken cancellationToken = default)
    {
        var overwrite = options?.Overwrite ?? false;
        return Async(() => Decide("rename", source, destination, new CheckArgs { Overwrite = overwrite }), p => RenameAct(p, overwrite), cancellationToken);
    }

    private void RenameAct(Plan plan, bool overwrite)
    {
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
                    var replace = overwrite && (t.Exists || MayModify(t.Root));
                    sd.Rename(sname, dd, dname, replace);
                }
            }
        });
        ApplyQuota(plan);
    }

    // ---------------------------------------------------------------------------------------------
    // Deleting (spec 6.4, 10.5)

    /// <summary>The longest file name: 255 UTF-16 code units on Windows, 255 UTF-8 bytes elsewhere.</summary>
    private const int MaxNameUnits = 255;

    private static string TrashName(string name) =>
        ShortenTrashName(
            $"{DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture)}-{RandomHex(3)}-",
            name,
            PathRules.IsWindows);

    /// <summary>
    /// <paramref name="prefix"/> + <paramref name="name"/>, with the name shortened so the result
    /// stays within 255 units (UTF-16 code units if <paramref name="utf16"/>, UTF-8 bytes otherwise):
    /// an extension of at most 16 units is kept, and the cut never splits a character (spec 10.5).
    /// </summary>
    internal static string ShortenTrashName(string prefix, string name, bool utf16)
    {
        if (Units(prefix, utf16) + Units(name, utf16) <= MaxNameUnits)
        {
            return prefix + name;
        }
        var dot = name.LastIndexOf('.');
        var ext = dot > 0 && Units(name[dot..], utf16) <= 16 ? name[dot..] : "";
        var stem = name[..(name.Length - ext.Length)];
        var budget = MaxNameUnits - Units(prefix, utf16) - Units(ext, utf16);
        var used = 0;
        var end = 0;
        while (end < stem.Length)
        {
            var pair = char.IsHighSurrogate(stem[end]) && end + 1 < stem.Length && char.IsLowSurrogate(stem[end + 1]);
            var width = pair ? 2 : 1;
            var cost = utf16 ? width : Utf8.GetByteCount(stem.AsSpan(end, width));
            if (used + cost > budget)
            {
                break;
            }
            used += cost;
            end += width;
        }
        return prefix + stem[..end] + ext;
    }

    /// <summary>
    /// Length of a name in the platform's component units. An unpaired surrogate is written as
    /// U+FFFD on POSIX, which takes three bytes.
    /// </summary>
    private static int Units(string s, bool utf16) => utf16 ? s.Length : Utf8.GetByteCount(s);

    /// <summary>Moves <paramref name="name"/> in <paramref name="d"/> to the checked trash target <paramref name="tt"/>.</summary>
    private void MoveToTrash(IDirHandle d, string name, Target tt)
    {
        EnsureParents(tt);
        var (td, tname) = OpenParent(tt);
        using (td)
        {
            d.Rename(name, td, tname, false);
        }
    }

    /// <summary>Deletes a file, link or special file (spec 6.4); with a trash directory it is moved there instead.</summary>
    public void DeleteFile(string path, DeleteOptions? options = null)
    {
        var permanent = options?.Permanent ?? false;
        Sync(Decide("delete_file", path, null, new CheckArgs { Permanent = permanent }), DeleteFileAct);
    }

    /// <summary>Asynchronous <see cref="DeleteFile"/>.</summary>
    public Task DeleteFileAsync(string path, DeleteOptions? options = null, CancellationToken cancellationToken = default)
    {
        var permanent = options?.Permanent ?? false;
        return Async(() => Decide("delete_file", path, null, new CheckArgs { Permanent = permanent }), DeleteFileAct, cancellationToken);
    }

    private void DeleteFileAct(Plan plan)
    {
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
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
                if (plan.Trash is { } tt)
                {
                    MoveToTrash(d, name, tt);
                }
                else
                {
                    d.Unlink(name);
                }
            }
        });
        ApplyQuota(plan);
    }

    /// <summary>Deletes an empty directory; one holding only a valid ownership marker of this guard counts as empty.</summary>
    public void DeleteDir(string path, DeleteOptions? options = null)
    {
        var permanent = options?.Permanent ?? false;
        Sync(Decide("delete_dir", path, null, new CheckArgs { Permanent = permanent }), DeleteDirAct);
    }

    /// <summary>Asynchronous <see cref="DeleteDir"/>.</summary>
    public Task DeleteDirAsync(string path, DeleteOptions? options = null, CancellationToken cancellationToken = default)
    {
        var permanent = options?.Permanent ?? false;
        return Async(() => Decide("delete_dir", path, null, new CheckArgs { Permanent = permanent }), DeleteDirAct, cancellationToken);
    }

    private void DeleteDirAct(Plan plan)
    {
        var t = plan.Src!;
        if (DryRun)
        {
            return;
        }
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
                if (entries.Count > 1 || (entries.Count == 1 && !(entries[0].Name == MarkerName && IsValidMarker(sub, nameListed: true))))
                {
                    throw Fs(OsErrorKind.NotEmpty, "directory not empty");
                }
                if (entries.Count == 1 && plan.Trash is null)
                {
                    sub.Unlink(MarkerName);
                }
            }
            var (d, name) = OpenParent(t);
            using (d)
            {
                if (plan.Trash is { } tt)
                {
                    MoveToTrash(d, name, tt);
                }
                else
                {
                    d.Rmdir(name);
                }
            }
        });
        ApplyQuota(plan);
    }

    /// <summary>
    /// Deletes recursively without following links and without crossing devices, all-or-nothing by
    /// policy (spec 6.4): every entry is checked against its roots first, a circuit breaker caps
    /// files and bytes, and a valid ownership marker can be required.
    /// </summary>
    public DeleteStats DeleteTree(string path, DeleteTreeOptions? options = null)
    {
        var o = options ?? new DeleteTreeOptions();
        return Sync(Decide("delete_tree", path, null, TreeArgs(o)), p => DeleteTreeAct(p, o));
    }

    /// <summary>Asynchronous <see cref="DeleteTree"/>.</summary>
    public Task<DeleteStats> DeleteTreeAsync(string path, DeleteTreeOptions? options = null, CancellationToken cancellationToken = default)
    {
        var o = options ?? new DeleteTreeOptions();
        return Async(() => Decide("delete_tree", path, null, TreeArgs(o)), p => DeleteTreeAct(p, o), cancellationToken);
    }

    private static CheckArgs TreeArgs(DeleteTreeOptions o) => new() { ContentsOnly = o.ContentsOnly, Permanent = o.Permanent };

    private DeleteStats DeleteTreeAct(Plan plan, DeleteTreeOptions o)
    {
        var t = plan.Src!;
        var walk = new TreeWalk(this, plan, o.MaxFiles ?? MaxDeleteFiles, o.MaxBytes ?? MaxDeleteBytes);
        var needMarker = o.RequireMarker ?? RequireMarker;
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
                if (needMarker)
                {
                    throw new RejectedException(ErrorCode.MarkerMissing, "only a directory can carry the ownership marker");
                }
                var single = new DeleteStats(1, 0, t.Size);
                if (single.Files > walk.MaxFiles || single.Bytes > walk.MaxBytes)
                {
                    throw new RejectedException(ErrorCode.DeleteLimitExceeded, $"more than {walk.MaxFiles} files or {walk.MaxBytes} bytes");
                }
                if (dryRun)
                {
                    return single;
                }
                var (pd, pname) = OpenParent(t);
                using (pd)
                {
                    if (plan.Trash is { } tt)
                    {
                        MoveToTrash(pd, pname, tt);
                    }
                    else
                    {
                        pd.Unlink(pname);
                    }
                }
                return single;
            }

            var (parent, topName) = OpenParent(t);
            using (parent)
            {
                using var top = parent.OpenDir(topName);
                var topSt = top.Self();
                var parentSt = parent.Self();
                if (topSt.Dev != parentSt.Dev || topSt.MountRoot)
                {
                    throw new RejectedException(ErrorCode.CrossDevice, "the directory is a mount point");
                }
                if (needMarker && !IsValidMarker(top))
                {
                    throw new RejectedException(ErrorCode.MarkerMissing, "no valid ownership marker of this guard");
                }

                // Phase 1: check and count everything before anything is deleted.
                walk.Check(top, topSt, FoldedPath.Empty, o.ContentsOnly);
                var planned = new DeleteStats(walk.Files, walk.Dirs + (o.ContentsOnly ? 0 : 1), walk.Bytes);
                if (dryRun)
                {
                    return planned;
                }
                if (plan.Trash is { } tt)
                {
                    if (o.ContentsOnly)
                    {
                        foreach (var entry in top.Entries())
                        {
                            MoveToTrash(top, entry.Name, walk.ChildTrashTarget(entry.Name));
                        }
                    }
                    else
                    {
                        top.Dispose();
                        MoveToTrash(parent, topName, tt);
                    }
                    return planned;
                }

                // Phase 2: delete bottom-up with the same checks for entries that appeared meanwhile.
                walk.Reset();
                walk.Delete(top, topSt, FoldedPath.Empty);
                var done = new DeleteStats(walk.Files, walk.Dirs + (o.ContentsOnly ? 0 : 1), walk.Bytes);
                if (!o.ContentsOnly)
                {
                    top.Dispose();
                    parent.Rmdir(topName);
                }
                return done;
            }
        });
        if (!dryRun)
        {
            ApplyQuota(plan);
        }
        return stats;
    }

    /// <summary>The two phases of <see cref="DeleteTree"/>.</summary>
    private sealed class TreeWalk(Guard guard, Plan plan, long maxFiles, long maxBytes)
    {
        private readonly Dictionary<string, Target> childTrash = [];

        public long MaxFiles { get; } = maxFiles;

        public long MaxBytes { get; } = maxBytes;

        public long Files { get; private set; }

        public long Dirs { get; private set; }

        public long Bytes { get; private set; }

        private bool ToTrash => plan.Trash is not null;

        public void Reset() => Files = Dirs = Bytes = 0;

        public Target ChildTrashTarget(string name) =>
            childTrash.TryGetValue(name, out var t) ? t : throw new RejectedException(ErrorCode.RaceDetected, $"{name} appeared after the check");

        public void Check(IDirHandle d, EntryStat dirSt, FoldedPath at, bool contentsOnlyTop)
        {
            foreach (var e in d.Entries())
            {
                var st = CheckOne(d, dirSt, e, at, contentsOnlyTop && at.Length == 0);
                if (st is null)
                {
                    continue;
                }
                Count(st.Value);
                if (Files > MaxFiles || Bytes > MaxBytes)
                {
                    throw new RejectedException(ErrorCode.DeleteLimitExceeded, $"more than {MaxFiles} files or {MaxBytes} bytes");
                }
                if (st.Value.Kind == EntryKind.Dir)
                {
                    using var sub = d.OpenDir(e.Name);
                    Check(sub, sub.Self(), at.Append(e.Name), contentsOnlyTop);
                }
            }
        }

        public void Delete(IDirHandle d, EntryStat dirSt, FoldedPath at)
        {
            foreach (var e in d.Entries())
            {
                var st = CheckOne(d, dirSt, e, at, false);
                if (st is null)
                {
                    continue;
                }
                if (st.Value.Kind == EntryKind.Dir)
                {
                    using (var sub = d.OpenDir(e.Name))
                    {
                        Delete(sub, sub.Self(), at.Append(e.Name));
                    }
                    d.Rmdir(e.Name);
                }
                else
                {
                    d.Unlink(e.Name);
                }
                Count(st.Value);
            }
        }

        private void Count(EntryStat st)
        {
            if (st.Kind == EntryKind.Dir)
            {
                Dirs++;
            }
            else
            {
                Files++;
                if (st.Kind == EntryKind.File)
                {
                    Bytes += st.Size;
                }
            }
        }

        /// <summary>The per-entry checks of phase 1 (spec 6.4); null if the entry vanished.</summary>
        private EntryStat? CheckOne(IDirHandle d, EntryStat dirSt, RawEntry e, FoldedPath at, bool trashChild)
        {
            if ((e.St ?? d.Stat(e.Name)) is not { } st)
            {
                return null;
            }
            foreach (var r in plan.Snapshot)
            {
                var isRoot = r.IsFile
                    ? r.Identity.SameObject(dirSt) && r.StoredName == e.Name
                    : st.Kind == EntryKind.Dir && r.Identity.SameObject(st);
                if (isRoot)
                {
                    throw new RejectedException(ErrorCode.RootProtected, $"the root '{r.Name}' lies inside");
                }
            }
            var rel = at.Append(e.Name);
            var src = plan.Src!;
            if (IsMarkerName(e.Name))
            {
                if (e.Name != MarkerName || !guard.IsValidMarker(d, nameListed: true))
                {
                    throw new RejectedException(ErrorCode.DeniedByPattern, "an entry named like the ownership marker is not a valid marker");
                }
            }
            else
            {
                foreach (var w in src.Within)
                {
                    if (guard.PatternsMatch(w.Root, w.Rel.Concat(rel)))
                    {
                        throw new RejectedException(ErrorCode.DeniedByPattern, "an entry inside the tree is denied");
                    }
                }
                if (plan.Trash is { } tt)
                {
                    var moved = trashChild ? ChildTarget(tt, e.Name) : null;
                    foreach (var w in tt.Within)
                    {
                        var place = moved is null
                            ? w.Rel.Concat(rel)
                            : w.Rel.Take(w.Rel.Length - 1).Append(moved).Concat(rel.Slice(1));
                        if (guard.PatternsMatch(w.Root, place))
                        {
                            throw new RejectedException(ErrorCode.DeniedByPattern, "an entry would be denied in the trash directory");
                        }
                    }
                }
            }
            var gov = src.Root;
            if ((gov.Perms & Perms.Delete) == 0 || (ToTrash && (gov.Perms & Perms.Read) == 0))
            {
                throw new RejectedException(ErrorCode.PermissionMissing, $"needs delete{(ToTrash ? " and read" : "")} from root '{gov.Name}'");
            }
            if (st.Kind == EntryKind.Dir && (st.Dev != dirSt.Dev || st.MountRoot))
            {
                throw new RejectedException(ErrorCode.CrossDevice, "a directory in the tree is on another device");
            }
            return st;
        }

        private string ChildTarget(Target tt, string name)
        {
            if (!childTrash.TryGetValue(name, out var target))
            {
                var trashDir = PathRules.SplitParent(tt.Path).Parent;
                target = new Target(PathRules.Join(trashDir, TrashName(name)));
                guard.Resolve(target, plan.Snapshot);
                childTrash[name] = target;
            }
            return target.Name!;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Streams (spec 6.5)

    /// <summary>
    /// Opens a file through the guard (spec 6.5). The handle was opened without following links,
    /// without blocking and without truncation; its type and (for writing modes) link count were
    /// checked on the handle before mode <c>w</c> truncates.
    /// </summary>
    /// <remarks>
    /// On Windows a file opened in a writing mode cannot be deleted or renamed, by this guard or any
    /// other program, until the returned stream is disposed (spec 8).
    /// </remarks>
    public FileStream Open(string path, OpenMode mode = OpenMode.Read) =>
        Sync(Decide("open", path, null, new CheckArgs { Mode = mode.ToSpecName() }), p => OpenAct(p, mode));

    /// <summary>Opens a file with a mode string: <c>r</c>, <c>w</c>, <c>a</c>, <c>x</c>, <c>r+</c> (a <c>b</c> is accepted).</summary>
    public FileStream Open(string path, string mode)
    {
        if (!OpenModes.TryParse(mode, out var parsed))
        {
            throw new ArgumentException($"unsupported mode '{mode}'; use r, w, a, x or r+", nameof(mode));
        }
        return Open(path, parsed);
    }

    /// <summary>Asynchronous <see cref="Open(string, OpenMode)"/>; the stream itself supports async I/O calls.</summary>
    public Task<FileStream> OpenAsync(string path, OpenMode mode = OpenMode.Read, CancellationToken cancellationToken = default) =>
        Async(() => Decide("open", path, null, new CheckArgs { Mode = mode.ToSpecName() }), p => OpenAct(p, mode), cancellationToken);

    private FileStream OpenAct(Plan plan, OpenMode mode)
    {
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
        var fs = Act(plan, () =>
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
            var (d, name) = OpenParent(t);
            SafeFileHandle handle;
            using (d)
            {
                // Every writing mode modifies in place: an existing file must be the one checked,
                // a missing one (always for x) is created exclusively.
                handle = mode == OpenMode.Read
                    ? d.OpenFile(name, flags, 0, out _)
                    : OpenInPlace(d, name, flags, t.St);
            }
            var stream = Stream(handle, access, 4096);
            try
            {
                if (mode == OpenMode.Write && t.Exists)
                {
                    stream.SetLength(0);
                }
                else if (mode == OpenMode.Append)
                {
                    stream.Seek(0, SeekOrigin.End);
                }
            }
            catch
            {
                stream.Dispose();
                throw;
            }
            return stream;
        });
        if (mode != OpenMode.Read)
        {
            lock (gate)
            {
                foreach (var w in t.Within)
                {
                    if (w.Root.Quota is not null)
                    {
                        w.Root.Usage = null;
                    }
                }
            }
        }
        return fs;
    }
}
