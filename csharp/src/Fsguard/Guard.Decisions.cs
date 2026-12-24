namespace Fsguard;

/// <summary>A registered root with its identity (spec 4.4).</summary>
internal sealed class RootEntry
{
    public required string Name { get; init; }

    /// <summary>The canonical path.</summary>
    public required string Path { get; init; }

    public required string Prefix { get; init; }

    public required FoldedPath Comps { get; init; }

    public bool IsFile { get; init; }

    public Perms Perms { get; init; }

    /// <summary>The root's own patterns; the guard-wide ones are matched separately.</summary>
    public DenyPattern[] Deny { get; init; } = [];

    public long? Quota { get; init; }

    public bool Backup { get; init; }

    public bool IsGrant { get; init; }

    public bool IsTemp { get; init; }

    /// <summary>The directory itself for a directory root, its parent directory for a file root.</summary>
    public EntryStat Identity { get; init; }

    /// <summary>File roots: the canonical parent directory.</summary>
    public string ParentPath { get; init; } = "";

    /// <summary>File roots: the name stored in the parent directory.</summary>
    public string StoredName { get; init; } = "";

    /// <summary>Bytes used below the root; null until measured. Guarded by the guard's lock.</summary>
    public long? Usage { get; set; }
}

/// <summary>A root that contains a path, with the path's components below it.</summary>
internal sealed class Containing(RootEntry root, FoldedPath rel)
{
    public RootEntry Root { get; } = root;

    public FoldedPath Rel { get; } = rel;
}

/// <summary>One path argument on its way through the pipeline of spec 4.</summary>
internal sealed class Target(string given)
{
    public string Given { get; } = given;

    /// <summary>The normalized path (4.2), once shape validation passed.</summary>
    public string? N { get; set; }

    /// <summary>The resolved path (4.3).</summary>
    public string? C { get; set; }

    public string Prefix { get; set; } = "";

    public FoldedPath Comps { get; set; } = FoldedPath.Empty;

    /// <summary>The containing roots, most specific last.</summary>
    public List<Containing> Within { get; } = [];

    public EntryStat? St { get; set; }

    public bool Denied { get; set; }

    public Containing Gov => Within[^1];

    public RootEntry Root => Gov.Root;

    public string[] Rel => Gov.Rel.Parts;

    public string Path => C!;

    public string? Name => Comps.Length > 0 ? Comps.Parts[^1] : null;

    public EntryKind? Kind => St?.Kind;

    public bool Exists => St is not null;

    public long Size => St is { Kind: EntryKind.File } s ? s.Size : 0;

    /// <summary>What events and <c>explain</c> show: the resolved path, unless that would reveal a denied entry's stored spelling.</summary>
    public string Report => Denied || C is null ? N ?? Given : C;

    /// <summary>What errors show (spec 7): the caller's normalized path.</summary>
    public string ErrorPath => N ?? Given;

    public bool IsDirRootItself => !Root.IsFile && Gov.Rel.Length == 0;
}

/// <summary>The outcome of the decision pipeline for one call.</summary>
internal sealed class Plan(string op, string given, string? givenTarget, RootEntry[] snapshot)
{
    public string Op { get; } = op;

    public string Given { get; } = given;

    public string? GivenTarget { get; } = givenTarget;

    /// <summary>The roots as they were when the call started (spec 12).</summary>
    public RootEntry[] Snapshot { get; } = snapshot;

    public Target? Src { get; set; }

    public Target? Dst { get; set; }

    public Target? Backup { get; set; }

    public Target? Trash { get; set; }

    public string? TrashName { get; set; }

    public bool UseTrash { get; set; }

    public ErrorCode Code { get; set; } = ErrorCode.Allowed;

    public string? Detail { get; set; }

    public string? Root { get; set; }

    public Perms Required { get; set; }

    public Perms Granted { get; set; }

    /// <summary>Bytes the operation adds to (or removes from) each quota root.</summary>
    public Dictionary<RootEntry, long> Quota { get; } = [];

    /// <summary>Quota roots whose usage the operation makes unknown.</summary>
    public List<RootEntry> Forget { get; } = [];

    /// <summary>Entries below a renamed directory, relative to it; walked once for both sides.</summary>
    public List<FoldedPath>? Subtree { get; set; }

    public bool Allowed => Code == ErrorCode.Allowed;

    public string EventPath => Src?.Report ?? Given;

    public string? EventTarget => Dst?.Report ?? GivenTarget;

    public string ErrorPath => Src?.ErrorPath ?? Given;

    public string? ErrorTarget => Dst?.ErrorPath ?? GivenTarget;
}

/// <summary>Options of a decision that change which checks apply.</summary>
internal sealed class CheckArgs
{
    public string? Mode { get; init; }

    public bool Overwrite { get; init; } = true;

    public bool Atomic { get; init; } = true;

    public bool ContentsOnly { get; init; }

    public bool Permanent { get; init; }

    public long Size { get; init; }

    public bool? Backup { get; init; }

    /// <summary><c>explain</c>/<c>check</c>: quotas are checked as if nothing were added (spec 6.7).</summary>
    public bool Explain { get; init; }
}

/// <summary>Which part of a call a target plays.</summary>
internal enum Role
{
    Src,
    Dst,
    Backup,
    Trash,
}

/// <summary>The trash directory as configured, resolved when it was set.</summary>
internal sealed record TrashInfo(string Path, string Prefix, FoldedPath Comps);

public sealed partial class Guard
{
    private static readonly CheckArgs DefaultArgs = new();

    // ---------------------------------------------------------------------------------------------
    // Resolution and root matching (spec 4.1 to 4.4, decision steps 1 to 4)

    /// <summary>Normalizes, resolves and matches <paramref name="t"/>; throws for steps 1 to 4.</summary>
    private void Resolve(Target t, RootEntry[] snap)
    {
        var n = PathRules.Normalize(t.Given);
        t.N = n;
        var procOk = PathRules.IsLinux && snap.Any(r => PathRules.IsProc(r.Path));
        if (PathRules.IsLinux && !procOk && PathRules.IsProc(n))
        {
            throw new RejectedException(ErrorCode.ProcPath);
        }
        try
        {
            var c = ResolvePath(n);
            t.C = c;
            if (PathRules.IsLinux && !procOk && PathRules.IsProc(c))
            {
                throw new RejectedException(ErrorCode.ProcPath);
            }
            var (prefix, comps) = PathRules.SplitComponents(c);
            t.Prefix = prefix;
            t.Comps = new FoldedPath(comps);
            Match(t, snap);
            if (t.Within.Count == 0)
            {
                throw new RejectedException(ErrorCode.OutsideRoots);
            }
            if (IsDenied(t))
            {
                t.Denied = true;
                throw new RejectedException(ErrorCode.DeniedByPattern);
            }
            t.St = backend.Lstat(c);
        }
        catch (NativeIOException e)
        {
            throw new RejectedException(ErrorCode.IoError, e.Message);
        }
    }

    /// <summary>The resolved path <c>C</c> of spec 4.3 for a normalized path.</summary>
    private string ResolvePath(string n)
    {
        var (parent, name) = PathRules.SplitParent(n);
        if (name is null)
        {
            return backend.StatFollow(n) is not null ? backend.Canonical(n) : n;
        }
        var ancestor = parent;
        var rest = new List<string>();
        while (backend.StatFollow(ancestor) is null)
        {
            var (up, comp) = PathRules.SplitParent(ancestor);
            if (comp is null)
            {
                // Not even the volume exists; nothing can be registered there.
                return n;
            }
            rest.Insert(0, comp);
            ancestor = up;
        }
        var resolved = backend.Canonical(ancestor);
        var leaf = rest.Count == 0 ? backend.StoredName(resolved, name) ?? name : name;
        rest.Add(leaf);
        return PathRules.Join(resolved, [.. rest]);
    }

    /// <summary>Fills <see cref="Target.Within"/>: every root that contains the target by identity.</summary>
    private void Match(Target t, RootEntry[] snap)
    {
        var cache = new Dictionary<int, EntryStat?>();
        EntryStat? At(int k)
        {
            if (!cache.TryGetValue(k, out var st))
            {
                st = backend.Lstat(PathRules.JoinParts(t.Prefix, t.Comps.Parts[..k]));
                cache[k] = st;
            }
            return st;
        }

        var found = new List<(int K, Containing C)>();
        foreach (var r in snap)
        {
            if (!PathRules.PrefixEquals(r.Prefix, t.Prefix))
            {
                continue;
            }
            var k = r.Comps.Length;
            if (r.IsFile)
            {
                if (t.Comps.Length != k || k == 0 || !r.Comps.LeadingEquals(t.Comps, k - 1)
                    || !string.Equals(t.Comps.Parts[k - 1], r.StoredName, StringComparison.Ordinal)
                    || At(k - 1) is not { } parent || !parent.SameObject(r.Identity))
                {
                    continue;
                }
            }
            else if (!r.Comps.LeadingEquals(t.Comps, k) || At(k) is not { Kind: EntryKind.Dir } dir || !dir.SameObject(r.Identity))
            {
                continue;
            }
            found.Add((k, new Containing(r, t.Comps.Slice(k))));
        }
        foreach (var (_, c) in found.OrderBy(f => f.K))
        {
            t.Within.Add(c);
        }
    }

    internal static bool IsMarkerName(string name) =>
        name.Length < 64 && (name == MarkerName || UnicodeFold.Fold(name) == MarkerName);

    private bool PatternsMatch(RootEntry root, FoldedPath rel)
    {
        if (rel.Length == 0)
        {
            return false;
        }
        foreach (var p in root.Deny)
        {
            if (p.Matches(rel))
            {
                return true;
            }
        }
        foreach (var p in globalDeny)
        {
            if (p.Matches(rel))
            {
                return true;
            }
        }
        return false;
    }

    private bool HasPatterns(IEnumerable<Containing> within) => globalDeny.Length > 0 || within.Any(w => w.Root.Deny.Length > 0);

    private bool IsDenied(Target t)
    {
        if (t.Name is { } name && IsMarkerName(name))
        {
            return true;
        }
        foreach (var w in t.Within)
        {
            if (PatternsMatch(w.Root, w.Rel))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Whether <paramref name="inner"/> lies strictly below <paramref name="outer"/> under the lenient comparison.</summary>
    private static bool LiesBelow(string innerPrefix, FoldedPath inner, string outerPrefix, FoldedPath outer) =>
        PathRules.PrefixEquals(innerPrefix, outerPrefix) && inner.Length > outer.Length && inner.LeadingEquals(outer, outer.Length);

    // ---------------------------------------------------------------------------------------------
    // The decision (spec 4.5)

    private Plan Decide(string op, string path, string? target, CheckArgs a)
    {
        ArgumentNullException.ThrowIfNull(path);
        var snap = roots;
        var plan = new Plan(op, path, target, snap);
        try
        {
            var s = plan.Src = new Target(path);
            Resolve(s, snap);
            plan.Root = s.Root.Name;
            plan.Granted = s.Root.Perms;
            if (op == "rename" && s.Kind == EntryKind.Dir)
            {
                CheckSubtree(plan, s, s.Within);
            }
            plan.UseTrash = op is "delete_file" or "delete_dir" or "delete_tree" && trash is not null && !a.Permanent;
            CheckEntry(plan, s, Role.Src, a);
            switch (op)
            {
                case "write":
                    DecideWrite(plan, s, a);
                    break;
                case "append":
                    AddQuota(plan, s, a.Explain ? 0 : a.Size);
                    break;
                case "open" when a.Mode is not "r":
                    AddQuota(plan, s, 0);
                    break;
                case "delete_file" or "delete_dir" or "delete_tree":
                    DecideDelete(plan, s, a);
                    break;
            }
            if (target is null)
            {
                return plan;
            }
            var d = plan.Dst = new Target(target);
            Resolve(d, snap);
            plan.Root = d.Root.Name;
            plan.Granted = d.Root.Perms;
            if (op == "rename" && s.Kind == EntryKind.Dir)
            {
                CheckSubtree(plan, s, d.Within);
            }
            CheckEntry(plan, d, Role.Dst, a);
            if (op == "copy")
            {
                var replaced = d.Exists && a.Overwrite ? d.Size : 0;
                AddQuota(plan, d, a.Explain ? 0 : s.Size - replaced);
            }
            else
            {
                DecideRenameQuota(plan, s, d, a);
            }
        }
        catch (RejectedException rej)
        {
            plan.Code = rej.Code;
            plan.Detail = rej.Detail;
        }
        catch (NativeIOException e)
        {
            plan.Code = ErrorCode.IoError;
            plan.Detail = e.Message;
        }
        return plan;
    }

    private void DecideWrite(Plan plan, Target s, CheckArgs a)
    {
        var replaced = a.Overwrite && s.Kind == EntryKind.File ? s.Size : 0;
        AddQuota(plan, s, a.Explain ? 0 : a.Size - replaced);
        if (!MakesBackup(s, a))
        {
            return;
        }

        // The backup is a second target through the whole pipeline (spec 10.3), next to the
        // target's resolved path so it lands in the same directory.
        var b = plan.Backup = new Target(s.Path + ".bak");
        try
        {
            Resolve(b, plan.Snapshot);
            CheckEntry(plan, b, Role.Backup, a);
        }
        catch (RejectedException rej)
        {
            throw new RejectedException(rej.Code, $"backup {s.ErrorPath}.bak: {rej.Detail ?? rej.Code.ToSpecName()}");
        }
        AddQuota(plan, b, a.Explain ? 0 : s.Size - (b.Kind == EntryKind.File ? b.Size : 0));
    }

    /// <summary>Whether a <c>write</c> copies its existing target to <c>.bak</c> first (spec 10.3).</summary>
    private static bool MakesBackup(Target s, CheckArgs a) =>
        (a.Backup ?? s.Root.Backup) && s.Kind == EntryKind.File && a.Overwrite;

    private void DecideDelete(Plan plan, Target s, CheckArgs a)
    {
        if (!plan.UseTrash)
        {
            if (!a.Explain && s.Kind == EntryKind.File)
            {
                AddQuotaUnchecked(plan, s.Within, -s.Size);
            }
            if (plan.Op == "delete_tree" && s.Kind == EntryKind.Dir)
            {
                Forget(plan, s.Within);
            }
            return;
        }
        var info = trash!;
        plan.TrashName = TrashName(s.Name ?? "root");
        var tt = plan.Trash = new Target(PathRules.Join(info.Path, plan.TrashName));
        try
        {
            Resolve(tt, plan.Snapshot);
            CheckEntry(plan, tt, Role.Trash, a);
        }
        catch (RejectedException rej)
        {
            throw new RejectedException(rej.Code, $"trash directory {info.Path}: {rej.Detail ?? rej.Code.ToSpecName()}");
        }
        if (!s.Exists || a.Explain)
        {
            AddQuota(plan, tt, 0);
            return;
        }
        var newRoots = tt.Within.Where(w => w.Root.Quota is not null && !w.Root.IsFile && !s.Within.Any(x => x.Root == w.Root)).ToList();
        var oldRoots = s.Within.Where(w => w.Root.Quota is not null && !w.Root.IsFile && !tt.Within.Any(x => x.Root == w.Root)).ToList();
        long moved = 0;
        if (newRoots.Count > 0 || oldRoots.Count > 0)
        {
            moved = s.Kind == EntryKind.Dir ? ScanSize(s.Path) : s.Size;
        }
        foreach (var w in tt.Within)
        {
            if (newRoots.Contains(w))
            {
                AddQuotaTo(plan, w.Root, moved);
            }
        }
        AddQuotaUnchecked(plan, oldRoots, -moved);
    }

    private void DecideRenameQuota(Plan plan, Target s, Target d, CheckArgs a)
    {
        var replaced = d.Exists && a.Overwrite && d.Kind == EntryKind.File ? d.Size : 0;
        var dstOnly = d.Within.Where(w => w.Root.Quota is not null && !w.Root.IsFile && !s.Within.Any(x => x.Root == w.Root)).ToList();
        var srcOnly = s.Within.Where(w => w.Root.Quota is not null && !w.Root.IsFile && !d.Within.Any(x => x.Root == w.Root)).ToList();
        long moved = 0;
        if (!a.Explain && (dstOnly.Count > 0 || srcOnly.Count > 0))
        {
            moved = s.Kind == EntryKind.Dir ? ScanSize(s.Path) : s.Size;
        }
        foreach (var w in d.Within)
        {
            if (w.Root.Quota is null || w.Root.IsFile)
            {
                continue;
            }
            var delta = a.Explain ? 0 : (dstOnly.Contains(w) ? moved : 0) - replaced;
            AddQuotaTo(plan, w.Root, delta);
        }
        if (!a.Explain)
        {
            AddQuotaUnchecked(plan, srcOnly, -moved);
        }
        if (s.Kind == EntryKind.Dir && (dstOnly.Count > 0 || srcOnly.Count > 0))
        {
            Forget(plan, s.Within.Concat(d.Within));
        }
    }

    /// <summary>Decision steps 5 to 9 for one target.</summary>
    private void CheckEntry(Plan plan, Target t, Role role, CheckArgs a)
    {
        var op = plan.Op;

        // 5. root-protected
        if (t.IsDirRootItself
            && ((role == Role.Src && (op is "delete_dir" or "rename" || (op == "delete_tree" && !a.ContentsOnly)))
                || (role == Role.Dst && op == "rename")))
        {
            throw new RejectedException(ErrorCode.RootProtected, "a registered root");
        }
        if (role == Role.Src && op is "delete_dir" or "delete_tree" or "rename")
        {
            foreach (var r in plan.Snapshot)
            {
                if (LiesBelow(r.Prefix, r.Comps, t.Prefix, t.Comps))
                {
                    throw new RejectedException(ErrorCode.RootProtected, $"the root '{r.Name}' lies inside");
                }
            }
            if (plan.UseTrash && trash is { } info && op != "rename"
                && (LiesBelow(info.Prefix, info.Comps, t.Prefix, t.Comps)
                    || (PathRules.PrefixEquals(info.Prefix, t.Prefix) && info.Comps.Length == t.Comps.Length && info.Comps.LeadingEquals(t.Comps, t.Comps.Length))))
            {
                throw new RejectedException(ErrorCode.RootProtected, "the trash directory lies inside");
            }
        }

        // 6. link-in-path and 7. special-file
        var content = role == Role.Src && op is "read" or "list_dir" or "open" or "copy";
        var replaces = (role == Role.Src && ((op == "write" && a.Overwrite) || op == "append"))
            || (role == Role.Dst && a.Overwrite && op is "copy" or "rename")
            || role == Role.Backup;
        if (t.Kind == EntryKind.Link && (content || (replaces && !(role == Role.Dst && op == "rename"))))
        {
            throw new RejectedException(ErrorCode.LinkInPath, "the last component is a link");
        }
        if (t.Kind == EntryKind.Other && (content || replaces))
        {
            throw new RejectedException(ErrorCode.SpecialFile, "a FIFO, socket or device file");
        }

        // 8. permission-missing. A backup turns the old content into a new file that may be
        // readable elsewhere, so it needs read on the target like the trash does (spec 10.3).
        var copiesOut = plan.UseTrash || (op == "write" && MakesBackup(t, a));
        var required = role switch
        {
            Role.Src => RequiredPerms(op, t, a) | (copiesOut ? Perms.Read : Perms.None),
            Role.Dst => t.Exists && a.Overwrite ? Perms.Modify : Perms.Create,
            Role.Backup => t.Exists ? Perms.Modify : Perms.Create,
            _ => Perms.Create,
        };
        if (role is Role.Src or Role.Dst)
        {
            plan.Required = required;
        }
        if ((required & ~t.Root.Perms) != 0)
        {
            throw new RejectedException(ErrorCode.PermissionMissing, $"needs {string.Join(", ", PermNames.Of(required & ~t.Root.Perms))} from root '{t.Root.Name}'");
        }

        // 9. hard-link
        if (t.St is { Kind: EntryKind.File, Nlink: > 1 } linked)
        {
            var inPlace = role switch
            {
                Role.Src => op == "append"
                    || (op == "write" && a.Overwrite && (!a.Atomic || t.Root.IsFile))
                    || (op == "open" && a.Mode is "w" or "a" or "r+"),
                Role.Dst => op == "copy" && a.Overwrite && t.Root.IsFile,
                Role.Backup => t.Root.IsFile,
                _ => false,
            };
            if (inPlace)
            {
                throw new RejectedException(ErrorCode.HardLink, $"the file has {linked.Nlink} links");
            }
        }
    }

    private static Perms RequiredPerms(string op, Target t, CheckArgs a) => op switch
    {
        "read" or "list_dir" or "metadata" or "exists" or "copy" => Perms.Read,
        "write" => t.Exists && a.Overwrite ? Perms.Modify : Perms.Create,
        "append" => t.Exists ? Perms.Modify : Perms.Create,
        "create_dir" or "temp_file" or "temp_dir" => Perms.Create,
        "rename" => Perms.Rename,
        "delete_file" or "delete_dir" or "delete_tree" => Perms.Delete,
        "open" => a.Mode switch
        {
            "r" => Perms.Read,
            "w" or "a" => t.Exists ? Perms.Modify : Perms.Create,
            "x" => Perms.Create,
            _ => Perms.Read | Perms.Modify,
        },
        _ => throw new ArgumentException($"unknown operation '{op}'"),
    };

    /// <summary>
    /// Step 4 for a renamed directory (spec 6.3): no entry below it may be denied by a root of
    /// <paramref name="within"/>, relative to that root at the source or at the destination.
    /// </summary>
    private void CheckSubtree(Plan plan, Target s, List<Containing> within)
    {
        if (!HasPatterns(within))
        {
            return;
        }
        plan.Subtree ??= WalkNames(s.Path);
        foreach (var entry in plan.Subtree)
        {
            foreach (var w in within)
            {
                if (PatternsMatch(w.Root, w.Rel.Concat(entry)))
                {
                    throw new RejectedException(ErrorCode.DeniedByPattern, "an entry inside the directory is denied");
                }
            }
        }
    }

    /// <summary>Relative paths of every entry below a directory, without following links; marker-named entries are left out.</summary>
    private List<FoldedPath> WalkNames(string path)
    {
        var result = new List<FoldedPath>();
        using var top = backend.OpenTrustedDir(path);
        void Walk(IDirHandle d, FoldedPath at)
        {
            foreach (var e in d.Entries())
            {
                var child = at.Append(e.Name);
                if (!IsMarkerName(e.Name))
                {
                    result.Add(child);
                }
                if (e.Kind == EntryKind.Dir)
                {
                    using var sub = d.OpenDir(e.Name);
                    Walk(sub, child);
                }
            }
        }
        Walk(top, FoldedPath.Empty);
        return result;
    }

    // ---------------------------------------------------------------------------------------------
    // Quotas (spec 10.4)

    private long Usage(RootEntry root)
    {
        lock (gate)
        {
            root.Usage ??= root.IsFile ? 0 : ScanSize(root.Path);
            return root.Usage.Value;
        }
    }

    private void AddQuota(Plan plan, Target t, long delta)
    {
        foreach (var w in t.Within)
        {
            if (w.Root.Quota is not null && !w.Root.IsFile)
            {
                AddQuotaTo(plan, w.Root, delta);
            }
        }
    }

    private void AddQuotaTo(Plan plan, RootEntry root, long delta)
    {
        plan.Quota.TryGetValue(root, out var acc);
        acc += delta;
        var usage = Usage(root);
        if (usage + acc > root.Quota!.Value)
        {
            throw new RejectedException(ErrorCode.QuotaExceeded, $"root '{root.Name}': {usage} + {acc} > {root.Quota.Value} bytes");
        }
        plan.Quota[root] = acc;
    }

    private static void AddQuotaUnchecked(Plan plan, IEnumerable<Containing> within, long delta)
    {
        foreach (var w in within)
        {
            if (w.Root.Quota is not null && !w.Root.IsFile)
            {
                plan.Quota.TryGetValue(w.Root, out var acc);
                plan.Quota[w.Root] = acc + delta;
            }
        }
    }

    private static void Forget(Plan plan, IEnumerable<Containing> within)
    {
        foreach (var w in within)
        {
            if (w.Root.Quota is not null && !plan.Forget.Contains(w.Root))
            {
                plan.Forget.Add(w.Root);
            }
        }
    }

    /// <summary>Applies a finished operation's effect on the usage of its quota roots.</summary>
    private void ApplyQuota(Plan plan)
    {
        lock (gate)
        {
            foreach (var (root, delta) in plan.Quota)
            {
                if (root.Usage is { } usage)
                {
                    root.Usage = Math.Max(0, usage + delta);
                }
            }
            foreach (var root in plan.Forget)
            {
                root.Usage = null;
            }
        }
    }

    private long ScanSize(string path)
    {
        long total = 0;
        var stack = new Stack<string>();
        stack.Push(path);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            try
            {
                using var d = backend.OpenTrustedDir(current);
                foreach (var entry in d.Entries())
                {
                    if (entry.Kind == EntryKind.Dir)
                    {
                        stack.Push(PathRules.Join(current, entry.Name));
                    }
                    else if (entry.Kind == EntryKind.File)
                    {
                        total += entry.Size;
                    }
                }
            }
            catch (Exception e) when (e is IOException or RejectedException or UnauthorizedAccessException)
            {
            }
        }
        return total;
    }

    // ---------------------------------------------------------------------------------------------
    // Hooks and errors (spec 9.1, 7)

    private GuardEvent EventOf(Plan plan) =>
        new(plan.Op, plan.EventPath, plan.EventTarget, plan.Allowed, plan.Code, plan.Root, DryRun);

    private static FsGuardException ErrorOf(Plan plan) =>
        new(plan.Code, plan.Op, plan.ErrorPath, plan.ErrorTarget, plan.Detail);

    /// <summary>Reports the decision to a synchronous hook and throws if it refused the call.</summary>
    private void Gate(Plan plan)
    {
        var h = hooks;
        if (h.Async is not null)
        {
            throw new FsGuardException(ErrorCode.Vetoed, plan.Op, plan.ErrorPath, plan.ErrorTarget,
                "an asynchronous hook is installed; only the …Async methods can await it");
        }
        h.Sync?.Invoke(EventOf(plan));
        if (!plan.Allowed)
        {
            throw ErrorOf(plan);
        }
    }

    /// <summary>Reports the decision to the hook, awaiting an asynchronous one, and throws if it refused the call.</summary>
    private async Task GateAsync(Plan plan)
    {
        var h = hooks;
        if (h.Async is { } hook)
        {
            var task = hook(EventOf(plan)) ?? throw new FsGuardException(ErrorCode.Vetoed, plan.Op, plan.ErrorPath, plan.ErrorTarget, "the hook returned no task");
            await task.ConfigureAwait(false);
        }
        else
        {
            h.Sync?.Invoke(EventOf(plan));
        }
        if (!plan.Allowed)
        {
            throw ErrorOf(plan);
        }
    }

    private T Sync<T>(Plan plan, Func<Plan, T> act)
    {
        Gate(plan);
        return act(plan);
    }

    private void Sync(Plan plan, Action<Plan> act)
    {
        Gate(plan);
        act(plan);
    }

    // The handle-relative primitives (NtCreateFile, openat) have no asynchronous form, so the
    // decision and the operation run on the thread pool; the hook is awaited in between, before
    // the file system is touched. Cancellation is honoured before the operation starts, never
    // halfway through, so an atomic write is either done or not started.
    private async Task<T> Async<T>(Func<Plan> decide, Func<Plan, T> act, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var plan = await Task.Run(decide, ct).ConfigureAwait(false);
        await GateAsync(plan).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return await Task.Run(() => act(plan), ct).ConfigureAwait(false);
    }

    private Task Async(Func<Plan> decide, Action<Plan> act, CancellationToken ct) =>
        Async(decide, p =>
        {
            act(p);
            return true;
        }, ct);

    /// <summary>Runs an action and turns OS errors and late rejections into errors of this operation.</summary>
    private static T Act<T>(Plan plan, Func<T> action)
    {
        try
        {
            return action();
        }
        catch (RejectedException rej)
        {
            throw new FsGuardException(rej.Code, plan.Op, plan.ErrorPath, plan.ErrorTarget, rej.Detail, rej);
        }
        catch (FsGuardException)
        {
            throw;
        }
        catch (NativeIOException e)
        {
            throw new FsGuardException(e.ToCode(), plan.Op, plan.ErrorPath, plan.ErrorTarget, e.Message, e);
        }
        catch (IOException e)
        {
            throw new FsGuardException(ErrorCode.IoError, plan.Op, plan.ErrorPath, plan.ErrorTarget, e.Message, e);
        }
        catch (UnauthorizedAccessException e)
        {
            throw new FsGuardException(ErrorCode.IoError, plan.Op, plan.ErrorPath, plan.ErrorTarget, e.Message, e);
        }
    }

    private static void Act(Plan plan, Action action) => Act<object?>(plan, () =>
    {
        action();
        return null;
    });
}
