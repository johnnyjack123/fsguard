namespace Fsguard;

/// <summary>A registered root.</summary>
internal sealed class RootEntry
{
    public required string Name { get; init; }

    public required string Path { get; init; }

    public bool IsFile { get; init; }

    public Perms Perms { get; init; }

    public DenyPattern[] Deny { get; init; } = [];

    public long? Quota { get; init; }

    public bool Backup { get; init; }

    public bool Owned { get; set; }

    /// <summary>Bytes used below the root; null until measured. Guarded by the guard's lock.</summary>
    public long? Usage { get; set; }
}

/// <summary>A resolved path with its root and the entry's status at decision time.</summary>
internal sealed class Target(string given, string path, RootEntry root, string[] rel, EntryStat? st)
{
    public string Given { get; } = given;

    public string Path { get; } = path;

    public RootEntry Root { get; } = root;

    public string[] Rel { get; } = rel;

    public EntryStat? St { get; } = st;

    public EntryKind? Kind => St?.Kind;

    public bool Exists => St is not null;

    public long Size => St is { Kind: EntryKind.File } s ? s.Size : 0;
}

/// <summary>The outcome of the decision pipeline for one call.</summary>
internal sealed class Plan(string op, string given, string? givenTarget)
{
    public string Op { get; } = op;

    public string Given { get; } = given;

    public string? GivenTarget { get; } = givenTarget;

    public Target? Src { get; set; }

    public Target? Dst { get; set; }

    public ErrorCode Code { get; set; } = ErrorCode.Allowed;

    public string? Detail { get; set; }

    public string? Root { get; set; }

    public Perms Required { get; set; }

    public Perms Granted { get; set; }

    public List<(RootEntry Root, long Delta)> Quota { get; } = [];

    public bool Allowed => Code == ErrorCode.Allowed;
}

/// <summary>Options of a decision that change which permissions an operation needs.</summary>
internal sealed class CheckArgs
{
    public string? Mode { get; init; }

    public bool Overwrite { get; init; } = true;

    public bool Atomic { get; init; } = true;

    public bool ContentsOnly { get; init; }

    public bool Permanent { get; init; }

    public long Size { get; init; }

    public bool? Backup { get; init; }
}

public sealed partial class Guard
{
    private static readonly HashSet<string> ContentOps = ["read", "list_dir", "open", "copy"];
    private static readonly CheckArgs DefaultArgs = new();

    private string Canonicalize(string normalized)
    {
        var (parent, name) = PathRules.SplitParent(normalized);
        if (name is null)
        {
            return backend.StatFollow(normalized) is not null ? backend.Canonical(normalized) : normalized;
        }
        var ancestor = parent;
        var rest = new List<string>();
        while (backend.StatFollow(ancestor) is null)
        {
            var (up, comp) = PathRules.SplitParent(ancestor);
            if (comp is null)
            {
                // Not even the volume exists; nothing can be registered there.
                return normalized;
            }
            rest.Insert(0, comp);
            ancestor = up;
        }
        string resolved;
        try
        {
            resolved = backend.Canonical(ancestor);
        }
        catch (NativeIOException e)
        {
            throw new RejectedException(ErrorCode.IoError, $"cannot resolve {ancestor}: {e.Message}");
        }
        var path = PathRules.Join(resolved, [.. rest, name]);
        if (rest.Count == 0 && backend.Lstat(path) is not null)
        {
            // An 8.3 alias or a differently cased name must not dodge root and deny matching.
            var entry = backend.CanonicalEntry(path);
            var (entryParent, entryName) = PathRules.SplitParent(entry);
            if (PathRules.SamePath(entryParent, resolved))
            {
                path = PathRules.Join(resolved, entryName ?? name);
            }
        }
        return path;
    }

    private static (RootEntry Root, string[] Rel)? Match(string path, RootEntry[] candidates)
    {
        (RootEntry Root, string[] Rel)? best = null;
        foreach (var root in candidates)
        {
            string[]? rel = root.IsFile ? (PathRules.SamePath(path, root.Path) ? [] : null) : PathRules.Within(path, root.Path);
            if (rel is not null && (best is null || root.Path.Length > best.Value.Root.Path.Length))
            {
                best = (root, rel);
            }
        }
        return best;
    }

    private bool Denied(RootEntry root, string[] rel) => root.Deny.Any(p => p.Matches(rel)) || globalDeny.Any(p => p.Matches(rel));

    private Target Resolve(string given, RootEntry[] candidates)
    {
        var normalized = PathRules.Normalize(given);
        var procOk = PathRules.IsLinux && candidates.Any(r => PathRules.IsProc(r.Path));
        if (PathRules.IsLinux && PathRules.IsProc(normalized) && !procOk)
        {
            throw new RejectedException(ErrorCode.ProcPath);
        }
        string path;
        EntryStat? st;
        try
        {
            path = Canonicalize(normalized);
            if (PathRules.IsLinux && PathRules.IsProc(path) && !procOk)
            {
                throw new RejectedException(ErrorCode.ProcPath, null, path);
            }
            var match = Match(path, candidates) ?? throw new RejectedException(ErrorCode.OutsideRoots, null, path);
            if (Denied(match.Root, match.Rel))
            {
                throw new RejectedException(ErrorCode.DeniedByPattern, null, path);
            }
            st = backend.Lstat(path);
            return new Target(given, path, match.Root, match.Rel, st);
        }
        catch (NativeIOException e)
        {
            throw new RejectedException(ErrorCode.IoError, e.Message);
        }
    }

    private static bool RootBelow(string path, RootEntry[] candidates) =>
        candidates.Any(r => !r.IsFile && PathRules.Within(r.Path, path) is { Length: > 0 });

    private List<RootEntry> QuotaRoots(string path) =>
        roots.Where(r => !r.IsFile && r.Quota is not null && PathRules.Within(path, r.Path) is not null).ToList();

    private long Usage(RootEntry root)
    {
        lock (gate)
        {
            root.Usage ??= ScanSize(root.Path);
            return root.Usage.Value;
        }
    }

    private void CheckQuota(Plan plan, string path, long delta, bool atOpen = false)
    {
        foreach (var root in QuotaRoots(path))
        {
            var usage = Usage(root);
            var quota = root.Quota!.Value;
            if ((atOpen && usage > quota) || (!atOpen && usage + delta > quota))
            {
                throw new RejectedException(ErrorCode.QuotaExceeded, $"{root.Name}: {usage} + {delta} > {quota} bytes");
            }
            plan.Quota.Add((root, delta));
        }
    }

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
        }
    }

    private void ForgetUsage(params string?[] paths)
    {
        lock (gate)
        {
            foreach (var root in roots)
            {
                if (root.Quota is not null && paths.Any(p => p is not null && (PathRules.Within(p, root.Path) is not null || PathRules.Within(root.Path, p) is not null)))
                {
                    root.Usage = null;
                }
            }
        }
    }

    private void UsageDelta(string path, long delta)
    {
        lock (gate)
        {
            foreach (var root in QuotaRoots(path))
            {
                if (root.Usage is { } usage)
                {
                    root.Usage = Math.Max(0, usage + delta);
                }
            }
        }
    }

    private Plan CheckPlan(string op, string path, string? target, CheckArgs? args)
    {
        ArgumentNullException.ThrowIfNull(path);
        args ??= DefaultArgs;
        var current = roots;
        var plan = new Plan(op, path, target);
        try
        {
            var src = plan.Src = Resolve(path, current);
            plan.Root = src.Root.Name;
            plan.Granted = src.Root.Perms;
            var isDirRoot = !src.Root.IsFile && src.Rel.Length == 0;
            if ((op is "delete_dir" or "rename" && isDirRoot) || (op == "delete_tree" && isDirRoot && !args.ContentsOnly))
            {
                throw new RejectedException(ErrorCode.RootProtected, null, src.Path);
            }
            if (op is "delete_tree" or "rename" && RootBelow(src.Path, current))
            {
                throw new RejectedException(ErrorCode.RootProtected, "a registered root lies below", src.Path);
            }
            var trashDir = trash;
            if (op is "delete_dir" or "delete_tree" && trashDir is not null && !args.Permanent && PathRules.Within(trashDir, src.Path) is not null)
            {
                throw new RejectedException(ErrorCode.RootProtected, "the trash directory lies inside", src.Path);
            }
            if (src.Kind == EntryKind.Link && (ContentOps.Contains(op) || op == "append" || (op == "write" && args.Overwrite)))
            {
                throw new RejectedException(ErrorCode.LinkInPath, null, src.Path);
            }
            var required = plan.Required = RequiredPerms(op, src, args.Mode, args.Overwrite);
            if ((required & ~src.Root.Perms) != 0)
            {
                throw new RejectedException(ErrorCode.PermissionMissing, null, src.Path);
            }
            if (src.St is { Kind: EntryKind.File, Nlink: > 1 } linked)
            {
                var inPlace = op == "append"
                    || (op == "open" && args.Mode is "w" or "a" or "r+")
                    || (op == "write" && args.Overwrite && (!args.Atomic || src.Root.IsFile));
                if (inPlace)
                {
                    throw new RejectedException(ErrorCode.HardLink, $"{linked.Nlink} links", src.Path);
                }
            }
            if (op == "write")
            {
                var replaced = args.Overwrite && src.Kind == EntryKind.File ? src.Size : 0;
                var delta = args.Size - replaced;
                var useBackup = args.Backup ?? src.Root.Backup;
                if (useBackup && replaced > 0 && !src.Root.IsFile && args.Atomic)
                {
                    var bak = backend.Lstat(src.Path + ".bak");
                    delta += src.Size - (bak?.Size ?? 0);
                }
                CheckQuota(plan, src.Path, delta);
            }
            else if (op == "append")
            {
                CheckQuota(plan, src.Path, args.Size);
            }
            else if (op == "open" && args.Mode is "w" or "a" or "x" or "r+")
            {
                CheckQuota(plan, src.Path, 0, atOpen: true);
            }
            if (target is null)
            {
                return plan;
            }
            var dst = plan.Dst = Resolve(target, current);
            plan.Root = dst.Root.Name;
            plan.Granted = dst.Root.Perms;
            if (op == "rename" && !dst.Root.IsFile && dst.Rel.Length == 0)
            {
                throw new RejectedException(ErrorCode.RootProtected, null, dst.Path);
            }
            if (op == "copy" && dst.Kind == EntryKind.Link && args.Overwrite)
            {
                throw new RejectedException(ErrorCode.LinkInPath, null, dst.Path);
            }
            var replaces = dst.Exists && args.Overwrite;
            plan.Required = replaces ? Perms.Modify : Perms.Create;
            if ((plan.Required & ~dst.Root.Perms) != 0)
            {
                throw new RejectedException(ErrorCode.PermissionMissing, null, dst.Path);
            }
            if (op == "copy" && dst.Root.IsFile && dst.St is { Kind: EntryKind.File, Nlink: > 1 } && args.Overwrite)
            {
                throw new RejectedException(ErrorCode.HardLink, null, dst.Path);
            }
            var moved = op == "copy" ? src.Size : MovedSize(src, dst);
            var replacedDst = replaces && dst.Kind == EntryKind.File ? dst.Size : 0;
            if (op == "copy")
            {
                CheckQuota(plan, dst.Path, moved - replacedDst);
            }
            else
            {
                var srcQuota = QuotaRoots(src.Path);
                foreach (var root in QuotaRoots(dst.Path))
                {
                    var delta = (srcQuota.Contains(root) ? 0 : moved) - replacedDst;
                    var usage = Usage(root);
                    if (usage + delta > root.Quota!.Value)
                    {
                        throw new RejectedException(ErrorCode.QuotaExceeded, null, dst.Path);
                    }
                    plan.Quota.Add((root, delta));
                }
                var dstQuota = QuotaRoots(dst.Path);
                foreach (var root in srcQuota)
                {
                    if (!dstQuota.Contains(root))
                    {
                        plan.Quota.Add((root, -moved));
                    }
                }
            }
        }
        catch (RejectedException rej)
        {
            plan.Code = rej.Code;
            plan.Detail = rej.Detail;
        }
        return plan;
    }

    private long MovedSize(Target src, Target dst)
    {
        if (src.Kind != EntryKind.Dir)
        {
            return src.Size;
        }
        var srcQuota = QuotaRoots(src.Path);
        return QuotaRoots(dst.Path).All(srcQuota.Contains) ? 0 : ScanSize(src.Path);
    }

    private static Perms RequiredPerms(string op, Target t, string? mode, bool overwrite) => op switch
    {
        "read" or "list_dir" or "metadata" or "exists" or "copy" => Perms.Read,
        "write" => t.Exists && overwrite ? Perms.Modify : Perms.Create,
        "append" => t.Exists ? Perms.Modify : Perms.Create,
        "create_dir" or "temp_file" or "temp_dir" => Perms.Create,
        "rename" => Perms.Rename,
        "delete_file" or "delete_dir" or "delete_tree" => Perms.Delete,
        "open" => mode switch
        {
            "r" => Perms.Read,
            "w" or "a" => t.Exists ? Perms.Modify : Perms.Create,
            "x" => Perms.Create,
            _ => Perms.Read | Perms.Modify,
        },
        _ => throw new ArgumentException($"unknown operation '{op}'"),
    };

    private void Emit(Plan plan)
    {
        var hook = EventHook;
        hook?.Invoke(new GuardEvent(
            plan.Op,
            plan.Src?.Path ?? plan.Given,
            plan.Dst?.Path ?? plan.GivenTarget,
            plan.Allowed,
            plan.Code,
            plan.Root,
            DryRun));
    }

    private static FsGuardException ErrorOf(Plan plan) =>
        new(plan.Code, plan.Op, plan.Src?.Path ?? plan.Given, plan.Dst?.Path ?? plan.GivenTarget, plan.Detail);

    private Plan Authorize(string op, string path, string? target, CheckArgs? args)
    {
        var plan = CheckPlan(op, path, target, args);
        Emit(plan);
        if (!plan.Allowed)
        {
            throw ErrorOf(plan);
        }
        return plan;
    }

    /// <summary>Runs an action and turns OS errors and late rejections into errors of this operation.</summary>
    private static T Act<T>(Plan plan, Func<T> action, string? path = null)
    {
        var src = path ?? plan.Src?.Path ?? plan.Given;
        var dst = plan.Dst?.Path ?? plan.GivenTarget;
        try
        {
            return action();
        }
        catch (RejectedException rej)
        {
            throw new FsGuardException(rej.Code, plan.Op, rej.RejectedPath ?? src, dst, rej.Detail, rej);
        }
        catch (FsGuardException)
        {
            throw;
        }
        catch (NativeIOException e)
        {
            throw new FsGuardException(e.ToCode(), plan.Op, src, dst, e.Message, e);
        }
        catch (IOException e)
        {
            throw new FsGuardException(ErrorCode.IoError, plan.Op, src, dst, e.Message, e);
        }
        catch (UnauthorizedAccessException e)
        {
            throw new FsGuardException(ErrorCode.IoError, plan.Op, src, dst, e.Message, e);
        }
    }

    private static void Act(Plan plan, Action action, string? path = null) => Act<object?>(plan, () =>
    {
        action();
        return null;
    }, path);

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
}
