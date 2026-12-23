using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fsguard.Platform;

namespace Fsguard;

/// <summary>
/// Deny-by-default gate for every file operation of a program (spec sections 2 to 10). Register the
/// locations the program needs with <see cref="AddRoot(string, Perms, RootOptions?)"/>, each with the
/// smallest permission set, then perform every file operation through the guard. Every method is safe
/// to call from several threads.
/// </summary>
public sealed partial class Guard : IDisposable
{
    /// <summary>Default circuit breaker of <see cref="DeleteTree"/>: 10 000 files.</summary>
    public const long DefaultMaxDeleteFiles = 10_000;

    /// <summary>Default circuit breaker of <see cref="DeleteTree"/>: 1 GiB.</summary>
    public const long DefaultMaxDeleteBytes = 1L << 30;

    /// <summary>Name of the ownership marker file (spec 10.2).</summary>
    public const string MarkerName = PathRules.MarkerName;

    private static readonly HashSet<string> Ops =
    [
        "read", "write", "append", "create_dir", "list_dir", "metadata", "exists", "copy", "rename",
        "delete_file", "delete_dir", "delete_tree", "open", "temp_file", "temp_dir",
    ];

    private readonly object gate = new();
    private readonly IBackend backend;
    private readonly DenyPattern[] globalDeny;
    private volatile RootEntry[] roots = [];
    private string? trash;
    private string? temp;
    private TempCleanup? tempCleanup;

    /// <summary>Creates a guard without roots: it allows nothing until roots are registered.</summary>
    public Guard(GuardOptions? options = null)
    {
        options ??= new GuardOptions();
        backend = PathRules.IsWindows ? WindowsBackend.Instance : PosixBackend.Instance;
        try
        {
            globalDeny = options.Deny.Select(p => new DenyPattern(p)).ToArray();
        }
        catch (ArgumentException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", null, null, e.Message);
        }
        DryRun = options.DryRun;
        RequireMarker = options.RequireMarker;
        MaxDeleteFiles = options.MaxDeleteFiles;
        MaxDeleteBytes = options.MaxDeleteBytes;
        EventHook = options.EventHook;
    }

    /// <summary>Check and report operations without changing the file system (spec 9.2).</summary>
    public bool DryRun { get; set; }

    /// <summary><see cref="DeleteTree"/> deletes only directories that carry the ownership marker.</summary>
    public bool RequireMarker { get; set; }

    /// <summary>Circuit breaker: most non-directory entries one <see cref="DeleteTree"/> call may delete.</summary>
    public long MaxDeleteFiles { get; set; }

    /// <summary>Circuit breaker: most bytes one <see cref="DeleteTree"/> call may delete.</summary>
    public long MaxDeleteBytes { get; set; }

    /// <summary>
    /// The audit hook (spec 9.1): called once per operation after the decision and before the file
    /// system is touched, also for denied operations. An exception thrown by it aborts the operation
    /// and propagates unchanged, so a hook can veto operations. <c>null</c> removes it.
    /// </summary>
    public Action<GuardEvent>? EventHook { get; set; }

    /// <summary>The registered roots.</summary>
    public IReadOnlyList<RootInfo> Roots => roots.Select(r => new RootInfo(r.Name, r.Path, r.Perms, r.IsFile)).ToList();

    /// <summary>
    /// Where deletes move entries instead of deleting them (spec 10.5); <c>null</c> deletes for real.
    /// The directory must lie inside a root that grants <see cref="Perms.Create"/>; it is created on
    /// first use.
    /// </summary>
    public string? TrashDir
    {
        get => trash;
        set
        {
            if (value is null)
            {
                trash = null;
                return;
            }
            Target t;
            try
            {
                t = Resolve(value, roots);
            }
            catch (RejectedException rej)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", value, null, $"trash_dir: {rej.Code.ToSpecName()}");
            }
            catch (NativeIOException e)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", value, null, $"trash_dir: {e.Message}");
            }
            if ((t.Root.Perms & Perms.Create) == 0 || t.Root.IsFile)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", t.Path, null, "trash_dir must lie inside a root that grants create");
            }
            trash = t.Path;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Registration

    /// <summary>Registers a directory or file root and returns its name (spec section 2).</summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> for a bad path, a missing root or a duplicate.</exception>
    public string AddRoot(string path, Perms perms = Perms.ReadOnly, RootOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        options ??= new RootOptions();
        FsGuardException Fail(string detail) => new(ErrorCode.InvalidPolicy, "add_root", path, null, detail);
        string normalized;
        try
        {
            normalized = PathRules.Normalize(path);
        }
        catch (RejectedException rej)
        {
            throw Fail($"{rej.Code.ToSpecName()}: {rej.Detail}".TrimEnd(':', ' '));
        }
        DenyPattern[] patterns;
        try
        {
            patterns = options.Deny.Select(p => new DenyPattern(p)).ToArray();
        }
        catch (ArgumentException e)
        {
            throw Fail(e.Message);
        }
        if (options.QuotaBytes is < 0)
        {
            throw Fail("quota_bytes must be a non-negative integer");
        }
        if (options.Name is { Length: 0 })
        {
            throw Fail("name must be a non-empty string");
        }
        if ((perms & ~Perms.ReadWrite) != 0)
        {
            throw Fail("unknown permission bits");
        }
        if (options.Create)
        {
            try
            {
                Directory.CreateDirectory(PathRules.Ext(normalized));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw Fail($"cannot create the root: {e.Message}");
            }
        }
        EntryStat st;
        string canonical;
        try
        {
            st = backend.StatFollow(normalized) ?? throw Fail("the root does not exist");
            canonical = backend.Canonical(normalized);
        }
        catch (NativeIOException e)
        {
            throw Fail($"cannot resolve the root: {e.Message}");
        }
        var root = new RootEntry
        {
            Name = options.Name ?? canonical,
            Path = canonical,
            IsFile = st.Kind != EntryKind.Dir,
            Perms = perms,
            Deny = patterns,
            Quota = options.QuotaBytes,
            Backup = options.Backup,
        };
        lock (gate)
        {
            foreach (var other in roots)
            {
                if (other.Name == root.Name)
                {
                    throw Fail($"a root named '{root.Name}' already exists");
                }
                if (PathRules.SamePath(other.Path, root.Path))
                {
                    throw Fail($"'{root.Path}' is already registered as '{other.Name}'");
                }
            }
            roots = [.. roots, root];
        }
        return root.Name;
    }

    /// <summary>Unregisters the root called <paramref name="name"/>.</summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> for an unknown name.</exception>
    public void RemoveRoot(string name)
    {
        lock (gate)
        {
            var remaining = roots.Where(r => r.Name != name).ToArray();
            if (remaining.Length == roots.Length)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "remove_root", name, null, "no such root");
            }
            roots = remaining;
        }
    }

    /// <summary>
    /// Registers a one-off root, usually a file the user picked, and returns a handle that
    /// unregisters it when revoked or disposed (spec 10.1). Being a root, a grant is the most
    /// specific root for its path.
    /// </summary>
    public Grant Grant(string path, Perms perms = Perms.ReadOnly)
    {
        var name = "grant-" + RandomHex(6);
        AddRoot(path, perms, new RootOptions { Name = name });
        return new Grant(this, name, RootByName(name).Path);
    }

    private RootEntry RootByName(string name) =>
        roots.FirstOrDefault(r => r.Name == name) ?? throw new FsGuardException(ErrorCode.InvalidPolicy, "remove_root", name, null, "no such root");

    // ---------------------------------------------------------------------------------------------
    // Policy files

    /// <summary>Builds a guard from a JSON policy document (spec 10.7).</summary>
    /// <param name="json">The policy text.</param>
    /// <param name="variables">Values for <c>${NAME}</c>, consulted before the built-in variables.</param>
    /// <param name="baseDirectory">Directory for relative root paths; default: the current directory.</param>
    public static Guard FromPolicy(string json, IReadOnlyDictionary<string, string>? variables = null, string? baseDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(json);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json);
        }
        catch (JsonException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", null, null, e.Message);
        }
        using (doc)
        {
            return FromPolicy(doc.RootElement, variables, baseDirectory);
        }
    }

    /// <summary>Builds a guard from a parsed policy document (spec 10.7).</summary>
    public static Guard FromPolicy(JsonElement policy, IReadOnlyDictionary<string, string>? variables = null, string? baseDirectory = null)
    {
        PolicySpec spec;
        try
        {
            spec = PolicyParser.Parse(policy, variables ?? new Dictionary<string, string>(), baseDirectory ?? Environment.CurrentDirectory);
        }
        catch (PolicyInvalidException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", null, null, e.Message);
        }
        var guard = new Guard(new GuardOptions
        {
            DryRun = spec.DryRun,
            RequireMarker = spec.RequireMarker,
            MaxDeleteFiles = spec.MaxDeleteFiles ?? DefaultMaxDeleteFiles,
            MaxDeleteBytes = spec.MaxDeleteBytes ?? DefaultMaxDeleteBytes,
            Deny = spec.Deny,
        });
        try
        {
            foreach (var root in spec.Roots)
            {
                guard.AddRoot(root.Path, root.Perms, root.ToOptions());
            }
            if (spec.TrashDir is not null)
            {
                guard.TrashDir = spec.TrashDir;
            }
            if (spec.Temp)
            {
                guard.EnableTemp();
            }
        }
        catch (FsGuardException e)
        {
            guard.Dispose();
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", e.Path, null, e.Detail ?? e.CodeName);
        }
        return guard;
    }

    /// <summary>Loads a JSON policy file; relative root paths are resolved against its directory.</summary>
    public static Guard FromPolicyFile(string path, IReadOnlyDictionary<string, string>? variables = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        var full = Path.GetFullPath(path);
        string text;
        try
        {
            text = File.ReadAllText(full, Encoding.UTF8);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", full, null, e.Message, e);
        }
        return FromPolicy(text, variables, Path.GetDirectoryName(full));
    }

    /// <summary>Registers a root given in policy-document form (the keys of an entry of <c>roots</c>).</summary>
    public string AddRootFromPolicy(JsonElement root, IReadOnlyDictionary<string, string>? variables = null)
    {
        RootSpec spec;
        try
        {
            spec = PolicyParser.ParseRoot(root, variables ?? new Dictionary<string, string>(), Environment.CurrentDirectory);
        }
        catch (PolicyInvalidException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", null, null, e.Message);
        }
        return AddRoot(spec.Path, spec.Perms, spec.ToOptions());
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers for callers

    /// <summary>Joins untrusted relative names below <paramref name="basePath"/> (spec 6.6).</summary>
    /// <exception cref="FsGuardException"><c>absolute-path</c>, <c>parent-reference</c> or a Windows name rule.</exception>
    public static string SafeJoin(string basePath, params string[] parts) => PathRules.SafeJoin(basePath, parts);

    /// <summary><see cref="SafeJoin"/> below the canonical path of the root called <paramref name="rootName"/>.</summary>
    public string Join(string rootName, params string[] parts)
    {
        var root = roots.FirstOrDefault(r => r.Name == rootName)
            ?? throw new FsGuardException(ErrorCode.InvalidPolicy, "safe_join", rootName, null, "no such root");
        return PathRules.SafeJoin(root.Path, parts);
    }

    /// <summary>Says whether an operation would be allowed and why, without changing anything (spec 6.7).</summary>
    /// <param name="op">A spec operation name such as <c>write</c> or <c>open:w</c>.</param>
    /// <param name="path">The path.</param>
    /// <param name="target">The second path of <c>copy</c> and <c>rename</c>.</param>
    public Decision Explain(string op, string path, string? target = null)
    {
        var (baseOp, mode) = ParseOp(op);
        var plan = CheckPlan(baseOp, path, target, new CheckArgs { Mode = mode });
        var message = plan.Allowed ? "allowed" : ErrorOf(plan).Message;
        return new Decision(
            plan.Allowed,
            plan.Code,
            op,
            plan.Src?.Path ?? plan.Given,
            plan.Dst?.Path ?? plan.GivenTarget,
            plan.Root,
            PermNames.Of(plan.Required),
            PermNames.Of(plan.Granted),
            message);
    }

    /// <summary>
    /// Throws the error <see cref="Explain"/> describes. For paths handed to code outside the guard;
    /// the gap between check and use is then the caller's responsibility.
    /// </summary>
    public void Check(string op, string path, string? target = null)
    {
        var (baseOp, mode) = ParseOp(op);
        var plan = CheckPlan(baseOp, path, target, new CheckArgs { Mode = mode });
        if (!plan.Allowed)
        {
            throw ErrorOf(plan);
        }
    }

    /// <summary>Rescans the usage of a root with a quota and returns it in bytes.</summary>
    public long RefreshUsage(string rootName)
    {
        var root = RootByName(rootName);
        lock (gate)
        {
            root.Usage = root.IsFile ? 0 : ScanSize(root.Path);
            return root.Usage.Value;
        }
    }

    /// <summary>
    /// Asks the kernel to enforce a coarse copy of the policy (spec 11); irreversible. On Linux this
    /// uses Landlock, which restricts only the calling thread and threads it starts afterwards: call it
    /// at the start of the thread that does the file work. Windows and macOS return
    /// <c>Applied = false</c>.
    /// </summary>
    /// <param name="restrictReads">Also restrict reading to the roots; the runtime's own files then need read roots.</param>
    /// <param name="required">Throw <c>unsupported</c> instead of returning <c>Applied = false</c>.</param>
    public SandboxStatus ApplyKernelSandbox(bool restrictReads = false, bool required = false)
    {
        SandboxStatus status;
        if (OperatingSystem.IsLinux())
        {
            status = Landlock.Apply(roots.Select(r => (r.Path, r.IsFile, r.Perms)).ToList(), restrictReads);
        }
        else if (OperatingSystem.IsWindows())
        {
            status = new SandboxStatus(false, 0, "Windows has no file-system sandbox a process can apply to itself; AppContainer can confine child processes");
        }
        else
        {
            status = new SandboxStatus(false, 0, "macOS offers no supported file-system sandbox a process can apply to itself");
        }
        if (required && !status.Applied)
        {
            throw new FsGuardException(ErrorCode.Unsupported, "apply_kernel_sandbox", null, null, status.Reason);
        }
        return status;
    }

    private static (string Op, string? Mode) ParseOp(string op)
    {
        ArgumentNullException.ThrowIfNull(op);
        if (op.StartsWith("open:", StringComparison.Ordinal))
        {
            var mode = op[5..];
            if (mode is not ("r" or "w" or "a" or "x" or "r+"))
            {
                throw new ArgumentException($"unknown open mode in '{op}'", nameof(op));
            }
            return ("open", mode);
        }
        if (!Ops.Contains(op))
        {
            throw new ArgumentException($"unknown operation '{op}'", nameof(op));
        }
        return (op, op == "open" ? "r" : null);
    }

    // ---------------------------------------------------------------------------------------------
    // Temp root

    /// <summary>Creates and registers a private temp root named <c>temp</c> and returns its path (spec 10.6).</summary>
    public string EnableTemp()
    {
        lock (gate)
        {
            if (temp is not null)
            {
                return temp;
            }
            var created = Directory.CreateTempSubdirectory("fsguard-").FullName;
            var name = roots.Any(r => r.Name == "temp") ? "temp-" + RandomHex(3) : "temp";
            try
            {
                AddRoot(created, Perms.ReadWrite, new RootOptions { Name = name });
            }
            catch (FsGuardException)
            {
                Directory.Delete(created);
                throw;
            }
            var root = RootByName(name);
            root.Owned = true;
            temp = root.Path;
            tempCleanup = new TempCleanup(backend, root.Path);
            return root.Path;
        }
    }

    /// <summary>Creates an empty file in the temp root exclusively and returns its path.</summary>
    public string TempFile(string prefix = "", string suffix = "")
    {
        var basePath = EnableTemp();
        var path = PathRules.SafeJoin(basePath, [prefix + RandomHex(8) + suffix]);
        var plan = Authorize("temp_file", path, null, default);
        var t = plan.Src!;
        Act(plan, () =>
        {
            var (d, name) = OpenParent(t);
            using (d)
            {
                d.OpenFile(name, FileFlags.Write | FileFlags.Create | FileFlags.Exclusive, 0x180).Dispose();
            }
        });
        return t.Path;
    }

    /// <summary>Creates a directory in the temp root and returns its path.</summary>
    public string TempDir(string prefix = "")
    {
        var basePath = EnableTemp();
        var path = PathRules.SafeJoin(basePath, [prefix + RandomHex(8)]);
        var plan = Authorize("temp_dir", path, null, default);
        var t = plan.Src!;
        Act(plan, () =>
        {
            var (d, name) = OpenParent(t);
            using (d)
            {
                d.Mkdir(name);
            }
        });
        return t.Path;
    }

    /// <summary>Deletes the temp root created by <see cref="EnableTemp"/>, if any, and unregisters it.</summary>
    public void Close()
    {
        TempCleanup? cleanup;
        lock (gate)
        {
            if (temp is null)
            {
                return;
            }
            temp = null;
            cleanup = tempCleanup;
            tempCleanup = null;
            roots = roots.Where(r => !r.Owned).ToArray();
        }
        cleanup?.Run();
    }

    /// <summary>Same as <see cref="Close"/>.</summary>
    public void Dispose() => Close();

    private static string RandomHex(int bytes) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();

    /// <summary>Removes a guard-owned temp root, also when the guard is never disposed.</summary>
    private sealed class TempCleanup(IBackend backend, string path)
    {
        private int done;

        ~TempCleanup() => Remove();

        public void Run()
        {
            Remove();
            GC.SuppressFinalize(this);
        }

        private void Remove()
        {
            if (Interlocked.Exchange(ref done, 1) != 0)
            {
                return;
            }
            try
            {
                var (parent, name) = PathRules.SplitParent(path);
                if (name is null)
                {
                    return;
                }
                using var d = backend.OpenTrustedDir(parent);
                using (var top = d.OpenDir(name))
                {
                    Purge(top);
                }
                d.Rmdir(name);
            }
            catch (Exception e) when (e is IOException or RejectedException or UnauthorizedAccessException)
            {
            }
        }
    }

    internal static void Purge(IDirHandle d)
    {
        foreach (var entry in d.Entries())
        {
            if (entry.Kind == EntryKind.Dir)
            {
                using (var sub = d.OpenDir(entry.Name))
                {
                    Purge(sub);
                }
                d.Rmdir(entry.Name);
            }
            else
            {
                d.Unlink(entry.Name);
            }
        }
    }
}

/// <summary>A revocable root, usually a single file the user picked (spec 10.1).</summary>
public sealed class Grant : IDisposable
{
    private readonly WeakReference<Guard> guard;
    private int active = 1;

    internal Grant(Guard guard, string name, string path)
    {
        this.guard = new WeakReference<Guard>(guard);
        Name = name;
        Path = path;
    }

    /// <summary>Revokes the grant if it was neither revoked nor disposed.</summary>
    ~Grant() => Revoke();

    /// <summary>The root name of the grant.</summary>
    public string Name { get; }

    /// <summary>The canonical path the grant covers.</summary>
    public string Path { get; }

    /// <summary>Whether the grant is still registered.</summary>
    public bool IsActive => Volatile.Read(ref active) == 1;

    /// <summary>Unregisters the grant; calling it again does nothing.</summary>
    public void Revoke()
    {
        if (Interlocked.Exchange(ref active, 0) == 0)
        {
            return;
        }
        if (guard.TryGetTarget(out var g))
        {
            try
            {
                g.RemoveRoot(Name);
            }
            catch (FsGuardException)
            {
            }
        }
    }

    /// <summary>Same as <see cref="Revoke"/>.</summary>
    public void Dispose()
    {
        Revoke();
        GC.SuppressFinalize(this);
    }
}
