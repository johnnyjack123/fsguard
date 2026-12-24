using System.Runtime.CompilerServices;
using System.Security.Cryptography;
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

    /// <summary>The marker id of a guard that sets none (spec 10.2).</summary>
    public const string DefaultMarkerId = "fsguard";

    private const string TempRootName = "temp";

    private static readonly HashSet<string> Ops =
    [
        "read", "write", "append", "create_dir", "list_dir", "metadata", "exists", "copy", "rename",
        "delete_file", "delete_dir", "delete_tree", "open", "temp_file", "temp_dir",
    ];

    private readonly object gate = new();
    private readonly IBackend backend;
    private readonly DenyPattern[] globalDeny;
    private readonly string[] globalDenySource;
    private volatile RootEntry[] roots = [];
    private volatile TrashInfo? trash;
    private volatile HookSet hooks = HookSet.None;
    private string markerId;
    private string? temp;

    /// <summary>Creates a guard without roots: it allows nothing until roots are registered.</summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> for an invalid deny pattern or marker id.</exception>
    /// <exception cref="ArgumentException">The event hook is an <c>async</c> lambda.</exception>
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
        globalDenySource = [.. options.Deny];
        if (!PolicyParser.IsValidMarkerId(options.MarkerId))
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", null, null, "marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -");
        }
        markerId = options.MarkerId;
        DryRun = options.DryRun;
        RequireMarker = options.RequireMarker;
        MaxDeleteFiles = options.MaxDeleteFiles;
        MaxDeleteBytes = options.MaxDeleteBytes;
        if (options.AsyncEventHook is not null)
        {
            OnEventAsync(options.AsyncEventHook);
        }
        else
        {
            OnEvent(options.EventHook);
        }
    }

    /// <summary>Check and report operations without changing the file system (spec 9.2).</summary>
    public bool DryRun { get; set; }

    /// <summary><see cref="DeleteTree"/> deletes only directories that carry a valid ownership marker.</summary>
    public bool RequireMarker { get; set; }

    /// <summary>Circuit breaker: most non-directory entries one <see cref="DeleteTree"/> call may delete.</summary>
    public long MaxDeleteFiles { get; set; }

    /// <summary>Circuit breaker: most bytes one <see cref="DeleteTree"/> call may delete.</summary>
    public long MaxDeleteBytes { get; set; }

    /// <summary>
    /// The id written into ownership markers and expected in them (spec 10.2): 1 to 64 characters
    /// from <c>A–Z a–z 0–9 . _ -</c>.
    /// </summary>
    /// <exception cref="ArgumentException">An invalid id.</exception>
    public string MarkerId
    {
        get => Volatile.Read(ref markerId);
        set
        {
            if (!PolicyParser.IsValidMarkerId(value))
            {
                throw new ArgumentException("marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -", nameof(value));
            }
            Volatile.Write(ref markerId, value);
        }
    }

    /// <summary>
    /// The synchronous audit hook (spec 9.1); setting it is the same as <see cref="OnEvent"/>.
    /// <c>null</c> when none or an asynchronous hook is installed.
    /// </summary>
    public Action<GuardEvent>? EventHook
    {
        get => hooks.Sync;
        set => OnEvent(value);
    }

    /// <summary>
    /// Installs the audit hook (spec 9.1), replacing a previous one; <c>null</c> removes it. It is
    /// called once per operation after the decision and before the file system is touched, also for
    /// denied operations. An exception thrown by it aborts the operation and propagates unchanged,
    /// so a hook can veto operations.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="hook"/> is an <c>async</c> lambda or method: its exceptions would be lost and
    /// it could not veto. Use <see cref="OnEventAsync"/>.
    /// </exception>
    public void OnEvent(Action<GuardEvent>? hook)
    {
        if (hook is not null)
        {
            foreach (var d in hook.GetInvocationList())
            {
                if (d.Method.IsDefined(typeof(AsyncStateMachineAttribute), inherit: false))
                {
                    throw new ArgumentException("an async hook cannot veto through OnEvent; install it with OnEventAsync", nameof(hook));
                }
            }
        }
        hooks = hook is null ? HookSet.None : new HookSet(hook, null);
    }

    /// <summary>
    /// Installs an asynchronous audit hook (spec 9.1), replacing a previous one; <c>null</c> removes
    /// it. The <c>…Async</c> methods await it before touching the file system, and a faulted task
    /// vetoes the operation with its exception. Synchronous methods cannot await it and fail with
    /// <c>vetoed</c> while it is installed.
    /// </summary>
    public void OnEventAsync(Func<GuardEvent, Task>? hook) =>
        hooks = hook is null ? HookSet.None : new HookSet(null, hook);

    /// <summary>The registered roots.</summary>
    public IReadOnlyList<RootInfo> Roots => roots.Select(r => new RootInfo(r.Name, r.Path, r.Perms, r.IsFile)).ToList();

    /// <summary>
    /// Where deletes move entries instead of deleting them (spec 10.5); <c>null</c> deletes for real.
    /// The directory must lie inside a root that grants <see cref="Perms.Create"/>; it is created on
    /// first use, and its target is checked again on every use.
    /// </summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> if the directory is not inside a root that grants create.</exception>
    public string? TrashDir
    {
        get => trash?.Path;
        set
        {
            if (value is null)
            {
                trash = null;
                return;
            }
            var t = new Target(value);
            try
            {
                Resolve(t, roots);
            }
            catch (RejectedException rej)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", t.ErrorPath, null, $"trash_dir: {rej.Code.ToSpecName()}");
            }
            if ((t.Root.Perms & Perms.Create) == 0 || t.Root.IsFile)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", t.ErrorPath, null, "trash_dir must lie inside a root that grants create");
            }
            trash = new TrashInfo(t.Path, t.Prefix, t.Comps);
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Registration (spec section 2)

    /// <summary>Registers a directory or file root and returns its name (spec section 2).</summary>
    /// <exception cref="FsGuardException">
    /// The path's own code for an invalid path; <c>denied-by-pattern</c> for a root inside an area an
    /// existing root denies (or the reverse); <c>invalid-policy</c> otherwise.
    /// </exception>
    public string AddRoot(string path, Perms perms = Perms.ReadOnly, RootOptions? options = null) =>
        Register("add_root", path, perms, options ?? new RootOptions(), isGrant: false, isTemp: false).Name;

    private RootEntry Register(string op, string path, Perms perms, RootOptions o, bool isGrant, bool isTemp)
    {
        ArgumentNullException.ThrowIfNull(path);
        FsGuardException Fail(ErrorCode code, string detail) => new(code, op, path, null, detail);

        // Everything that needs no file-system access comes first, so a bad call creates nothing.
        string n;
        try
        {
            n = PathRules.Normalize(path);
        }
        catch (RejectedException rej)
        {
            throw Fail(rej.Code, rej.Detail ?? rej.Code.ToSpecName());
        }
        DenyPattern[] patterns;
        try
        {
            patterns = o.Deny.Select(p => new DenyPattern(p)).ToArray();
        }
        catch (ArgumentException e)
        {
            throw Fail(ErrorCode.InvalidPolicy, e.Message);
        }
        if (o.QuotaBytes is < 0)
        {
            throw Fail(ErrorCode.InvalidPolicy, "quota_bytes must be a non-negative integer");
        }
        if (o.Name is { Length: 0 })
        {
            throw Fail(ErrorCode.InvalidPolicy, "name must be a non-empty string");
        }
        if ((perms & ~Perms.ReadWrite) != 0)
        {
            throw Fail(ErrorCode.InvalidPolicy, "unknown permission bits");
        }

        lock (gate)
        {
            var snap = roots;
            if (o.Name is not null && snap.Any(r => r.Name == o.Name))
            {
                throw Fail(ErrorCode.InvalidPolicy, $"a root named '{o.Name}' already exists");
            }
            string planned;
            EntryStat? existing;
            try
            {
                existing = backend.StatFollow(n);
                planned = existing is null ? ResolvePath(n) : backend.Canonical(n);
            }
            catch (NativeIOException e)
            {
                throw Fail(ErrorCode.InvalidPolicy, $"cannot resolve the root: {e.Message}");
            }
            // The canonical path decides: a subst drive root such as Q:\ is an ordinary folder.
            if (!o.AllowFilesystemRoot && PathRules.IsFilesystemRoot(planned))
            {
                throw Fail(ErrorCode.InvalidPolicy, "a file-system root needs allow_filesystem_root");
            }
            CheckRegistrationDeny(planned, patterns, snap, Fail);
            if (existing is null)
            {
                if (!o.Create)
                {
                    throw Fail(ErrorCode.InvalidPolicy, "the root does not exist");
                }
                if (DryRun)
                {
                    throw Fail(ErrorCode.InvalidPolicy, "a dry-run guard does not create roots");
                }
            }
            var created = existing is null ? CreateRootDirs(n, Fail) : [];
            try
            {
                var entry = BuildRoot(n, perms, o, patterns, isGrant, isTemp, Fail);
                foreach (var other in snap)
                {
                    if (other.IsFile == entry.IsFile && other.Identity.SameObject(entry.Identity)
                        && (!entry.IsFile || other.StoredName == entry.StoredName))
                    {
                        throw Fail(ErrorCode.InvalidPolicy, $"'{entry.Path}' is already registered as '{other.Name}'");
                    }
                }
                CheckRegistrationDeny(entry.Path, patterns, snap, Fail);
                roots = [.. snap, entry];
                return entry;
            }
            catch
            {
                RemoveCreated(created);
                throw;
            }
        }
    }

    /// <summary>
    /// A new root must not lie in an area an existing root denies, and must not deny an existing
    /// root (spec section 2), so registration order never unmasks anything.
    /// </summary>
    private void CheckRegistrationDeny(string canonical, DenyPattern[] patterns, RootEntry[] snap, Func<ErrorCode, string, FsGuardException> fail)
    {
        var t = new Target(canonical) { C = canonical };
        var (prefix, comps) = PathRules.SplitComponents(canonical);
        t.Prefix = prefix;
        t.Comps = new FoldedPath(comps);
        try
        {
            Match(t, snap);
        }
        catch (NativeIOException e)
        {
            throw fail(ErrorCode.InvalidPolicy, e.Message);
        }
        if (IsDenied(t))
        {
            throw fail(ErrorCode.DeniedByPattern, "the root lies in an area an existing root denies");
        }
        foreach (var r in snap)
        {
            if (LiesBelow(r.Prefix, r.Comps, t.Prefix, t.Comps))
            {
                var rel = r.Comps.Slice(t.Comps.Length);
                if (patterns.Any(p => p.Matches(rel)) || globalDeny.Any(p => p.Matches(rel)))
                {
                    throw fail(ErrorCode.DeniedByPattern, $"the root's patterns deny the existing root '{r.Name}'");
                }
            }
        }
    }

    private List<string> CreateRootDirs(string n, Func<ErrorCode, string, FsGuardException> fail)
    {
        var missing = new List<string>();
        var current = n;
        while (backend.StatFollow(current) is null)
        {
            missing.Insert(0, current);
            var (parent, name) = PathRules.SplitParent(current);
            if (name is null)
            {
                break;
            }
            current = parent;
        }
        var created = new List<string>();
        try
        {
            foreach (var dir in missing)
            {
                Directory.CreateDirectory(PathRules.Ext(dir));
                created.Add(dir);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            RemoveCreated(created);
            throw fail(ErrorCode.InvalidPolicy, $"cannot create the root: {e.Message}");
        }
        return created;
    }

    private static void RemoveCreated(List<string> created)
    {
        for (var i = created.Count - 1; i >= 0; i--)
        {
            try
            {
                Directory.Delete(PathRules.Ext(created[i]), recursive: false);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private RootEntry BuildRoot(string n, Perms perms, RootOptions o, DenyPattern[] patterns, bool isGrant, bool isTemp, Func<ErrorCode, string, FsGuardException> fail)
    {
        try
        {
            var st = backend.StatFollow(n) ?? throw fail(ErrorCode.InvalidPolicy, "the root does not exist");
            if (st.Kind is not (EntryKind.Dir or EntryKind.File))
            {
                throw fail(ErrorCode.InvalidPolicy, "the root is neither a directory nor a regular file");
            }
            var canonical = backend.Canonical(n);
            var isFile = st.Kind == EntryKind.File;
            string parentPath = "", stored = "";
            EntryStat identity;
            if (isFile)
            {
                var (parent, name) = PathRules.SplitParent(canonical);
                parentPath = parent;
                stored = backend.StoredName(parent, name!) ?? name!;
                canonical = PathRules.Join(parent, stored);
                identity = backend.Lstat(parent) ?? throw fail(ErrorCode.InvalidPolicy, "the root's directory vanished");
            }
            else
            {
                identity = backend.Lstat(canonical) ?? throw fail(ErrorCode.InvalidPolicy, "the root vanished");
            }
            var (prefix, comps) = PathRules.SplitComponents(canonical);
            return new RootEntry
            {
                Name = o.Name ?? canonical,
                Path = canonical,
                Prefix = prefix,
                Comps = new FoldedPath(comps),
                IsFile = isFile,
                Perms = perms,
                Deny = patterns,
                Quota = o.QuotaBytes,
                Backup = o.Backup,
                IsGrant = isGrant,
                IsTemp = isTemp,
                Identity = identity,
                ParentPath = parentPath,
                StoredName = stored,
            };
        }
        catch (NativeIOException e)
        {
            throw fail(ErrorCode.InvalidPolicy, $"cannot resolve the root: {e.Message}");
        }
    }

    /// <summary>Unregisters the root called <paramref name="name"/>.</summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> for an unknown name or the temp root.</exception>
    public void RemoveRoot(string name)
    {
        lock (gate)
        {
            var root = roots.FirstOrDefault(r => r.Name == name)
                ?? throw new FsGuardException(ErrorCode.InvalidPolicy, "remove_root", name, null, "no such root");
            if (root.IsTemp)
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "remove_root", name, null, "the temp root is removed by Close");
            }
            roots = roots.Where(r => r != root).ToArray();
        }
    }

    /// <summary>
    /// Registers a one-off root, usually a file the user picked, and returns a handle that
    /// unregisters it when revoked or disposed (spec 10.1). Being a root, a grant is the governing
    /// root for its path. It is never revoked by the garbage collector: it stays until
    /// <see cref="Fsguard.Grant.Revoke"/>, the end of its <c>using</c> block or <see cref="Close"/>.
    /// </summary>
    public Grant Grant(string path, Perms perms = Perms.ReadOnly)
    {
        var name = "grant-" + RandomHex(6);
        var entry = Register("grant", path, perms, new RootOptions { Name = name }, isGrant: true, isTemp: false);
        return new Grant(this, entry.Name, entry.Path);
    }

    internal bool HasRoot(string name) => roots.Any(r => r.Name == name);

    internal void RevokeGrant(string name)
    {
        lock (gate)
        {
            roots = roots.Where(r => !(r.IsGrant && r.Name == name)).ToArray();
        }
    }

    private RootEntry RootByName(string name, string op) =>
        roots.FirstOrDefault(r => r.Name == name) ?? throw new FsGuardException(ErrorCode.InvalidPolicy, op, name, null, "no such root");

    /// <summary>The configuration of the guard (spec section 2); touches nothing and reports no event.</summary>
    public GuardDescription Describe()
    {
        var snap = roots;
        return new GuardDescription(
            snap.Select(r => new RootDescription(
                r.Name,
                r.Path,
                r.IsFile ? "file" : "dir",
                r.Perms,
                r.Deny.Select(p => p.Source).ToList(),
                r.Quota,
                r.Backup,
                r.IsGrant,
                r.IsTemp)).ToList(),
            DryRun,
            MarkerId,
            RequireMarker,
            MaxDeleteFiles,
            MaxDeleteBytes,
            trash?.Path,
            snap.Any(r => r.IsTemp),
            globalDenySource);
    }

    // ---------------------------------------------------------------------------------------------
    // Policy files (spec 10.7)

    /// <summary>Builds a guard from a JSON policy document (spec 10.7).</summary>
    /// <param name="json">The policy text.</param>
    /// <param name="variables">Values for <c>${NAME}</c>, consulted before the built-in variables.</param>
    /// <param name="baseDirectory">
    /// Directory for relative root paths; without one (the default) only absolute paths are
    /// accepted, so the current directory never becomes a root by accident.
    /// </param>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> for anything the spec does not allow.</exception>
    public static Guard FromPolicy(string json, IReadOnlyDictionary<string, string>? variables = null, string? baseDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(json);
        PolicySpec spec;
        try
        {
            spec = PolicyParser.Parse(StrictJson.Parse(json), variables ?? new Dictionary<string, string>(), baseDirectory);
        }
        catch (PolicyInvalidException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", null, null, e.Message);
        }
        catch (Exception e) when (e is not FsGuardException)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", null, null, e.Message, e);
        }
        return Build(spec);
    }

    /// <summary>Builds a guard from a parsed policy document (spec 10.7); its raw text is validated strictly.</summary>
    public static Guard FromPolicy(JsonElement policy, IReadOnlyDictionary<string, string>? variables = null, string? baseDirectory = null) =>
        FromPolicy(policy.GetRawText(), variables, baseDirectory);

    /// <summary>Loads a JSON policy file; relative root paths are resolved against its directory.</summary>
    public static Guard FromPolicyFile(string path, IReadOnlyDictionary<string, string>? variables = null)
    {
        ArgumentNullException.ThrowIfNull(path);
        string full, text;
        try
        {
            full = Path.GetFullPath(path);
            text = StrictJson.DecodeUtf8(File.ReadAllBytes(full));
        }
        catch (PolicyInvalidException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", path, null, e.Message);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", path, null, e.Message, e);
        }
        return FromPolicy(text, variables, Path.GetDirectoryName(full));
    }

    private static Guard Build(PolicySpec spec)
    {
        Guard guard;
        try
        {
            guard = new Guard(new GuardOptions
            {
                DryRun = spec.DryRun,
                RequireMarker = spec.RequireMarker,
                MaxDeleteFiles = spec.MaxDeleteFiles ?? DefaultMaxDeleteFiles,
                MaxDeleteBytes = spec.MaxDeleteBytes ?? DefaultMaxDeleteBytes,
                Deny = spec.Deny,
                MarkerId = spec.MarkerId ?? DefaultMarkerId,
            });
        }
        catch (FsGuardException e)
        {
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", null, null, e.Detail ?? e.CodeName);
        }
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
            throw new FsGuardException(ErrorCode.InvalidPolicy, "load_policy", e.Path, null, $"{e.CodeName}: {e.Detail}".TrimEnd(':', ' '));
        }
        return guard;
    }

    /// <summary>Registers a root given in policy-document form (the keys of an entry of <c>roots</c>); only absolute paths.</summary>
    public string AddRootFromPolicy(JsonElement root, IReadOnlyDictionary<string, string>? variables = null)
    {
        RootSpec spec;
        try
        {
            spec = PolicyParser.ParseRoot(StrictJson.Parse(root.GetRawText()), variables ?? new Dictionary<string, string>(), null);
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
    public string Join(string rootName, params string[] parts) => PathRules.SafeJoin(RootByName(rootName, "safe_join").Path, parts);

    /// <summary>Says whether an operation would be allowed and why, without changing anything (spec 6.7).</summary>
    /// <param name="op">A spec operation name such as <c>write</c> or <c>open:w</c>.</param>
    /// <param name="path">The path.</param>
    /// <param name="target">The second path of <c>copy</c> and <c>rename</c>.</param>
    public Decision Explain(string op, string path, string? target = null)
    {
        var plan = ExplainPlan(op, path, target);
        var message = plan.Allowed ? "allowed" : ErrorOf(plan).Message;
        return new Decision(
            plan.Allowed,
            plan.Code,
            op,
            plan.EventPath,
            plan.EventTarget,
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
        var plan = ExplainPlan(op, path, target);
        if (!plan.Allowed)
        {
            throw ErrorOf(plan);
        }
    }

    private Plan ExplainPlan(string op, string path, string? target)
    {
        var (baseOp, mode) = ParseOp(op);
        var plan = Decide(baseOp, path, target, new CheckArgs { Mode = mode, Explain = true, Overwrite = baseOp is not ("copy" or "rename") });
        return plan;
    }

    /// <summary>
    /// The resolved path of <paramref name="path"/> (spec 6.7): links in intermediate components
    /// followed, 8.3 names expanded, stored spellings, the last component not followed. Needs no
    /// permission and reports no event.
    /// </summary>
    /// <exception cref="FsGuardException">Shape errors, <c>outside-roots</c>, <c>denied-by-pattern</c>.</exception>
    public string Canonical(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var t = new Target(path);
        try
        {
            Resolve(t, roots);
        }
        catch (RejectedException rej)
        {
            throw new FsGuardException(rej.Code, "canonical", t.ErrorPath, null, rej.Detail);
        }
        return t.Path;
    }

    /// <summary>Rescans the usage of a root with a quota and returns it in bytes.</summary>
    public long RefreshUsage(string rootName)
    {
        var root = RootByName(rootName, "add_root");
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
            throw new FsGuardException(ErrorCode.Unsupported, "kernel_sandbox", null, null, status.Reason);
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
    // Temp root (spec 10.6)

    /// <summary>
    /// Creates a private directory <c>fsguard-&lt;random&gt;</c> in the system temp directory, registers
    /// it as a read-write root named <c>temp</c> and returns its path (spec 10.6); calling it again
    /// returns the same path. <see cref="Close"/> deletes it, and so does the end of the process.
    /// </summary>
    /// <exception cref="FsGuardException"><c>invalid-policy</c> if another root is already named <c>temp</c>.</exception>
    public string EnableTemp()
    {
        lock (gate)
        {
            if (temp is not null)
            {
                return temp;
            }
            if (roots.Any(r => r.Name == TempRootName))
            {
                throw new FsGuardException(ErrorCode.InvalidPolicy, "add_root", TempRootName, null, "a root named 'temp' already exists");
            }

            var created = CreateTempDirectory();
            RootEntry root;
            try
            {
                root = Register("add_root", created, Perms.ReadWrite, new RootOptions { Name = TempRootName }, isGrant: false, isTemp: true);
            }
            catch (FsGuardException)
            {
                Directory.Delete(created);
                throw;
            }
            temp = root.Path;
            TempRegistry.Add(backend, root.Path);
            return root.Path;
        }
    }

    /// <summary>Where <see cref="EnableTemp"/> creates the temp root; the system temp directory if null (the test helper uses its mirror).</summary>
    internal string? TempParent { get; set; }

    internal bool HasHook => hooks.Sync is not null || hooks.Async is not null;

    /// <summary>The resolved path of spec 4.3 without root matching, for the test helper's own checks.</summary>
    internal string ResolveUnchecked(string path) => ResolvePath(PathRules.Normalize(path));

    private string CreateTempDirectory()
    {
        if (TempParent is null)
        {
            // CreateTempSubdirectory creates the directory exclusively, with mode 0700 on Unix.
            return Directory.CreateTempSubdirectory("fsguard-").FullName;
        }
        for (var attempt = 0; ; attempt++)
        {
            var path = System.IO.Path.Join(TempParent, "fsguard-" + RandomHex(6));
            if (Directory.Exists(path) || File.Exists(path))
            {
                if (attempt > 16)
                {
                    throw new FsGuardException(ErrorCode.IoError, "add_root", path, null, "cannot create a temp root");
                }
                continue;
            }
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(path);
            }
            else
            {
                Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            return path;
        }
    }

    /// <summary>Creates an empty file (mode 0600) in the temp root exclusively and returns its path.</summary>
    /// <exception cref="FsGuardException"><c>invalid-path</c> for a prefix or suffix with a separator or another name rule.</exception>
    public string TempFile(string prefix = "", string suffix = "") => Sync(DecideTemp("temp_file", prefix, suffix), TempFileAct);

    /// <summary>Asynchronous <see cref="TempFile"/>.</summary>
    public Task<string> TempFileAsync(string prefix = "", string suffix = "", CancellationToken cancellationToken = default) =>
        Async(() => DecideTemp("temp_file", prefix, suffix), TempFileAct, cancellationToken);

    /// <summary>Creates a directory (mode 0700) in the temp root and returns its path.</summary>
    /// <exception cref="FsGuardException"><c>invalid-path</c> for a prefix with a separator or another name rule.</exception>
    public string TempDir(string prefix = "") => Sync(DecideTemp("temp_dir", prefix, ""), TempDirAct);

    /// <summary>Asynchronous <see cref="TempDir"/>.</summary>
    public Task<string> TempDirAsync(string prefix = "", CancellationToken cancellationToken = default) =>
        Async(() => DecideTemp("temp_dir", prefix, ""), TempDirAct, cancellationToken);

    private Plan DecideTemp(string op, string prefix, string suffix)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        ArgumentNullException.ThrowIfNull(suffix);
        var basePath = EnableTemp();
        var name = prefix + RandomHex(8) + suffix;
        var problem = AffixProblem(prefix) ?? AffixProblem(suffix);
        if (problem is null)
        {
            try
            {
                PathRules.SafeJoin(basePath, [name]);
            }
            catch (FsGuardException e)
            {
                problem = e.Detail ?? e.CodeName;
            }
        }
        if (problem is not null)
        {
            var refused = new Plan(op, basePath + PathRules.Sep + prefix + "*" + suffix, null, roots)
            {
                Code = ErrorCode.InvalidPath,
                Detail = problem,
            };
            return refused;
        }
        return Decide(op, PathRules.Join(basePath, name), null, DefaultArgs);
    }

    /// <summary>Prefixes and suffixes are validated like one safe-join component without separators (spec 10.6).</summary>
    private static string? AffixProblem(string affix)
    {
        if (affix.Length == 0)
        {
            return null;
        }
        if (affix.Contains('/', StringComparison.Ordinal) || affix.Contains('\\', StringComparison.Ordinal))
        {
            return "a prefix or suffix must not contain a separator";
        }
        if (affix is "." or "..")
        {
            return "a prefix or suffix must not be '.' or '..'";
        }
        foreach (var ch in affix)
        {
            if (ch < 0x20 || ch is '<' or '>' or '"' or '|' or '?' or '*' or ':')
            {
                return $"a prefix or suffix must not contain '{(ch < 0x20 ? "\\u" + ((int)ch).ToString("x4", System.Globalization.CultureInfo.InvariantCulture) : ch.ToString())}'";
            }
        }
        return null;
    }

    private string TempFileAct(Plan plan)
    {
        var t = plan.Src!;
        Act(plan, () =>
        {
            var (d, name) = OpenParent(t);
            using (d)
            {
                d.OpenFile(name, FileFlags.Write | FileFlags.Create | FileFlags.Exclusive, 0x180, out _).Dispose();
            }
        });
        return t.Path;
    }

    private string TempDirAct(Plan plan)
    {
        var t = plan.Src!;
        Act(plan, () =>
        {
            var (d, name) = OpenParent(t);
            using (d)
            {
                d.Mkdir(name, 0x1C0);
            }
        });
        return t.Path;
    }

    /// <summary>
    /// Ends every grant and deletes the temp root created by <see cref="EnableTemp"/>, if any. The
    /// other roots stay registered.
    /// </summary>
    public void Close()
    {
        string? removed;
        lock (gate)
        {
            removed = temp;
            temp = null;
            roots = roots.Where(r => !r.IsTemp && !r.IsGrant).ToArray();
        }
        if (removed is not null)
        {
            TempRegistry.Remove(removed);
            TempRegistry.Purge(backend, removed);
        }
    }

    /// <summary>Same as <see cref="Close"/>.</summary>
    public void Dispose() => Close();

    private static string RandomHex(int bytes) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();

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

    /// <summary>The installed hook; replaced as a whole so a call sees one consistent pair.</summary>
    private sealed record HookSet(Action<GuardEvent>? Sync, Func<GuardEvent, Task>? Async)
    {
        public static readonly HookSet None = new(null, null);
    }
}

/// <summary>
/// Temp roots still alive when the process exits. There are no finalizers: a guard that is never
/// closed keeps its temp root until the process ends, and then it is deleted here.
/// </summary>
internal static class TempRegistry
{
    private static readonly object Lock = new();
    private static readonly Dictionary<string, IBackend> Live = [];
    private static bool hooked;

    public static void Add(IBackend backend, string path)
    {
        lock (Lock)
        {
            if (!hooked)
            {
                AppDomain.CurrentDomain.ProcessExit += (_, _) => RemoveAll();
                hooked = true;
            }
            Live[path] = backend;
        }
    }

    public static void Remove(string path)
    {
        lock (Lock)
        {
            Live.Remove(path);
        }
    }

    private static void RemoveAll()
    {
        KeyValuePair<string, IBackend>[] all;
        lock (Lock)
        {
            all = [.. Live];
            Live.Clear();
        }
        foreach (var (path, backend) in all)
        {
            Purge(backend, path);
        }
    }

    /// <summary>Deletes a temp root without following links; failures are ignored (best effort).</summary>
    public static void Purge(IBackend backend, string path)
    {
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
                Guard.Purge(top);
            }
            d.Rmdir(name);
        }
        catch (Exception e) when (e is IOException or RejectedException or UnauthorizedAccessException)
        {
        }
    }
}

/// <summary>
/// A revocable root, usually a single file the user picked (spec 10.1). It is never revoked by the
/// garbage collector: it stays until <see cref="Revoke"/>, <see cref="Dispose"/> (the end of a
/// <c>using</c> block) or <see cref="Guard.Close"/>.
/// </summary>
public sealed class Grant : IDisposable
{
    private readonly Guard guard;
    private int active = 1;

    internal Grant(Guard guard, string name, string path)
    {
        this.guard = guard;
        Name = name;
        Path = path;
    }

    /// <summary>The root name of the grant.</summary>
    public string Name { get; }

    /// <summary>The canonical path the grant covers.</summary>
    public string Path { get; }

    /// <summary>Whether the grant is still registered.</summary>
    public bool IsActive => Volatile.Read(ref active) == 1 && guard.HasRoot(Name);

    /// <summary>Unregisters the grant; calling it again does nothing.</summary>
    public void Revoke()
    {
        if (Interlocked.Exchange(ref active, 0) == 1)
        {
            guard.RevokeGrant(Name);
        }
    }

    /// <summary>Same as <see cref="Revoke"/>.</summary>
    public void Dispose() => Revoke();
}
