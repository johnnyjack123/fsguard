using System.Runtime.InteropServices;

namespace Fsguard.Platform;

/// <summary>Linux Landlock: a coarse kernel-enforced copy of the policy (spec section 11).</summary>
internal static unsafe class Landlock
{
    private const int SysCreateRuleset = 444;
    private const int SysAddRule = 445;
    private const int SysRestrictSelf = 446;
    private const uint CreateRulesetVersion = 1;
    private const int RulePathBeneath = 1;
    private const int PrSetNoNewPrivs = 38;

    private const ulong WriteFile = 1 << 1;
    private const ulong ReadFile = 1 << 2;
    private const ulong ReadDir = 1 << 3;
    private const ulong RemoveDir = 1 << 4;
    private const ulong RemoveFile = 1 << 5;
    private const ulong MakeDir = 1 << 7;
    private const ulong MakeReg = 1 << 8;
    private const ulong Refer = 1 << 13;
    private const ulong Truncate = 1 << 14;
    private const ulong FileRights = WriteFile | ReadFile | Truncate;

    internal static ulong Rights(Perms perms)
    {
        ulong rights = 0;
        if ((perms & Perms.Read) != 0)
        {
            rights |= ReadFile | ReadDir;
        }
        if ((perms & Perms.Create) != 0)
        {
            // Landlock checks writing into a new file as WRITE_FILE, and the atomic write renames its
            // temp file away, which counts as REMOVE_FILE. Without both, create-only roots are unusable.
            rights |= MakeReg | MakeDir | WriteFile | RemoveFile;
        }
        if ((perms & Perms.Modify) != 0)
        {
            // An atomic replace creates a temp file and removes the old entry.
            rights |= WriteFile | Truncate | RemoveFile | MakeReg;
        }
        if ((perms & Perms.Delete) != 0)
        {
            rights |= RemoveFile | RemoveDir;
        }
        if ((perms & Perms.Rename) != 0)
        {
            rights |= Refer | RemoveFile | RemoveDir;
        }
        return rights;
    }

    private static string Describe(int errno) => Marshal.GetPInvokeErrorMessage(errno);

    public static SandboxStatus Apply(IEnumerable<(string Path, bool IsFile, Perms Perms)> rules, bool restrictReads)
    {
        var abi = (int)Libc.syscall(SysCreateRuleset, 0, 0, (nint)CreateRulesetVersion);
        if (abi < 0)
        {
            var err = Libc.Errno;
            var reason = err == PosixConstants.Current.EOpNotSupp
                ? "Landlock is disabled in this kernel"
                : "Landlock is not supported by this kernel";
            return new SandboxStatus(false, 0, reason);
        }
        var handled = WriteFile | MakeReg | MakeDir | RemoveFile | RemoveDir;
        if (abi >= 2)
        {
            handled |= Refer;
        }
        if (abi >= 3)
        {
            handled |= Truncate;
        }
        if (restrictReads)
        {
            handled |= ReadFile | ReadDir;
        }
        var attr = handled;
        var ruleset = (int)Libc.syscall(SysCreateRuleset, (nint)(&attr), sizeof(ulong), 0);
        if (ruleset < 0)
        {
            return new SandboxStatus(false, abi, $"landlock_create_ruleset failed: {Describe(Libc.Errno)}");
        }
        // struct landlock_path_beneath_attr is packed: u64 allowed_access, s32 parent_fd.
        var beneath = stackalloc byte[12];
        try
        {
            var all = rules.Append(("/dev/null", true, Perms.Read | Perms.Modify));
            foreach (var (path, isFile, perms) in all)
            {
                var allowed = Rights(perms) & handled;
                if (isFile)
                {
                    allowed &= FileRights;
                }
                if (allowed == 0)
                {
                    continue;
                }
                var fd = PosixBackend.OpenPath(path);
                if (fd < 0)
                {
                    continue;
                }
                try
                {
                    *(ulong*)beneath = allowed;
                    *(int*)(beneath + 8) = fd;
                    if (Libc.syscall(SysAddRule, ruleset, RulePathBeneath, (nint)beneath) < 0)
                    {
                        return new SandboxStatus(false, abi, $"landlock_add_rule({path}) failed: {Describe(Libc.Errno)}");
                    }
                }
                finally
                {
                    Libc.close(fd);
                }
            }
            if (Libc.prctl(PrSetNoNewPrivs, 1, 0, 0, 0) != 0)
            {
                return new SandboxStatus(false, abi, $"PR_SET_NO_NEW_PRIVS failed: {Describe(Libc.Errno)}");
            }
            if (Libc.syscall(SysRestrictSelf, ruleset, 0, 0) < 0)
            {
                return new SandboxStatus(false, abi, $"landlock_restrict_self failed: {Describe(Libc.Errno)}");
            }
        }
        finally
        {
            Libc.close(ruleset);
        }
        return new SandboxStatus(
            true,
            abi,
            "Landlock restricts the calling thread and threads it starts afterwards; threads that already exist, such as the .NET thread pool's, are not restricted");
    }
}
