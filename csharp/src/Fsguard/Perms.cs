namespace Fsguard;

/// <summary>
/// Permissions a root grants (spec section 3). Grant only what the program needs: <see cref="Read"/>
/// unless it must write, and never <see cref="Delete"/> or <see cref="Rename"/> without a reason.
/// </summary>
[Flags]
#pragma warning disable CA1069 // ReadOnly and ReadWrite are presets that alias the flags on purpose.
public enum Perms
{
    /// <summary>No permission.</summary>
    None = 0,

    /// <summary>Read file contents, list directories, query metadata and existence.</summary>
    Read = 1,

    /// <summary>Create files and directories that do not exist yet.</summary>
    Create = 2,

    /// <summary>Change the contents of existing files (overwrite, truncate, append).</summary>
    Modify = 4,

    /// <summary>Delete files, links and directories.</summary>
    Delete = 8,

    /// <summary>Move or rename an entry away from its current location.</summary>
    Rename = 16,

    /// <summary>Preset: <see cref="Read"/> only.</summary>
    ReadOnly = Read,

    /// <summary>Preset: all five permissions.</summary>
    ReadWrite = Read | Create | Modify | Delete | Rename,
}
#pragma warning restore CA1069

/// <summary>Spec names of permissions: <c>read</c>, <c>create</c>, <c>modify</c>, <c>delete</c>, <c>rename</c>.</summary>
public static class PermNames
{
    private static readonly (string Name, Perms Flag)[] Order =
    [
        ("read", Perms.Read),
        ("create", Perms.Create),
        ("modify", Perms.Modify),
        ("delete", Perms.Delete),
        ("rename", Perms.Rename),
    ];

    /// <summary>The names of the permissions in <paramref name="perms"/>, in spec order.</summary>
    public static IReadOnlyList<string> Of(Perms perms)
    {
        var names = new List<string>(5);
        foreach (var (name, flag) in Order)
        {
            if ((perms & flag) != 0)
            {
                names.Add(name);
            }
        }
        return names;
    }

    /// <summary>Parses <c>read-only</c>, <c>read-write</c> or a single permission name.</summary>
    /// <exception cref="ArgumentException">The name is unknown.</exception>
    public static Perms Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value switch
        {
            "read-only" => Perms.ReadOnly,
            "read-write" => Perms.ReadWrite,
            _ => ParseOne(value),
        };
    }

    /// <summary>Parses a list of permission names.</summary>
    /// <exception cref="ArgumentException">A name is unknown.</exception>
    public static Perms Parse(IEnumerable<string> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        var result = Perms.None;
        foreach (var name in names)
        {
            result |= ParseOne(name);
        }
        return result;
    }

    private static Perms ParseOne(string name)
    {
        foreach (var (n, flag) in Order)
        {
            if (n == name)
            {
                return flag;
            }
        }
        throw new ArgumentException($"unknown permission '{name}'", nameof(name));
    }
}
