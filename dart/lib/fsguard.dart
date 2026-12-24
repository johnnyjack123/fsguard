/// Deny-by-default file guard: every file operation of a program goes through a [Guard] that
/// only allows registered roots with the permissions they were given.
///
/// ```dart
/// final guard = Guard()
///   ..addRoot(dataDir, perms: Perms.readWrite, name: 'data', deny: ['*.key'])
///   ..addRoot(configFile);
/// guard.write(guard.join('data', ['notes', 'today.md']), '# Today\n',
///     createParents: true);
/// ```
library;

export 'src/errors.dart' show ErrorCategory, FsGuardError;
export 'src/guard.dart' show EventHook, Grant, Guard, GuardFile;
export 'src/paths.dart' show markerName, safeJoin;
export 'src/types.dart'
    show
        Decision,
        DeleteStats,
        DirEntry,
        EntryKind,
        Event,
        GuardDescription,
        Metadata,
        Perms,
        RootDescription,
        RootInfo,
        SandboxStatus;
