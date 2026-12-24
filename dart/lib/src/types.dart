/// A set of permissions a root grants (specification section 3).
final class Perms {
  const Perms._(this.bits);

  final int bits;

  static const Perms none = Perms._(0);
  static const Perms read = Perms._(1);
  static const Perms create = Perms._(2);
  static const Perms modify = Perms._(4);
  static const Perms delete = Perms._(8);
  static const Perms rename = Perms._(16);

  /// `read` only: the least-privilege default.
  static const Perms readOnly = read;

  /// All five permissions.
  static const Perms readWrite = Perms._(31);

  static const List<(String, Perms)> _order = [
    ('read', read),
    ('create', create),
    ('modify', modify),
    ('delete', delete),
    ('rename', rename),
  ];

  /// Parses `"read-only"`, `"read-write"`, a single permission name or a list of names.
  ///
  /// Throws [ArgumentError] for unknown names.
  static Perms parse(Object value) {
    if (value is Perms) return value;
    if (value is String) {
      if (value == 'read-only') return readOnly;
      if (value == 'read-write') return readWrite;
      for (final (name, p) in _order) {
        if (name == value) return p;
      }
      throw ArgumentError.value(value, 'perms', 'unknown permission');
    }
    if (value is Iterable<Object?>) {
      var result = none;
      for (final item in value) {
        if (item is Perms) {
          result = result | item;
          continue;
        }
        if (item is! String) {
          throw ArgumentError.value(item, 'perms', 'unknown permission');
        }
        final match = _order.where((e) => e.$1 == item);
        if (match.isEmpty) {
          throw ArgumentError.value(item, 'perms', 'unknown permission');
        }
        result = result | match.first.$2;
      }
      return result;
    }
    throw ArgumentError.value(value, 'perms',
        'expected "read-only", "read-write" or a list of permission names');
  }

  Perms operator |(Perms other) => Perms._(bits | other.bits);
  Perms operator &(Perms other) => Perms._(bits & other.bits);

  /// The permissions of this set that [other] lacks.
  Perms without(Perms other) => Perms._(bits & ~other.bits);

  bool contains(Perms other) => bits & other.bits == other.bits;
  bool get isEmpty => bits == 0;

  /// Permission names in specification order.
  List<String> get names => [
        for (final (name, p) in _order)
          if (bits & p.bits != 0) name
      ];

  @override
  bool operator ==(Object other) => other is Perms && other.bits == bits;

  @override
  int get hashCode => bits;

  @override
  String toString() => 'Perms(${names.join(', ')})';
}

/// What a directory entry is. A link is never followed.
enum EntryKind { file, dir, link, other }

/// One entry returned by `Guard.listDir`.
final class DirEntry {
  const DirEntry(this.name, this.path, this.kind);
  final String name;
  final String path;
  final EntryKind kind;

  @override
  String toString() => 'DirEntry($name, ${kind.name})';
}

/// Result of `Guard.metadata`; a final link is reported as [EntryKind.link].
final class Metadata {
  const Metadata(this.kind, this.size, this.modified, this.readonly);
  final EntryKind kind;

  /// Size of a regular file in bytes, 0 for everything else.
  final int size;
  final DateTime modified;
  final bool readonly;
}

/// What `Guard.deleteTree` deleted, or would delete in a dry run.
final class DeleteStats {
  const DeleteStats(this.files, this.dirs, this.bytes);
  final int files;
  final int dirs;
  final int bytes;

  @override
  String toString() => 'DeleteStats(files: $files, dirs: $dirs, bytes: $bytes)';
}

/// Result of `Guard.explain`.
final class Decision {
  const Decision({
    required this.allowed,
    required this.code,
    required this.op,
    required this.path,
    required this.target,
    required this.root,
    required this.required,
    required this.granted,
    required this.message,
  });
  final bool allowed;

  /// `allowed` or the error code the operation would fail with.
  final String code;
  final String op;
  final String? path;
  final String? target;

  /// Name of the matching root.
  final String? root;
  final List<String> required;
  final List<String> granted;
  final String message;
}

/// Passed to the audit hook once per operation, after the decision and before the file system
/// is touched (also for denied operations).
final class Event {
  const Event({
    required this.op,
    required this.path,
    required this.target,
    required this.allowed,
    required this.code,
    required this.root,
    required this.dryRun,
  });
  final String op;
  final String? path;
  final String? target;
  final bool allowed;

  /// `allowed` for allowed operations, otherwise the error code.
  final String code;
  final String? root;
  final bool dryRun;

  @override
  String toString() => 'Event($op $path -> $target: $code)';
}

/// Result of `Guard.applyKernelSandbox`.
final class SandboxStatus {
  const SandboxStatus(this.applied, this.abi, this.reason);
  final bool applied;
  final int abi;
  final String reason;
}

/// A registered root as reported by `Guard.roots`.
final class RootInfo {
  const RootInfo(this.name, this.path, this.perms, {required this.isFile});
  final String name;

  /// The canonical path.
  final String path;
  final Perms perms;
  final bool isFile;
}

/// One root in `Guard.describe()` (spec section 2).
final class RootDescription {
  const RootDescription({
    required this.name,
    required this.path,
    required this.kind,
    required this.perms,
    required this.deny,
    required this.quotaBytes,
    required this.backup,
    required this.grant,
    required this.temp,
  });
  final String name;

  /// The canonical path.
  final String path;

  /// [EntryKind.dir] or [EntryKind.file].
  final EntryKind kind;
  final Perms perms;

  /// The root's own deny patterns (the guard's global patterns are in [GuardDescription.deny]).
  final List<String> deny;
  final int? quotaBytes;
  final bool backup;

  /// Registered by `Guard.grant`.
  final bool grant;

  /// The guard's own temp root (spec 10.6).
  final bool temp;

  @override
  String toString() => 'RootDescription($name, $path, ${kind.name}, $perms)';
}

/// The configuration of a guard, returned by `Guard.describe()`; touches nothing.
final class GuardDescription {
  const GuardDescription({
    required this.roots,
    required this.dryRun,
    required this.markerId,
    required this.requireMarker,
    required this.maxDeleteFiles,
    required this.maxDeleteBytes,
    required this.trashDir,
    required this.tempEnabled,
    required this.deny,
  });
  final List<RootDescription> roots;
  final bool dryRun;
  final String markerId;
  final bool requireMarker;
  final int maxDeleteFiles;
  final int maxDeleteBytes;
  final String? trashDir;
  final bool tempEnabled;

  /// The guard's global deny patterns.
  final List<String> deny;
}
