// The Guard: decisions (spec section 4) and operations (section 6).

import 'dart:async' show Future;
import 'dart:convert';
import 'dart:io' show Directory, File, FileSystemException;
import 'dart:math';
import 'dart:typed_data';

import 'errors.dart';
import 'fold.dart';
import 'json.dart';
import 'native/backend.dart';
import 'paths.dart' hide join;
import 'paths.dart' as paths show join;
import 'policy.dart';
import 'types.dart';

/// The audit hook (spec 9.1). Throwing from it vetoes the operation with the hook's error; a hook
/// that returns a [Future] (an `async` function) cannot approve a synchronous operation, which
/// then fails with the code `vetoed`.
typedef EventHook = void Function(Event event);

const int _defaultMaxFiles = 10000;
const int _defaultMaxBytes = 1 << 30;
const String _defaultMarkerId = 'fsguard';
const int _chunk = 1 << 20;
const String _tempRootName = 'temp';

const Set<String> _ops = {
  'read',
  'write',
  'append',
  'create_dir',
  'list_dir',
  'metadata',
  'exists',
  'copy',
  'rename',
  'delete_file',
  'delete_dir',
  'delete_tree',
  'open',
  'temp_file',
  'temp_dir',
};
const List<String> _openModes = ['r', 'w', 'a', 'x', 'r+'];
const Set<String> _deletes = {'delete_file', 'delete_dir', 'delete_tree'};
const Set<String> _pathCodes = {
  'invalid-path',
  'ambiguous-path',
  'device-namespace',
  'alternate-data-stream',
  'trailing-dot-or-space',
  'device-name',
  'absolute-path',
  'parent-reference',
};

final Random _random = Random.secure();

String _hex(int bytes) => [
      for (var i = 0; i < bytes; i++)
        _random.nextInt(256).toRadixString(16).padLeft(2, '0')
    ].join();

Uint8List _markerLine(String markerId) =>
    ascii.encode('fsguard-owned:$markerId\n');

final class _Root {
  _Root({
    required this.name,
    required this.path,
    required this.prefix,
    required this.comps,
    required this.isFile,
    required this.identity,
    required this.perms,
    required this.ownDeny,
    required this.deny,
    required this.quota,
    required this.backup,
    required this.grant,
    required this.temp,
  }) : folded = [for (final c in comps) fold(c)];

  final String name;
  final String path;
  final String prefix;
  final List<String> comps;
  final List<String> folded;
  final bool isFile;

  /// A directory root's own identity; a file root's parent directory identity (spec 4.4).
  final Identity identity;
  final Perms perms;
  final List<String> ownDeny;
  final List<DenyPattern> deny;
  final int? quota;
  final bool backup;
  final bool grant;
  final bool temp;
  int? usage;

  String get parentPath =>
      joinParts(prefix, comps.sublist(0, comps.length - 1));
}

/// A containing root and the relative path below it (spec 4.4).
typedef _Containing = (_Root, List<String>);

final class _Target {
  _Target(this.norm, this.path, this.prefix, this.comps, this.folded,
      this.containing, this.st);
  final String norm;
  final String path;
  final String prefix;
  final List<String> comps;
  final List<String> folded;

  /// Every containing root, the governing (deepest) one last.
  final List<_Containing> containing;
  final StatInfo? st;

  _Root get root => containing.last.$1;
  List<String> get rel => containing.last.$2;
  EntryKind? get kind => st?.kind;
  bool get exists => st != null;
  int get size => st != null && st!.kind == EntryKind.file ? st!.size : 0;
  String get name => comps.last;
}

typedef _TreeEntry = (List<String>, EntryKind, int);

final class _Plan {
  _Plan(this.op, this.given, this.givenTarget);
  final String op;
  final String? given;
  final String? givenTarget;
  String? srcNorm;
  String? dstNorm;
  _Target? src;
  _Target? dst;
  String code = 'allowed';
  String? detail;
  String? deniedSide;
  String? root;
  Perms required = Perms.none;
  Perms granted = Perms.none;
  final List<(_Root, int)> quota = [];
  _Target? backup;
  _Target? trash;
  List<_TreeEntry>? tree;

  bool get allowed => code == 'allowed';

  String? get eventPath {
    final s = src;
    if (s != null && deniedSide != 'src') return s.path;
    return srcNorm ?? given;
  }

  String? get eventTarget {
    final d = dst;
    if (d != null && deniedSide != 'dst') return d.path;
    return dstNorm ?? givenTarget;
  }

  String? get errorPath => srcNorm ?? given;
  String? get errorTarget => dstNorm ?? givenTarget;
}

final class _Counter {
  _Counter({this.dirs = 0});
  int files = 0;
  int dirs;
  int bytes = 0;
}

Uint8List _toBytes(Object data) {
  if (data is Uint8List) return data;
  if (data is String) return utf8.encode(data);
  if (data is List<int>) return Uint8List.fromList(data);
  throw ArgumentError.value(data, 'data', 'expected a String or a List<int>');
}

Iterable<List<int>> _chunksOf(NativeFile f) sync* {
  while (true) {
    final c = f.read(_chunk);
    if (c.isEmpty) return;
    yield c;
  }
}

void _purge(NativeDir d) {
  for (final (name, kind, _) in d.entries()) {
    if (kind == EntryKind.dir) {
      final sub = d.openDir(name);
      try {
        _purge(sub);
      } finally {
        sub.close();
      }
      d.rmdir(name);
    } else {
      d.unlink(name);
    }
  }
}

/// Deletes a guard-owned temp root without following links; also used by the finalizer.
void _removeTreeQuietly(String path) {
  try {
    final (parent, name) = splitParent(path);
    if (name == null) return;
    final d = backend.openTrustedDir(parent);
    try {
      final top = d.openDir(name);
      try {
        _purge(top);
      } finally {
        top.close();
      }
      d.rmdir(name);
    } finally {
      d.close();
    }
  } on Rejected {
    // Best effort: a temp root that cannot be removed is left to the OS.
  }
}

/// Walks the tree below [path] without following links; [visit] gets every entry.
void _walkTree(String path, void Function(List<String>, EntryKind, int) visit) {
  void walk(NativeDir d, List<String> rel) {
    final List<(String, EntryKind, int)> entries;
    try {
      entries = d.entries();
    } on Rejected {
      return;
    }
    for (final (name, kind, size) in entries) {
      final entry = [...rel, name];
      visit(entry, kind, size);
      if (kind != EntryKind.dir) continue;
      NativeDir? sub;
      try {
        sub = d.openDir(name);
        walk(sub, entry);
      } on Rejected {
        continue;
      } finally {
        sub?.close();
      }
    }
  }

  final NativeDir d;
  try {
    d = backend.openTrustedDir(path);
  } on Rejected {
    return;
  }
  try {
    walk(d, const []);
  } finally {
    d.close();
  }
}

/// Total size of the regular files below [path]; links are not followed.
int _scanSize(String path) {
  var total = 0;
  _walkTree(path, (_, kind, size) {
    if (kind == EntryKind.file) total += size;
  });
  return total;
}

/// Every entry below [path] as (relative components, kind, size); links are not followed.
List<_TreeEntry> _subtree(String path) {
  final out = <_TreeEntry>[];
  _walkTree(path, (rel, kind, size) => out.add((rel, kind, size)));
  return out;
}

final Finalizer<String> _tempFinalizer = Finalizer(_removeTreeQuietly);

/// A revocable root, usually a single file the user picked (spec 10.1).
///
/// The root stays registered until [revoke] or [Guard.close]; garbage collection never revokes
/// it, so a program's behaviour does not depend on when the collector runs.
final class Grant {
  Grant._(Guard guard, this.name, this.path) : _guard = WeakReference(guard);

  final WeakReference<Guard> _guard;

  /// The generated root name.
  final String name;

  /// The canonical path of the granted file or directory.
  final String path;
  bool _active = true;

  bool get active => _active;

  /// Unregisters the grant; calling it again does nothing.
  void revoke() {
    if (!_active) return;
    _active = false;
    _guard.target?._dropRoot(name);
  }
}

/// A file opened through the guard (spec 6.5). Close it when done.
abstract interface class GuardFile {
  /// Reads up to [count] bytes, or everything up to the end when [count] is null.
  Uint8List read([int? count]);

  /// Reads the rest of the file as UTF-8.
  String readAsString();
  void write(List<int> data);
  void writeString(String text);
  int get position;
  set position(int value);
  int get length;
  void truncate(int length);

  /// Flushes the file to the storage device.
  void flush();
  void close();
}

final class _OpenFile implements GuardFile {
  _OpenFile(this._file, this._path);
  final NativeFile _file;
  final String _path;

  T _run<T>(T Function() body) {
    try {
      return body();
    } on Rejected catch (r) {
      throw FsGuardError(r.code, 'open', _path,
          detail: r.detail, osError: r.osError);
    }
  }

  @override
  Uint8List read([int? count]) => _run(() {
        if (count != null) return _file.read(count);
        final out = BytesBuilder(copy: false);
        for (final c in _chunksOf(_file)) {
          out.add(c);
        }
        return out.takeBytes();
      });

  @override
  String readAsString() => utf8.decode(read());

  @override
  void write(List<int> data) => _run(() => _file.write(data));

  @override
  void writeString(String text) => write(utf8.encode(text));

  @override
  int get position => _run(() => _file.position);

  @override
  set position(int value) => _run(() => _file.position = value);

  @override
  int get length => _run(() => _file.length);

  @override
  void truncate(int length) => _run(() => _file.truncate(length));

  @override
  void flush() => _run(_file.fsync);

  @override
  void close() => _file.close();
}

/// What dry-run mode hands out for writing modes: writes vanish, reads see nothing.
final class _NullFile implements GuardFile {
  @override
  Uint8List read([int? count]) => Uint8List(0);
  @override
  String readAsString() => '';
  @override
  void write(List<int> data) {}
  @override
  void writeString(String text) {}
  @override
  int get position => 0;
  @override
  set position(int value) {}
  @override
  int get length => 0;
  @override
  void truncate(int length) {}
  @override
  void flush() {}
  @override
  void close() {}
}

/// Deny-by-default gate for every file operation of a program.
///
/// Register the locations the program needs with [addRoot], each with the smallest permission
/// set, then perform every file operation through the guard. All calls are synchronous: the
/// decision and the action run without an `await` in between, so no other code of the isolate
/// can change the guard or the checked entries in that window. Move long work to another
/// isolate (`Isolate.run`) and create a guard there.
final class Guard {
  /// Creates a guard without roots, which allows nothing.
  ///
  /// [markerId] is written into ownership markers and required of them (spec 10.2): 1 to 64
  /// characters from `A-Z a-z 0-9 . _ -`.
  Guard({
    this.dryRun = false,
    this.requireMarker = false,
    String markerId = _defaultMarkerId,
    this.maxDeleteFiles = _defaultMaxFiles,
    this.maxDeleteBytes = _defaultMaxBytes,
    List<String> deny = const [],
    EventHook? onEvent,
  })  : markerId = _checkMarkerId(markerId),
        _hook = onEvent,
        _globalSource = List.unmodifiable(deny),
        _globalDeny = _compileDeny(deny);

  static String _checkMarkerId(String markerId) {
    if (!markerIdPattern.hasMatch(markerId)) {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail:
              'marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -');
    }
    return markerId;
  }

  static List<DenyPattern> _compileDeny(List<String> deny) {
    try {
      return [for (final p in deny) DenyPattern(p)];
    } on ArgumentError catch (e) {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: '${e.message}');
    }
  }

  /// Check and report every operation without changing the file system (spec 9.2).
  bool dryRun;

  /// Default of `deleteTree(requireMarker:)` (spec 10.2).
  bool requireMarker;

  /// The id written into ownership markers and required of them (spec 10.2).
  final String markerId;

  /// Circuit breaker of [deleteTree]: most files per call (spec 6.4).
  int maxDeleteFiles;

  /// Circuit breaker of [deleteTree]: most bytes per call (spec 6.4).
  int maxDeleteBytes;

  List<_Root> _roots = const [];
  final List<String> _globalSource;
  final List<DenyPattern> _globalDeny;
  EventHook? _hook;
  String? _trash;
  String? _temp;
  final Map<String, Grant> _grants = {};

  // ---------------------------------------------------------------------------------------------
  // Registration

  /// Registers a directory or file root and returns its name (spec section 2).
  ///
  /// Grant only what the program needs: [Perms.readOnly] unless it must write, and `delete` or
  /// `rename` only with a reason. [deny] patterns make parts of the root untouchable. A
  /// file-system root (`/`, `C:\`, a UNC share) needs [allowFilesystemRoot].
  String addRoot(
    String path, {
    Perms perms = Perms.readOnly,
    String? name,
    List<String> deny = const [],
    int? quotaBytes,
    bool create = false,
    bool backup = false,
    bool allowFilesystemRoot = false,
  }) =>
      _register('add_root', path, perms,
              name: name,
              deny: deny,
              quotaBytes: quotaBytes,
              create: create,
              backup: backup,
              allowFilesystemRoot: allowFilesystemRoot)
          .name;

  _Root _register(
    String op,
    String given,
    Perms perms, {
    required String? name,
    required List<String> deny,
    required int? quotaBytes,
    required bool create,
    required bool backup,
    required bool allowFilesystemRoot,
    bool grant = false,
    bool temp = false,
  }) {
    Never fail(String detail, [String code = 'invalid-policy']) =>
        throw FsGuardError(code, op, given, detail: detail);

    // Everything that needs no file-system access comes first (spec 2).
    final String norm;
    try {
      norm = normalize(given);
    } on Rejected catch (r) {
      fail(r.detail ?? r.code, r.code);
    }
    final List<String> own = List.unmodifiable(deny);
    final List<DenyPattern> patterns;
    try {
      patterns = [for (final p in own) DenyPattern(p)];
    } on ArgumentError catch (e) {
      fail('${e.message}');
    }
    if (quotaBytes != null && quotaBytes < 0) {
      fail('quota_bytes must be a non-negative integer');
    }
    if (name != null && name.isEmpty) fail('name must be a non-empty string');
    final roots = _roots;
    if (name != null && roots.any((r) => r.name == name)) {
      fail('a root named "$name" already exists');
    }
    final exists = _statFollow(norm, op, given) != null;
    if (!exists) {
      if (!create) fail('the root does not exist');
      if (dryRun) fail('a dry-run guard does not create the root');
    }
    final planned = _rootCandidate(norm, op, given, exists);
    if (isFsRoot(planned) && !allowFilesystemRoot) {
      fail('a file-system root needs allow_filesystem_root');
    }
    final rootName = name ?? planned;
    if (name == null && roots.any((r) => r.name == rootName)) {
      fail('a root named "$rootName" already exists');
    }
    final allDeny = [...patterns, ..._globalDeny];
    _checkRegistrationDeny(planned, allDeny, roots, given, op);

    var created = <String>[];
    try {
      if (!exists) created = _createDirs(norm, op, given);
      final st = _statFollow(norm, op, given);
      if (st == null) fail('the root does not exist');
      if (st.kind != EntryKind.dir && st.kind != EntryKind.file) {
        fail('the root is neither a directory nor a regular file');
      }
      final String canonical;
      try {
        canonical = backend.canonical(norm);
        checkLength(canonical);
      } on Rejected catch (r) {
        if (_pathCodes.contains(r.code)) fail(r.detail ?? r.code, r.code);
        fail('cannot resolve the root: ${r.code} ${r.detail ?? ''}'.trim());
      }
      final (prefix, comps) = split(canonical);
      final isFile = st.kind == EntryKind.file;
      final identPath = isFile
          ? joinParts(prefix, comps.sublist(0, comps.length - 1))
          : canonical;
      final ident = backend.identity(identPath);
      if (ident == null) fail('cannot read the identity of the root');
      final root = _Root(
        name: name ?? canonical,
        path: canonical,
        prefix: prefix,
        comps: comps,
        isFile: isFile,
        identity: ident,
        perms: perms,
        ownDeny: own,
        deny: allDeny,
        quota: quotaBytes,
        backup: backup,
        grant: grant,
        temp: temp,
      );
      if (canonical != planned) {
        if (isFsRoot(canonical) && !allowFilesystemRoot) {
          fail('a file-system root needs allow_filesystem_root');
        }
        _checkRegistrationDeny(canonical, allDeny, roots, given, op);
      }
      final current = _roots;
      for (final other in current) {
        if (other.name == root.name) {
          fail('a root named "${root.name}" already exists');
        }
        if (other.isFile == root.isFile &&
            other.identity == root.identity &&
            (!root.isFile || other.comps.last == root.comps.last)) {
          fail('"${root.path}" is already registered as "${other.name}"');
        }
      }
      if (!identical(current, roots)) {
        _checkRegistrationDeny(root.path, allDeny, current, given, op);
      }
      _roots = List.unmodifiable([...current, root]);
      return root;
    } catch (_) {
      for (final path in created.reversed) {
        try {
          backend.rmdirPath(path);
        } on Rejected {
          // Leave what cannot be removed; the original failure matters more.
        }
      }
      rethrow;
    }
  }

  StatInfo? _statFollow(String norm, String op, String given) {
    try {
      return backend.statFollow(norm);
    } on Rejected catch (r) {
      final code = _pathCodes.contains(r.code) ? r.code : 'invalid-policy';
      throw FsGuardError(code, op, given,
          detail: r.detail ?? r.code, osError: r.osError);
    }
  }

  /// The canonical path a root at [norm] will have, computed before anything exists.
  String _rootCandidate(String norm, String op, String given, bool exists) {
    try {
      return exists ? backend.canonical(norm) : _canonicalize(norm);
    } on Rejected catch (r) {
      throw FsGuardError('invalid-policy', op, given,
          detail: r.detail ?? r.code);
    }
  }

  /// A root must not lie in an area another root denies, nor deny another root (spec 2).
  void _checkRegistrationDeny(String path, List<DenyPattern> patterns,
      List<_Root> roots, String given, String op) {
    final String prefix;
    final List<String> comps;
    try {
      (prefix, comps) = split(path);
    } on Rejected catch (r) {
      throw FsGuardError('invalid-policy', op, given, detail: r.detail);
    }
    final folded = [for (final c in comps) fold(c)];
    final cache = <String, Identity?>{};
    for (final (r, rel) in _containing(prefix, comps, folded, roots, cache)) {
      if (rel.isNotEmpty) {
        final relFolded = [for (final c in rel) fold(c)];
        if (r.deny.any((p) => p.matches(relFolded))) {
          throw FsGuardError('denied-by-pattern', op, given,
              detail: 'inside an area "${r.name}" denies');
        }
      }
    }
    if (patterns.isEmpty) return;
    final ident = backend.identity(path);
    for (final r in roots) {
      if (r.comps.length <= comps.length ||
          !lenientPrefixEqual(r.prefix, prefix)) {
        continue;
      }
      if (!_listEq(r.folded.sublist(0, comps.length), folded)) continue;
      if (ident != null &&
          backend.identity(
                  joinParts(r.prefix, r.comps.sublist(0, comps.length))) !=
              ident) {
        continue;
      }
      final rel = r.folded.sublist(comps.length);
      if (patterns.any((p) => p.matches(rel))) {
        throw FsGuardError('denied-by-pattern', op, given,
            detail: 'its patterns deny the root "${r.name}"');
      }
    }
  }

  /// Creates [norm] and its missing parents; returns what was created, outermost first.
  List<String> _createDirs(String norm, String op, String given) {
    final missing = <String>[];
    var current = norm;
    try {
      while (backend.statFollow(current) == null) {
        missing.add(current);
        final (parent, name) = splitParent(current);
        if (name == null) break;
        current = parent;
      }
    } on Rejected catch (r) {
      throw FsGuardError('invalid-policy', op, given,
          detail: 'cannot create the root: ${r.code}', osError: r.osError);
    }
    final created = <String>[];
    try {
      for (final path in missing.reversed) {
        try {
          backend.mkdirPath(path);
        } on Rejected catch (r) {
          if (r.code == 'already-exists') continue;
          rethrow;
        }
        created.add(path);
      }
    } on Rejected catch (r) {
      for (final path in created.reversed) {
        try {
          backend.rmdirPath(path);
        } on Rejected {
          // Best effort.
        }
      }
      throw FsGuardError('invalid-policy', op, given,
          detail: 'cannot create the root: ${r.code} ${r.detail ?? ''}'.trim(),
          osError: r.osError);
    }
    return created;
  }

  /// Unregisters the root called [name]; the temp root cannot be removed this way.
  void removeRoot(String name) {
    final match = _roots.where((r) => r.name == name).toList();
    if (match.isEmpty) {
      throw FsGuardError('invalid-policy', 'remove_root', name,
          detail: 'no such root');
    }
    if (match.first.temp) {
      throw FsGuardError('invalid-policy', 'remove_root', name,
          detail: 'close() removes the temp root');
    }
    _roots = List.unmodifiable(_roots.where((r) => r.name != name));
    _grants.remove(name)?._active = false;
  }

  void _dropRoot(String name) {
    _roots = List.unmodifiable(_roots.where((r) => r.name != name));
    _grants.remove(name);
  }

  /// The registered roots.
  List<RootInfo> get roots => [
        for (final r in _roots)
          RootInfo(r.name, r.path, r.perms, isFile: r.isFile)
      ];

  /// The current configuration (spec 2); touches nothing and reports no event.
  GuardDescription describe() => GuardDescription(
        roots: List.unmodifiable([
          for (final r in _roots)
            RootDescription(
              name: r.name,
              path: r.path,
              kind: r.isFile ? EntryKind.file : EntryKind.dir,
              perms: r.perms,
              deny: r.ownDeny,
              quotaBytes: r.quota,
              backup: r.backup,
              grant: r.grant,
              temp: r.temp,
            )
        ]),
        dryRun: dryRun,
        markerId: markerId,
        requireMarker: requireMarker,
        maxDeleteFiles: maxDeleteFiles,
        maxDeleteBytes: maxDeleteBytes,
        trashDir: _trash,
        tempEnabled: _temp != null,
        deny: _globalSource,
      );

  /// Registers a one-off root and returns a handle that unregisters it (spec 10.1).
  ///
  /// The root stays until the handle is revoked or the guard is closed; garbage collection never
  /// revokes it.
  Grant grant(String path, [Perms perms = Perms.readOnly]) {
    final name = 'grant-${_hex(6)}';
    final root = _register('grant', path, perms,
        name: name,
        deny: const [],
        quotaBytes: null,
        create: false,
        backup: false,
        allowFilesystemRoot: false,
        grant: true);
    final handle = Grant._(this, name, root.path);
    _grants[name] = handle;
    return handle;
  }

  _Root _rootByName(String name) {
    for (final root in _roots) {
      if (root.name == name) return root;
    }
    throw FsGuardError('invalid-policy', 'remove_root', name,
        detail: 'no such root');
  }

  /// Installs the audit hook (spec 9.1); null removes it.
  ///
  /// Throwing from the hook vetoes the operation with the hook's error. A hook that returns a
  /// [Future] (an `async` function) vetoes it with the code `vetoed`: a synchronous operation
  /// cannot wait for it.
  void onEvent(EventHook? hook) => _hook = hook;

  /// Where deletes move entries to (spec 10.5); null deletes for real.
  String? get trashDir => _trash;

  /// Sets the trash directory; it must lie inside a root that grants `create`.
  set trashDir(String? value) {
    if (value == null) {
      _trash = null;
      return;
    }
    final _Target target;
    try {
      target = _resolveNorm(normalize(value), _roots, {});
      _denyCheck(target);
    } on Rejected catch (r) {
      throw FsGuardError('invalid-policy', 'load_policy', value,
          detail: 'trash_dir: ${r.code}');
    }
    if (!target.root.perms.contains(Perms.create) || target.root.isFile) {
      throw FsGuardError('invalid-policy', 'load_policy', value,
          detail: 'trash_dir must lie inside a root that grants create');
    }
    _trash = target.path;
  }

  // ---------------------------------------------------------------------------------------------
  // Policy files

  /// Builds a guard from a policy document: JSON text or a decoded map (spec 10.7).
  ///
  /// [vars] fill `${NAME}` placeholders before the built-in variables. Relative root paths need
  /// [baseDir] ([fromPolicyFile] passes the file's folder); without it only absolute paths are
  /// accepted.
  static Guard fromPolicy(Object policy,
      {Map<String, String> vars = const {}, String? baseDir}) {
    final PolicySpec spec;
    try {
      final doc = policy is String ? strictJsonDecode(policy) : policy;
      spec = parsePolicy(doc, vars, baseDir);
    } on JsonError catch (e) {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: e.message);
    } on PolicyInvalid catch (e) {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: e.message);
    } on StackOverflowError {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: 'nesting too deep');
    }
    return _fromSpec(spec);
  }

  /// Loads a JSON policy file; relative root paths are resolved against its directory.
  static Guard fromPolicyFile(String path,
      {Map<String, String> vars = const {}}) {
    final file = File(path).absolute;
    final String text;
    try {
      text = file.readAsStringSync();
    } on FileSystemException catch (e) {
      throw FsGuardError('invalid-policy', 'load_policy', file.path,
          detail: e.message);
    }
    return fromPolicy(text, vars: vars, baseDir: file.parent.path);
  }

  static Guard _fromSpec(PolicySpec spec) {
    final Guard guard;
    try {
      guard = Guard(
        dryRun: spec.dryRun ?? false,
        requireMarker: spec.requireMarker ?? false,
        markerId: spec.markerId ?? _defaultMarkerId,
        maxDeleteFiles: spec.maxDeleteFiles ?? _defaultMaxFiles,
        maxDeleteBytes: spec.maxDeleteBytes ?? _defaultMaxBytes,
        deny: spec.deny,
      );
    } on FsGuardError catch (e) {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: e.detail ?? e.code);
    }
    try {
      for (final root in spec.roots) {
        guard.addRoot(root.path,
            perms: root.perms,
            name: root.name,
            deny: root.deny,
            quotaBytes: root.quotaBytes,
            create: root.create,
            backup: root.backup,
            allowFilesystemRoot: root.allowFilesystemRoot);
      }
      if (spec.trashDir != null) guard.trashDir = spec.trashDir;
      if (spec.temp) guard.enableTemp();
    } on FsGuardError catch (e) {
      guard.close();
      throw FsGuardError('invalid-policy', 'load_policy', e.path,
          detail: e.detail ?? e.code);
    } on Object catch (e) {
      // Spec 7: nothing but invalid-policy may escape from loading a policy.
      guard.close();
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: '${e.runtimeType}: $e');
    }
    return guard;
  }

  /// Registers a root given in policy-document form (the keys of an entry in `roots`).
  ///
  /// Relative paths are not accepted: there is no policy file to resolve them against.
  String addRootFromPolicy(Map<String, Object?> root,
      {Map<String, String> vars = const {}}) {
    final RootSpec spec;
    try {
      spec = parseRoot(root, vars, null);
    } on PolicyInvalid catch (e) {
      throw FsGuardError('invalid-policy', 'add_root', null, detail: e.message);
    }
    return addRoot(spec.path,
        perms: spec.perms,
        name: spec.name,
        deny: spec.deny,
        quotaBytes: spec.quotaBytes,
        create: spec.create,
        backup: spec.backup,
        allowFilesystemRoot: spec.allowFilesystemRoot);
  }

  // ---------------------------------------------------------------------------------------------
  // Resolution (spec 4.2 to 4.4)

  /// The resolved path `C` of spec 4.3: links in the parent followed, stored names.
  String _canonicalize(String norm) {
    final (parent, last) = splitParent(norm);
    if (last == null) {
      return backend.statFollow(norm) != null ? backend.canonical(norm) : norm;
    }
    var name = last;
    var ancestor = parent;
    final rest = <String>[];
    while (backend.statFollow(ancestor) == null) {
      final (up, comp) = splitParent(ancestor);
      // Not even the volume exists; nothing can be registered there.
      if (comp == null) return norm;
      rest.insert(0, comp);
      ancestor = up;
    }
    final String resolved;
    try {
      resolved = backend.canonical(ancestor);
    } on Rejected catch (r) {
      throw Rejected('io-error', 'cannot resolve "$ancestor": ${r.detail}');
    }
    if (rest.isEmpty) {
      final stored = backend.storedName(resolved, name);
      if (stored != null) name = stored;
    }
    return paths.join(resolved, [...rest, name]);
  }

  Identity? _identity(String path, Map<String, Identity?> cache) =>
      cache.putIfAbsent(path, () => backend.identity(path));

  /// Every root that contains the resolved path, the governing (deepest) one last.
  List<_Containing> _containing(String prefix, List<String> comps,
      List<String> folded, List<_Root> roots, Map<String, Identity?> cache) {
    final out = <_Containing>[];
    for (final r in roots) {
      final k = r.comps.length;
      if (r.isFile) {
        if (comps.length != k || comps.last != r.comps.last) continue;
      } else if (comps.length < k) {
        continue;
      }
      if (!_listEq(r.folded, folded.sublist(0, k)) ||
          !lenientPrefixEqual(r.prefix, prefix)) {
        continue;
      }
      final where = joinParts(prefix, comps.sublist(0, r.isFile ? k - 1 : k));
      if (_identity(where, cache) != r.identity) continue;
      out.add((r, comps.sublist(k)));
    }
    // Stable: List.sort is not.
    final indexed = [for (var i = 0; i < out.length; i++) (i, out[i])];
    indexed.sort((a, b) {
      final c = a.$2.$1.comps.length.compareTo(b.$2.$1.comps.length);
      return c != 0 ? c : a.$1.compareTo(b.$1);
    });
    return [for (final e in indexed) e.$2];
  }

  _Target _resolveNorm(
      String norm, List<_Root> roots, Map<String, Identity?> cache) {
    final procOk = isLinux && roots.any((r) => isProc(r.path));
    if (isLinux && isProc(norm) && !procOk) throw Rejected('proc-path');
    final path = _canonicalize(norm);
    checkLength(path);
    if (isLinux && isProc(path) && !procOk) throw Rejected('proc-path');
    final (prefix, comps) = split(path);
    final folded = [for (final c in comps) fold(c)];
    final containing = _containing(prefix, comps, folded, roots, cache);
    if (containing.isEmpty) throw Rejected('outside-roots');
    return _Target(
        norm, path, prefix, comps, folded, containing, backend.lstat(path));
  }

  static bool _deniedRel(Iterable<_Containing> containing,
      [List<String> extra = const []]) {
    final foldedExtra = [for (final c in extra) fold(c)];
    for (final (r, rel) in containing) {
      if (r.deny.isEmpty) continue;
      final full = [for (final c in rel) fold(c), ...foldedExtra];
      if (full.isNotEmpty && r.deny.any((p) => p.matches(full))) return true;
    }
    return false;
  }

  void _denyCheck(_Target t) {
    if ((t.comps.isNotEmpty && isMarkerName(t.comps.last)) ||
        _deniedRel(t.containing)) {
      throw Rejected('denied-by-pattern');
    }
  }

  bool _rootsBelow(_Target t, List<_Root> roots) {
    final n = t.comps.length;
    for (final r in roots) {
      if (r.comps.length > n &&
          _listEq(r.folded.sublist(0, n), t.folded) &&
          lenientPrefixEqual(r.prefix, t.prefix)) {
        return true;
      }
    }
    return false;
  }

  static bool _isDirRoot(_Target t) =>
      t.containing.any((c) => !c.$1.isFile && c.$2.isEmpty);

  // ---------------------------------------------------------------------------------------------
  // Quotas (spec 10.4)

  static List<_Root> _quotaRoots(_Target t) => [
        for (final (r, _) in t.containing)
          if (r.quota != null && !r.isFile) r
      ];

  int _usage(_Root root) => root.usage ??= _scanSize(root.path);

  void _checkQuota(_Plan plan, Map<_Root, int> deltas, bool explain) {
    for (final MapEntry(key: root, value: delta) in deltas.entries) {
      final quota = root.quota!;
      final usage = _usage(root);
      final over = explain ? usage > quota : usage + delta > quota;
      if (over) {
        throw Rejected(
            'quota-exceeded', '${root.name}: $usage + $delta > $quota bytes');
      }
      plan.quota.add((root, delta));
    }
  }

  static void _addDelta(
      Map<_Root, int> deltas, Iterable<_Root> roots, int delta) {
    for (final r in roots) {
      deltas[r] = (deltas[r] ?? 0) + delta;
    }
  }

  void _applyQuota(_Plan plan) {
    for (final (root, delta) in plan.quota) {
      final usage = root.usage;
      if (usage != null) root.usage = max(0, usage + delta);
    }
  }

  void _forgetUsage(List<_Target?> targets) {
    for (final t in targets) {
      if (t == null) continue;
      for (final r in _quotaRoots(t)) {
        r.usage = null;
      }
    }
  }

  void _usageDelta(_Target t, int delta) {
    for (final root in _quotaRoots(t)) {
      final usage = root.usage;
      if (usage != null) root.usage = max(0, usage + delta);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Decisions (spec 4.5)

  _Plan _check(
    String op,
    String path, {
    String? target,
    String? mode,
    bool overwrite = true,
    bool atomic = true,
    bool contentsOnly = false,
    bool permanent = false,
    int size = 0,
    bool? backup,
    bool explain = false,
  }) {
    final roots = _roots;
    final plan = _Plan(op, path, target);
    final cache = <String, Identity?>{};
    var side = 'src';
    try {
      final srcNorm = plan.srcNorm = normalize(path);
      final src = plan.src = _resolveNorm(srcNorm, roots, cache);
      plan.root = src.root.name;
      plan.granted = src.root.perms;
      _denyCheck(src);
      if (op == 'rename' &&
          src.kind == EntryKind.dir &&
          src.containing.any((c) => c.$1.deny.isNotEmpty)) {
        final tree = plan.tree = _subtree(src.path);
        _treeDenied(src.containing, tree);
      }
      side = '';
      final trash = _deletes.contains(op) && !permanent ? _trash : null;
      // 5. root-protected
      final removesRoot = op == 'delete_dir' ||
          op == 'rename' ||
          (op == 'delete_tree' && !contentsOnly);
      if (removesRoot && _isDirRoot(src)) {
        throw Rejected('root-protected', 'a registered root');
      }
      if ((op == 'delete_dir' || op == 'delete_tree' || op == 'rename') &&
          _rootsBelow(src, roots)) {
        throw Rejected('root-protected', 'a registered root lies below');
      }
      if ((op == 'delete_dir' || op == 'delete_tree') &&
          trash != null &&
          lenientWithin(trash, src.path) != null) {
        throw Rejected('root-protected', 'the trash directory lies inside');
      }
      // 6. link-in-path and 7. special-file
      final replacesSrc = op == 'append' || (op == 'write' && overwrite);
      final contentOp =
          op == 'read' || op == 'list_dir' || op == 'open' || op == 'copy';
      if (src.kind == EntryKind.link && (contentOp || replacesSrc)) {
        throw Rejected('link-in-path');
      }
      if (src.kind == EntryKind.other && (contentOp || replacesSrc)) {
        throw Rejected('special-file');
      }
      // A backup copies the current content into a new file, so it needs read (spec 10.3).
      final useBackup = op == 'write' &&
          (backup ?? src.root.backup) &&
          overwrite &&
          src.kind == EntryKind.file;
      // 8. permission-missing
      var required = _required(op, src, mode, overwrite);
      if (trash != null || useBackup) required = required | Perms.read;
      plan.required = required;
      if (!src.root.perms.contains(required)) {
        throw Rejected('permission-missing');
      }
      // 9. hard-link
      final st = src.st;
      if (src.kind == EntryKind.file && st != null && st.nlink > 1) {
        final inPlace = op == 'append' ||
            (op == 'open' && (mode == 'w' || mode == 'a' || mode == 'r+')) ||
            (op == 'write' && overwrite && (!atomic || src.root.isFile));
        if (inPlace) throw Rejected('hard-link', '${st.nlink} links');
      }
      // 10. quota-exceeded
      final deltas = <_Root, int>{};
      var quotaExplain = explain;
      if (op == 'write') {
        final replaced = overwrite && src.kind == EntryKind.file ? src.size : 0;
        _addDelta(deltas, _quotaRoots(src), size - replaced);
      } else if (op == 'append') {
        _addDelta(deltas, _quotaRoots(src), size);
      } else if (op == 'open' && mode != 'r') {
        // A stream may write anything: it fails only if a quota is already exceeded.
        _addDelta(deltas, _quotaRoots(src), 0);
        quotaExplain = true;
      }
      if (op != 'rename' && op != 'copy' && !useBackup && trash == null) {
        _checkQuota(plan, deltas, quotaExplain);
      }
      // The backup target of a write (spec 10.3).
      if (useBackup) {
        side = 'bak';
        // The derived name goes through shape validation: a `.bak` over 255 units is
        // invalid-path before anything changes (spec 10.3, 4.1).
        final bak =
            plan.backup = _resolveNorm(normalize('$srcNorm.bak'), roots, cache);
        _denyCheck(bak);
        side = '';
        if (bak.kind == EntryKind.link) {
          throw Rejected('link-in-path', 'the backup target is a link');
        }
        if (bak.kind == EntryKind.other) {
          throw Rejected('special-file', 'the backup target');
        }
        final need = bak.exists ? Perms.modify : Perms.create;
        if (!bak.root.perms.contains(need)) {
          plan.root = bak.root.name;
          plan.required = need;
          plan.granted = bak.root.perms;
          throw Rejected('permission-missing', 'the backup target');
        }
        // A backup onto a file root is written in place (spec 10.3, 4.5 step 9).
        final bakSt = bak.st;
        if (bak.root.isFile &&
            bak.kind == EntryKind.file &&
            bakSt != null &&
            bakSt.nlink > 1) {
          plan.root = bak.root.name;
          plan.granted = bak.root.perms;
          throw Rejected(
              'hard-link', 'the backup target has ${bakSt.nlink} links');
        }
        _addDelta(deltas, _quotaRoots(bak), src.size - bak.size);
        _checkQuota(plan, deltas, quotaExplain);
      }
      // The trash target of a delete (spec 10.5).
      if (trash != null) {
        side = 'trash';
        _checkTrash(plan, src, trash, roots, cache, deltas, quotaExplain);
        side = '';
      }
      if (target == null) return plan;
      // The destination of copy and rename.
      side = 'dst';
      final dstNorm = plan.dstNorm = normalize(target);
      final dst = plan.dst = _resolveNorm(dstNorm, roots, cache);
      _denyCheck(dst);
      if (op == 'rename' &&
          src.kind == EntryKind.dir &&
          dst.containing.any((c) => c.$1.deny.isNotEmpty)) {
        final tree = plan.tree ??= _subtree(src.path);
        _treeDenied(dst.containing, tree);
      }
      side = '';
      plan.root = dst.root.name;
      plan.granted = dst.root.perms;
      if (op == 'rename' && (_isDirRoot(dst) || _rootsBelow(dst, roots))) {
        throw Rejected('root-protected', 'a registered root');
      }
      if (op == 'copy' && overwrite && dst.kind == EntryKind.link) {
        throw Rejected('link-in-path');
      }
      if (op == 'copy' && overwrite && dst.kind == EntryKind.other) {
        throw Rejected('special-file');
      }
      final replaces = dst.exists && overwrite;
      plan.required = replaces ? Perms.modify : Perms.create;
      if (!dst.root.perms.contains(plan.required)) {
        throw Rejected('permission-missing');
      }
      final dstSt = dst.st;
      if (op == 'copy' &&
          dst.root.isFile &&
          dst.kind == EntryKind.file &&
          dstSt != null &&
          dstSt.nlink > 1 &&
          overwrite) {
        throw Rejected('hard-link', '${dstSt.nlink} links');
      }
      final replacedDst = replaces ? dst.size : 0;
      if (op == 'copy') {
        _addDelta(deltas, _quotaRoots(dst), src.size - replacedDst);
      } else {
        final srcQ = _quotaRoots(src).toSet();
        final dstQ = _quotaRoots(dst).toSet();
        var moved = 0;
        if (!_setEq(srcQ, dstQ)) {
          moved = src.kind != EntryKind.dir ? src.size : _scanSize(src.path);
        }
        for (final r in _quotaRoots(dst)) {
          _addDelta(deltas, [r], (srcQ.contains(r) ? 0 : moved) - replacedDst);
        }
        for (final r in _quotaRoots(src)) {
          if (!dstQ.contains(r)) _addDelta(deltas, [r], -moved);
        }
      }
      _checkQuota(plan, deltas, quotaExplain);
    } on Rejected catch (r) {
      plan.code = r.code;
      plan.detail = r.detail;
      if (r.code == 'denied-by-pattern') {
        plan.deniedSide = side.isEmpty ? null : side;
      }
    }
    return plan;
  }

  /// Deny check of every entry of a moved directory at a place (spec 6.3, 10.5).
  void _treeDenied(List<_Containing> containing, List<_TreeEntry> tree) {
    final active = [
      for (final (r, rel) in containing)
        if (r.deny.isNotEmpty) (r, [for (final c in rel) fold(c)])
    ];
    if (active.isEmpty) return;
    for (final (entry, _, _) in tree) {
      if (isMarkerName(entry.last)) continue;
      final folded = [for (final c in entry) fold(c)];
      for (final (r, rel) in active) {
        final full = [...rel, ...folded];
        if (r.deny.any((p) => p.matches(full))) {
          throw Rejected(
              'denied-by-pattern', 'an entry of the moved directory');
        }
      }
    }
  }

  String _trashName(String name) {
    final t = DateTime.now().toUtc();
    String two(int v) => v.toString().padLeft(2, '0');
    final stamp = '${t.year.toString().padLeft(4, '0')}${two(t.month)}'
        '${two(t.day)}T${two(t.hour)}${two(t.minute)}${two(t.second)}Z';
    return '$stamp-${_hex(3)}-${trashNamePart(name, stamp.length + 8)}';
  }

  void _checkTrash(
    _Plan plan,
    _Target src,
    String trash,
    List<_Root> roots,
    Map<String, Identity?> cache,
    Map<_Root, int> deltas,
    bool explain,
  ) {
    final entryName = _trashName(src.name);
    final entry =
        plan.trash = _resolveNorm(paths.join(trash, [entryName]), roots, cache);
    if (_deniedRel(entry.containing)) {
      throw Rejected('denied-by-pattern', 'at its place in the trash');
    }
    if (src.kind == EntryKind.dir &&
        entry.containing.any((c) => c.$1.deny.isNotEmpty)) {
      final tree = plan.tree ??= _subtree(src.path);
      _treeDenied(entry.containing, tree);
    }
    if (!entry.root.perms.contains(Perms.create) || entry.root.isFile) {
      plan.root = entry.root.name;
      plan.granted = entry.root.perms;
      plan.required = Perms.create;
      throw Rejected('permission-missing', 'the trash directory');
    }
    final srcQ = _quotaRoots(src).toSet();
    final entryQ = _quotaRoots(entry).toSet();
    var moved = 0;
    if (!_setEq(srcQ, entryQ)) {
      moved = src.kind != EntryKind.dir ? src.size : _scanSize(src.path);
    }
    for (final r in _quotaRoots(entry)) {
      if (!srcQ.contains(r)) _addDelta(deltas, [r], moved);
    }
    for (final r in _quotaRoots(src)) {
      if (!entryQ.contains(r)) _addDelta(deltas, [r], -moved);
    }
    _checkQuota(plan, deltas, explain);
  }

  static Perms _required(String op, _Target t, String? mode, bool overwrite) {
    switch (op) {
      case 'read' || 'list_dir' || 'metadata' || 'exists' || 'copy':
        return Perms.read;
      case 'write':
        return t.exists && overwrite ? Perms.modify : Perms.create;
      case 'append':
        return t.exists ? Perms.modify : Perms.create;
      case 'create_dir' || 'temp_file' || 'temp_dir':
        return Perms.create;
      case 'rename':
        return Perms.rename;
      case 'delete_file' || 'delete_dir' || 'delete_tree':
        return Perms.delete;
      case 'open':
        switch (mode) {
          case 'r':
            return Perms.read;
          case 'w' || 'a':
            return t.exists ? Perms.modify : Perms.create;
          case 'x':
            return Perms.create;
          default:
            return Perms.read | Perms.modify;
        }
    }
    throw ArgumentError.value(op, 'op', 'unknown operation');
  }

  void _event(_Plan plan) {
    final EventHook? hook = _hook;
    if (hook == null) return;
    // A `void Function` may still be an async function that returns a Future.
    final Object? Function(Event) call = hook;
    final result = call(Event(
      op: plan.op,
      path: plan.eventPath,
      target: plan.eventTarget,
      allowed: plan.allowed,
      code: plan.code,
      root: plan.root,
      dryRun: dryRun,
    ));
    if (result is Future<Object?>) {
      result.ignore();
      throw FsGuardError('vetoed', plan.op, plan.errorPath,
          target: plan.errorTarget,
          detail:
              'an asynchronous hook cannot approve a synchronous operation');
    }
  }

  FsGuardError _error(_Plan plan) =>
      FsGuardError(plan.code, plan.op, plan.errorPath,
          target: plan.errorTarget, detail: plan.detail);

  _Plan _authorize(
    String op,
    String path, {
    String? target,
    String? mode,
    bool overwrite = true,
    bool atomic = true,
    bool contentsOnly = false,
    bool permanent = false,
    int size = 0,
    bool? backup,
  }) {
    final plan = _check(op, path,
        target: target,
        mode: mode,
        overwrite: overwrite,
        atomic: atomic,
        contentsOnly: contentsOnly,
        permanent: permanent,
        size: size,
        backup: backup);
    _event(plan);
    if (!plan.allowed) throw _error(plan);
    return plan;
  }

  /// Turns late rejections and OS failures into errors of this operation.
  T _acting<T>(_Plan plan, T Function() body) {
    try {
      return body();
    } on Rejected catch (r) {
      throw FsGuardError(r.code, plan.op, plan.errorPath,
          target: plan.errorTarget, detail: r.detail, osError: r.osError);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Opening directories on the checked location

  /// Opens a root's directory (a file root's parent) and confirms it is still that object.
  NativeDir _openRoot(_Root root) {
    final d = backend.openTrustedDir(root.isFile ? root.parentPath : root.path);
    try {
      if (d.identity() != root.identity) {
        throw Rejected('race-detected', 'the root "${root.name}" was replaced');
      }
    } catch (_) {
      d.close();
      rethrow;
    }
    return d;
  }

  (NativeDir, String) _openParent(_Target t) {
    final root = t.root;
    final rel = t.rel;
    if (root.isFile) return (_openRoot(root), root.comps.last);
    if (rel.isEmpty) {
      final (parent, name) = splitParent(root.path);
      if (name == null) {
        throw Rejected('io-error', 'cannot act on a volume root itself');
      }
      return (backend.openTrustedDir(parent), name);
    }
    var d = _openRoot(root);
    try {
      for (final comp in rel.sublist(0, rel.length - 1)) {
        final next = d.openDir(comp);
        d.close();
        d = next;
      }
    } catch (_) {
      d.close();
      rethrow;
    }
    return (d, rel.last);
  }

  NativeDir _openAsDir(_Target t) {
    if (t.rel.isEmpty && !t.root.isFile) return _openRoot(t.root);
    final (d, name) = _openParent(t);
    try {
      return d.openDir(name);
    } finally {
      d.close();
    }
  }

  /// Creates the directories [rel] below a root, walking without following links.
  void _ensureDirs(_Root root, List<String> rel) {
    var d = _openRoot(root);
    try {
      for (final comp in rel) {
        if (d.stat(comp) == null) {
          try {
            d.mkdir(comp);
          } on Rejected catch (r) {
            if (r.code != 'already-exists') rethrow;
          }
        }
        final next = d.openDir(comp);
        d.close();
        d = next;
      }
    } finally {
      d.close();
    }
  }

  void _makeParents(_Target t) {
    if (!t.root.isFile && t.rel.length >= 2) {
      _ensureDirs(t.root, t.rel.sublist(0, t.rel.length - 1));
    }
  }

  /// Writes a temp file next to [name] and renames it over; [mode] is set before.
  int _atomicWrite(NativeDir d, String name, Iterable<List<int>> chunks,
      {required bool replace, required bool fsync, int? mode}) {
    var tmp = '.$name.fsguard-${_hex(4)}.tmp';
    if (componentCode(tmp, utf8Limit: true) != null) {
      // A name near the length limit leaves no room for the usual temp name.
      tmp = '.fsguard-${_hex(8)}.tmp';
    }
    // A private temp file never exposes data, even for a moment (spec 6.2).
    final f = d.open(
        tmp,
        OpenFlags(
            write: true,
            create: true,
            exclusive: true,
            mode: mode != null ? 0x180 : 0x1b6));
    var done = false;
    var written = 0;
    try {
      try {
        for (final chunk in chunks) {
          f.write(chunk);
          written += chunk.length;
        }
        if (mode != null) f.chmod(mode);
        if (fsync) f.fsync();
      } finally {
        f.close();
      }
      d.rename(tmp, d, name, replace: replace);
      done = true;
    } finally {
      if (!done) {
        try {
          d.unlink(tmp);
        } on Rejected {
          // The temporary file may not exist; the original failure matters more.
        }
      }
    }
    if (fsync) d.fsync();
    return written;
  }

  /// Opens the entry the decision saw ([seen], null for no entry) for an in-place modification
  /// (spec 8).
  ///
  /// An existing file is opened without creating, and the handle must show its identity, one
  /// link and, on POSIX, the opened name still in place; a missing one is only created
  /// exclusively, never opened once something appeared. Otherwise `race-detected` (`not-found`
  /// for a file that is gone), before a byte changes. Nothing truncates here: callers do that
  /// once the checks have passed.
  NativeFile _openInPlace(NativeDir d, String name, StatInfo? seen,
      {bool read = false,
      bool write = false,
      bool append = false,
      int createMode = 0x1b6}) {
    if (seen != null) {
      // A file gone meanwhile fails with not-found; nothing is created in its place.
      return d.open(
          name,
          OpenFlags(
              read: read,
              write: write,
              append: append,
              checkLinks: true,
              expect: seen.id,
              checkName: true));
    }
    try {
      return d.open(
          name,
          OpenFlags(
              read: read,
              write: write,
              append: append,
              create: true,
              exclusive: true,
              mode: createMode));
    } on Rejected catch (r) {
      if (r.code != 'already-exists' && r.code != 'link-in-path') rethrow;
      throw Rejected('race-detected', 'an entry appeared at the name', r.path);
    }
  }

  /// Writes a whole file root in place (spec 6.2); an existing one keeps its mode. A copy or
  /// backup that creates its file root passes the source's [mode] (spec 6.3, 10.3): the file is
  /// created with 0600 and gets that mode before the first byte, so it is never more readable
  /// than its source, not even for a moment.
  void _writeInPlace(NativeDir d, String name, Iterable<List<int>> chunks,
      {required StatInfo? seen, required bool fsync, int? mode}) {
    final f = _openInPlace(d, name, seen,
        write: true, createMode: mode == null ? 0x1b6 : 0x180);
    try {
      if (seen != null) {
        f.truncate(0);
      } else if (mode != null) {
        f.chmod(mode);
      }
      for (final chunk in chunks) {
        f.write(chunk);
      }
      if (fsync) f.fsync();
    } finally {
      f.close();
    }
  }

  /// Whether the marker entry of [d] is stored as exactly `.fsguard-owned`: a case-insensitive
  /// volume finds `.FSGUARD-OWNED` under the marker's name, which is no valid marker (spec 10.2).
  bool _markerStoredExactly(NativeDir d) =>
      d.entries().any((e) => e.$1 == markerName);

  /// Whether the open directory holds a valid ownership marker of this guard (spec 10.2).
  bool _validMarker(NativeDir d) {
    final line = _markerLine(markerId);
    final NativeFile f;
    try {
      final st = d.stat(markerName);
      if (st == null ||
          st.kind != EntryKind.file ||
          st.nlink != 1 ||
          st.size != line.length) {
        return false;
      }
      f = d.open(markerName, const OpenFlags(read: true, checkLinks: true));
    } on Rejected {
      return false;
    }
    try {
      final got = BytesBuilder(copy: false);
      while (got.length <= line.length) {
        final c = f.read(line.length + 1 - got.length);
        if (c.isEmpty) break;
        got.add(c);
      }
      return _listEq(got.takeBytes(), line);
    } on Rejected {
      return false;
    } finally {
      f.close();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Reading

  /// Reads a whole file (spec 6.1).
  Uint8List read(String path) {
    final plan = _authorize('read', path);
    final t = plan.src!;
    return _acting(plan, () {
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      final (d, name) = _openParent(t);
      final NativeFile f;
      try {
        f = d.open(name, const OpenFlags(read: true));
      } finally {
        d.close();
      }
      try {
        final out = BytesBuilder(copy: false);
        for (final c in _chunksOf(f)) {
          out.add(c);
        }
        return out.takeBytes();
      } finally {
        f.close();
      }
    });
  }

  /// Reads a whole file as UTF-8 text; line endings are returned unchanged.
  String readText(String path) => utf8.decode(read(path));

  /// Entries of a directory sorted by name, without denied entries and marker names.
  ///
  /// [DirEntry.path] is [path] exactly as passed, joined with the stored name (spec 6.1).
  List<DirEntry> listDir(String path) {
    final plan = _authorize('list_dir', path);
    final t = plan.src!;
    final raw = _acting(plan, () {
      if (t.st == null) throw Rejected('not-found');
      if (t.kind != EntryKind.dir) throw Rejected('not-a-directory');
      final d = _openAsDir(t);
      try {
        return d.entries();
      } finally {
        d.close();
      }
    });
    final out = <DirEntry>[
      for (final (name, kind, _) in raw)
        if (!isMarkerName(name) && !_deniedRel(t.containing, [name]))
          DirEntry(name, callerJoin(path, name), kind)
    ];
    out.sort((a, b) => a.name.compareTo(b.name));
    return out;
  }

  /// Kind, size, modification time and read-only flag; a final link is not followed.
  Metadata metadata(String path) {
    final plan = _authorize('metadata', path);
    final t = plan.src!;
    final st = _acting(plan, () {
      final StatInfo? st;
      if (t.rel.isEmpty && !t.root.isFile) {
        final d = _openRoot(t.root);
        try {
          st = d.fstat();
        } finally {
          d.close();
        }
      } else {
        final (d, name) = _openParent(t);
        try {
          st = d.stat(name);
        } finally {
          d.close();
        }
      }
      if (st == null) throw Rejected('not-found');
      return st;
    });
    return Metadata(st.kind, st.kind == EntryKind.file ? st.size : 0,
        st.modified, st.readonly);
  }

  /// Whether an entry exists (a dangling link does). A path outside the roots is an error.
  bool exists(String path) => _authorize('exists', path).src!.exists;

  /// The resolved path of spec 4.3 in the DOS form; needs no permission and reports no event.
  ///
  /// Links in intermediate components are followed, 8.3 names expanded, existing components
  /// carry their stored spelling and the last component is not followed. Fails like the
  /// decision up to `denied-by-pattern`.
  String canonical(String path) {
    String? norm;
    try {
      norm = normalize(path);
      final t = _resolveNorm(norm, _roots, {});
      _denyCheck(t);
      return t.path;
    } on Rejected catch (r) {
      throw FsGuardError(r.code, 'canonical', norm ?? path,
          detail: r.detail, osError: r.osError);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Writing

  /// Writes a whole file, atomically by default (spec 6.2). A [String] is encoded as UTF-8.
  void write(
    String path,
    Object data, {
    bool atomic = true,
    bool overwrite = true,
    bool createParents = false,
    bool? backup,
    bool fsync = true,
  }) {
    final payload = _toBytes(data);
    final plan = _authorize('write', path,
        overwrite: overwrite,
        atomic: atomic,
        size: payload.length,
        backup: backup);
    final t = plan.src!;
    if (dryRun) return;
    _acting(plan, () {
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      if (t.exists && !overwrite) throw Rejected('already-exists');
      final bak = plan.backup;
      if (bak != null && bak.kind == EntryKind.dir) {
        throw Rejected('is-a-directory', 'the backup target is a directory');
      }
      if (createParents) _makeParents(t);
      final (d, name) = _openParent(t);
      try {
        final current = d.stat(name);
        if (current != null) {
          if (!overwrite) throw Rejected('already-exists');
          if (current.kind == EntryKind.dir) throw Rejected('is-a-directory');
          if (current.kind == EntryKind.link) {
            throw Rejected('link-in-path', 'the target became a link');
          }
          if (current.kind == EntryKind.other) throw Rejected('special-file');
        }
        if (bak != null && current != null) _writeBackup(d, name, t.st, bak);
        if (t.root.isFile || !atomic) {
          _writeInPlace(d, name, [payload], seen: t.st, fsync: fsync);
        } else {
          // Replacing needs modify: a file that appeared after a create-only decision is not
          // replaced.
          final replace = overwrite && t.root.perms.contains(Perms.modify);
          _atomicWrite(d, name, [payload],
              replace: replace, fsync: fsync, mode: current?.mode);
        }
      } finally {
        d.close();
      }
    });
    _applyQuota(plan);
  }

  /// Copies the file the decision saw ([seen]) to its backup target: atomically, with the
  /// source's mode, or in place onto a file root.
  void _writeBackup(NativeDir d, String name, StatInfo? seen, _Target bak) {
    final src = d.open(name, OpenFlags(read: true, expect: seen?.id));
    try {
      final mode = src.mode;
      final (bd, bname) = _openParent(bak);
      try {
        if (bak.root.isFile) {
          _writeInPlace(bd, bname, _chunksOf(src),
              seen: bak.st, fsync: true, mode: mode);
        } else {
          _atomicWrite(bd, bname, _chunksOf(src),
              replace: true, fsync: true, mode: mode);
        }
      } finally {
        bd.close();
      }
    } finally {
      src.close();
    }
  }

  /// Appends to a file, creating it unless [create] is false (spec 6.2).
  void append(String path, Object data, {bool create = true}) {
    final payload = _toBytes(data);
    final plan = _authorize('append', path, size: payload.length);
    final t = plan.src!;
    if (dryRun) return;
    _acting(plan, () {
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      if (!t.exists && !create) throw Rejected('not-found');
      final (d, name) = _openParent(t);
      final NativeFile f;
      try {
        f = _openInPlace(d, name, t.st, append: true);
      } finally {
        d.close();
      }
      try {
        f.write(payload);
      } finally {
        f.close();
      }
    });
    _applyQuota(plan);
  }

  /// Creates a directory (spec 6.2); [marker] writes the ownership marker into it.
  void createDir(String path,
      {bool parents = false, bool existOk = false, bool marker = false}) {
    final plan = _authorize('create_dir', path);
    final t = plan.src!;
    if (dryRun) return;
    _acting(plan, () {
      if (t.exists) {
        if (t.kind == EntryKind.dir && existOk) return;
        throw Rejected('already-exists');
      }
      if (parents) _makeParents(t);
      final (d, name) = _openParent(t);
      try {
        try {
          d.mkdir(name);
        } on Rejected catch (r) {
          if (r.code != 'already-exists') rethrow;
          final st = d.stat(name);
          if (existOk && st != null && st.kind == EntryKind.dir) return;
          rethrow;
        }
        if (marker) {
          final nd = d.openDir(name);
          try {
            final f = nd.open(markerName,
                const OpenFlags(write: true, create: true, exclusive: true));
            try {
              f.write(_markerLine(markerId));
            } finally {
              f.close();
            }
          } finally {
            nd.close();
          }
        }
      } finally {
        d.close();
      }
    });
  }

  /// Copies a regular file; the destination is written atomically (spec 6.3).
  void copy(String src, String dst, {bool overwrite = false}) {
    final plan = _authorize('copy', src, target: dst, overwrite: overwrite);
    final s = plan.src!;
    final t = plan.dst!;
    if (dryRun) return;
    _acting(plan, () {
      if (!s.exists) throw Rejected('not-found');
      if (s.kind == EntryKind.dir) throw Rejected('is-a-directory');
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      if (t.exists && !overwrite) throw Rejected('already-exists');
      final (sd, sname) = _openParent(s);
      final NativeFile f;
      try {
        f = sd.open(sname, const OpenFlags(read: true));
      } finally {
        sd.close();
      }
      try {
        final mode = f.mode;
        final (dd, dname) = _openParent(t);
        try {
          final current = dd.stat(dname);
          if (current != null) {
            if (!overwrite) throw Rejected('already-exists');
            if (current.kind == EntryKind.link) {
              throw Rejected('link-in-path', 'the target became a link');
            }
            if (current.kind == EntryKind.other) {
              throw Rejected('special-file');
            }
          }
          if (t.root.isFile) {
            _writeInPlace(dd, dname, _chunksOf(f),
                seen: t.st, fsync: true, mode: mode);
          } else {
            final replace = overwrite && t.root.perms.contains(Perms.modify);
            _atomicWrite(dd, dname, _chunksOf(f),
                replace: replace, fsync: true, mode: mode);
          }
        } finally {
          dd.close();
        }
      } finally {
        f.close();
      }
    });
    _applyQuota(plan);
  }

  /// Moves a file, link or directory; never copies across volumes (spec 6.3).
  void rename(String src, String dst, {bool overwrite = false}) {
    final plan = _authorize('rename', src, target: dst, overwrite: overwrite);
    final s = plan.src!;
    final t = plan.dst!;
    if (dryRun) return;
    _acting(plan, () {
      if (!s.exists) throw Rejected('not-found');
      if (t.exists) {
        if (!overwrite) throw Rejected('already-exists');
        if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
        if (s.kind == EntryKind.dir) {
          throw Rejected('already-exists', 'a directory cannot replace a file');
        }
      }
      final (sd, sname) = _openParent(s);
      try {
        final (dd, dname) = _openParent(t);
        try {
          final replace =
              overwrite && (t.exists || t.root.perms.contains(Perms.modify));
          sd.rename(sname, dd, dname, replace: replace);
        } finally {
          dd.close();
        }
      } finally {
        sd.close();
      }
    });
    if (s.kind == EntryKind.dir) {
      _forgetUsage([s, t]);
    } else {
      _applyQuota(plan);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Deleting

  /// Moves [name] from [d] to the trash entry checked by the decision.
  void _moveToTrash(NativeDir d, String name, _Target entry) {
    if (!entry.root.isFile && entry.rel.length >= 2) {
      _ensureDirs(entry.root, entry.rel.sublist(0, entry.rel.length - 1));
    }
    final (td, tname) = _openParent(entry);
    try {
      d.rename(name, td, tname, replace: false);
    } finally {
      td.close();
    }
  }

  /// Deletes a file, link or special file (spec 6.4); with a trash it is moved there.
  void deleteFile(String path, {bool permanent = false}) {
    final plan = _authorize('delete_file', path, permanent: permanent);
    final t = plan.src!;
    if (dryRun) return;
    final trash = plan.trash;
    _acting(plan, () {
      if (!t.exists) throw Rejected('not-found');
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      final (d, name) = _openParent(t);
      try {
        if (trash != null) {
          _moveToTrash(d, name, trash);
        } else {
          d.unlink(name);
        }
      } finally {
        d.close();
      }
    });
    if (trash != null) {
      _applyQuota(plan);
    } else {
      _usageDelta(t, -t.size);
    }
  }

  /// Deletes an empty directory; one holding only a valid ownership marker counts as empty.
  void deleteDir(String path, {bool permanent = false}) {
    final plan = _authorize('delete_dir', path, permanent: permanent);
    final t = plan.src!;
    if (dryRun) return;
    final trash = plan.trash;
    _acting(plan, () {
      if (!t.exists) throw Rejected('not-found');
      if (t.kind != EntryKind.dir) throw Rejected('not-a-directory');
      final sub = _openAsDir(t);
      try {
        final entries = sub.entries();
        if (entries.isNotEmpty &&
            !(entries.length == 1 &&
                entries.first.$1 == markerName &&
                _validMarker(sub))) {
          throw Rejected('directory-not-empty');
        }
        if (entries.isNotEmpty && trash == null) sub.unlink(markerName);
      } finally {
        sub.close();
      }
      final (d, name) = _openParent(t);
      try {
        if (trash != null) {
          _moveToTrash(d, name, trash);
        } else {
          d.rmdir(name);
        }
      } finally {
        d.close();
      }
    });
    if (trash != null) _forgetUsage([t, trash]);
  }

  /// Deletes recursively without following links or crossing devices (spec 6.4).
  ///
  /// The tree is walked once to check and count everything; nothing is deleted when an entry is
  /// denied, the circuit breaker ([maxFiles], [maxBytes]) trips or the ownership marker is
  /// missing. With [contentsOnly] the directory itself stays.
  DeleteStats deleteTree(
    String path, {
    int? maxFiles,
    int? maxBytes,
    bool? requireMarker,
    bool contentsOnly = false,
    bool missingOk = false,
    bool permanent = false,
  }) {
    final plan = _authorize('delete_tree', path,
        contentsOnly: contentsOnly, permanent: permanent);
    final t = plan.src!;
    final limitFiles = maxFiles ?? maxDeleteFiles;
    final limitBytes = maxBytes ?? maxDeleteBytes;
    final needMarker = requireMarker ?? this.requireMarker;
    final trash = plan.trash;
    final stats = _acting(plan, () {
      if (!t.exists) {
        if (missingOk) return const DeleteStats(0, 0, 0);
        throw Rejected('not-found');
      }
      if (t.kind != EntryKind.dir) {
        if (needMarker) {
          throw Rejected(
              'marker-missing', 'only a directory can carry the marker');
        }
        final stats = DeleteStats(1, 0, t.size);
        if (stats.files > limitFiles || stats.bytes > limitBytes) {
          throw Rejected('delete-limit-exceeded');
        }
        if (dryRun) return stats;
        final (d, name) = _openParent(t);
        try {
          if (trash != null) {
            _moveToTrash(d, name, trash);
          } else {
            d.unlink(name);
          }
        } finally {
          d.close();
        }
        _forgetUsage([t, trash]);
        return stats;
      }
      if (t.rel.isNotEmpty && !t.root.isFile) {
        final (parent, name) = _openParent(t);
        try {
          if (parent.isMountPoint(name)) {
            throw Rejected('cross-device', 'the directory is a mount point');
          }
        } finally {
          parent.close();
        }
      }
      // Entries are judged at their place now and, with a trash, at their place there.
      final movedNames = <String, String>{};
      final trashDir = trash == null
          ? const <_Containing>[]
          : [
              for (final (r, rel) in trash.containing)
                (r, rel.sublist(0, rel.length - 1))
            ];

      void check(List<String> rel, EntryKind kind, NativeDir d) {
        final name = rel.last;
        if (isMarkerName(name)) {
          if (name == markerName && kind == EntryKind.file && _validMarker(d)) {
            return;
          }
          throw Rejected('denied-by-pattern', 'an entry named like the marker');
        }
        if (_deniedRel(t.containing, rel)) {
          throw Rejected('denied-by-pattern', 'an entry of the tree');
        }
        if (trash == null) return;
        final List<String> where;
        if (contentsOnly) {
          final first =
              movedNames.putIfAbsent(rel.first, () => _trashName(rel.first));
          where = [first, ...rel.sublist(1)];
        } else {
          where = [trash.name, ...rel];
        }
        if (_deniedRel(trashDir, where)) {
          throw Rejected('denied-by-pattern', 'at its place in the trash');
        }
      }

      void walk(NativeDir d, List<String> rel, bool delete, _Counter counter) {
        for (final (name, kind, size) in d.entries()) {
          final entry = [...rel, name];
          check(entry, kind, d);
          if (kind == EntryKind.dir) {
            if (d.isMountPoint(name)) {
              throw Rejected('cross-device', 'a mount point in the tree');
            }
            counter.dirs++;
          } else {
            counter.files++;
            counter.bytes += size;
          }
          if (counter.files > limitFiles || counter.bytes > limitBytes) {
            throw Rejected('delete-limit-exceeded',
                'more than $limitFiles files or $limitBytes bytes');
          }
          if (kind == EntryKind.dir) {
            final sub = d.openDir(name);
            try {
              walk(sub, entry, delete, counter);
            } finally {
              sub.close();
            }
          }
          if (delete) {
            if (kind == EntryKind.dir) {
              d.rmdir(name);
            } else {
              d.unlink(name);
            }
          }
        }
      }

      DeleteStats stats;
      final top = _openAsDir(t);
      try {
        if (needMarker && !(_validMarker(top) && _markerStoredExactly(top))) {
          throw Rejected('marker-missing');
        }
        final scan = _Counter(dirs: contentsOnly ? 0 : 1);
        walk(top, const [], false, scan);
        stats = DeleteStats(scan.files, scan.dirs, scan.bytes);
        if (dryRun) return stats;
        if (trash != null) {
          if (contentsOnly) {
            for (final (name, _, _) in top.entries()) {
              final entryName = movedNames[name] ?? _trashName(name);
              _moveToTrash(top, name, _trashEntry(trash, entryName));
            }
          }
        } else {
          final done = _Counter(dirs: contentsOnly ? 0 : 1);
          walk(top, const [], true, done);
          stats = DeleteStats(done.files, done.dirs, done.bytes);
        }
      } finally {
        top.close();
      }
      if (!contentsOnly) {
        final (d, name) = _openParent(t);
        try {
          if (trash != null) {
            _moveToTrash(d, name, trash);
          } else {
            d.rmdir(name);
          }
        } finally {
          d.close();
        }
      }
      _forgetUsage([t, trash]);
      return stats;
    });
    return stats;
  }

  /// The trash target [trash] with another entry name (same folder, same roots).
  static _Target _trashEntry(_Target trash, String name) {
    final containing = [
      for (final (r, rel) in trash.containing)
        (r, [...rel.sublist(0, rel.length - 1), name])
    ];
    final comps = [...trash.comps.sublist(0, trash.comps.length - 1), name];
    final path = joinParts(trash.prefix, comps);
    return _Target(
        path,
        path,
        trash.prefix,
        comps,
        [...trash.folded.sublist(0, trash.folded.length - 1), fold(name)],
        containing,
        null);
  }

  // ---------------------------------------------------------------------------------------------
  // Streams

  /// Opens a file through the guard (spec 6.5). Close the returned file.
  ///
  /// [mode] is `r` (read, must exist), `w` (truncate or create), `a` (append, create if
  /// missing), `x` (create, must not exist) or `r+` (read and write, must exist); a `b` is
  /// accepted and ignored. The file is opened without blocking and without truncation; its type
  /// and, for writing modes, its link count are checked on the handle before `w` truncates.
  ///
  /// On Windows a file opened in a writing mode cannot be deleted or renamed, by this guard or
  /// any other program, until the returned file is closed (spec 8).
  GuardFile open(String path, [String mode = 'r']) {
    final base = _parseMode(mode);
    final plan = _authorize('open', path, mode: base);
    final t = plan.src!;
    if (dryRun && base != 'r') return _NullFile();
    final file = _acting(plan, () {
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      final exists = t.exists;
      if ((base == 'r' || base == 'r+') && !exists) {
        throw Rejected('not-found');
      }
      if (base == 'x' && exists) throw Rejected('already-exists');
      final (d, name) = _openParent(t);
      final NativeFile f;
      try {
        f = base == 'r'
            ? d.open(name, const OpenFlags(read: true))
            : _openInPlace(d, name, t.st,
                read: base == 'r+', write: base != 'a', append: base == 'a');
      } finally {
        d.close();
      }
      if (base == 'w' && exists) {
        try {
          f.truncate(0);
        } catch (_) {
          f.close();
          rethrow;
        }
      }
      return f;
    });
    // Writes through the stream are not tracked: the next quota check rescans.
    if (base != 'r') _forgetUsage([t]);
    return _OpenFile(file, t.path);
  }

  // ---------------------------------------------------------------------------------------------
  // Temp root

  /// Creates and registers a private temp root named `temp` and returns its path (spec 10.6).
  ///
  /// Fails with `invalid-policy` if a root named `temp` is already registered.
  String enableTemp() => _enableTempIn(null);

  // [parent] lets the confinement helper keep its mirror guard's temp root in the mirror.
  String _enableTempIn(String? parent) {
    final existing = _temp;
    if (existing != null) return existing;
    if (_roots.any((r) => r.name == _tempRootName)) {
      throw FsGuardError('invalid-policy', 'add_root', _tempRootName,
          detail: 'a root named temp exists');
    }
    final String created;
    try {
      // createTemp creates the directory exclusively, with mode 0700 on POSIX.
      final base = parent == null ? Directory.systemTemp : Directory(parent);
      created = base.createTempSync('fsguard-').path;
    } on FileSystemException catch (e) {
      throw FsGuardError('io-error', 'add_root', null,
          detail: e.message, osError: e.osError?.errorCode);
    }
    final _Root root;
    try {
      root = _register('add_root', created, Perms.readWrite,
          name: _tempRootName,
          deny: const [],
          quotaBytes: null,
          create: false,
          backup: false,
          allowFilesystemRoot: false,
          temp: true);
    } on FsGuardError {
      try {
        Directory(created).deleteSync();
      } on FileSystemException {
        // Best effort.
      }
      rethrow;
    }
    _temp = root.path;
    _tempFinalizer.attach(this, root.path, detach: this);
    return root.path;
  }

  String _tempName(String op, String prefix, String suffix) {
    for (final part in [prefix, suffix]) {
      if (part.contains('/') || part.contains(r'\')) {
        throw FsGuardError('invalid-path', op, part,
            detail: 'prefix and suffix must not contain separators');
      }
      // Each one is validated like one safe_join component (spec 10.6), not only the name.
      if (part == '..') {
        throw FsGuardError('parent-reference', op, part,
            detail: 'invalid prefix or suffix');
      }
      final partCode =
          part.isEmpty ? null : componentCode(part, utf8Limit: true);
      if (partCode != null) {
        throw FsGuardError(partCode, op, part,
            detail: 'invalid prefix or suffix');
      }
    }
    final name = '$prefix${_hex(8)}$suffix';
    final code = componentCode(name, utf8Limit: true);
    if (code != null) {
      throw FsGuardError(code, op, name, detail: 'invalid prefix or suffix');
    }
    return name;
  }

  String _tempTarget(String op, String prefix, String suffix) {
    final base = enableTemp();
    final String name;
    try {
      name = _tempName(op, prefix, suffix);
    } on FsGuardError catch (e) {
      // One event per call, also for a refused prefix (spec 9.1).
      _event(_Plan(op, e.path, null)
        ..code = e.code
        ..detail = e.detail);
      rethrow;
    }
    return paths.join(base, [name]);
  }

  /// Creates an empty file (mode 0600) in the temp root exclusively and returns its path.
  String tempFile({String prefix = '', String suffix = ''}) {
    final path = _tempTarget('temp_file', prefix, suffix);
    final plan = _authorize('temp_file', path);
    final t = plan.src!;
    _acting(plan, () {
      final (d, name) = _openParent(t);
      try {
        d
            .open(
                name,
                const OpenFlags(
                    write: true, create: true, exclusive: true, mode: 0x180))
            .close();
      } finally {
        d.close();
      }
    });
    return t.path;
  }

  /// Creates a directory (mode 0700) in the temp root and returns its path.
  String tempDir({String prefix = ''}) {
    final path = _tempTarget('temp_dir', prefix, '');
    final plan = _authorize('temp_dir', path);
    final t = plan.src!;
    _acting(plan, () {
      final (d, name) = _openParent(t);
      try {
        d.mkdir(name, 0x1c0);
      } finally {
        d.close();
      }
    });
    return t.path;
  }

  /// Deletes the temp root created by [enableTemp] and revokes every grant. The guard stays
  /// usable.
  void close() {
    final temp = _temp;
    _temp = null;
    final grants = _grants.values.toList();
    _grants.clear();
    final dropped = {for (final g in grants) g.name};
    _roots = List.unmodifiable(
        _roots.where((r) => !r.temp && !dropped.contains(r.name)));
    for (final g in grants) {
      g._active = false;
    }
    if (temp != null) {
      _tempFinalizer.detach(this);
      _removeTreeQuietly(temp);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Helpers for callers

  /// [safeJoin] below the canonical path of the root called [rootName].
  String join(String rootName, List<String> parts) {
    final _Root root;
    try {
      root = _rootByName(rootName);
    } on FsGuardError {
      throw FsGuardError('invalid-policy', 'safe_join', rootName,
          detail: 'no such root');
    }
    return safeJoin(root.path, parts);
  }

  /// Says whether an operation would be allowed and why, without changing anything.
  ///
  /// [op] is a spec operation name such as `write` or `delete_tree`; for `open` use `open:r`,
  /// `open:w`, `open:a`, `open:x` or `open:r+`.
  Decision explain(String op, String path, [String? target]) {
    final (base, mode) = _parseOp(op);
    final plan = _check(base, path, target: target, mode: mode, explain: true);
    return Decision(
      allowed: plan.allowed,
      code: plan.code,
      op: op,
      path: plan.eventPath,
      target: plan.eventTarget,
      root: plan.root,
      required: plan.required.names,
      granted: plan.granted.names,
      message: plan.allowed ? 'allowed' : _error(plan).message,
    );
  }

  /// Throws the error [explain] describes. Meant for paths handed to code outside the guard; the
  /// gap between this check and that code's access is the caller's responsibility.
  void check(String op, String path, [String? target]) {
    final (base, mode) = _parseOp(op);
    final plan = _check(base, path, target: target, mode: mode, explain: true);
    if (!plan.allowed) throw _error(plan);
  }

  /// Rescans the usage of a root with a quota and returns it in bytes.
  int refreshUsage(String rootName) {
    final root = _rootByName(rootName);
    final usage = root.isFile ? 0 : _scanSize(root.path);
    root.usage = usage;
    return usage;
  }

  /// Asks the kernel to enforce a coarse copy of the policy (spec 11).
  ///
  /// Always reports `applied: false` in Dart: Landlock restricts only the calling thread, and the
  /// Dart VM runs an isolate on a pool of threads, so a sandbox applied from Dart code would not
  /// cover the isolate's later work. Windows and macOS have no self-applied file sandbox.
  SandboxStatus applyKernelSandbox({bool restrictReads = false}) {
    final String reason;
    if (isWindows) {
      reason = 'Windows has no file-system sandbox a process can apply to '
          'itself; AppContainer can confine child processes';
    } else if (isLinux) {
      reason = 'Landlock restricts only the calling thread, and the Dart VM '
          'runs isolates on a thread pool';
    } else {
      reason = 'no supported kernel sandbox on this platform';
    }
    return SandboxStatus(false, 0, reason);
  }
}

/// Internal (confinement helper): whether [guard] has an event hook.
bool guardHasHook(Guard guard) => guard._hook != null;

/// Internal (confinement helper): sets the trash directory without the checks of
/// [Guard.trashDir], to mirror a trash that no longer satisfies them.
void setTrashUnchecked(Guard guard, String path) => guard._trash = path;

/// Internal (confinement helper): enables the temp root inside [parent].
String enableTempIn(Guard guard, String parent) => guard._enableTempIn(parent);

bool _listEq<T>(List<T> a, List<T> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

bool _setEq<T>(Set<T> a, Set<T> b) => a.length == b.length && a.containsAll(b);

String _parseMode(String mode) {
  if (mode.contains('b') && mode.contains('t')) {
    throw ArgumentError.value(mode, 'mode', 'invalid mode');
  }
  final core = mode.replaceAll('b', '').replaceAll('t', '');
  final plus = core.contains('+');
  final letter = core.replaceAll('+', '');
  if (!const ['r', 'w', 'a', 'x'].contains(letter) || (plus && letter != 'r')) {
    throw ArgumentError.value(
        mode, 'mode', 'unsupported mode; use r, w, a, x or r+');
  }
  return plus ? 'r+' : letter;
}

(String, String?) _parseOp(String op) {
  if (op.startsWith('open:')) {
    final mode = op.substring(5);
    if (!_openModes.contains(mode)) {
      throw ArgumentError.value(op, 'op', 'unknown open mode');
    }
    return ('open', mode);
  }
  if (!_ops.contains(op)) {
    throw ArgumentError.value(op, 'op', 'unknown operation');
  }
  return (op, op == 'open' ? 'r' : null);
}
