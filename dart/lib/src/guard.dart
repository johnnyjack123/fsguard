// The Guard: decisions (spec section 4) and operations (section 6).

import 'dart:convert';
import 'dart:io' show Directory, File, FileSystemException;
import 'dart:math';
import 'dart:typed_data';

import 'errors.dart';
import 'native/backend.dart';
import 'paths.dart' hide join;
import 'paths.dart' as paths show join;
import 'policy.dart';
import 'types.dart';

/// The audit hook; throwing from it vetoes the operation (spec 9.1).
typedef EventHook = void Function(Event event);

const int _defaultMaxFiles = 10000;
const int _defaultMaxBytes = 1 << 30;
const int _chunk = 1 << 20;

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
const Set<String> _contentOps = {'read', 'list_dir', 'open', 'copy'};

final Random _random = Random.secure();

String _hex(int bytes) => [
      for (var i = 0; i < bytes; i++)
        _random.nextInt(256).toRadixString(16).padLeft(2, '0')
    ].join();

final class _Root {
  _Root({
    required this.name,
    required this.path,
    required this.isFile,
    required this.perms,
    required this.deny,
    required this.quota,
    required this.backup,
  });
  final String name;
  final String path;
  final bool isFile;
  final Perms perms;
  final List<DenyPattern> deny;
  final int? quota;
  final bool backup;
  bool owned = false;
  int? usage;
}

final class _Target {
  _Target(this.given, this.path, this.root, this.rel, this.st);
  final String given;
  final String path;
  final _Root root;
  final List<String> rel;
  final StatInfo? st;

  EntryKind? get kind => st?.kind;
  bool get exists => st != null;
  int get size => st != null && st!.kind == EntryKind.file ? st!.size : 0;
}

final class _Plan {
  _Plan(this.op, this.given, this.givenTarget);
  final String op;
  final String given;
  final String? givenTarget;
  _Target? src;
  _Target? dst;

  /// Resolved paths, known even when the check failed after resolution.
  String? srcPath;
  String? dstPath;
  String code = 'allowed';
  String? detail;
  String? root;
  Perms required = Perms.none;
  Perms granted = Perms.none;
  final List<(_Root, int)> quota = [];

  bool get allowed => code == 'allowed';
  String get path => src?.path ?? srcPath ?? given;
  String? get target => dst?.path ?? dstPath ?? givenTarget;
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

int _scanSize(String path) {
  var total = 0;
  void walk(NativeDir d) {
    for (final (name, kind, size) in d.entries()) {
      if (kind == EntryKind.dir) {
        NativeDir? sub;
        try {
          sub = d.openDir(name);
          walk(sub);
        } on Rejected {
          continue;
        } finally {
          sub?.close();
        }
      } else if (kind == EntryKind.file) {
        total += size;
      }
    }
  }

  try {
    final d = backend.openTrustedDir(path);
    try {
      walk(d);
    } finally {
      d.close();
    }
  } on Rejected {
    return total;
  }
  return total;
}

final Finalizer<String> _tempFinalizer = Finalizer(_removeTreeQuietly);
final Finalizer<(WeakReference<Guard>, String)> _grantFinalizer =
    Finalizer((token) {
  final guard = token.$1.target;
  if (guard == null) return;
  try {
    guard.removeRoot(token.$2);
  } on FsGuardError {
    // Already removed.
  }
});

/// A revocable root, usually a single file the user picked (spec 10.1).
///
/// The root lives until [revoke] is called. A grant that is garbage-collected is revoked as well,
/// but only whenever the collector gets to it, so call [revoke] (for example in `finally`).
final class Grant {
  Grant._(Guard guard, this.name, this.path) : _guard = WeakReference(guard) {
    _grantFinalizer.attach(this, (_guard, name), detach: this);
  }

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
    _grantFinalizer.detach(this);
    final guard = _guard.target;
    if (guard == null) return;
    try {
      guard.removeRoot(name);
    } on FsGuardError {
      // Already removed through removeRoot.
    }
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
      throw FsGuardError(r.code, 'open', r.path ?? _path,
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
  Guard({
    this.dryRun = false,
    this.requireMarker = false,
    this.maxDeleteFiles = _defaultMaxFiles,
    this.maxDeleteBytes = _defaultMaxBytes,
    List<String> deny = const [],
    EventHook? onEvent,
  })  : _hook = onEvent,
        _globalDeny = _compileDeny(deny);

  static List<DenyPattern> _compileDeny(List<String> deny) {
    try {
      return [for (final p in deny) DenyPattern(p)];
    } on ArgumentError catch (e) {
      throw FsGuardError('invalid-policy', 'add_root', null,
          detail: '${e.message}');
    }
  }

  /// Check and report every operation without changing the file system (spec 9.2).
  bool dryRun;

  /// Default of `deleteTree(requireMarker:)` (spec 10.2).
  bool requireMarker;

  /// Circuit breaker of [deleteTree]: most files per call (spec 6.4).
  int maxDeleteFiles;

  /// Circuit breaker of [deleteTree]: most bytes per call (spec 6.4).
  int maxDeleteBytes;

  List<_Root> _roots = const [];
  final List<DenyPattern> _globalDeny;
  EventHook? _hook;
  String? _trash;
  String? _temp;

  // ---------------------------------------------------------------------------------------------
  // Registration

  /// Registers a directory or file root and returns its name (spec section 2).
  ///
  /// Grant only what the program needs: [Perms.readOnly] unless it must write, and `delete` or
  /// `rename` only with a reason. [deny] patterns make parts of the root untouchable.
  String addRoot(
    String path, {
    Perms perms = Perms.readOnly,
    String? name,
    List<String> deny = const [],
    int? quotaBytes,
    bool create = false,
    bool backup = false,
  }) {
    Never fail(String detail) =>
        throw FsGuardError('invalid-policy', 'add_root', path, detail: detail);
    final String normalized;
    try {
      normalized = normalize(path);
    } on Rejected catch (r) {
      fail(r.detail == null ? r.code : '${r.code}: ${r.detail}');
    }
    final List<DenyPattern> patterns;
    try {
      patterns = [for (final p in deny) DenyPattern(p)];
    } on ArgumentError catch (e) {
      fail('${e.message}');
    }
    if (quotaBytes != null && quotaBytes < 0) {
      fail('quota_bytes must be a non-negative integer');
    }
    if (name != null && name.isEmpty) fail('name must be a non-empty string');
    if (create) {
      try {
        Directory(normalized).createSync(recursive: true);
      } on FileSystemException catch (e) {
        fail('cannot create the root: ${e.message}');
      }
    }
    final String canonical;
    final StatInfo? st;
    try {
      if (!backend.existsFollow(normalized)) fail('the root does not exist');
      canonical = backend.canonical(normalized);
      st = backend.lstat(canonical);
    } on Rejected catch (r) {
      fail('cannot resolve the root: ${r.code} ${r.detail ?? ''}'.trim());
    }
    if (st == null) fail('the root does not exist');
    final root = _Root(
      name: name ?? canonical,
      path: canonical,
      isFile: st.kind != EntryKind.dir,
      perms: perms,
      deny: patterns,
      quota: quotaBytes,
      backup: backup,
    );
    for (final other in _roots) {
      if (other.name == root.name) {
        fail('a root named "${root.name}" already exists');
      }
      if (samePath(other.path, root.path)) {
        fail('"${root.path}" is already registered as "${other.name}"');
      }
    }
    _roots = [..._roots, root];
    return root.name;
  }

  /// Unregisters the root called [name].
  void removeRoot(String name) {
    final remaining = _roots.where((r) => r.name != name).toList();
    if (remaining.length == _roots.length) {
      throw FsGuardError('invalid-policy', 'remove_root', name,
          detail: 'no such root');
    }
    _roots = remaining;
  }

  /// The registered roots.
  List<RootInfo> get roots => [
        for (final r in _roots)
          RootInfo(r.name, r.path, r.perms, isFile: r.isFile)
      ];

  /// Registers a one-off root and returns a handle that unregisters it (spec 10.1).
  Grant grant(String path, [Perms perms = Perms.readOnly]) {
    final name = 'grant-${_hex(6)}';
    addRoot(path, perms: perms, name: name);
    return Grant._(this, name, _rootByName(name).path);
  }

  _Root _rootByName(String name) {
    for (final root in _roots) {
      if (root.name == name) return root;
    }
    throw FsGuardError('invalid-policy', 'remove_root', name,
        detail: 'no such root');
  }

  /// Installs the audit hook (spec 9.1); null removes it. Throwing from it vetoes.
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
      target = _resolve(value, _roots);
    } on Rejected catch (r) {
      throw FsGuardError('invalid-policy', 'load_policy', value,
          detail: 'trash_dir: ${r.code}');
    }
    if (!target.root.perms.contains(Perms.create) || target.root.isFile) {
      throw FsGuardError('invalid-policy', 'load_policy', target.path,
          detail: 'trash_dir must lie inside a root that grants create');
    }
    _trash = target.path;
  }

  // ---------------------------------------------------------------------------------------------
  // Policy files

  /// Builds a guard from a policy document, a decoded JSON map or JSON text (spec 10.7).
  ///
  /// [vars] fill `${NAME}` placeholders before the built-in variables; relative root paths are
  /// resolved against [baseDir] (default: the current directory).
  static Guard fromPolicy(Object policy,
      {Map<String, String> vars = const {}, String? baseDir}) {
    Object? doc = policy;
    if (policy is String) {
      try {
        doc = jsonDecode(policy);
      } on FormatException catch (e) {
        throw FsGuardError('invalid-policy', 'load_policy', null,
            detail: e.message);
      }
    }
    final PolicySpec spec;
    try {
      spec = parsePolicy(doc, vars, baseDir ?? Directory.current.path);
    } on PolicyInvalid catch (e) {
      throw FsGuardError('invalid-policy', 'load_policy', null,
          detail: e.message);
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
            backup: root.backup);
      }
      if (spec.trashDir != null) guard.trashDir = spec.trashDir;
      if (spec.temp) guard.enableTemp();
    } on FsGuardError catch (e) {
      guard.close();
      throw FsGuardError('invalid-policy', 'load_policy', e.path,
          detail: e.detail ?? e.code);
    }
    return guard;
  }

  /// Registers a root given in policy-document form (the keys of an entry in `roots`).
  String addRootFromPolicy(Map<String, Object?> root,
      {Map<String, String> vars = const {}}) {
    final RootSpec spec;
    try {
      spec = parseRoot(root, vars, Directory.current.path);
    } on PolicyInvalid catch (e) {
      throw FsGuardError('invalid-policy', 'add_root', null, detail: e.message);
    }
    return addRoot(spec.path,
        perms: spec.perms,
        name: spec.name,
        deny: spec.deny,
        quotaBytes: spec.quotaBytes,
        create: spec.create,
        backup: spec.backup);
  }

  // ---------------------------------------------------------------------------------------------
  // Resolution and decisions

  String _canonicalize(String normalized) {
    final (parent, name) = splitParent(normalized);
    if (name == null) {
      return backend.existsFollow(normalized)
          ? backend.canonical(normalized)
          : normalized;
    }
    var ancestor = parent;
    final rest = <String>[];
    while (!backend.existsFollow(ancestor)) {
      final (up, comp) = splitParent(ancestor);
      // Not even the volume exists; nothing can be registered there.
      if (comp == null) return normalized;
      rest.insert(0, comp);
      ancestor = up;
    }
    final String resolved;
    try {
      resolved = backend.canonical(ancestor);
    } on Rejected catch (r) {
      throw Rejected('io-error', 'cannot resolve "$ancestor": ${r.detail}');
    }
    var path = paths.join(resolved, [...rest, name]);
    if (rest.isEmpty && (isWindows || isMacOS) && backend.lstat(path) != null) {
      // An 8.3 alias or a differently cased name must not dodge root and deny matching.
      final stored = backend.storedName(path);
      if (stored.isNotEmpty) path = paths.join(resolved, [stored]);
    }
    return path;
  }

  (_Root, List<String>)? _match(String path, List<_Root> roots) {
    (_Root, List<String>)? best;
    for (final root in roots) {
      final List<String>? rel = root.isFile
          ? (samePath(path, root.path) ? const <String>[] : null)
          : within(path, root.path);
      if (rel != null &&
          (best == null || root.path.length > best.$1.path.length)) {
        best = (root, rel);
      }
    }
    return best;
  }

  bool _denied(_Root root, List<String> rel) =>
      root.deny.any((p) => p.matches(rel)) ||
      _globalDeny.any((p) => p.matches(rel));

  _Target _resolve(String given, List<_Root> roots) {
    final normalized = normalize(given);
    final procOk = isLinux && roots.any((r) => isProc(r.path));
    if (isLinux && isProc(normalized) && !procOk) {
      throw Rejected('proc-path', null, normalized);
    }
    final path = _canonicalize(normalized);
    if (isLinux && isProc(path) && !procOk) {
      throw Rejected('proc-path', null, path);
    }
    final match = _match(path, roots);
    if (match == null) throw Rejected('outside-roots', null, path);
    final (root, rel) = match;
    if (_denied(root, rel)) throw Rejected('denied-by-pattern', null, path);
    return _Target(given, path, root, rel, backend.lstat(path));
  }

  bool _rootBelow(String path, List<_Root> roots) => roots.any((r) {
        if (r.isFile) return false;
        final rel = within(r.path, path);
        return rel != null && rel.isNotEmpty;
      });

  List<_Root> _quotaRoots(String path) => [
        for (final r in _roots)
          if (!r.isFile && r.quota != null && within(path, r.path) != null) r
      ];

  int _usage(_Root root) => root.usage ??= _scanSize(root.path);

  void _checkQuota(_Plan plan, String path, int delta, {bool atOpen = false}) {
    for (final root in _quotaRoots(path)) {
      final usage = _usage(root);
      final quota = root.quota!;
      if ((atOpen && usage > quota) || (!atOpen && usage + delta > quota)) {
        throw Rejected('quota-exceeded',
            '${root.name}: $usage + $delta > $quota bytes', path);
      }
      plan.quota.add((root, delta));
    }
  }

  void _applyQuota(_Plan plan) {
    for (final (root, delta) in plan.quota) {
      final usage = root.usage;
      if (usage != null) root.usage = max(0, usage + delta);
    }
  }

  void _forgetUsage(List<String> paths) {
    for (final root in _roots) {
      if (root.quota != null &&
          paths.any((p) =>
              within(p, root.path) != null || within(root.path, p) != null)) {
        root.usage = null;
      }
    }
  }

  void _usageDelta(String path, int delta) {
    for (final root in _quotaRoots(path)) {
      final usage = root.usage;
      if (usage != null) root.usage = max(0, usage + delta);
    }
  }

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
  }) {
    final roots = _roots;
    final plan = _Plan(op, path, target);
    try {
      final _Target src;
      try {
        src = plan.src = _resolve(path, roots);
      } on Rejected catch (r) {
        plan.srcPath = r.path;
        rethrow;
      }
      plan.root = src.root.name;
      plan.granted = src.root.perms;
      final isDirRoot = !src.root.isFile && src.rel.isEmpty;
      if (((op == 'delete_dir' || op == 'rename') && isDirRoot) ||
          (op == 'delete_tree' && isDirRoot && !contentsOnly)) {
        throw Rejected('root-protected', null, src.path);
      }
      if ((op == 'delete_tree' || op == 'rename') &&
          _rootBelow(src.path, roots)) {
        throw Rejected(
            'root-protected', 'a registered root lies below', src.path);
      }
      final trash = _trash;
      if ((op == 'delete_dir' || op == 'delete_tree') &&
          trash != null &&
          !permanent &&
          within(trash, src.path) != null) {
        throw Rejected(
            'root-protected', 'the trash directory lies inside', src.path);
      }
      if (src.kind == EntryKind.link &&
          (_contentOps.contains(op) ||
              op == 'append' ||
              (op == 'write' && overwrite))) {
        throw Rejected('link-in-path', null, src.path);
      }
      final required = plan.required = _required(op, src, mode, overwrite);
      if (!src.root.perms.contains(required)) {
        throw Rejected('permission-missing', null, src.path);
      }
      final st = src.st;
      if (src.kind == EntryKind.file && st != null && st.nlink > 1) {
        final inPlace = op == 'append' ||
            (op == 'open' && (mode == 'w' || mode == 'a' || mode == 'r+')) ||
            (op == 'write' && overwrite && (!atomic || src.root.isFile));
        if (inPlace) {
          throw Rejected('hard-link', '${st.nlink} links', src.path);
        }
      }
      if (op == 'write') {
        final replaced = overwrite && src.kind == EntryKind.file ? src.size : 0;
        var delta = size - replaced;
        final useBackup = backup ?? src.root.backup;
        if (useBackup && replaced > 0 && !src.root.isFile && atomic) {
          final bak = backend.lstat('${src.path}.bak');
          delta += src.size - (bak?.size ?? 0);
        }
        _checkQuota(plan, src.path, delta);
      } else if (op == 'append') {
        _checkQuota(plan, src.path, size);
      } else if (op == 'open' &&
          (mode == 'w' || mode == 'a' || mode == 'x' || mode == 'r+')) {
        _checkQuota(plan, src.path, 0, atOpen: true);
      }
      if (target == null) return plan;

      final _Target dst;
      try {
        dst = plan.dst = _resolve(target, roots);
      } on Rejected catch (r) {
        plan.dstPath = r.path;
        rethrow;
      }
      plan.root = dst.root.name;
      plan.granted = dst.root.perms;
      if (op == 'rename' && !dst.root.isFile && dst.rel.isEmpty) {
        throw Rejected('root-protected', null, dst.path);
      }
      if (op == 'copy' && dst.kind == EntryKind.link && overwrite) {
        throw Rejected('link-in-path', null, dst.path);
      }
      final replaces = dst.exists && overwrite;
      plan.required = replaces ? Perms.modify : Perms.create;
      if (!dst.root.perms.contains(plan.required)) {
        throw Rejected('permission-missing', null, dst.path);
      }
      final dstSt = dst.st;
      if (op == 'copy' &&
          dst.root.isFile &&
          dst.kind == EntryKind.file &&
          dstSt != null &&
          dstSt.nlink > 1 &&
          overwrite) {
        throw Rejected('hard-link', null, dst.path);
      }
      final moved = op == 'copy' ? src.size : _movedSize(src, dst);
      final replacedDst = replaces && dst.kind == EntryKind.file ? dst.size : 0;
      if (op == 'copy') {
        _checkQuota(plan, dst.path, moved - replacedDst);
      } else {
        final srcQuota = _quotaRoots(src.path).toSet();
        for (final root in _quotaRoots(dst.path)) {
          final delta = (srcQuota.contains(root) ? 0 : moved) - replacedDst;
          if (_usage(root) + delta > root.quota!) {
            throw Rejected('quota-exceeded', null, dst.path);
          }
          plan.quota.add((root, delta));
        }
        final dstQuota = _quotaRoots(dst.path).toSet();
        for (final root in _quotaRoots(src.path)) {
          if (!dstQuota.contains(root)) plan.quota.add((root, -moved));
        }
      }
    } on Rejected catch (r) {
      plan.code = r.code;
      plan.detail = r.detail;
    }
    return plan;
  }

  int _movedSize(_Target src, _Target dst) {
    if (src.kind != EntryKind.dir) return src.size;
    final srcQuota = _quotaRoots(src.path).toSet();
    if (_quotaRoots(dst.path).every(srcQuota.contains)) return 0;
    return _scanSize(src.path);
  }

  static Perms _required(String op, _Target t, String? mode, bool overwrite) {
    switch (op) {
      case 'read':
      case 'list_dir':
      case 'metadata':
      case 'exists':
      case 'copy':
        return Perms.read;
      case 'write':
        return t.exists && overwrite ? Perms.modify : Perms.create;
      case 'append':
        return t.exists ? Perms.modify : Perms.create;
      case 'create_dir':
      case 'temp_file':
      case 'temp_dir':
        return Perms.create;
      case 'rename':
        return Perms.rename;
      case 'delete_file':
      case 'delete_dir':
      case 'delete_tree':
        return Perms.delete;
      case 'open':
        switch (mode) {
          case 'r':
            return Perms.read;
          case 'w':
          case 'a':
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
    final hook = _hook;
    if (hook == null) return;
    hook(Event(
      op: plan.op,
      path: plan.path,
      target: plan.target,
      allowed: plan.allowed,
      code: plan.code,
      root: plan.root,
      dryRun: dryRun,
    ));
  }

  FsGuardError _error(_Plan plan) => FsGuardError(plan.code, plan.op, plan.path,
      target: plan.target, detail: plan.detail);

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
      throw FsGuardError(r.code, plan.op, r.path ?? plan.path,
          target: plan.target, detail: r.detail, osError: r.osError);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Opening directories on the checked location

  (NativeDir, String) _openParent(_Target t) {
    if (t.rel.isNotEmpty) {
      var d = backend.openTrustedDir(t.root.path);
      try {
        for (final comp in t.rel.sublist(0, t.rel.length - 1)) {
          final next = d.openDir(comp);
          d.close();
          d = next;
        }
      } catch (_) {
        d.close();
        rethrow;
      }
      return (d, t.rel.last);
    }
    final (parent, name) = splitParent(t.root.path);
    if (name == null) {
      throw Rejected('io-error', 'cannot act on a volume root itself');
    }
    return (backend.openTrustedDir(parent), name);
  }

  NativeDir _openAsDir(_Target t) {
    if (t.rel.isEmpty && !t.root.isFile) {
      return backend.openTrustedDir(t.root.path);
    }
    final (d, name) = _openParent(t);
    try {
      return d.openDir(name);
    } finally {
      d.close();
    }
  }

  void _makeParents(_Target t) {
    if (!t.root.isFile && t.rel.length >= 2) {
      _ensureRel(t.root, t.rel.sublist(0, t.rel.length - 1));
    }
  }

  /// Creates the directories [rel] below a root, walking without following links.
  void _ensureRel(_Root root, List<String> rel) {
    var d = backend.openTrustedDir(root.path);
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

  int _atomicWrite(NativeDir d, String name, Iterable<List<int>> chunks,
      {required bool replace, required bool fsync, StatInfo? modeFrom}) {
    final tmp = '.$name.fsguard-${_hex(4)}.tmp';
    final f = d.open(
        tmp, const OpenFlags(write: true, create: true, exclusive: true));
    var done = false;
    var written = 0;
    try {
      try {
        for (final chunk in chunks) {
          f.write(chunk);
          written += chunk.length;
        }
        if (modeFrom != null && !isWindows) f.chmod(modeFrom.mode);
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

  void _writeInPlace(NativeDir d, String name, Iterable<List<int>> chunks,
      {required bool exists, required bool fsync}) {
    // O_TRUNC only on existing files: Landlock checks it as TRUNCATE even on a new file.
    final f = d.open(
        name,
        OpenFlags(
            write: true,
            truncate: exists,
            create: !exists,
            exclusive: !exists));
    try {
      for (final chunk in chunks) {
        f.write(chunk);
      }
      if (fsync) f.fsync();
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

  /// Entries of a directory, sorted by name, without denied entries and the marker.
  List<DirEntry> listDir(String path) {
    final plan = _authorize('list_dir', path);
    final t = plan.src!;
    final roots = _roots;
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
    final out = <DirEntry>[];
    for (final (name, kind, _) in raw) {
      if (name == markerName && kind == EntryKind.file) continue;
      final child = paths.join(t.path, [name]);
      final match = _match(child, roots);
      if (match != null && _denied(match.$1, match.$2)) continue;
      out.add(DirEntry(name, child, kind));
    }
    out.sort((a, b) => a.name.compareTo(b.name));
    return out;
  }

  /// Kind, size, modification time and read-only flag; a final link is not followed.
  Metadata metadata(String path) {
    final plan = _authorize('metadata', path);
    final t = plan.src!;
    final st = _acting(plan, () {
      final StatInfo? st;
      if (t.rel.isNotEmpty || t.root.isFile) {
        final (d, name) = _openParent(t);
        try {
          st = d.stat(name);
        } finally {
          d.close();
        }
      } else {
        st = backend.lstat(t.path);
      }
      if (st == null) throw Rejected('not-found');
      return st;
    });
    return Metadata(st.kind, st.kind == EntryKind.file ? st.size : 0,
        st.modified, st.readonly);
  }

  /// Whether an entry exists (a dangling link does). A path outside the roots is an error.
  bool exists(String path) => _authorize('exists', path).src!.exists;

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
      if (createParents) _makeParents(t);
      final (d, name) = _openParent(t);
      try {
        final current = d.stat(name);
        if (current != null && !overwrite) throw Rejected('already-exists');
        if (t.root.isFile || !atomic) {
          _writeInPlace(d, name, [payload],
              exists: current != null, fsync: fsync);
        } else {
          final useBackup = backup ?? t.root.backup;
          if (useBackup && current != null && current.kind == EntryKind.file) {
            _copyBetween(d, name, d, '$name.bak', replace: true, fsync: fsync);
          }
          final mayModify = t.root.perms.contains(Perms.modify);
          final replace = overwrite && (current != null || mayModify);
          _atomicWrite(d, name, [payload],
              replace: replace, fsync: fsync, modeFrom: current);
        }
      } finally {
        d.close();
      }
    });
    _applyQuota(plan);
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
        f = d.open(
            name,
            OpenFlags(
                write: true,
                append: true,
                create: !t.exists,
                exclusive: !t.exists));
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

  /// Creates a directory (spec 6.2); [marker] drops the ownership marker into it.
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
          if (r.code == 'already-exists' &&
              existOk &&
              d.stat(name)?.kind == EntryKind.dir) {
            return;
          }
          rethrow;
        }
        if (marker) {
          final nd = d.openDir(name);
          try {
            nd
                .open(markerName,
                    const OpenFlags(write: true, create: true, exclusive: true))
                .close();
          } finally {
            nd.close();
          }
        }
      } finally {
        d.close();
      }
    });
  }

  int _copyBetween(NativeDir sd, String sname, NativeDir dd, String dname,
      {required bool replace, required bool fsync}) {
    final src = sd.open(sname, const OpenFlags(read: true));
    try {
      return _atomicWrite(dd, dname, _chunksOf(src),
          replace: replace, fsync: fsync);
    } finally {
      src.close();
    }
  }

  /// Copies a regular file; the destination is written atomically (spec 6.3).
  void copy(String src, String dst, {bool overwrite = false}) {
    final plan = _authorize('copy', src, target: dst, overwrite: overwrite);
    final s = plan.src!;
    final t = plan.dst!;
    if (dryRun) return;
    _acting(plan, () {
      if (!s.exists) throw Rejected('not-found', null, s.path);
      if (s.kind == EntryKind.dir) {
        throw Rejected('is-a-directory', null, s.path);
      }
      if (t.kind == EntryKind.dir) {
        throw Rejected('is-a-directory', null, t.path);
      }
      if (t.exists && !overwrite) {
        throw Rejected('already-exists', null, t.path);
      }
      final (sd, sname) = _openParent(s);
      try {
        final (dd, dname) = _openParent(t);
        try {
          if (t.root.isFile) {
            final f = sd.open(sname, const OpenFlags(read: true));
            try {
              _writeInPlace(dd, dname, _chunksOf(f),
                  exists: dd.stat(dname) != null, fsync: true);
            } finally {
              f.close();
            }
          } else {
            final replace =
                overwrite && (t.exists || t.root.perms.contains(Perms.modify));
            _copyBetween(sd, sname, dd, dname, replace: replace, fsync: true);
          }
        } finally {
          dd.close();
        }
      } finally {
        sd.close();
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
      if (!s.exists) throw Rejected('not-found', null, s.path);
      if (t.exists) {
        if (!overwrite) throw Rejected('already-exists', null, t.path);
        if (t.kind == EntryKind.dir) {
          throw Rejected('is-a-directory', null, t.path);
        }
        if (s.kind == EntryKind.dir) {
          throw Rejected(
              'already-exists', 'a directory cannot replace a file', t.path);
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
      _forgetUsage([s.path, t.path]);
    } else {
      _applyQuota(plan);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Deleting

  String _trashName(String name) {
    final now = DateTime.now().toUtc();
    String two(int v) => v.toString().padLeft(2, '0');
    final stamp = '${now.year.toString().padLeft(4, '0')}${two(now.month)}'
        '${two(now.day)}T${two(now.hour)}${two(now.minute)}${two(now.second)}Z';
    return '$stamp-${_hex(3)}-$name';
  }

  NativeDir _openTrash() {
    final t = _resolve(_trash!, _roots);
    if (!t.root.perms.contains(Perms.create)) {
      throw Rejected('permission-missing', 'trash_dir', t.path);
    }
    if (t.st == null) _ensureRel(t.root, t.rel);
    return _openAsDir(t);
  }

  void _moveToTrash(NativeDir d, String name) {
    final trash = _openTrash();
    try {
      d.rename(name, trash, _trashName(name), replace: false);
    } finally {
      trash.close();
    }
  }

  bool _useTrash(bool permanent) => _trash != null && !permanent;

  /// Deletes a file or link (spec 6.4); with a trash directory it is moved there instead.
  void deleteFile(String path, {bool permanent = false}) {
    final plan = _authorize('delete_file', path, permanent: permanent);
    final t = plan.src!;
    if (dryRun) return;
    _acting(plan, () {
      if (!t.exists) throw Rejected('not-found');
      if (t.kind == EntryKind.dir) throw Rejected('is-a-directory');
      final (d, name) = _openParent(t);
      try {
        if (_useTrash(permanent)) {
          _moveToTrash(d, name);
        } else {
          d.unlink(name);
        }
      } finally {
        d.close();
      }
    });
    if (_useTrash(permanent)) {
      _forgetUsage([t.path, _trash ?? t.path]);
    } else {
      _usageDelta(t.path, -t.size);
    }
  }

  /// Deletes an empty directory; one that holds only the ownership marker counts as empty.
  void deleteDir(String path, {bool permanent = false}) {
    final plan = _authorize('delete_dir', path, permanent: permanent);
    final t = plan.src!;
    if (dryRun) return;
    _acting(plan, () {
      if (!t.exists) throw Rejected('not-found');
      if (t.kind != EntryKind.dir) throw Rejected('not-a-directory');
      final sub = _openAsDir(t);
      try {
        final entries = sub.entries();
        final others = entries
            .where((e) => !(e.$1 == markerName && e.$2 == EntryKind.file))
            .toList();
        if (others.isNotEmpty) throw Rejected('directory-not-empty');
        if (entries.length != others.length && !_useTrash(permanent)) {
          sub.unlink(markerName);
        }
      } finally {
        sub.close();
      }
      final (d, name) = _openParent(t);
      try {
        if (_useTrash(permanent)) {
          _moveToTrash(d, name);
        } else {
          d.rmdir(name);
        }
      } finally {
        d.close();
      }
    });
  }

  /// Deletes recursively without following links, all or nothing by policy (spec 6.4).
  ///
  /// Refuses with `delete-limit-exceeded` when more than [maxFiles] files or [maxBytes] bytes
  /// would go, and with `marker-missing` when [requireMarker] is set and the directory lacks the
  /// ownership marker; nothing is deleted then. [contentsOnly] keeps the directory itself.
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
    final roots = _roots;
    final trash = _useTrash(permanent);
    final stats = _acting(plan, () {
      if (!t.exists) {
        if (missingOk) return const DeleteStats(0, 0, 0);
        throw Rejected('not-found');
      }
      if (t.kind != EntryKind.dir) {
        final stats = DeleteStats(1, 0, t.size);
        if (stats.files > limitFiles || stats.bytes > limitBytes) {
          throw Rejected('delete-limit-exceeded', null, t.path);
        }
        if (dryRun) return stats;
        final (d, name) = _openParent(t);
        try {
          if (trash) {
            _moveToTrash(d, name);
          } else {
            d.unlink(name);
          }
        } finally {
          d.close();
        }
        return stats;
      }

      void check(String entry, EntryKind kind, int size, _Counter counter) {
        final match = _match(entry, roots);
        if (match == null) throw Rejected('outside-roots', null, entry);
        final (root, rel) = match;
        if (_denied(root, rel)) {
          throw Rejected('denied-by-pattern', null, entry);
        }
        if (!root.perms.contains(Perms.delete)) {
          throw Rejected('permission-missing', null, entry);
        }
        if (kind == EntryKind.dir) {
          counter.dirs++;
        } else {
          counter.files++;
          counter.bytes += size;
        }
        if (counter.files > limitFiles || counter.bytes > limitBytes) {
          throw Rejected('delete-limit-exceeded',
              'more than $limitFiles files or $limitBytes bytes', t.path);
        }
      }

      void walk(NativeDir d, String at, bool delete, _Counter counter) {
        for (final (name, kind, size) in d.entries()) {
          final entry = paths.join(at, [name]);
          check(entry, kind, size, counter);
          if (kind == EntryKind.dir) {
            final sub = d.openDir(name);
            try {
              walk(sub, entry, delete, counter);
            } finally {
              sub.close();
            }
            if (delete) d.rmdir(name);
          } else if (delete) {
            d.unlink(name);
          }
        }
      }

      DeleteStats stats;
      final top = _openAsDir(t);
      try {
        if (needMarker && top.stat(markerName)?.kind != EntryKind.file) {
          throw Rejected('marker-missing', null, t.path);
        }
        final scan = _Counter(dirs: contentsOnly ? 0 : 1);
        walk(top, t.path, false, scan);
        stats = DeleteStats(scan.files, scan.dirs, scan.bytes);
        if (dryRun) return stats;
        if (trash) {
          if (contentsOnly) {
            for (final (name, _, _) in top.entries()) {
              _moveToTrash(top, name);
            }
          }
        } else {
          final done = _Counter(dirs: contentsOnly ? 0 : 1);
          walk(top, t.path, true, done);
          stats = DeleteStats(done.files, done.dirs, done.bytes);
        }
      } finally {
        top.close();
      }
      if (!contentsOnly) {
        final (d, name) = _openParent(t);
        try {
          if (trash) {
            _moveToTrash(d, name);
          } else {
            d.rmdir(name);
          }
        } finally {
          d.close();
        }
      }
      return stats;
    });
    if (!dryRun) {
      _forgetUsage([t.path, if (trash && _trash != null) _trash!]);
    }
    return stats;
  }

  // ---------------------------------------------------------------------------------------------
  // Streams

  /// Opens a file through the guard (spec 6.5). Close the returned file.
  ///
  /// [mode] is `r` (read, must exist), `w` (truncate or create), `a` (append, create if
  /// missing), `x` (create, must not exist) or `r+` (read and write, must exist); a `b` is
  /// accepted and ignored.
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
      final create = base == 'x' || ((base == 'w' || base == 'a') && !exists);
      final flags = OpenFlags(
        read: base == 'r' || base == 'r+',
        write: base != 'r',
        append: base == 'a',
        create: create,
        exclusive: create,
        // Only existing files are truncated; Landlock checks O_TRUNC as TRUNCATE.
        truncate: base == 'w' && exists,
      );
      final (d, name) = _openParent(t);
      try {
        return d.open(name, flags);
      } finally {
        d.close();
      }
    });
    return _OpenFile(file, t.path);
  }

  // ---------------------------------------------------------------------------------------------
  // Temp root

  /// Creates and registers a private temp root named `temp` and returns its path (spec 10.6).
  String enableTemp() {
    final existing = _temp;
    if (existing != null) return existing;
    final created = Directory.systemTemp.createTempSync('fsguard-').path;
    var name = 'temp';
    if (_roots.any((r) => r.name == name)) name = 'temp-${_hex(3)}';
    try {
      addRoot(created, perms: Perms.readWrite, name: name);
    } on FsGuardError {
      Directory(created).deleteSync();
      rethrow;
    }
    final root = _rootByName(name)..owned = true;
    _temp = root.path;
    _tempFinalizer.attach(this, root.path, detach: this);
    return root.path;
  }

  /// Creates an empty file in the temp root exclusively and returns its path.
  String tempFile({String prefix = '', String suffix = ''}) {
    final base = enableTemp();
    final path = safeJoin(base, ['$prefix${_hex(8)}$suffix']);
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

  /// Creates a directory in the temp root and returns its path.
  String tempDir({String prefix = ''}) {
    final base = enableTemp();
    final path = safeJoin(base, ['$prefix${_hex(8)}']);
    final plan = _authorize('temp_dir', path);
    final t = plan.src!;
    _acting(plan, () {
      final (d, name) = _openParent(t);
      try {
        d.mkdir(name);
      } finally {
        d.close();
      }
    });
    return t.path;
  }

  /// Deletes the temp root created by [enableTemp], if any. The guard stays usable.
  void close() {
    final temp = _temp;
    if (temp == null) return;
    _temp = null;
    _tempFinalizer.detach(this);
    _roots = [
      for (final r in _roots)
        if (!r.owned) r
    ];
    _removeTreeQuietly(temp);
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
    final plan = _check(base, path, target: target, mode: mode);
    return Decision(
      allowed: plan.allowed,
      code: plan.code,
      op: op,
      path: plan.path,
      target: plan.target,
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
    final plan = _check(base, path, target: target, mode: mode);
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

String _parseMode(String mode) {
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
