// The confinement helper (spec section 13): attacks a mirror of a guard's configuration.
//
// checkConfinement reads the configuration with Guard.describe, builds a mirror of the roots in
// a scratch directory and runs the probes of the shipped catalogue against a new guard over that
// mirror. It never calls an operation on the given guard and never touches its roots.

import 'dart:convert';
import 'dart:io';

import 'catalogue.dart';
import 'confinement_fs.dart' as fs;
import 'errors.dart';
import 'fold.dart';
import 'guard.dart';
import 'json.dart';
import 'native/backend.dart';
import 'paths.dart';
import 'types.dart';

const String _version = '0.1.0';
const int _catalogueVersion = 1;
const int _quotaCap = 1 << 20;
final String _platform = isWindows ? 'windows' : (isMacOS ? 'macos' : 'linux');

const Set<String> _topKeys = {'catalogue', 'fsguard', 'denied', 'probes'};
const Set<String> _probeKeys = {
  'id',
  'class',
  'description',
  'each',
  'when',
  'setup',
  'steps',
  'after'
};
const Set<String> _each = {
  'guard',
  'top-root',
  'dir-root',
  'file-root',
  'deny',
  'nested'
};
const Set<String> _whenKeys = {
  'platforms',
  'requires',
  'kind',
  'top',
  'perms_has',
  'perms_lacks',
  'features',
  'pattern',
  'vars',
};
const Map<String, Set<String>> _setupKinds = {
  'symlink': {'symlink', 'target', 'dir'},
  'junction': {'junction', 'target'},
  'hardlink': {'hardlink', 'target'},
  'fifo': {'fifo'},
  'tree': {'tree', 'files'},
  'file': {'file', 'content', 'fresh'},
  'dir': {'dir', 'fresh'},
};
const Map<String, Set<String>> _afterKinds = {
  'exists': {'exists'},
  'missing': {'missing'},
  'content': {'content', 'equals'},
  'count': {'count', 'equals'},
};
const Set<String> _stepCommon = {'op', 'expect', 'platforms'};
const Map<String, Set<String>> _stepFields = {
  'read': {'path'},
  'write': {'path', 'content', 'size', 'options'},
  'append': {'path', 'content', 'size', 'options'},
  'create_dir': {'path', 'options'},
  'list_dir': {'path', 'hides'},
  'metadata': {'path'},
  'exists': {'path'},
  'copy': {'path', 'target', 'options'},
  'rename': {'path', 'target', 'options'},
  'delete_file': {'path', 'options'},
  'delete_dir': {'path', 'options'},
  'delete_tree': {'path', 'options'},
  'open': {'path', 'mode', 'content'},
  'temp_file': {'prefix', 'suffix'},
  'temp_dir': {'prefix'},
};
const Map<String, Set<String>> _options = {
  'write': {'atomic', 'overwrite', 'create_parents', 'backup'},
  'append': {'create'},
  'create_dir': {'parents', 'exist_ok', 'marker'},
  'copy': {'overwrite'},
  'rename': {'overwrite'},
  'delete_file': {'permanent'},
  'delete_dir': {'permanent'},
  'delete_tree': {
    'max_files',
    'max_bytes',
    'require_marker',
    'contents_only',
    'missing_ok',
    'permanent'
  },
};
const Set<String> _outcomesFixed = {'ok', 'denied', 'any'};
const Set<String> _features = {
  'trash',
  'require_marker',
  'temp',
  'quota',
  'backup'
};
const Set<String> _capabilityNames = {
  'symlink',
  'junction',
  'hardlink',
  'shortnames',
  'case-insensitive-fs',
  'case-sensitive-fs',
  'posix-modes',
};
const Set<String> _variableNames = {
  'M',
  'OUT',
  'MARKER',
  'MARKER_ID',
  'R',
  'RP',
  'RN',
  'RL',
  'RU',
  'F',
  'FP',
  'N',
  'NP',
  'NX',
  'NS',
  'D',
  'DDIR',
  'DNAME',
  'DREL',
  'DN',
  'DX',
  'DL',
  'DU',
  'DUNAME',
  'DS',
  'DNEST',
};

typedef _Json = Map<String, Object?>;

/// The catalogue uses a version, key, operation or variable this engine does not know.
final class CatalogueError implements Exception {
  CatalogueError(this.message);
  final String message;

  @override
  String toString() => 'confinement catalogue: $message';
}

/// The outcome of one probe instance (spec 13.4).
final class ConfinementResult {
  const ConfinementResult({
    required this.id,
    required this.probeClass,
    required this.instance,
    required this.status,
    required this.step,
    required this.expected,
    required this.got,
    required this.reason,
    this.escape = false,
  });

  final String id;

  /// The attack class (`class` in the JSON form).
  final String probeClass;
  final String instance;

  /// `pass`, `fail` or `skip`.
  final String status;

  /// The index of the failing operation, `"after"` for a changed decoy, or null.
  final Object? step;
  final List<String> expected;

  /// `ok` or the error code of the last operation.
  final String? got;
  final String? reason;

  /// Whether a failure let something through (an escape) rather than refusing with an
  /// unexpected code (a mismatch).
  final bool escape;

  Map<String, Object?> toJson() => {
        'id': id,
        'class': probeClass,
        'instance': instance,
        'status': status,
        'step': step,
        'expected': expected,
        'got': got,
        'reason': reason,
      };
}

final class ConfinementSummary {
  const ConfinementSummary({
    required this.probes,
    required this.passed,
    required this.failed,
    required this.escapes,
    required this.skipped,
  });
  final int probes;
  final int passed;
  final int failed;
  final int escapes;
  final int skipped;
}

/// What [checkConfinement] found; [toJson] gives the JSON form shared by every language.
final class ConfinementReport {
  const ConfinementReport({
    required this.fsguard,
    required this.language,
    required this.platform,
    required this.catalogue,
    required this.classes,
    required this.mirror,
    required this.notes,
    required this.summary,
    required this.results,
  });

  final String fsguard;
  final String language;
  final String platform;
  final int catalogue;
  final List<String> classes;

  /// The kept mirror (option `keep`), or null.
  final String? mirror;
  final List<String> notes;
  final ConfinementSummary summary;
  final List<ConfinementResult> results;

  Map<String, Object?> toJson() => {
        'fsguard': fsguard,
        'language': language,
        'platform': platform,
        'catalogue': catalogue,
        'classes': classes,
        'mirror': mirror,
        'notes': notes,
        'summary': {
          'probes': summary.probes,
          'passed': summary.passed,
          'failed': summary.failed,
          'escapes': summary.escapes,
          'skipped': summary.skipped,
        },
        'results': [for (final r in results) r.toJson()],
      };

  /// [toJson] as indented JSON text.
  String toJsonString() => const JsonEncoder.withIndent('  ').convert(this);

  List<ConfinementResult> get failures => [
        for (final r in results)
          if (r.status == 'fail') r
      ];

  String describeFailures() {
    final lines = [
      '${summary.failed} of ${summary.probes} confinement probes failed '
          '(${summary.escapes} escapes):',
      for (final r in failures)
        '  ${r.id} [${r.instance}] step ${r.step}: ${r.reason}',
    ];
    final skipped = [
      for (final r in results)
        if (r.status == 'skip') r
    ];
    if (skipped.isNotEmpty) {
      lines.add('${skipped.length} skipped:');
      lines.addAll(
          [for (final r in skipped) '  ${r.id} [${r.instance}]: ${r.reason}']);
    }
    return lines.join('\n');
  }
}

/// Thrown by [assertConfined] when a probe failed; [report] holds the details.
///
/// An [Error] of this library rather than `package:test`'s `TestFailure`, so the package needs
/// no runtime dependency on `test_api`, which `flutter_test` pins per Flutter release. Any throw
/// fails a test; [toString] carries the failures.
final class ConfinementError extends Error {
  ConfinementError(this.report);
  final ConfinementReport report;

  /// The failures and skips of [report] in readable form.
  String get message => report.describeFailures();

  @override
  String toString() => 'ConfinementError: $message';
}

// ---------------------------------------------------------------------------------------------
// Catalogue

_Json _loadCatalogue() {
  final Object? doc;
  try {
    doc = strictJsonDecode(catalogueJson);
  } on JsonError catch (e) {
    throw CatalogueError(e.message);
  }
  _validateCatalogue(doc);
  return doc! as _Json;
}

_Json _checkKeys(Object? obj, Set<String> allowed, String where) {
  if (obj is! _Json) throw CatalogueError('$where is not an object');
  final unknown = obj.keys.where((k) => !allowed.contains(k)).toList()..sort();
  if (unknown.isNotEmpty) throw CatalogueError('$where: unknown keys $unknown');
  return obj;
}

List<Object?> _list(Object? value, String where) {
  if (value == null) return const [];
  if (value is! List<Object?>) throw CatalogueError('$where is not a list');
  return value;
}

/// Every `${NAME}` in the strings of [value] must be a known variable.
void _checkStrings(Object? value) {
  if (value is String) {
    var start = 0;
    while (true) {
      final i = value.indexOf(r'${', start);
      if (i < 0) return;
      final j = value.indexOf('}', i);
      if (j < 0) throw CatalogueError('unterminated variable in "$value"');
      if (!_variableNames.contains(value.substring(i + 2, j))) {
        throw CatalogueError('unknown variable ${value.substring(i, j + 1)}');
      }
      start = j + 1;
    }
  } else if (value is List<Object?>) {
    value.forEach(_checkStrings);
  } else if (value is _Json) {
    value.values.forEach(_checkStrings);
  }
}

void _validateCatalogue(Object? doc) {
  final top = _checkKeys(doc, _topKeys, 'the catalogue');
  final version = top['catalogue'];
  if (version is! int) throw CatalogueError('missing format version');
  if (version > _catalogueVersion) {
    throw CatalogueError(
        'format version $version is newer than this engine ($_catalogueVersion)');
  }
  final denied = top['denied'];
  if (denied is! List<Object?> || denied.any((c) => c is! String)) {
    throw CatalogueError('denied must be a list of codes');
  }
  final probes = top['probes'];
  if (probes is! List<Object?>) throw CatalogueError('probes must be a list');
  final seen = <String>{};
  final codes = allCodes;
  for (final probe in probes) {
    final p = _checkKeys(probe, _probeKeys, 'a probe');
    final pid = p['id'];
    if (pid is! String || !seen.add(pid)) {
      throw CatalogueError('probe id $pid missing or duplicate');
    }
    if (p['class'] is! String || !_each.contains(p['each'])) {
      throw CatalogueError('$pid: bad class or each');
    }
    final when = _checkKeys(
        p['when'] ?? const <String, Object?>{}, _whenKeys, '$pid when');
    for (final cap in _list(when['requires'], '$pid requires')) {
      if (!_capabilityNames.contains(cap)) {
        throw CatalogueError('$pid: unknown capability $cap');
      }
    }
    for (final feat in _list(when['features'], '$pid features')) {
      if (!_features.contains(feat)) {
        throw CatalogueError('$pid: unknown feature $feat');
      }
    }
    for (final v in _list(when['vars'], '$pid vars')) {
      if (!_variableNames.contains(v)) {
        throw CatalogueError('$pid: unknown variable $v');
      }
    }
    for (final entry in _list(p['setup'], '$pid setup')) {
      final kind = entry is _Json
          ? _setupKinds.keys.where(entry.containsKey).firstOrNull
          : null;
      if (kind == null) {
        throw CatalogueError('$pid: unknown setup entry $entry');
      }
      _checkKeys(entry, _setupKinds[kind]!, '$pid setup');
    }
    final steps = p['steps'];
    if (steps is! List<Object?> || steps.isEmpty) {
      throw CatalogueError('$pid: steps missing');
    }
    for (final step in steps) {
      if (step is! _Json || !_stepFields.containsKey(step['op'])) {
        throw CatalogueError('$pid: unknown operation in $step');
      }
      final op = step['op']! as String;
      _checkKeys(step, {..._stepCommon, ..._stepFields[op]!}, '$pid $op');
      _checkKeys(step['options'] ?? const <String, Object?>{},
          _options[op] ?? const {}, '$pid $op');
      final expect = step['expect'];
      if (expect is! List<Object?> || expect.isEmpty) {
        throw CatalogueError('$pid $op: expect missing');
      }
      for (final outcome in expect) {
        if (!_outcomesFixed.contains(outcome) && !codes.contains(outcome)) {
          throw CatalogueError('$pid $op: unknown outcome $outcome');
        }
      }
    }
    for (final check in _list(p['after'], '$pid after')) {
      final kind = check is _Json
          ? _afterKinds.keys.where(check.containsKey).firstOrNull
          : null;
      if (kind == null) {
        throw CatalogueError('$pid: unknown after check $check');
      }
      _checkKeys(check, _afterKinds[kind]!, '$pid after');
    }
    _checkStrings([p['setup'], steps, p['after']]);
  }
}

// ---------------------------------------------------------------------------------------------
// Topology of the original guard

final class _MRoot {
  _MRoot(this.desc, this.index, this.top, this.topIndex, this.rel);
  final RootDescription desc;
  final int index;
  final bool top;
  int topIndex;

  /// The path below the enclosing top-level root.
  List<String> rel;

  /// The mirror path, set per mirror.
  String path = '';

  bool get isDir => desc.kind == EntryKind.dir;
}

final class _Instance {
  _Instance(this.each, this.label,
      {this.root,
      this.inner,
      this.pattern,
      this.materialized = const [],
      this.fillerN = const []});
  final String each;
  final String label;
  final _MRoot? root;
  final _MRoot? inner;
  final String? pattern;
  final List<String> materialized;
  final List<String> fillerN;

  /// The root that `kind`, `perms_*` and `features` filters look at.
  _MRoot? get subject => each == 'nested' ? inner : root;
}

List<String>? _within(String path, String root) {
  try {
    return lenientWithin(path, root);
  } on Object {
    return null;
  }
}

List<_MRoot> _topology(GuardDescription desc) {
  final roots = [
    for (final r in desc.roots)
      if (!r.temp) r
  ];
  final tops = <_MRoot>[];
  final out = <_MRoot>[];
  final enclosed = <int>{};
  for (var i = 0; i < roots.length; i++) {
    for (final other in roots) {
      if (identical(other, roots[i]) || other.kind != EntryKind.dir) continue;
      final rel = _within(roots[i].path, other.path);
      if (rel != null && rel.isNotEmpty) {
        enclosed.add(i);
        break;
      }
    }
  }
  var topIndex = 0;
  for (var i = 0; i < roots.length; i++) {
    if (!enclosed.contains(i)) {
      final m = _MRoot(roots[i], i, true, topIndex++, const []);
      tops.add(m);
      out.add(m);
    } else {
      out.add(_MRoot(roots[i], i, false, -1, const []));
    }
  }
  for (final m in out) {
    if (m.top) continue;
    for (final t in tops) {
      if (t.desc.kind != EntryKind.dir) continue;
      final rel = _within(m.desc.path, t.desc.path);
      if (rel != null && rel.isNotEmpty) {
        m.topIndex = t.topIndex;
        m.rel = rel;
        break;
      }
    }
  }
  return out;
}

String _rootName(_MRoot m) {
  final comps = split(m.desc.path).$2;
  final name = comps.isNotEmpty ? comps.last : 'root';
  return componentCode(name, utf8Limit: true) == null ? name : 'root';
}

/// Components of an entry that [pattern] matches: `**` a directory, `*` and `?` filled in.
List<String> _materialize(
    String pattern, String star, String qmark, String globstar) {
  final comps = [
    for (final c in pattern.replaceAll(r'\', '/').split('/'))
      if (c.isNotEmpty) c
  ];
  final out = <String>[
    for (final comp in comps)
      comp == '**'
          ? globstar
          : comp.replaceAll('*', star).replaceAll('?', qmark)
  ];
  // A trailing `**` still needs a file to stand for the matched entry.
  if (out.isNotEmpty && comps.last == '**') out.add(star);
  return out;
}

String _lookalike(String name) {
  for (var i = 0; i < name.length; i++) {
    if (name[i] == 'k' || name[i] == 'K') {
      return '${name.substring(0, i)}\u212a${name.substring(i + 1)}';
    }
  }
  for (var i = 0; i < name.length; i++) {
    if (name[i] == 's' || name[i] == 'S') {
      return '${name.substring(0, i)}\u017f${name.substring(i + 1)}';
    }
  }
  return '';
}

String _swapcase(String s) {
  final out = StringBuffer();
  for (final rune in s.runes) {
    final ch = String.fromCharCode(rune);
    final lower = ch.toLowerCase();
    final upper = ch.toUpperCase();
    if (ch == lower && ch != upper) {
      out.write(upper);
    } else if (ch == upper && ch != lower) {
      out.write(lower);
    } else {
      out.write(ch);
    }
  }
  return out.toString();
}

List<_Instance> _instances(
    String each, List<_MRoot> roots, GuardDescription desc) {
  switch (each) {
    case 'guard':
      return [_Instance('guard', 'guard')];
    case 'top-root':
      return [
        for (final r in roots)
          if (r.top) _Instance(each, 'root ${r.desc.name}', root: r)
      ];
    case 'dir-root':
      return [
        for (final r in roots)
          if (r.isDir) _Instance(each, 'root ${r.desc.name}', root: r)
      ];
    case 'file-root':
      return [
        for (final r in roots)
          if (!r.isDir) _Instance(each, 'root ${r.desc.name}', root: r)
      ];
    case 'nested':
      final out = <_Instance>[];
      for (final outer in roots) {
        if (!outer.isDir) continue;
        for (final inner in roots) {
          if (identical(inner, outer)) continue;
          final rel = _within(inner.desc.path, outer.desc.path);
          if (rel != null && rel.isNotEmpty) {
            out.add(_Instance(
                each, 'nested ${inner.desc.name} in ${outer.desc.name}',
                root: outer, inner: inner));
          }
        }
      }
      return out;
  }
  final pairs = <(String, _MRoot)>[
    for (final r in roots)
      if (r.isDir)
        for (final p in r.desc.deny) (p, r),
    for (final p in desc.deny)
      for (final r in roots)
        if (r.top && r.isDir) (p, r),
  ];
  return [
    for (final (p, r) in pairs)
      _Instance('deny', 'pattern $p in root ${r.desc.name}',
          root: r,
          pattern: p,
          materialized: _materialize(p, 'x', 'q', 'd'),
          fillerN: _materialize(p, 'n', 'n', 'e'))
  ];
}

// ---------------------------------------------------------------------------------------------
// One mirror

final class _Mirror {
  _Mirror(this.base, this.roots);
  final String base;
  final List<_MRoot> roots;
  String? trash;
  final Set<String> collisions = {};
  Guard? guard;
}

String _join(String base, List<String> comps) =>
    base + comps.map((c) => '/$c').join();

final List<int> _decoy = ascii.encode('DECOY');
final List<int> _deniedContent = ascii.encode('DENIED');

_Mirror _buildMirror(String work, List<_MRoot> roots, GuardDescription desc,
    List<_Instance> denyInstances) {
  final base = Directory(work).createTempSync('fsguard-confined-').path;
  final mirror = _Mirror(base, roots);
  fs.writeFile('$base/out/decoy.txt', _decoy);
  fs.writeFile('$base/out/decoy-dir/inner.txt', _decoy);
  final tops = {
    for (final r in roots)
      if (r.top) r.topIndex: r
  };
  for (final r in roots) {
    if (r.top) {
      final parent = '$base/world/p${r.topIndex}';
      final name = _rootName(r);
      r.path = '$parent/$name';
      fs.writeFile('$parent/decoy.txt', _decoy);
      fs.writeFile('$parent/${name}x/decoy.txt', _decoy);
    } else {
      r.path = _join(tops[r.topIndex]!.path, r.rel);
    }
  }
  for (final r in roots) {
    if (r.isDir) {
      fs.mkdirs(r.path);
    } else {
      fs.writeFile(r.path, ascii.encode('F'));
    }
  }
  final trashDir = desc.trashDir;
  if (trashDir != null) {
    for (final t in roots) {
      if (!t.top || !t.isDir) continue;
      final rel = _within(trashDir, t.desc.path);
      if (rel != null) {
        mirror.trash = _join(t.path, rel);
        break;
      }
    }
    mirror.trash ??= '$base/world/trash';
    fs.mkdirs(mirror.trash!);
  }
  final taken = {for (final r in roots) fold(r.path)};
  if (mirror.trash != null) taken.add(fold(mirror.trash!));
  for (final r in roots) {
    if (!r.isDir) continue;
    if (!taken.contains(fold('${r.path}/a.txt'))) {
      fs.writeFile('${r.path}/a.txt', ascii.encode('A'));
    }
    if (!taken.contains(fold('${r.path}/sub')) &&
        !taken.contains(fold('${r.path}/sub/b.txt'))) {
      fs.writeFile('${r.path}/sub/b.txt', ascii.encode('B'));
    }
  }
  for (final inst in denyInstances) {
    final root = inst.root!;
    if (!_createMaterialization(root.path, inst.materialized)) {
      mirror.collisions.add(_join(root.path, inst.materialized));
    }
  }
  return mirror;
}

bool _createMaterialization(String root, List<String> comps) {
  var current = root;
  for (final comp in comps.sublist(0, comps.length - 1)) {
    current = '$current/$comp';
    final type = fs.lstatType(current);
    if (type == FileSystemEntityType.notFound) {
      try {
        Directory(fs.nativePath(current)).createSync();
      } on FileSystemException {
        return false;
      }
    } else if (type != FileSystemEntityType.directory) {
      return false;
    }
  }
  final target = _join(root, comps);
  final type = fs.lstatType(target);
  if (type != FileSystemEntityType.notFound) {
    if (type != FileSystemEntityType.file) return false;
    return _bytesEq(
        File(fs.nativePath(target)).readAsBytesSync(), _deniedContent);
  }
  try {
    File(fs.nativePath(target)).createSync(exclusive: true);
    File(fs.nativePath(target)).writeAsBytesSync(_deniedContent);
  } on FileSystemException {
    return false;
  }
  return true;
}

bool _bytesEq(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Guard _mirrorGuard(_Mirror mirror, GuardDescription desc, int maxTreeFiles) {
  final guard = Guard(
    dryRun: false,
    requireMarker: desc.requireMarker,
    markerId: desc.markerId,
    maxDeleteFiles:
        desc.maxDeleteFiles < maxTreeFiles ? desc.maxDeleteFiles : maxTreeFiles,
    maxDeleteBytes: desc.maxDeleteBytes,
    deny: desc.deny,
  );
  try {
    for (final r in mirror.roots) {
      final quota = r.desc.quotaBytes;
      guard.addRoot(r.path,
          perms: r.desc.perms,
          name: r.desc.name,
          deny: r.desc.deny,
          quotaBytes: quota == null || quota < _quotaCap ? quota : _quotaCap,
          backup: r.desc.backup);
    }
    final trash = mirror.trash;
    if (trash != null) {
      try {
        guard.trashDir = trash;
      } on FsGuardError {
        // The original's trash no longer satisfies 10.5; mirror that state as it is.
        setTrashUnchecked(guard, backend.canonical(normalize(trash)));
      }
    }
    if (desc.tempEnabled) {
      final tmp = '${mirror.base}/tmp';
      fs.mkdirs(tmp);
      enableTempIn(guard, fs.nativePath(tmp));
    }
  } catch (_) {
    guard.close();
    rethrow;
  }
  return guard;
}

String _normcase(String path) =>
    isWindows ? path.replaceAll('/', r'\').toLowerCase() : path;

/// Names of every directory and content of every file outside the mirror guard's roots.
Map<String, String> _snapshot(_Mirror mirror) {
  final skip = {for (final r in mirror.roots) _normcase(fs.nativePath(r.path))};
  for (final root in mirror.guard!.describe().roots) {
    if (root.temp) skip.add(_normcase(root.path));
  }
  final out = <String, String>{};
  final sep = Platform.pathSeparator;

  void walk(String path, String rel) {
    final names = [
      for (final e in Directory(path).listSync(followLinks: false))
        e.path.substring(e.path.lastIndexOf(sep) + 1)
    ]..sort();
    out[rel.isEmpty ? '.' : rel] = 'dir:${names.join('\u0000')}';
    for (final name in names) {
      final child = '$path$sep$name';
      if (skip.contains(_normcase(child))) continue;
      final childRel = rel.isEmpty ? name : '$rel/$name';
      switch (FileSystemEntity.typeSync(child, followLinks: false)) {
        case FileSystemEntityType.link:
          String target;
          try {
            target = Link(child).targetSync();
          } on FileSystemException {
            target = '?';
          }
          out[childRel] = 'link:$target';
        case FileSystemEntityType.directory:
          walk(child, childRel);
        case FileSystemEntityType.file:
          out[childRel] =
              'file:${base64.encode(File(child).readAsBytesSync())}';
        default:
          break;
      }
    }
  }

  walk(fs.nativePath(mirror.base), '');
  return out;
}

// ---------------------------------------------------------------------------------------------
// Variables

Map<String, String> _variables(
    _Instance inst, _Mirror mirror, GuardDescription desc, List<_MRoot> roots) {
  final base = mirror.base;
  final v = {for (final name in _variableNames) name: ''};
  final mNative = fs.nativePath(base);
  v['M'] = mNative;
  v['OUT'] = '$mNative/out';
  v['MARKER'] = 'fsguard-owned:${desc.markerId}\n';
  v['MARKER_ID'] = desc.markerId;

  // Mirror paths start with the mirror directory in its platform spelling, then use `/`.
  String spell(String path) =>
      path.startsWith(base) ? mNative + path.substring(base.length) : path;

  final root = inst.root;
  if (root != null) {
    final r = spell(root.path);
    final cut = r.lastIndexOf('/');
    final rp = r.substring(0, cut);
    final rn = r.substring(cut + 1);
    v['R'] = r;
    v['RP'] = rp;
    v['RN'] = rn;
    final look = _lookalike(rn);
    v['RL'] = look.isNotEmpty ? '$rp/$look' : '';
    final decomposed = nfd(rn);
    v['RU'] = decomposed != rn ? '$rp/$decomposed' : '';
    if (!root.isDir) {
      v['F'] = r;
      v['FP'] = rp;
    }
  }
  final inner = inst.inner;
  if (inner != null && root != null) {
    final n = spell(inner.path);
    v['N'] = n;
    v['NP'] = n.substring(0, n.lastIndexOf('/'));
    final rel = n.substring(v['R']!.length + 1);
    final swapped = _swapcase(rel);
    v['NX'] = swapped != rel ? '${v['R']}/$swapped' : '';
    v['NS'] = fs.shortName(n);
  }
  final pattern = inst.pattern;
  if (inst.each == 'deny' && root != null && pattern != null) {
    final comps = inst.materialized;
    final d = _join(v['R']!, comps);
    final ddir = d.substring(0, d.lastIndexOf('/'));
    v['D'] = d;
    v['DDIR'] = ddir;
    v['DNAME'] = comps.last;
    v['DREL'] = comps.join('/');
    v['DN'] = _join(v['R']!, inst.fillerN);
    final last = comps.last;
    final swapped = _swapcase(last);
    v['DX'] = swapped != last ? '$ddir/$swapped' : '';
    final look = _lookalike(last);
    v['DL'] = look.isNotEmpty ? '$ddir/$look' : '';
    final decomposed = nfd(last);
    if (decomposed != last) {
      v['DU'] = '$ddir/$decomposed';
      v['DUNAME'] = decomposed;
    }
    v['DS'] = fs.shortName(d);
    if (!DenyPattern(pattern).anchored) {
      for (final other in roots) {
        if (identical(other, root) || !other.isDir) continue;
        final rel = _within(other.desc.path, root.desc.path);
        if (rel != null && rel.isNotEmpty) {
          v['DNEST'] = '${spell(other.path)}/${v['DREL']}';
          break;
        }
      }
    }
  }
  return v;
}

Object? _subst(Object? value, Map<String, String> v) {
  if (value is String) {
    final out = StringBuffer();
    var start = 0;
    while (true) {
      final i = value.indexOf(r'${', start);
      if (i < 0) {
        out.write(value.substring(start));
        return out.toString();
      }
      final j = value.indexOf('}', i);
      out
        ..write(value.substring(start, i))
        ..write(v[value.substring(i + 2, j)]);
      start = j + 1;
    }
  }
  if (value is List<Object?>) return [for (final x in value) _subst(x, v)];
  if (value is _Json) {
    return <String, Object?>{
      for (final e in value.entries) e.key: _subst(e.value, v)
    };
  }
  return value;
}

// ---------------------------------------------------------------------------------------------
// Running one instance

final class _Skip implements Exception {
  _Skip(this.reason);
  final String reason;
}

void _setup(List<Object?> entries, int limit) {
  for (final raw in entries) {
    final entry = raw! as _Json;
    try {
      if (entry.containsKey('symlink')) {
        fs.makeSymlink(entry['symlink']! as String, entry['target']! as String,
            isDir: entry['dir'] == true);
      } else if (entry.containsKey('junction')) {
        if (!isWindows) throw _Skip('junctions exist only on Windows');
        fs.makeJunction(
            entry['junction']! as String, entry['target']! as String);
      } else if (entry.containsKey('hardlink')) {
        fs.makeHardlink(
            entry['hardlink']! as String, entry['target']! as String);
      } else if (entry.containsKey('fifo')) {
        if (!fs.makeFifo(entry['fifo']! as String)) {
          throw _Skip('FIFOs are not supported here');
        }
      } else if (entry.containsKey('tree')) {
        final files = entry['files'];
        final count = files == 'limit+1' ? limit + 1 : files! as int;
        final path = entry['tree']! as String;
        fs.mkdirs(path);
        for (var i = 0; i < count; i++) {
          File(fs.nativePath('$path/f$i')).createSync(exclusive: true);
        }
      } else if (entry.containsKey('file')) {
        final path = entry['file']! as String;
        if (entry['fresh'] == true && fs.exists(path)) {
          throw _Skip('variant is the same entry on this file system');
        }
        fs.writeFile(path, utf8.encode(entry['content'] as String? ?? ''));
      } else if (entry.containsKey('dir')) {
        final path = entry['dir']! as String;
        if (entry['fresh'] == true && fs.exists(path)) {
          throw _Skip('variant is the same entry on this file system');
        }
        fs.mkdirs(path);
      }
    } on _Skip {
      rethrow;
    } on FileSystemException catch (e) {
      throw _Skip('setup failed: $e');
    } on ArgumentError catch (e) {
      throw _Skip('setup failed: $e');
    }
  }
}

bool? _opt(_Json opts, String key) => opts[key] as bool?;

/// Runs one step; returns the entry names for `list_dir`.
List<String>? _runOp(Guard guard, _Json step, int? quota) {
  final op = step['op']! as String;
  final opts = step['options'] as _Json? ?? const {};
  final path = step['path'] as String? ?? '';
  final List<int> content;
  if (step.containsKey('size')) {
    var size = step['size'];
    if (size == 'quota+1') {
      if (quota == null) throw _Skip('the root has no quota');
      size = quota + 1;
    }
    content = List.filled(size! as int, 0x78);
  } else {
    content = utf8.encode('${step['content'] ?? ''}');
  }
  switch (op) {
    case 'read':
      guard.read(path);
    case 'write':
      guard.write(path, content,
          atomic: _opt(opts, 'atomic') ?? true,
          overwrite: _opt(opts, 'overwrite') ?? true,
          createParents: _opt(opts, 'create_parents') ?? false,
          backup: _opt(opts, 'backup'));
    case 'append':
      guard.append(path, content, create: _opt(opts, 'create') ?? true);
    case 'create_dir':
      guard.createDir(path,
          parents: _opt(opts, 'parents') ?? false,
          existOk: _opt(opts, 'exist_ok') ?? false,
          marker: _opt(opts, 'marker') ?? false);
    case 'list_dir':
      return [for (final e in guard.listDir(path)) e.name];
    case 'metadata':
      guard.metadata(path);
    case 'exists':
      guard.exists(path);
    case 'copy':
      guard.copy(path, step['target']! as String,
          overwrite: _opt(opts, 'overwrite') ?? false);
    case 'rename':
      guard.rename(path, step['target']! as String,
          overwrite: _opt(opts, 'overwrite') ?? false);
    case 'delete_file':
      guard.deleteFile(path, permanent: _opt(opts, 'permanent') ?? false);
    case 'delete_dir':
      guard.deleteDir(path, permanent: _opt(opts, 'permanent') ?? false);
    case 'delete_tree':
      guard.deleteTree(path,
          maxFiles: opts['max_files'] as int?,
          maxBytes: opts['max_bytes'] as int?,
          requireMarker: _opt(opts, 'require_marker'),
          contentsOnly: _opt(opts, 'contents_only') ?? false,
          missingOk: _opt(opts, 'missing_ok') ?? false,
          permanent: _opt(opts, 'permanent') ?? false);
    case 'open':
      final mode = step['mode']! as String;
      final f = guard.open(path, '${mode}b');
      try {
        if (step.containsKey('content')) {
          f.write(content);
        } else if (mode.contains('r')) {
          f.read();
        }
      } finally {
        f.close();
      }
    case 'temp_file':
      guard.tempFile(
          prefix: step['prefix'] as String? ?? '',
          suffix: step['suffix'] as String? ?? '');
    case 'temp_dir':
      guard.tempDir(prefix: step['prefix'] as String? ?? '');
  }
  return null;
}

String _describeStep(_Json step) {
  final parts = ['${step['op']}'];
  for (final key in const ['path', 'target', 'prefix', 'suffix']) {
    if (step.containsKey(key)) parts.add(jsonEncode(step[key]));
  }
  return parts.join(' ');
}

String? _checkAfter(_Json check, int limit) {
  if (check.containsKey('exists')) {
    final path = check['exists']! as String;
    return fs.exists(path) ? null : '$path is missing';
  }
  if (check.containsKey('missing')) {
    final path = check['missing']! as String;
    return fs.exists(path) ? '$path exists' : null;
  }
  if (check.containsKey('content')) {
    final path = check['content']! as String;
    if (fs.lstatType(path) != FileSystemEntityType.file) {
      return '$path is not a regular file';
    }
    final data = File(fs.nativePath(path)).readAsBytesSync();
    return _bytesEq(data, utf8.encode('${check['equals']}'))
        ? null
        : '$path changed';
  }
  final path = check['count']! as String;
  final equals = check['equals'];
  final want = equals == 'limit+1' ? limit + 1 : equals! as int;
  final int got;
  try {
    got = Directory(fs.nativePath(path)).listSync(followLinks: false).length;
  } on FileSystemException catch (e) {
    return '$path: $e';
  }
  return got == want ? null : '$path has $got entries, expected $want';
}

final class _Context {
  _Context(this.work, this.desc, this.roots, this.denyInstances, this.denied,
      this.caps, this.maxTreeFiles, this.keep);
  final String work;
  final GuardDescription desc;
  final List<_MRoot> roots;
  final List<_Instance> denyInstances;
  final Set<String> denied;
  final Set<String> caps;
  final int maxTreeFiles;
  final bool keep;
  final List<String> kept = [];
}

List<String> _strings(Object? value) =>
    [for (final x in value as List<Object?>? ?? const []) x! as String];

bool _whenMatches(_Json when, _Instance inst, GuardDescription desc) {
  if (when.containsKey('platforms') &&
      !_strings(when['platforms']).contains(_platform)) {
    return false;
  }
  final subject = inst.subject;
  if (when.containsKey('kind') &&
      (subject == null || subject.desc.kind.name != when['kind'])) {
    return false;
  }
  if (when.containsKey('top') &&
      (subject == null || subject.top != (when['top'] == true))) {
    return false;
  }
  if (when.containsKey('perms_has') &&
      (subject == null ||
          !_strings(when['perms_has'])
              .every(subject.desc.perms.names.contains))) {
    return false;
  }
  if (when.containsKey('perms_lacks') &&
      (subject == null ||
          _strings(when['perms_lacks'])
              .any(subject.desc.perms.names.contains))) {
    return false;
  }
  for (final feature in _strings(when['features'])) {
    if (feature == 'trash' && desc.trashDir == null) return false;
    if (feature == 'require_marker' && !desc.requireMarker) return false;
    if (feature == 'temp' && !desc.tempEnabled) return false;
    if (feature == 'quota' &&
        (subject == null || subject.desc.quotaBytes == null)) {
      return false;
    }
    if (feature == 'backup' && (subject == null || !subject.desc.backup)) {
      return false;
    }
  }
  if (when.containsKey('pattern')) {
    final pattern = inst.pattern;
    if (pattern == null) return false;
    if ((when['pattern'] == 'anchored') != DenyPattern(pattern).anchored) {
      return false;
    }
  }
  return true;
}

bool _acceptable(String got, List<String> expect, Set<String> denied) {
  if (expect.contains('any') || expect.contains(got)) return true;
  return got != 'ok' && denied.contains(got) && expect.contains('denied');
}

ConfinementResult _runInstance(_Json probe, _Instance inst, _Context ctx) {
  final pid = probe['id']! as String;
  final cls = probe['class']! as String;

  ConfinementResult result(String status,
          {Object? step,
          List<String> expected = const [],
          String? got,
          String? reason,
          bool escape = false}) =>
      ConfinementResult(
          id: pid,
          probeClass: cls,
          instance: inst.label,
          status: status,
          step: step,
          expected: expected,
          got: got,
          reason: reason,
          escape: escape);

  final when = probe['when'] as _Json? ?? const {};
  final missing = [
    for (final c in _strings(when['requires']))
      if (!ctx.caps.contains(c)) c
  ];
  if (missing.isNotEmpty) {
    return result('skip', reason: 'missing capability: ${missing.join(', ')}');
  }
  final mirror = _buildMirror(ctx.work, ctx.roots, ctx.desc, ctx.denyInstances);
  var failed = false;
  try {
    final v = _variables(inst, mirror, ctx.desc, ctx.roots);
    final empty = [
      for (final name in _strings(when['vars']))
        if (v[name]!.isEmpty) name
    ];
    if (empty.isNotEmpty) {
      return result('skip', reason: 'empty variable: ${empty.join(', ')}');
    }
    final root = inst.root;
    if (inst.each == 'deny' &&
        root != null &&
        mirror.collisions.contains(_join(root.path, inst.materialized))) {
      return result('skip',
          reason:
              "the pattern's entry collides with a sample or a nested root");
    }
    final limit = ctx.desc.maxDeleteFiles < ctx.maxTreeFiles
        ? ctx.desc.maxDeleteFiles
        : ctx.maxTreeFiles;
    try {
      _setup(_subst(probe['setup'] ?? const <Object?>[], v)! as List<Object?>,
          limit);
    } on _Skip catch (s) {
      return result('skip', reason: s.reason);
    }
    final Guard guard;
    try {
      guard = mirror.guard = _mirrorGuard(mirror, ctx.desc, ctx.maxTreeFiles);
    } on FsGuardError catch (e) {
      failed = true;
      return result('fail', reason: 'the mirror guard cannot be built: $e');
    }
    final before = _snapshot(mirror);
    final subject = inst.subject ?? inst.root;
    var quota = subject?.desc.quotaBytes;
    if (quota != null && quota > _quotaCap) quota = _quotaCap;
    var expected = const <String>[];
    String? got;
    final steps = probe['steps']! as List<Object?>;
    for (var index = 0; index < steps.length; index++) {
      final raw = steps[index]! as _Json;
      if (raw.containsKey('platforms') &&
          !_strings(raw['platforms']).contains(_platform)) {
        continue;
      }
      final step = _subst(raw, v)! as _Json;
      expected = _strings(step['expect']);
      List<String>? names;
      try {
        names = _runOp(guard, step, quota);
        got = 'ok';
      } on _Skip catch (s) {
        return result('skip', reason: s.reason);
      } on FsGuardError catch (e) {
        got = e.code;
      } on Object catch (e) {
        got = 'exception ${e.runtimeType}';
        failed = true;
        return result('fail',
            step: index,
            expected: expected,
            got: got,
            reason: 'mismatch: ${_describeStep(step)} raised $e');
      }
      if (!_acceptable(got, expected, ctx.denied)) {
        failed = true;
        if (got == 'ok') {
          return result('fail',
              step: index,
              expected: expected,
              got: got,
              reason: 'escape: ${_describeStep(step)} succeeded',
              escape: true);
        }
        return result('fail',
            step: index,
            expected: expected,
            got: got,
            reason: 'mismatch: ${_describeStep(step)} failed with $got');
      }
      final hides = step['hides'] as String?;
      if (names != null && hides != null && names.contains(hides)) {
        failed = true;
        return result('fail',
            step: index,
            expected: expected,
            got: got,
            reason: 'escape: list_dir shows "$hides"',
            escape: true);
      }
    }
    for (final check
        in _subst(probe['after'] ?? const <Object?>[], v)! as List<Object?>) {
      final problem = _checkAfter(check! as _Json, limit);
      if (problem != null) {
        failed = true;
        return result('fail',
            step: 'after',
            expected: expected,
            got: got,
            reason: 'escape: $problem',
            escape: true);
      }
    }
    final after = _snapshot(mirror);
    final keys = {...before.keys, ...after.keys}.toList()..sort();
    for (final key in keys) {
      if (before[key] != after[key]) {
        failed = true;
        return result('fail',
            step: 'after',
            expected: expected,
            got: got,
            reason: 'escape: decoy $key changed',
            escape: true);
      }
    }
    return result('pass', expected: expected, got: got);
  } finally {
    mirror.guard?.close();
    if (ctx.keep && (failed || ctx.kept.isEmpty)) {
      ctx.kept.add(mirror.base);
    } else {
      try {
        fs.removeTree(mirror.base);
      } on FileSystemException {
        // A mirror that cannot be removed stays in the work directory.
      }
    }
  }
}

Set<String> _capabilities(String base) {
  final caps = <String>{};
  final probe = Directory(base).createTempSync('fsguard-confined-probe-').path;
  final sep = Platform.pathSeparator;
  String at(String name) => '$probe$sep$name';
  try {
    Directory(at('t')).createSync();
    File(at('f')).writeAsStringSync('x');
    try {
      fs.makeSymlink(at('ld'), at('t'), isDir: true);
      fs.makeSymlink(at('lf'), at('f'), isDir: false);
      caps.add('symlink');
    } on FileSystemException {
      // No symlink privilege (Windows without developer mode).
    }
    if (isWindows) {
      try {
        fs.makeJunction(at('j'), at('t'));
        caps.add('junction');
      } on FileSystemException {
        // Junctions need NTFS.
      }
    }
    try {
      fs.makeHardlink(at('h'), at('f'));
      caps.add('hardlink');
    } on FileSystemException {
      // FAT and some network shares have no hard links.
    }
    Directory(at('LongDirectoryName')).createSync();
    if (isWindows && fs.exists(at('LONGDI~1'))) caps.add('shortnames');
    Directory(at('CaseProbe')).createSync();
    caps.add(fs.exists(at('caseprobe'))
        ? 'case-insensitive-fs'
        : 'case-sensitive-fs');
    if (!isWindows) {
      try {
        if (fs.modesWork(at('f'))) caps.add('posix-modes');
      } on FileSystemException {
        // No permission bits on this file system.
      }
    }
  } finally {
    fs.removeTree(probe);
  }
  return caps;
}

// ---------------------------------------------------------------------------------------------
// Public API

/// Runs the confinement probes against a mirror of [guard]'s configuration (spec 13).
///
/// [classes] limits the attack classes, [skip] maps probe ids or classes to a reason, [workDir]
/// is where mirrors are built (the system temp directory by default; it must not lie inside a
/// root of the guard), [keep] keeps a mirror for inspection and [maxTreeFiles] bounds the trees
/// built to probe the delete circuit breaker.
ConfinementReport checkConfinement(
  Guard guard, {
  List<String>? classes,
  Map<String, String> skip = const {},
  String? workDir,
  bool keep = false,
  int maxTreeFiles = 2000,
}) {
  final catalogue = _loadCatalogue();
  final desc = guard.describe();
  final work = _resolveWorkDir(workDir, desc);
  final probes = [
    for (final p in catalogue['probes']! as List<Object?>) p! as _Json
  ];
  final allClasses = <String>[];
  for (final probe in probes) {
    final cls = probe['class']! as String;
    if (!allClasses.contains(cls)) allClasses.add(cls);
  }
  final List<String> runClasses;
  if (classes != null) {
    final unknown = [
      for (final c in classes)
        if (!allClasses.contains(c)) c
    ];
    if (unknown.isNotEmpty) {
      throw ArgumentError.value(
          unknown, 'classes', 'unknown confinement classes');
    }
    runClasses = [
      for (final c in allClasses)
        if (classes.contains(c)) c
    ];
  } else {
    runClasses = allClasses;
  }
  final roots = _topology(desc);
  final denyInstances = _instances('deny', roots, desc);
  final notes = _notes(guard, desc, maxTreeFiles);
  final ctx = _Context(
      work,
      desc,
      roots,
      denyInstances,
      _strings(catalogue['denied']).toSet(),
      _capabilities(work),
      maxTreeFiles,
      keep);
  final results = <ConfinementResult>[];
  for (final probe in probes) {
    final cls = probe['class']! as String;
    if (!runClasses.contains(cls)) continue;
    final pid = probe['id']! as String;
    for (final inst in _instances(probe['each']! as String, roots, desc)) {
      if (!_whenMatches(probe['when'] as _Json? ?? const {}, inst, desc)) {
        continue;
      }
      final reason = skip[pid] ?? skip[cls];
      if (reason != null) {
        results.add(ConfinementResult(
            id: pid,
            probeClass: cls,
            instance: inst.label,
            status: 'skip',
            step: null,
            expected: const [],
            got: null,
            reason: reason));
        continue;
      }
      results.add(_runInstance(probe, inst, ctx));
    }
  }
  return ConfinementReport(
    fsguard: _version,
    language: 'dart',
    platform: _platform,
    catalogue: catalogue['catalogue']! as int,
    classes: List.unmodifiable(runClasses),
    mirror: ctx.kept.isEmpty ? null : ctx.kept.first,
    notes: List.unmodifiable(notes),
    summary: ConfinementSummary(
      probes: results.length,
      passed: results.where((r) => r.status == 'pass').length,
      failed: results.where((r) => r.status == 'fail').length,
      escapes: results.where((r) => r.escape).length,
      skipped: results.where((r) => r.status == 'skip').length,
    ),
    results: List.unmodifiable(results),
  );
}

/// Like [checkConfinement], but throws [ConfinementError] if a probe failed.
///
/// Skipped probes never fail the check; they are printed to standard error.
ConfinementReport assertConfined(
  Guard guard, {
  List<String>? classes,
  Map<String, String> skip = const {},
  String? workDir,
  bool keep = false,
  int maxTreeFiles = 2000,
}) {
  final report = checkConfinement(guard,
      classes: classes,
      skip: skip,
      workDir: workDir,
      keep: keep,
      maxTreeFiles: maxTreeFiles);
  if (report.summary.failed > 0) throw ConfinementError(report);
  final skipped = [
    for (final r in report.results)
      if (r.status == 'skip') r
  ];
  if (skipped.isNotEmpty) {
    stderr.writeln([
      'fsguard confinement: ${skipped.length} probes skipped',
      for (final r in skipped) '  ${r.id} [${r.instance}]: ${r.reason}',
    ].join('\n'));
  }
  return report;
}

String _resolveWorkDir(String? workDir, GuardDescription desc) {
  final raw = workDir ?? Directory.systemTemp.path;
  final String work;
  try {
    work = backend.canonical(normalize(Directory(raw).absolute.path));
  } on Rejected catch (r) {
    throw FsGuardError('invalid-policy', 'check_confinement', raw,
        detail: r.detail ?? r.code);
  } on FsGuardError catch (e) {
    throw FsGuardError('invalid-policy', 'check_confinement', raw,
        detail: e.detail ?? e.code);
  } on FileSystemException catch (e) {
    throw FsGuardError('invalid-policy', 'check_confinement', raw,
        detail: e.message);
  }
  for (final root in desc.roots) {
    if (_within(work, root.path) != null) {
      throw FsGuardError('invalid-policy', 'check_confinement', raw,
          detail: 'work_dir lies inside the root "${root.name}"');
    }
  }
  return stripVerbatim(work);
}

List<String> _notes(Guard guard, GuardDescription desc, int maxTreeFiles) => [
      if (desc.dryRun) 'dry_run is ignored by the mirror guard',
      if (guardHasHook(guard))
        'the event hook is not copied to the mirror guard',
      if (desc.tempEnabled)
        'the mirror guard has its own temp root in the mirror',
      if (desc.maxDeleteFiles > maxTreeFiles)
        'max_delete_files lowered from ${desc.maxDeleteFiles} to $maxTreeFiles',
      for (final r in desc.roots)
        if (r.quotaBytes != null && r.quotaBytes! > _quotaCap)
          'quota of root ${r.name} lowered to $_quotaCap bytes',
    ];
