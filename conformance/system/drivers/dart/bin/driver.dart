// Tier-2 driver for fsguard (Dart): runs a JSON request of operations, prints JSON results.
// Protocol: conformance/system/README.md ("Drivers"). `prep` and the sync files deliberately use
// dart:io: they belong to the harness, not to the code under test.
import 'dart:convert';
import 'dart:io';

import 'package:fsguard/fsguard.dart';

String? modeOf(String p) =>
    Platform.isWindows ? null : '0o${(FileStat.statSync(p).mode & 0xFFF).toRadixString(8)}';

void prep(List? cmds) {
  for (final c in cmds ?? const []) {
    try {
      if (c['mkdir'] != null) {
        Directory(c['mkdir']).createSync(recursive: true);
      } else if (c['file'] != null) {
        File(c['file']).writeAsStringSync(c['content'] ?? '');
      } else if (c['remove'] != null) {
        File(c['remove']).deleteSync();
      }
    } catch (_) {
      // The attacker may have moved the folder; the next iteration retries.
    }
  }
}

// Pause protocol with the attacker: no swap is in flight while `prep` runs.
void syncPause(String? d, int i) {
  if (d == null) return;
  File('$d/pause.$i').writeAsStringSync('');
  final sw = Stopwatch()..start();
  while (!File('$d/paused.$i').existsSync() && sw.elapsed.inSeconds < 10) {
    sleep(const Duration(microseconds: 200));
  }
}

void syncResume(String? d, int i) {
  if (d == null) return;
  for (final n in ['paused.$i', 'pause.$i']) {
    try {
      File('$d/$n').deleteSync();
    } catch (_) {
      // Already gone.
    }
  }
}

Map<String, Object?> perform(Guard g, Map st) {
  final String op = st['op'];
  final String path = st['path'] ?? '';
  final String? target = st['target'];
  final String content = st['content'] ?? '';
  final Map o = st['options'] ?? const {};
  switch (op) {
    case 'read':
      return {'content': utf8.decode(g.read(path), allowMalformed: true)};
    case 'write':
      g.write(path, content,
          atomic: o['atomic'] ?? true,
          overwrite: o['overwrite'] ?? true,
          createParents: o['create_parents'] ?? false,
          backup: o['backup'],
          fsync: o['fsync'] ?? false);
      return {};
    case 'append':
      g.append(path, content, create: o['create'] ?? true);
      return {};
    case 'create_dir':
      g.createDir(path,
          parents: o['parents'] ?? false,
          existOk: o['exist_ok'] ?? false,
          marker: o['marker'] ?? false);
      return {};
    case 'list_dir':
      final entries = g.listDir(path);
      return {
        'entries': entries.map((e) => e.name).toList(),
        'kinds': {for (final e in entries) e.name: e.kind.name},
      };
    case 'metadata':
      final m = g.metadata(path);
      return {'kind': m.kind.name, 'size': m.size};
    case 'exists':
      return {'value': g.exists(path)};
    case 'copy':
      g.copy(path, target!, overwrite: o['overwrite'] ?? false);
      return {};
    case 'rename':
      g.rename(path, target!, overwrite: o['overwrite'] ?? false);
      return {};
    case 'delete_file':
      g.deleteFile(path, permanent: o['permanent'] ?? false);
      return {};
    case 'delete_dir':
      g.deleteDir(path, permanent: o['permanent'] ?? false);
      return {};
    case 'delete_tree':
      final s = g.deleteTree(path,
          maxFiles: o['max_files'],
          maxBytes: o['max_bytes'],
          requireMarker: o['require_marker'],
          contentsOnly: o['contents_only'] ?? false,
          missingOk: o['missing_ok'] ?? false,
          permanent: o['permanent'] ?? false);
      return {
        'stats': {'files': s.files, 'dirs': s.dirs, 'bytes': s.bytes}
      };
    case 'open':
      final f = g.open(path, st['mode']);
      try {
        if (st.containsKey('content')) {
          f.writeString(content);
          return {};
        }
        return {'content': f.readAsString()};
      } finally {
        f.close();
      }
    case 'temp_file':
      g.enableTemp();
      final p = g.tempFile(prefix: 't', suffix: '.tmp');
      return {'path': p, 'mode': modeOf(p), 'parent_mode': modeOf(File(p).parent.path)};
    case 'temp_dir':
      g.enableTemp();
      final p = g.tempDir(prefix: 'd');
      return {'path': p, 'mode': modeOf(p), 'parent_mode': modeOf(Directory(p).parent.path)};
    case 'close':
      g.close();
      return {};
    case 'explain':
      final d = g.explain(st['for'], path, target);
      return {'allowed': d.allowed, 'code': d.code, 'path': d.path};
  }
  throw ArgumentError('bad op $op');
}

Map<String, Object?> run(Guard g, Map st) {
  try {
    return {'ok': true, 'value': perform(g, st)};
  } on FsGuardError catch (e) {
    return {'error': e.code, 'msg': e.toString()};
  } catch (e) {
    return {'error': 'exception:${e.runtimeType}', 'msg': e.toString()};
  }
}

// stdout of a Dart program on Windows uses the ANSI code page; ASCII-only JSON survives any.
String asciiJson(Object? value) {
  final s = jsonEncode(value);
  final b = StringBuffer();
  for (final unit in s.codeUnits) {
    if (unit < 0x7f) {
      b.writeCharCode(unit);
    } else {
      b.write('\\u${unit.toRadixString(16).padLeft(4, '0')}');
    }
  }
  return b.toString();
}

void main(List<String> args) {
  final req = jsonDecode(File(args[0]).readAsStringSync()) as Map;
  late Guard g;
  try {
    g = Guard.fromPolicy(req['policy']);
  } on FsGuardError catch (e) {
    print(asciiJson({'policy_error': e.code, 'msg': e.toString()}));
    return;
  }
  final out = <Object?>[];
  for (final st in (req['steps'] as List).cast<Map>()) {
    final int repeat = st['repeat'] ?? 1;
    final String? until = st['until_file'];
    if (repeat == 1 && until == null) {
      prep(st['prep']);
      out.add(run(g, st));
      continue;
    }
    final counts = <String, int>{};
    final msgs = <String, String?>{};
    var i = 0;
    while ((until == null || !File(until).existsSync()) && i < repeat) {
      syncPause(st['sync'], i);
      prep(st['prep']);
      syncResume(st['sync'], i);
      final r = run(g, st);
      final v = r['value'];
      final k = r['ok'] == true
          ? (v is Map && v['content'] is String
              ? 'ok:${(v['content'] as String).length > 16 ? (v['content'] as String).substring(0, 16) : v['content']}'
              : 'ok')
          : r['error'] as String;
      if (r['ok'] != true) msgs.putIfAbsent(k, () => r['msg'] as String?);
      counts[k] = (counts[k] ?? 0) + 1;
      i++;
    }
    out.add({'counts': counts, 'msgs': msgs, 'iterations': i});
  }
  try {
    g.close();
  } catch (_) {
    // Already closed by a step.
  }
  print(asciiJson(out));
}
