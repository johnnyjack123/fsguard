// Deliberate bypasses for the enforcement tests. BYPASS marks lines tools/bypass_scan.py must flag,
// READ marks read-only access it flags unless --writes-only is given.
import 'dart:io';
import 'dart:io' as io;

import 'package:path/path.dart' as p;

Future<void> bypasses(String path, File file, FileSystemEntity entity) async {
  File(path).writeAsStringSync('x'); // BYPASS
  await Directory(path).delete(recursive: true); // BYPASS
  io.Link(path).createSync('target'); // BYPASS
  final uri = File.fromUri(Uri.file(path)); // BYPASS
  entity.renameSync('$path.old'); // BYPASS
  await file.writeAsString('x'); // BYPASS
  final sink = file.openWrite(); // BYPASS
  Directory.systemTemp.createTempSync('x'); // BYPASS
  await Process.run('rm', ['-rf', path]); // BYPASS
  Process.runSync('cmd', ['/c', 'del', path]); // BYPASS
  await Process.start('/bin/sh', ['-c', 'mv a b']); // BYPASS
  final raw = r'C:\'; File(raw).deleteSync(); // BYPASS
  print([uri, sink]);
}

bool reads(File file, FileSystemEntity entity) {
  final text = file.readAsStringSync(); // READ
  final cwd = Directory.current.path; // READ
  return FileSystemEntity.isDirectorySync(entity.path) || entity.existsSync() || // READ
      text.isEmpty || cwd.isEmpty;
}

void fine(String path, List<String> list, Object picker) {
  final joined = p.join(path, 'File(x).deleteSync()');
  // File(path).deleteSync() in a comment is fine.
  const doc = '''
It's fine to mention File(path).deleteSync() in a multi-line string.
''';
  Process.run('git', ['status', '--short']);
  list.remove(path);
  final type = FileSystemEntityType.notFound;
  File(path).deleteSync(); // fsguard: allow(the fixture shows a justified exception)
  print([joined, doc, type, picker]);
}
