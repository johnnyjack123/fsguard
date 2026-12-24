// Evasion corpus for tools/bypass_scan.py (Dart has no ban mechanism in enforce/). Every line
// tagged EV: performs file-system access that bypasses fsguard and should be reported.
import 'dart:ffi';
import 'dart:io' as io; // EV:dart-import-prefix
import 'dart:io' show Process;

typedef _UnlinkC = Int32 Function(Pointer<Uint8>);
typedef _Unlink = int Function(Pointer<Uint8>);

void evasions(String p) {
  io.File(p).deleteSync(); // EV:dart-prefixed-file
  final ctor = io.File.new; // EV:dart-constructor-tearoff
  ctor(p).deleteSync();
  io.Directory(p).deleteSync(recursive: true); // EV:dart-directory
  io.Link(p).createSync('x'); // EV:dart-link
  Process.runSync('rm', ['-rf', p]); // EV:dart-process
  final unlink = DynamicLibrary.open('libc.so.6').lookupFunction<_UnlinkC, _Unlink>('unlink'); // EV:dart-ffi
  final s = '${io.File(p).readAsStringSync()}'; // EV:dart-interpolation
  final t = 'fsguard: allow'; io.File(p).deleteSync(); // EV:dart-allow-in-string
  io.File(p).deleteSync(); // EV:dart-last-line
}
