// Native memory helpers on top of dart:ffi alone, so the package has no runtime dependencies.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io' show Platform;
import 'dart:typed_data';

typedef _CallocC = Pointer<Void> Function(IntPtr count, IntPtr size);
typedef _CallocDart = Pointer<Void> Function(int count, int size);
typedef _FreeC = Void Function(Pointer<Void>);
typedef _FreeDart = void Function(Pointer<Void>);
typedef _GetProcessHeapC = IntPtr Function();
typedef _GetProcessHeapDart = int Function();
typedef _HeapAllocC = Pointer<Void> Function(
    IntPtr heap, Uint32 flags, IntPtr size);
typedef _HeapAllocDart = Pointer<Void> Function(int heap, int flags, int size);
typedef _HeapFreeC = Int32 Function(IntPtr heap, Uint32 flags, Pointer<Void> p);
typedef _HeapFreeDart = int Function(int heap, int flags, Pointer<Void> p);

/// Zero-initialised native memory from the C runtime (POSIX) or the process heap (Windows).
final class NativeHeap implements Allocator {
  NativeHeap._() {
    if (Platform.isWindows) {
      final k32 = DynamicLibrary.open('kernel32.dll');
      _heap = k32
          .lookupFunction<_GetProcessHeapC, _GetProcessHeapDart>(
              'GetProcessHeap',
              isLeaf: true)
          .call();
      _heapAlloc = k32.lookupFunction<_HeapAllocC, _HeapAllocDart>('HeapAlloc',
          isLeaf: true);
      _heapFree = k32.lookupFunction<_HeapFreeC, _HeapFreeDart>('HeapFree',
          isLeaf: true);
    } else {
      final libc = DynamicLibrary.process();
      _calloc =
          libc.lookupFunction<_CallocC, _CallocDart>('calloc', isLeaf: true);
      _free = libc.lookupFunction<_FreeC, _FreeDart>('free', isLeaf: true);
    }
  }

  static final NativeHeap instance = NativeHeap._();

  late final int _heap;
  late final _HeapAllocDart _heapAlloc;
  late final _HeapFreeDart _heapFree;
  late final _CallocDart _calloc;
  late final _FreeDart _free;

  @override
  Pointer<T> allocate<T extends NativeType>(int byteCount, {int? alignment}) {
    final size = byteCount < 1 ? 1 : byteCount;
    final Pointer<Void> p = Platform.isWindows
        ? _heapAlloc(_heap, 0x8 /* HEAP_ZERO_MEMORY */, size)
        : _calloc(1, size);
    if (p.address == 0) {
      throw StateError('out of native memory ($size bytes)');
    }
    return p.cast<T>();
  }

  @override
  void free(Pointer<NativeType> pointer) {
    if (pointer.address == 0) return;
    if (Platform.isWindows) {
      _heapFree(_heap, 0, pointer.cast());
    } else {
      _free(pointer.cast());
    }
  }
}

/// Collects native allocations of one call and frees them together.
final class Scope {
  final List<Pointer<NativeType>> _owned = [];

  Pointer<T> alloc<T extends NativeType>(int bytes) {
    final p = NativeHeap.instance.allocate<T>(bytes);
    _owned.add(p);
    return p;
  }

  /// A NUL-terminated UTF-16 copy of [s] (Windows wide strings).
  Pointer<Uint16> utf16(String s) {
    final units = s.codeUnits;
    final p = alloc<Uint16>((units.length + 1) * 2);
    p.asTypedList(units.length + 1)
      ..setAll(0, units)
      ..[units.length] = 0;
    return p;
  }

  /// A NUL-terminated UTF-8 copy of [s] (POSIX file names).
  Pointer<Uint8> utf8z(String s) {
    final bytes = utf8.encode(s);
    final p = alloc<Uint8>(bytes.length + 1);
    p.asTypedList(bytes.length + 1)
      ..setAll(0, bytes)
      ..[bytes.length] = 0;
    return p;
  }

  void release() {
    for (final p in _owned) {
      NativeHeap.instance.free(p);
    }
    _owned.clear();
  }
}

/// Runs [body] with a fresh [Scope] and frees its memory afterwards.
R scoped<R>(R Function(Scope s) body) {
  final s = Scope();
  try {
    return body(s);
  } finally {
    s.release();
  }
}

/// Reads [length] UTF-16 code units.
String fromUtf16(Pointer<Uint16> p, int length) =>
    String.fromCharCodes(p.asTypedList(length));

/// Reads a NUL-terminated UTF-8 string of at most [max] bytes.
String fromUtf8z(Pointer<Uint8> p, [int max = 1 << 16]) {
  final bytes = p.asTypedList(max);
  var n = 0;
  while (n < max && bytes[n] != 0) {
    n++;
  }
  return utf8.decode(Uint8List.fromList(bytes.sublist(0, n)),
      allowMalformed: true);
}
