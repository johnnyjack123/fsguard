// The folding of spec Appendix B: fold(s) = NFC(simple_case_fold(NFC(s))).
//
// Computed from the pinned Unicode 15.1.0 tables instead of the platform's ICU or the Dart SDK,
// whose versions differ between systems: the same policy must deny the same names everywhere.
// Unpaired surrogates are starters that never decompose, compose or fold.

import 'unicode_tables.dart';

// Unicode 15.1.0, section 3.12 (conjoining jamo behavior).
const int _sBase = 0xAC00, _lBase = 0x1100, _vBase = 0x1161, _tBase = 0x11A7;
const int _lCount = 19, _vCount = 21, _tCount = 28;
const int _nCount = _vCount * _tCount;
const int _sCount = _lCount * _nCount;

int _search(List<int> keys, int key) {
  var lo = 0;
  var hi = keys.length - 1;
  while (lo <= hi) {
    final mid = (lo + hi) >> 1;
    final v = keys[mid];
    if (v == key) return mid;
    if (v < key) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return -1;
}

int _ccc(int cp) {
  if (cp < 0x300) return 0;
  final i = _search(cccCodePoints, cp);
  return i < 0 ? 0 : cccClasses[i];
}

int _simpleFold(int cp) {
  final i = _search(foldFrom, cp);
  return i < 0 ? cp : foldTo[i];
}

void _decompose(int cp, List<int> out) {
  final sIndex = cp - _sBase;
  if (sIndex >= 0 && sIndex < _sCount) {
    out.add(_lBase + sIndex ~/ _nCount);
    out.add(_vBase + (sIndex % _nCount) ~/ _tCount);
    if (sIndex % _tCount != 0) out.add(_tBase + sIndex % _tCount);
    return;
  }
  final i = cp < 0xC0 ? -1 : _search(decompCodePoints, cp);
  if (i < 0) {
    out.add(cp);
    return;
  }
  _decompose(decompFirst[i], out);
  final second = decompSecond[i];
  if (second != 0) _decompose(second, out);
}

void _reorder(List<int> cps) {
  var i = 0;
  final n = cps.length;
  while (i < n) {
    if (_ccc(cps[i]) == 0) {
      i++;
      continue;
    }
    var j = i;
    while (j < n && _ccc(cps[j]) != 0) {
      j++;
    }
    // Insertion sort is stable: marks with equal classes keep their order.
    for (var a = i + 1; a < j; a++) {
      final cp = cps[a];
      final c = _ccc(cp);
      var b = a - 1;
      while (b >= i && _ccc(cps[b]) > c) {
        cps[b + 1] = cps[b];
        b--;
      }
      cps[b + 1] = cp;
    }
    i = j;
  }
}

int? _composePair(int first, int second) {
  final lIndex = first - _lBase;
  if (lIndex >= 0 && lIndex < _lCount) {
    final vIndex = second - _vBase;
    if (vIndex >= 0 && vIndex < _vCount) {
      return _sBase + (lIndex * _vCount + vIndex) * _tCount;
    }
    return null;
  }
  final sIndex = first - _sBase;
  if (sIndex >= 0 && sIndex < _sCount && sIndex % _tCount == 0) {
    final tIndex = second - _tBase;
    if (tIndex > 0 && tIndex < _tCount) return first + tIndex;
    return null;
  }
  // composeFirst is sorted; find the run of `first`, then `second` inside it.
  var lo = 0;
  var hi = composeFirst.length - 1;
  while (lo <= hi) {
    final mid = (lo + hi) >> 1;
    final f = composeFirst[mid];
    final s = composeSecond[mid];
    if (f == first && s == second) return composeResult[mid];
    if (f < first || (f == first && s < second)) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return null;
}

List<int> _compose(List<int> cps) {
  if (cps.isEmpty) return cps;
  final out = <int>[cps[0]];
  var starter = 0;
  // 256 is above every class: a leading non-starter has nothing to compose with.
  var lastClass = _ccc(cps[0]) != 0 ? 256 : 0;
  for (var k = 1; k < cps.length; k++) {
    final cp = cps[k];
    final cpClass = _ccc(cp);
    if (lastClass < cpClass || lastClass == 0) {
      final composite = _composePair(out[starter], cp);
      if (composite != null) {
        out[starter] = composite;
        continue;
      }
    }
    if (cpClass == 0) starter = out.length;
    lastClass = cpClass;
    out.add(cp);
  }
  return out;
}

List<int> _nfcCodePoints(Iterable<int> cps) {
  final out = <int>[];
  for (final cp in cps) {
    _decompose(cp, out);
  }
  _reorder(out);
  return _compose(out);
}

bool _isAscii(String s) {
  for (final u in s.codeUnits) {
    if (u > 0x7F) return false;
  }
  return true;
}

/// Normalization Form C with the pinned Unicode data.
String nfc(String s) =>
    _isAscii(s) ? s : String.fromCharCodes(_nfcCodePoints(s.runes));

/// Normalization Form D with the pinned Unicode data.
String nfd(String s) {
  if (_isAscii(s)) return s;
  final out = <int>[];
  for (final cp in s.runes) {
    _decompose(cp, out);
  }
  _reorder(out);
  return String.fromCharCodes(out);
}

final Map<String, String> _cache = {};

/// `NFC(simple_case_fold(NFC(s)))` (spec Appendix B).
String fold(String s) {
  // NFC leaves ASCII alone and its simple case folding is lower-casing.
  if (_isAscii(s)) return s.toLowerCase();
  final hit = _cache[s];
  if (hit != null) return hit;
  final first = _nfcCodePoints(s.runes);
  final result = String.fromCharCodes(
      _nfcCodePoints([for (final cp in first) _simpleFold(cp)]));
  if (_cache.length > 8192) _cache.clear();
  _cache[s] = result;
  return result;
}

/// Full case folding and decomposition, a coarser match than [fold]: ext4 casefold and APFS
/// fold some characters fully (`ß` and `SS`). Used only to pick a stored name among entries that
/// are already known to be the same object.
String looseFold(String s) {
  final out = StringBuffer();
  for (final cp in nfd(s).runes) {
    final full = _fullFolding[cp];
    out.write(full ?? fold(String.fromCharCode(cp)));
  }
  return nfd(out.toString());
}

/// The mappings of status F in CaseFolding.txt (Unicode 15.1.0); every other code point folds
/// like [fold].
const Map<int, String> _fullFolding = {
  0x00DF: '\u{73}\u{73}',
  0x0130: '\u{69}\u{307}',
  0x0149: '\u{2BC}\u{6E}',
  0x01F0: '\u{6A}\u{30C}',
  0x0390: '\u{3B9}\u{308}\u{301}',
  0x03B0: '\u{3C5}\u{308}\u{301}',
  0x0587: '\u{565}\u{582}',
  0x1E96: '\u{68}\u{331}',
  0x1E97: '\u{74}\u{308}',
  0x1E98: '\u{77}\u{30A}',
  0x1E99: '\u{79}\u{30A}',
  0x1E9A: '\u{61}\u{2BE}',
  0x1E9E: '\u{73}\u{73}',
  0x1F50: '\u{3C5}\u{313}',
  0x1F52: '\u{3C5}\u{313}\u{300}',
  0x1F54: '\u{3C5}\u{313}\u{301}',
  0x1F56: '\u{3C5}\u{313}\u{342}',
  0x1F80: '\u{1F00}\u{3B9}',
  0x1F81: '\u{1F01}\u{3B9}',
  0x1F82: '\u{1F02}\u{3B9}',
  0x1F83: '\u{1F03}\u{3B9}',
  0x1F84: '\u{1F04}\u{3B9}',
  0x1F85: '\u{1F05}\u{3B9}',
  0x1F86: '\u{1F06}\u{3B9}',
  0x1F87: '\u{1F07}\u{3B9}',
  0x1F88: '\u{1F00}\u{3B9}',
  0x1F89: '\u{1F01}\u{3B9}',
  0x1F8A: '\u{1F02}\u{3B9}',
  0x1F8B: '\u{1F03}\u{3B9}',
  0x1F8C: '\u{1F04}\u{3B9}',
  0x1F8D: '\u{1F05}\u{3B9}',
  0x1F8E: '\u{1F06}\u{3B9}',
  0x1F8F: '\u{1F07}\u{3B9}',
  0x1F90: '\u{1F20}\u{3B9}',
  0x1F91: '\u{1F21}\u{3B9}',
  0x1F92: '\u{1F22}\u{3B9}',
  0x1F93: '\u{1F23}\u{3B9}',
  0x1F94: '\u{1F24}\u{3B9}',
  0x1F95: '\u{1F25}\u{3B9}',
  0x1F96: '\u{1F26}\u{3B9}',
  0x1F97: '\u{1F27}\u{3B9}',
  0x1F98: '\u{1F20}\u{3B9}',
  0x1F99: '\u{1F21}\u{3B9}',
  0x1F9A: '\u{1F22}\u{3B9}',
  0x1F9B: '\u{1F23}\u{3B9}',
  0x1F9C: '\u{1F24}\u{3B9}',
  0x1F9D: '\u{1F25}\u{3B9}',
  0x1F9E: '\u{1F26}\u{3B9}',
  0x1F9F: '\u{1F27}\u{3B9}',
  0x1FA0: '\u{1F60}\u{3B9}',
  0x1FA1: '\u{1F61}\u{3B9}',
  0x1FA2: '\u{1F62}\u{3B9}',
  0x1FA3: '\u{1F63}\u{3B9}',
  0x1FA4: '\u{1F64}\u{3B9}',
  0x1FA5: '\u{1F65}\u{3B9}',
  0x1FA6: '\u{1F66}\u{3B9}',
  0x1FA7: '\u{1F67}\u{3B9}',
  0x1FA8: '\u{1F60}\u{3B9}',
  0x1FA9: '\u{1F61}\u{3B9}',
  0x1FAA: '\u{1F62}\u{3B9}',
  0x1FAB: '\u{1F63}\u{3B9}',
  0x1FAC: '\u{1F64}\u{3B9}',
  0x1FAD: '\u{1F65}\u{3B9}',
  0x1FAE: '\u{1F66}\u{3B9}',
  0x1FAF: '\u{1F67}\u{3B9}',
  0x1FB2: '\u{1F70}\u{3B9}',
  0x1FB3: '\u{3B1}\u{3B9}',
  0x1FB4: '\u{3AC}\u{3B9}',
  0x1FB6: '\u{3B1}\u{342}',
  0x1FB7: '\u{3B1}\u{342}\u{3B9}',
  0x1FBC: '\u{3B1}\u{3B9}',
  0x1FC2: '\u{1F74}\u{3B9}',
  0x1FC3: '\u{3B7}\u{3B9}',
  0x1FC4: '\u{3AE}\u{3B9}',
  0x1FC6: '\u{3B7}\u{342}',
  0x1FC7: '\u{3B7}\u{342}\u{3B9}',
  0x1FCC: '\u{3B7}\u{3B9}',
  0x1FD2: '\u{3B9}\u{308}\u{300}',
  0x1FD3: '\u{3B9}\u{308}\u{301}',
  0x1FD6: '\u{3B9}\u{342}',
  0x1FD7: '\u{3B9}\u{308}\u{342}',
  0x1FE2: '\u{3C5}\u{308}\u{300}',
  0x1FE3: '\u{3C5}\u{308}\u{301}',
  0x1FE4: '\u{3C1}\u{313}',
  0x1FE6: '\u{3C5}\u{342}',
  0x1FE7: '\u{3C5}\u{308}\u{342}',
  0x1FF2: '\u{1F7C}\u{3B9}',
  0x1FF3: '\u{3C9}\u{3B9}',
  0x1FF4: '\u{3CE}\u{3B9}',
  0x1FF6: '\u{3C9}\u{342}',
  0x1FF7: '\u{3C9}\u{342}\u{3B9}',
  0x1FFC: '\u{3C9}\u{3B9}',
  0xFB00: '\u{66}\u{66}',
  0xFB01: '\u{66}\u{69}',
  0xFB02: '\u{66}\u{6C}',
  0xFB03: '\u{66}\u{66}\u{69}',
  0xFB04: '\u{66}\u{66}\u{6C}',
  0xFB05: '\u{73}\u{74}',
  0xFB06: '\u{73}\u{74}',
  0xFB13: '\u{574}\u{576}',
  0xFB14: '\u{574}\u{565}',
  0xFB15: '\u{574}\u{56B}',
  0xFB16: '\u{57E}\u{576}',
  0xFB17: '\u{574}\u{56D}',
};
