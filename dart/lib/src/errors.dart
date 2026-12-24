/// Error codes from the specification, section 7, grouped by category.
enum ErrorCategory {
  /// The policy forbids the operation.
  deniedByPolicy,

  /// The path has a shape that is rejected before the file system is touched.
  invalidPath,

  /// A quota, the delete circuit breaker or the ownership marker stopped the call.
  limit,

  /// The operation was allowed but the file system refused or failed it.
  fileSystem,

  /// Races, invalid policies, unsupported features and vetoes.
  other,
}

const Map<String, ErrorCategory> _categories = {
  'outside-roots': ErrorCategory.deniedByPolicy,
  'permission-missing': ErrorCategory.deniedByPolicy,
  'denied-by-pattern': ErrorCategory.deniedByPolicy,
  'link-in-path': ErrorCategory.deniedByPolicy,
  'special-file': ErrorCategory.deniedByPolicy,
  'hard-link': ErrorCategory.deniedByPolicy,
  'proc-path': ErrorCategory.deniedByPolicy,
  'root-protected': ErrorCategory.deniedByPolicy,
  'invalid-path': ErrorCategory.invalidPath,
  'ambiguous-path': ErrorCategory.invalidPath,
  'device-namespace': ErrorCategory.invalidPath,
  'alternate-data-stream': ErrorCategory.invalidPath,
  'trailing-dot-or-space': ErrorCategory.invalidPath,
  'device-name': ErrorCategory.invalidPath,
  'absolute-path': ErrorCategory.invalidPath,
  'parent-reference': ErrorCategory.invalidPath,
  'quota-exceeded': ErrorCategory.limit,
  'delete-limit-exceeded': ErrorCategory.limit,
  'marker-missing': ErrorCategory.limit,
  'not-found': ErrorCategory.fileSystem,
  'already-exists': ErrorCategory.fileSystem,
  'is-a-directory': ErrorCategory.fileSystem,
  'not-a-directory': ErrorCategory.fileSystem,
  'directory-not-empty': ErrorCategory.fileSystem,
  'cross-device': ErrorCategory.fileSystem,
  'io-error': ErrorCategory.fileSystem,
  'race-detected': ErrorCategory.other,
  'invalid-policy': ErrorCategory.other,
  'unsupported': ErrorCategory.other,
  'vetoed': ErrorCategory.other,
};

const Map<String, String> _reasons = {
  'allowed': 'allowed',
  'outside-roots': 'outside the registered roots',
  'permission-missing': 'permission missing',
  'denied-by-pattern': 'matches a deny pattern',
  'link-in-path': 'a link is in the way',
  'special-file': 'a FIFO, socket or device file is in the way',
  'hard-link': 'in-place change of a file with several hard links',
  'proc-path': 'paths through /proc are not allowed',
  'root-protected': 'a registered root cannot be deleted or moved',
  'invalid-path': 'invalid path',
  'ambiguous-path': 'drive-relative or rooted path without a drive',
  'device-namespace': 'device namespace paths are not allowed',
  'alternate-data-stream': 'NTFS alternate data streams are not allowed',
  'trailing-dot-or-space': 'a component ends with a dot or a space',
  'device-name': 'reserved device name',
  'absolute-path': 'absolute path where a relative name is required',
  'parent-reference': "parent reference ('..') where a plain name is required",
  'quota-exceeded': "the root's quota would be exceeded",
  'delete-limit-exceeded': 'the delete limit would be exceeded',
  'marker-missing': 'the directory has no ownership marker',
  'not-found': 'not found',
  'already-exists': 'already exists',
  'is-a-directory': 'is a directory',
  'not-a-directory': 'not a directory',
  'directory-not-empty': 'directory not empty',
  'cross-device': 'source and destination are on different volumes',
  'io-error': 'I/O error',
  'race-detected': 'the file system changed between check and use',
  'invalid-policy': 'invalid policy',
  'unsupported': 'not supported on this platform',
  'vetoed': 'vetoed by the audit hook',
};

/// Every failure of the guard.
///
/// [code] is one of the stable codes of the specification (`outside-roots`,
/// `permission-missing`, `not-found`, …); [path] and [target] are resolved where resolution got
/// that far.
class FsGuardError implements Exception {
  FsGuardError(this.code, this.op, this.path,
      {this.target, this.detail, this.osError});

  final String code;
  final String op;
  final String? path;
  final String? target;

  /// Additional explanation, for people rather than programs.
  final String? detail;

  /// The operating system's error number (errno or Win32 error), when there is one.
  final int? osError;

  ErrorCategory get category => _categories[code] ?? ErrorCategory.other;

  /// `fsguard: <op> <path>: <reason>`.
  String get message {
    var reason = _reasons[code] ?? code;
    if (detail != null && detail!.isNotEmpty) reason = '$reason ($detail)';
    var where = path ?? '';
    if (target != null) where = '$where -> $target';
    return 'fsguard: $op $where: $reason';
  }

  @override
  String toString() => message;
}

/// Internal: a check or a native call failed with a specification code.
class Rejected implements Exception {
  Rejected(this.code, [this.detail, this.path, this.osError]);

  final String code;
  final String? detail;
  final String? path;
  final int? osError;

  @override
  String toString() => 'Rejected($code, $detail, $path)';
}

/// The reason text used in decisions for [code].
String reasonFor(String code) => _reasons[code] ?? code;

/// Every error code of the specification (section 7).
Set<String> get allCodes => _categories.keys.toSet();
