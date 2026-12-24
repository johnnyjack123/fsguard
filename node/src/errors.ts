/** Every error code of the specification (section 7). */
export const ERROR_CODES = [
  'outside-roots',
  'permission-missing',
  'denied-by-pattern',
  'link-in-path',
  'special-file',
  'hard-link',
  'proc-path',
  'root-protected',
  'invalid-path',
  'ambiguous-path',
  'device-namespace',
  'alternate-data-stream',
  'trailing-dot-or-space',
  'device-name',
  'absolute-path',
  'parent-reference',
  'quota-exceeded',
  'delete-limit-exceeded',
  'marker-missing',
  'not-found',
  'already-exists',
  'is-a-directory',
  'not-a-directory',
  'directory-not-empty',
  'cross-device',
  'io-error',
  'race-detected',
  'invalid-policy',
  'unsupported',
  'vetoed',
] as const;

/** A stable, language-neutral error code such as `outside-roots`. */
export type ErrorCode = (typeof ERROR_CODES)[number];

/** `allowed` or the error code an operation would fail with. */
export type DecisionCode = ErrorCode | 'allowed';

/** Operation names used in errors, decisions and audit events. */
export type Op =
  | 'read'
  | 'write'
  | 'append'
  | 'create_dir'
  | 'list_dir'
  | 'metadata'
  | 'exists'
  | 'copy'
  | 'rename'
  | 'delete_file'
  | 'delete_dir'
  | 'delete_tree'
  | 'open'
  | 'temp_file'
  | 'temp_dir'
  | 'safe_join'
  | 'canonical'
  | 'add_root'
  | 'remove_root'
  | 'grant'
  | 'load_policy'
  | 'kernel_sandbox';

const REASONS: Record<ErrorCode, string> = {
  'outside-roots': 'outside the registered roots',
  'permission-missing': 'the root does not grant the required permission',
  'denied-by-pattern': 'matches a deny pattern',
  'link-in-path': 'the last component is a link',
  'special-file': 'not a regular file, directory or link (a FIFO, socket or device)',
  'hard-link': 'in-place change of a file with several hard links',
  'proc-path': 'paths through /proc are not allowed',
  'root-protected': 'a registered root cannot be deleted or moved',
  'invalid-path': 'invalid path',
  'ambiguous-path': 'drive-relative or rooted path without a drive',
  'device-namespace': 'device namespace path',
  'alternate-data-stream': 'NTFS alternate data stream',
  'trailing-dot-or-space': 'component ends with a dot or space',
  'device-name': 'reserved device name',
  'absolute-path': 'absolute path where a relative name was expected',
  'parent-reference': 'parent reference (..)',
  'quota-exceeded': 'the root quota would be exceeded',
  'delete-limit-exceeded': 'more entries or bytes than the delete limit allows',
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
  unsupported: 'not supported',
  vetoed: 'vetoed by the audit hook',
};

/** Human-readable explanation of an error code. */
export function describeCode(code: DecisionCode): string {
  return code === 'allowed' ? 'allowed' : REASONS[code];
}

/** Options for {@link FsGuardError}. */
export interface FsGuardErrorOptions {
  /** Second path of a two-path operation. */
  target?: string | undefined;
  /** The path the failure concerns, if it is the target. Defaults to `path`. */
  failing?: string | undefined;
  /** Replaces the default reason text. */
  detail?: string | undefined;
  /** The underlying error, usually a Node.js system error. */
  cause?: unknown;
}

/**
 * The single error type of fsguard. `code` is a stable kebab-case code from the specification;
 * for file-system failures `errno` carries the original Node.js code (`ENOENT`, …).
 */
export class FsGuardError extends Error {
  readonly code: ErrorCode;
  readonly op: Op;
  readonly path: string;
  readonly target: string | undefined;
  readonly errno: string | undefined;

  constructor(code: ErrorCode, op: Op, path: string, options: FsGuardErrorOptions = {}) {
    const failing = options.failing ?? path;
    const reason = options.detail ?? REASONS[code];
    super(`fsguard: ${op} ${failing}: ${reason}`, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'FsGuardError';
    this.code = code;
    this.op = op;
    this.path = path;
    this.target = options.target;
    const errno = (options.cause as NodeJS.ErrnoException | undefined)?.code;
    this.errno = typeof errno === 'string' ? errno : undefined;
  }
}

const ERRNO_CODES: Record<string, ErrorCode> = {
  ENOENT: 'not-found',
  EEXIST: 'already-exists',
  EISDIR: 'is-a-directory',
  ENOTDIR: 'not-a-directory',
  ENOTEMPTY: 'directory-not-empty',
  EXDEV: 'cross-device',
  ELOOP: 'link-in-path',
  // FreeBSD and macOS report a symlink opened with O_NOFOLLOW as EMLINK or EFTYPE.
  EMLINK: 'link-in-path',
  EFTYPE: 'link-in-path',
};

/** Maps a Node.js system error to an {@link FsGuardError}. */
export function fromSystemError(
  error: unknown,
  op: Op,
  path: string,
  options: Omit<FsGuardErrorOptions, 'cause' | 'detail'> = {},
): FsGuardError {
  if (error instanceof FsGuardError) {
    return error;
  }
  const errno = (error as NodeJS.ErrnoException | undefined)?.code;
  const code = (typeof errno === 'string' && ERRNO_CODES[errno]) || 'io-error';
  const detail = code === 'io-error' && error instanceof Error ? `I/O error: ${error.message}` : undefined;
  return new FsGuardError(code, op, path, { ...options, detail, cause: error });
}
