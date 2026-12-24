export {
  Guard,
  MARKER_NAME,
  type AppendOptions,
  type CreateDirOptions,
  type Decision,
  type DeleteOptions,
  type DeleteStats,
  type DeleteTreeOptions,
  type DirEntry,
  type EntryKind,
  type EventHook,
  type ExplainOp,
  type Grant,
  type GuardDescription,
  type GuardEvent,
  type GuardOptions,
  type Metadata,
  type OpenMode,
  type OverwriteOptions,
  type RootDescription,
  type RootInfo,
  type RootOptions,
  type SandboxReport,
  type WriteOptions,
} from './guard.js';
export {
  ERROR_CODES,
  FsGuardError,
  describeCode,
  type DecisionCode,
  type ErrorCode,
  type FsGuardErrorOptions,
  type Op,
} from './errors.js';
export { ALL_PERMS, Perm, READ_ONLY, READ_WRITE, type PermsInput } from './perms.js';
export { safeJoin } from './paths.js';
export { expandVariables } from './policy.js';
