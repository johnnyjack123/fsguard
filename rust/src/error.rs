use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Stable, language-neutral reason codes (spec section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Code {
    /// Only used in [`Decision`](crate::Decision) and [`Event`](crate::Event).
    Allowed,
    OutsideRoots,
    PermissionMissing,
    DeniedByPattern,
    LinkInPath,
    /// The last component is a FIFO, socket or device file (spec 4.5 step 7).
    SpecialFile,
    HardLink,
    ProcPath,
    RootProtected,
    InvalidPath,
    AmbiguousPath,
    DeviceNamespace,
    AlternateDataStream,
    TrailingDotOrSpace,
    DeviceName,
    AbsolutePath,
    ParentReference,
    QuotaExceeded,
    DeleteLimitExceeded,
    MarkerMissing,
    NotFound,
    AlreadyExists,
    IsADirectory,
    NotADirectory,
    DirectoryNotEmpty,
    CrossDevice,
    IoError,
    RaceDetected,
    InvalidPolicy,
    Unsupported,
    /// The audit hook refused the operation (Rust-specific; other bindings propagate the hook's
    /// own exception).
    Vetoed,
}

impl Code {
    /// The kebab-case code used by every fsguard implementation.
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Allowed => "allowed",
            Code::OutsideRoots => "outside-roots",
            Code::PermissionMissing => "permission-missing",
            Code::DeniedByPattern => "denied-by-pattern",
            Code::LinkInPath => "link-in-path",
            Code::SpecialFile => "special-file",
            Code::HardLink => "hard-link",
            Code::ProcPath => "proc-path",
            Code::RootProtected => "root-protected",
            Code::InvalidPath => "invalid-path",
            Code::AmbiguousPath => "ambiguous-path",
            Code::DeviceNamespace => "device-namespace",
            Code::AlternateDataStream => "alternate-data-stream",
            Code::TrailingDotOrSpace => "trailing-dot-or-space",
            Code::DeviceName => "device-name",
            Code::AbsolutePath => "absolute-path",
            Code::ParentReference => "parent-reference",
            Code::QuotaExceeded => "quota-exceeded",
            Code::DeleteLimitExceeded => "delete-limit-exceeded",
            Code::MarkerMissing => "marker-missing",
            Code::NotFound => "not-found",
            Code::AlreadyExists => "already-exists",
            Code::IsADirectory => "is-a-directory",
            Code::NotADirectory => "not-a-directory",
            Code::DirectoryNotEmpty => "directory-not-empty",
            Code::CrossDevice => "cross-device",
            Code::IoError => "io-error",
            Code::RaceDetected => "race-detected",
            Code::InvalidPolicy => "invalid-policy",
            Code::Unsupported => "unsupported",
            Code::Vetoed => "vetoed",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Code::Allowed => "allowed",
            Code::OutsideRoots => "outside the registered roots",
            Code::PermissionMissing => "permission missing",
            Code::DeniedByPattern => "matches a deny pattern",
            Code::LinkInPath => "the last component is a link",
            Code::SpecialFile => "a FIFO, socket or device file",
            Code::HardLink => "file has several hard links; in-place modification refused",
            Code::ProcPath => "paths through /proc are not allowed",
            Code::RootProtected => "a registered root cannot be deleted or moved",
            Code::InvalidPath => "invalid path",
            Code::AmbiguousPath => "drive-relative or rooted path without drive",
            Code::DeviceNamespace => "device namespace paths are not allowed",
            Code::AlternateDataStream => "NTFS alternate data streams are not allowed",
            Code::TrailingDotOrSpace => "a component ends with a dot or a space",
            Code::DeviceName => "reserved device name",
            Code::AbsolutePath => "absolute path where a relative name was expected",
            Code::ParentReference => "parent reference '..' in an untrusted name",
            Code::QuotaExceeded => "quota exceeded",
            Code::DeleteLimitExceeded => "delete limit exceeded",
            Code::MarkerMissing => "ownership marker missing",
            Code::NotFound => "not found",
            Code::AlreadyExists => "already exists",
            Code::IsADirectory => "is a directory",
            Code::NotADirectory => "not a directory",
            Code::DirectoryNotEmpty => "directory not empty",
            Code::CrossDevice => "source and destination are on different volumes",
            Code::IoError => "I/O error",
            Code::RaceDetected => "the file system changed between check and use",
            Code::InvalidPolicy => "invalid policy",
            Code::Unsupported => "unsupported on this platform",
            Code::Vetoed => "vetoed by the audit hook",
        }
    }

    /// Whether the code is a policy denial (the operation was not attempted).
    pub fn is_denial(self) -> bool {
        matches!(
            self,
            Code::OutsideRoots
                | Code::PermissionMissing
                | Code::DeniedByPattern
                | Code::LinkInPath
                | Code::SpecialFile
                | Code::HardLink
                | Code::ProcPath
                | Code::RootProtected
        )
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Code {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        ALL_CODES
            .iter()
            .copied()
            .find(|c| c.as_str() == s)
            .ok_or(())
    }
}

const ALL_CODES: &[Code] = &[
    Code::Allowed,
    Code::OutsideRoots,
    Code::PermissionMissing,
    Code::DeniedByPattern,
    Code::LinkInPath,
    Code::SpecialFile,
    Code::HardLink,
    Code::ProcPath,
    Code::RootProtected,
    Code::InvalidPath,
    Code::AmbiguousPath,
    Code::DeviceNamespace,
    Code::AlternateDataStream,
    Code::TrailingDotOrSpace,
    Code::DeviceName,
    Code::AbsolutePath,
    Code::ParentReference,
    Code::QuotaExceeded,
    Code::DeleteLimitExceeded,
    Code::MarkerMissing,
    Code::NotFound,
    Code::AlreadyExists,
    Code::IsADirectory,
    Code::NotADirectory,
    Code::DirectoryNotEmpty,
    Code::CrossDevice,
    Code::IoError,
    Code::RaceDetected,
    Code::InvalidPolicy,
    Code::Unsupported,
    Code::Vetoed,
];

/// Modes of [`Guard::open`](crate::Guard::open).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpenMode {
    /// `r`: read; the file must exist.
    Read,
    /// `w`: truncate or create.
    Write,
    /// `a`: append; create if missing.
    Append,
    /// `x`: create; the file must not exist.
    CreateNew,
    /// `r+`: read and write; the file must exist.
    ReadWrite,
}

impl OpenMode {
    pub fn as_str(self) -> &'static str {
        match self {
            OpenMode::Read => "r",
            OpenMode::Write => "w",
            OpenMode::Append => "a",
            OpenMode::CreateNew => "x",
            OpenMode::ReadWrite => "r+",
        }
    }

    pub(crate) fn writes(self) -> bool {
        !matches!(self, OpenMode::Read)
    }
}

impl FromStr for OpenMode {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        Ok(match s.replace('b', "").as_str() {
            "r" => OpenMode::Read,
            "w" => OpenMode::Write,
            "a" => OpenMode::Append,
            "x" => OpenMode::CreateNew,
            "r+" | "+r" => OpenMode::ReadWrite,
            _ => return Err(()),
        })
    }
}

/// Operation names used in errors, events and decisions (spec section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Op {
    Read,
    Write,
    Append,
    CreateDir,
    ListDir,
    Metadata,
    Exists,
    Copy,
    Rename,
    DeleteFile,
    DeleteDir,
    DeleteTree,
    Open(OpenMode),
    TempFile,
    TempDir,
    SafeJoin,
    Canonical,
    AddRoot,
    RemoveRoot,
    Grant,
    LoadPolicy,
    KernelSandbox,
    /// The test helper of spec section 13.
    CheckConfinement,
}

impl Op {
    /// The operation name used in errors and events (`open` for every mode).
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Read => "read",
            Op::Write => "write",
            Op::Append => "append",
            Op::CreateDir => "create_dir",
            Op::ListDir => "list_dir",
            Op::Metadata => "metadata",
            Op::Exists => "exists",
            Op::Copy => "copy",
            Op::Rename => "rename",
            Op::DeleteFile => "delete_file",
            Op::DeleteDir => "delete_dir",
            Op::DeleteTree => "delete_tree",
            Op::Open(_) => "open",
            Op::TempFile => "temp_file",
            Op::TempDir => "temp_dir",
            Op::SafeJoin => "safe_join",
            Op::Canonical => "canonical",
            Op::AddRoot => "add_root",
            Op::RemoveRoot => "remove_root",
            Op::Grant => "grant",
            Op::LoadPolicy => "load_policy",
            Op::KernelSandbox => "kernel_sandbox",
            Op::CheckConfinement => "check_confinement",
        }
    }

    /// The name `explain` uses: like [`as_str`](Op::as_str), but `open:<mode>` for opens.
    pub fn decision_name(self) -> String {
        match self {
            Op::Open(m) => format!("open:{}", m.as_str()),
            other => other.as_str().to_string(),
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Op {
    type Err = ();
    /// Parses spec names, including `open:r`, `open:w`, `open:a`, `open:x` and `open:r+`.
    fn from_str(s: &str) -> Result<Self, ()> {
        if let Some(mode) = s.strip_prefix("open:") {
            return Ok(Op::Open(mode.parse()?));
        }
        Ok(match s {
            "read" | "read_text" => Op::Read,
            "write" => Op::Write,
            "append" => Op::Append,
            "create_dir" => Op::CreateDir,
            "list_dir" => Op::ListDir,
            "metadata" => Op::Metadata,
            "exists" => Op::Exists,
            "copy" => Op::Copy,
            "rename" => Op::Rename,
            "delete_file" => Op::DeleteFile,
            "delete_dir" => Op::DeleteDir,
            "delete_tree" => Op::DeleteTree,
            "open" => Op::Open(OpenMode::Read),
            "temp_file" => Op::TempFile,
            "temp_dir" => Op::TempDir,
            "safe_join" => Op::SafeJoin,
            "canonical" => Op::Canonical,
            "add_root" => Op::AddRoot,
            "remove_root" => Op::RemoveRoot,
            "grant" => Op::Grant,
            "load_policy" => Op::LoadPolicy,
            "kernel_sandbox" => Op::KernelSandbox,
            "check_confinement" => Op::CheckConfinement,
            _ => return Err(()),
        })
    }
}

/// The single error type of fsguard: a code, the operation, the path(s) and the cause.
#[derive(Debug)]
pub struct Error {
    code: Code,
    op: Op,
    path: PathBuf,
    target: Option<PathBuf>,
    detail: Option<String>,
    source: Option<io::Error>,
    /// Boxed to keep `Result<_, Error>` small.
    resolved: Option<Box<ResolvedPaths>>,
}

/// The resolved paths `C` where resolution got that far, for events and `explain` only: errors
/// show the normalized paths (spec 7).
#[derive(Debug, Default)]
struct ResolvedPaths {
    path: Option<PathBuf>,
    target: Option<PathBuf>,
    /// The error is about the destination of `copy` or `rename`.
    dest_side: bool,
}

impl Error {
    pub(crate) fn new(code: Code, op: Op, path: impl Into<PathBuf>) -> Self {
        Error {
            code,
            op,
            path: path.into(),
            target: None,
            detail: None,
            source: None,
            resolved: None,
        }
    }

    pub(crate) fn with_resolved(mut self, c: &Path) -> Self {
        self.resolved.get_or_insert_with(Default::default).path = Some(c.to_path_buf());
        self
    }

    /// The paths an event or `explain` shows: the resolved ones, but the normalized path for a
    /// path denied by a pattern or rejected before resolution (spec 6.7, 9.1).
    pub(crate) fn shown(&self) -> (PathBuf, Option<PathBuf>) {
        let denied = self.code == Code::DeniedByPattern;
        let r = self.resolved.as_deref();
        let rpath = r.and_then(|r| r.path.clone());
        let rtarget = r.and_then(|r| r.target.clone());
        if r.is_some_and(|r| r.dest_side) {
            let target = if denied {
                self.target.clone()
            } else {
                rtarget.or_else(|| self.target.clone())
            };
            (rpath.unwrap_or_else(|| self.path.clone()), target)
        } else {
            let path = if denied {
                self.path.clone()
            } else {
                rpath.unwrap_or_else(|| self.path.clone())
            };
            (path, self.target.clone())
        }
    }

    pub(crate) fn with_target(mut self, target: Option<&Path>) -> Self {
        self.target = target.map(Path::to_path_buf);
        self
    }

    pub(crate) fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub(crate) fn with_source(mut self, source: io::Error) -> Self {
        self.source = Some(source);
        self
    }

    pub(crate) fn io(op: Op, path: &Path, target: Option<&Path>, err: io::Error) -> Self {
        Error::new(code_for_io(&err), op, path)
            .with_target(target)
            .with_source(err)
    }

    /// Turns an error about the destination of `copy` or `rename` into one about the call.
    pub(crate) fn into_target_of(mut self, src_n: &Path, src_c: &Path) -> Self {
        self.target = Some(std::mem::replace(&mut self.path, src_n.to_path_buf()));
        let r = self.resolved.get_or_insert_with(Default::default);
        r.target = r.path.replace(src_c.to_path_buf());
        r.dest_side = true;
        self
    }

    pub(crate) fn policy(op: Op, path: impl Into<PathBuf>, detail: impl Into<String>) -> Self {
        Error::new(Code::InvalidPolicy, op, path).with_detail(detail)
    }

    /// The reason code.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The operation that failed.
    pub fn op(&self) -> Op {
        self.op
    }

    /// The path the operation was about: the normalized path of the call (spec 4.2), never the
    /// resolved one, so a message never reveals a link's target or a denied entry's spelling.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The second path of `copy` and `rename`.
    pub fn target(&self) -> Option<&Path> {
        self.target.as_deref()
    }

    /// Extra detail (for example which permission is missing).
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fsguard: {} {}", self.op.as_str(), self.path.display())?;
        if let Some(t) = &self.target {
            write!(f, " -> {}", t.display())?;
        }
        write!(f, ": {}", self.code.reason())?;
        if let Some(d) = &self.detail {
            write!(f, " ({d})")?;
        }
        if let Some(s) = &self.source {
            write!(f, ": {s}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match e.code {
            c if c.is_denial() => io::ErrorKind::PermissionDenied,
            Code::InvalidPath
            | Code::AmbiguousPath
            | Code::DeviceNamespace
            | Code::AlternateDataStream
            | Code::TrailingDotOrSpace
            | Code::DeviceName
            | Code::AbsolutePath
            | Code::ParentReference
            | Code::InvalidPolicy => io::ErrorKind::InvalidInput,
            Code::NotFound => io::ErrorKind::NotFound,
            Code::AlreadyExists => io::ErrorKind::AlreadyExists,
            Code::IsADirectory => io::ErrorKind::IsADirectory,
            Code::NotADirectory => io::ErrorKind::NotADirectory,
            Code::DirectoryNotEmpty => io::ErrorKind::DirectoryNotEmpty,
            Code::CrossDevice => io::ErrorKind::CrossesDevices,
            Code::QuotaExceeded => io::ErrorKind::QuotaExceeded,
            Code::Unsupported => io::ErrorKind::Unsupported,
            Code::DeleteLimitExceeded | Code::MarkerMissing | Code::Vetoed => {
                io::ErrorKind::PermissionDenied
            }
            _ => match &e.source {
                Some(s) => s.kind(),
                None => io::ErrorKind::Other,
            },
        };
        io::Error::new(kind, e)
    }
}

pub(crate) fn code_for_io(err: &io::Error) -> Code {
    if crate::sys::is_race(err) {
        return Code::RaceDetected;
    }
    if crate::sys::is_special(err) {
        return Code::SpecialFile;
    }
    match err.kind() {
        io::ErrorKind::NotFound => return Code::NotFound,
        io::ErrorKind::AlreadyExists => return Code::AlreadyExists,
        io::ErrorKind::IsADirectory => return Code::IsADirectory,
        io::ErrorKind::NotADirectory => return Code::NotADirectory,
        io::ErrorKind::DirectoryNotEmpty => return Code::DirectoryNotEmpty,
        io::ErrorKind::CrossesDevices => return Code::CrossDevice,
        _ => {}
    }
    match err.raw_os_error() {
        #[cfg(unix)]
        Some(libc::ELOOP) => Code::RaceDetected,
        #[cfg(unix)]
        Some(libc::ENOTEMPTY) => Code::DirectoryNotEmpty,
        #[cfg(unix)]
        Some(libc::EXDEV) => Code::CrossDevice,
        #[cfg(windows)]
        Some(145) => Code::DirectoryNotEmpty, // ERROR_DIR_NOT_EMPTY
        #[cfg(windows)]
        Some(17) => Code::CrossDevice, // ERROR_NOT_SAME_DEVICE
        #[cfg(windows)]
        Some(267) => Code::NotADirectory, // ERROR_DIRECTORY
        #[cfg(windows)]
        Some(2) | Some(3) => Code::NotFound,
        #[cfg(windows)]
        Some(80) | Some(183) => Code::AlreadyExists,
        _ => Code::IoError,
    }
}
