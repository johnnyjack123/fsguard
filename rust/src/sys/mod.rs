//! Platform layer: acts on locations below a trusted base directory without following links in
//! the components below it (spec section 8).

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use self::windows::*;

/// Kind of a directory entry; a link is never followed to determine it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Kind {
    File,
    Dir,
    /// A symbolic link, junction or other name-surrogate reparse point.
    Link,
    /// A FIFO, socket or device file.
    #[default]
    Other,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Dir => "dir",
            Kind::Link => "link",
            Kind::Other => "other",
        }
    }
}

/// Identity of a file-system object (spec 4.4): device and inode on POSIX, volume serial number
/// and file id on Windows.
pub(crate) type Id = (u64, u128);

#[derive(Clone, Debug, Default)]
pub(crate) struct Info {
    pub kind: Kind,
    pub size: u64,
    pub nlink: u64,
    pub modified: Option<SystemTime>,
    pub readonly: bool,
    /// POSIX permission bits (`st_mode & 0o7777`); 0 on Windows.
    pub mode: u32,
    /// POSIX `st_dev`; 0 on Windows.
    pub dev: u64,
    /// Linux `STATX_ATTR_MOUNT_ROOT`.
    pub mount_root: bool,
    /// The identity (spec 4.4): always on POSIX; on Windows from `lstat` and in-place opens only.
    pub id: Option<Id>,
}

/// A location: `base` is trusted (a root or a root's parent), `rel` is walked without links.
/// `base_id`, where known, is the identity the base must still have (spec 8: roots are pinned).
#[derive(Clone, Debug)]
pub(crate) struct Loc {
    pub base: PathBuf,
    pub rel: Vec<OsString>,
    pub base_id: Option<Id>,
}

impl Loc {
    #[cfg_attr(unix, allow(dead_code))]
    pub fn full(&self) -> PathBuf {
        let mut p = self.base.clone();
        for c in &self.rel {
            p.push(c);
        }
        p
    }

    pub fn name(&self) -> &OsStr {
        self.rel
            .last()
            .map(OsString::as_os_str)
            .unwrap_or(OsStr::new(""))
    }

    pub fn child(&self, name: &OsStr) -> Loc {
        let mut rel = self.rel.clone();
        rel.push(name.to_os_string());
        Loc {
            base: self.base.clone(),
            rel,
            base_id: self.base_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Create {
    No,
    /// Exclusively (`O_EXCL`, `CREATE_NEW`): an entry that exists by then is never opened.
    New,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpenSpec {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub create: Create,
    /// Mode of a created file on POSIX (reduced by the umask).
    #[cfg_attr(windows, allow(dead_code))]
    pub mode: u32,
    /// For an in-place modification of an existing file: the identity the decision saw. The
    /// opened file must have it and, once its link count is read, still be at the opened name
    /// (spec 8); otherwise the open fails with a race before a byte changes.
    pub expect: Option<Id>,
}

/// Permission bits of a file written atomically (spec 6.2, 6.3, 10.3).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Mode {
    /// `write`: the replaced file's bits, or `0666` reduced by the umask for a new file.
    Keep,
    /// Copies and backups: the source's bits.
    Exact(#[cfg_attr(windows, allow(dead_code))] u32),
}

/// Marker for "the file system changed between check and use".
#[derive(Debug)]
pub(crate) struct Race(pub &'static str);

impl fmt::Display for Race {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Race {}

pub(crate) fn race(what: &'static str) -> io::Error {
    io::Error::other(Race(what))
}

pub(crate) fn is_race(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<Race>())
}

/// Marker for "the entry is a FIFO, socket or device file" (spec 4.5 step 7), found on a handle.
#[derive(Debug)]
pub(crate) struct Special;

impl fmt::Display for Special {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a FIFO, socket or device file")
    }
}

impl std::error::Error for Special {}

pub(crate) fn special() -> io::Error {
    io::Error::other(Special)
}

pub(crate) fn is_special(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<Special>())
}

pub(crate) fn temp_name(name: &OsStr, tag: &str) -> OsString {
    let mut s = OsString::from(".");
    s.push(name);
    s.push(format!(".fsguard-{}.{tag}", crate::guard::random_hex(8)));
    #[cfg(windows)]
    let len = std::os::windows::ffi::OsStrExt::encode_wide(s.as_os_str()).count();
    #[cfg(unix)]
    let len = std::os::unix::ffi::OsStrExt::as_bytes(s.as_os_str()).len();
    if len > 255 {
        // A name near the length limit leaves no room for the usual temporary name.
        return OsString::from(format!(".fsguard-{}.{tag}", crate::guard::random_hex(16)));
    }
    s
}

pub(crate) fn null_device() -> io::Result<std::fs::File> {
    let p: &Path = if cfg!(windows) {
        Path::new("NUL")
    } else {
        Path::new("/dev/null")
    };
    std::fs::OpenOptions::new().read(true).write(true).open(p)
}
