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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    File,
    Dir,
    /// A symbolic link, junction or other name-surrogate reparse point.
    Link,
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

#[derive(Clone, Debug)]
pub(crate) struct Info {
    pub kind: Kind,
    pub size: u64,
    pub nlink: u64,
    pub modified: Option<SystemTime>,
    pub readonly: bool,
}

/// A location: `base` is trusted (a root or a root's parent), `rel` is walked without links.
#[derive(Clone, Debug)]
pub(crate) struct Loc {
    pub base: PathBuf,
    pub rel: Vec<OsString>,
}

impl Loc {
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

    pub fn sibling(&self, name: &OsStr) -> Loc {
        let mut rel = self.rel.clone();
        rel.pop();
        rel.push(name.to_os_string());
        Loc {
            base: self.base.clone(),
            rel,
        }
    }

    pub fn child(&self, name: &OsStr) -> Loc {
        let mut rel = self.rel.clone();
        rel.push(name.to_os_string());
        Loc {
            base: self.base.clone(),
            rel,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Create {
    No,
    IfMissing,
    New,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpenSpec {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub create: Create,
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

pub(crate) fn temp_name(name: &OsStr, tag: &str) -> OsString {
    let mut s = OsString::from(".");
    s.push(name);
    s.push(format!(".fsguard-{}.{tag}", crate::guard::random_hex(8)));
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
