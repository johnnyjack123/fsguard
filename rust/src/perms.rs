use std::fmt;
use std::ops::{BitOr, BitOrAssign};
use std::str::FromStr;

/// A set of permissions (spec section 3).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Perms(u8);

impl Perms {
    /// Read file contents, list directories, query metadata and existence.
    pub const READ: Perms = Perms(1);
    /// Create files and directories that do not exist yet.
    pub const CREATE: Perms = Perms(2);
    /// Change the contents of existing files.
    pub const MODIFY: Perms = Perms(4);
    /// Delete files, links and directories.
    pub const DELETE: Perms = Perms(8);
    /// Move or rename an entry away from its current location.
    pub const RENAME: Perms = Perms(16);
    /// No permission at all.
    pub const NONE: Perms = Perms(0);
    /// Preset: `{read}`.
    pub const READ_ONLY: Perms = Perms::READ;
    /// Preset: `{read, create, modify, delete, rename}`.
    pub const READ_WRITE: Perms = Perms(31);

    const NAMES: [(Perms, &'static str); 5] = [
        (Perms::READ, "read"),
        (Perms::CREATE, "create"),
        (Perms::MODIFY, "modify"),
        (Perms::DELETE, "delete"),
        (Perms::RENAME, "rename"),
    ];

    /// Whether every permission in `other` is also in `self`.
    pub fn contains(self, other: Perms) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Permission names in canonical order (`read, create, modify, delete, rename`).
    pub fn names(self) -> Vec<&'static str> {
        Perms::NAMES
            .iter()
            .filter(|(p, _)| self.contains(*p))
            .map(|(_, n)| *n)
            .collect()
    }

    /// Parses one permission name.
    pub fn from_name(name: &str) -> Option<Perms> {
        Perms::NAMES
            .iter()
            .find(|(_, n)| *n == name)
            .map(|(p, _)| *p)
    }

    pub(crate) fn bits(self) -> u8 {
        self.0
    }

    pub(crate) fn minus(self, other: Perms) -> Perms {
        Perms(self.0 & !other.0)
    }
}

impl BitOr for Perms {
    type Output = Perms;
    fn bitor(self, rhs: Perms) -> Perms {
        Perms(self.0 | rhs.0)
    }
}

impl BitOrAssign for Perms {
    fn bitor_assign(&mut self, rhs: Perms) {
        self.0 |= rhs.0;
    }
}

impl fmt::Debug for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Perms({})", self.names().join("|"))
    }
}

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        f.write_str(&self.names().join(", "))
    }
}

impl FromStr for Perms {
    type Err = ();
    /// Accepts `read-only`, `read-write`, or permission names separated by `,` or `|`.
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "read-only" => return Ok(Perms::READ_ONLY),
            "read-write" => return Ok(Perms::READ_WRITE),
            _ => {}
        }
        let mut p = Perms::NONE;
        for part in s.split([',', '|']).map(str::trim).filter(|x| !x.is_empty()) {
            p |= Perms::from_name(part).ok_or(())?;
        }
        Ok(p)
    }
}
