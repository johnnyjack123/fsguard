//! fsguard: a deny-by-default guard for file access.
//!
//! A program registers the directories (or single files) it needs, each with the smallest set of
//! permissions that works, and does all file access through the [`Guard`]. Everything else is
//! refused with an [`Error`] that names a stable [`Code`].
//!
//! ```no_run
//! use fsguard::{Guard, Perms, RootOptions, TreeOptions};
//!
//! let guard = Guard::new();
//! guard.add_root_with(
//!     "/srv/app/data",
//!     RootOptions::new(Perms::READ_WRITE).name("data").deny([".git", "*.key"]),
//! )?;
//! guard.add_root("/srv/app/config.toml", Perms::READ)?;
//!
//! let config = guard.read_to_string("/srv/app/config.toml")?;
//! guard.write("/srv/app/data/state.json", config.as_bytes())?;
//! guard.delete_tree_with("/srv/app/data/cache", TreeOptions { missing_ok: true, ..Default::default() })?;
//! # Ok::<(), fsguard::Error>(())
//! ```
//!
//! The behaviour is defined by the language-neutral specification in the repository
//! (`spec/SPEC.md`); the Python, Node.js, C++, Dart and C# implementations behave the same way.

mod error;
mod fold;
mod guard;
mod json;
#[cfg(target_os = "linux")]
mod landlock;
mod path;
mod pattern;
mod perms;
mod policy;
mod sys;
#[cfg(feature = "testing")]
pub mod testing;
mod unicode_tables;

pub use error::{Code, Error, Op, OpenMode};
pub use fold::fold;
#[doc(hidden)]
pub use fold::fold_code_points;
pub use guard::{
    AppendOptions, Decision, DeleteOptions, DeleteStats, Description, DirEntry, DirOptions, Event,
    Grant, Guard, Metadata, MoveOptions, RootDescription, RootOptions, SandboxStatus, TreeOptions,
    WriteOptions, DEFAULT_MARKER_ID, MARKER,
};
pub use path::safe_join;
pub use perms::Perms;
pub use sys::Kind;

/// Options of [`Guard::copy_with`] (same as [`MoveOptions`]).
pub type CopyOptions = MoveOptions;
/// Options of [`Guard::rename_with`] (same as [`MoveOptions`]).
pub type RenameOptions = MoveOptions;

/// Shorthand for results of guard operations.
pub type Result<T, E = Error> = std::result::Result<T, E>;
