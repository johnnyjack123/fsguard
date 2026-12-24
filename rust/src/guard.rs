use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Code, Error, Op};
use crate::fold::{fold_os, units_of_str};
use crate::path;
use crate::pattern::Pattern;
use crate::perms::Perms;
use crate::policy;
use crate::sys::{self, Id, Kind, Loc};

mod decide;
mod ops;

/// Name of the ownership marker file (spec 10.2).
pub const MARKER: &str = ".fsguard-owned";

/// The marker id of a guard that sets none (spec 10.2).
pub const DEFAULT_MARKER_ID: &str = "fsguard";

const DEFAULT_MAX_DELETE_FILES: u64 = 10_000;
const DEFAULT_MAX_DELETE_BYTES: u64 = 1 << 30;

/// Options of a registered root (spec section 2). Least privilege: the default is read-only.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RootOptions {
    pub perms: Perms,
    pub name: Option<String>,
    pub deny: Vec<String>,
    pub quota_bytes: Option<u64>,
    pub create: bool,
    pub backup: bool,
    /// Allow the root to be a file-system root (`/`, `C:\`).
    pub allow_filesystem_root: bool,
}

impl Default for RootOptions {
    fn default() -> Self {
        RootOptions::new(Perms::READ_ONLY)
    }
}

impl RootOptions {
    pub fn new(perms: Perms) -> Self {
        RootOptions {
            perms,
            name: None,
            deny: Vec::new(),
            quota_bytes: None,
            create: false,
            backup: false,
            allow_filesystem_root: false,
        }
    }

    /// Unique name used in errors, events and [`Guard::remove_root`].
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Glob patterns below the root that are never touched (spec section 5).
    pub fn deny<I, S>(mut self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.deny.extend(patterns.into_iter().map(Into::into));
        self
    }

    pub fn quota_bytes(mut self, bytes: u64) -> Self {
        self.quota_bytes = Some(bytes);
        self
    }

    /// Create the directory (and missing parents) at registration.
    pub fn create(mut self, create: bool) -> Self {
        self.create = create;
        self
    }

    /// Keep `<file>.bak` before `write` overwrites a file.
    pub fn backup(mut self, backup: bool) -> Self {
        self.backup = backup;
        self
    }

    /// Allow a file-system root (`/`, a drive root) as the root's path.
    pub fn allow_filesystem_root(mut self, allow: bool) -> Self {
        self.allow_filesystem_root = allow;
        self
    }
}

/// Options of [`Guard::write_with`].
#[derive(Clone, Copy, Debug)]
pub struct WriteOptions {
    pub atomic: bool,
    pub overwrite: bool,
    pub create_parents: bool,
    /// `None` uses the root's setting.
    pub backup: Option<bool>,
    pub fsync: bool,
}

impl Default for WriteOptions {
    fn default() -> Self {
        WriteOptions {
            atomic: true,
            overwrite: true,
            create_parents: false,
            backup: None,
            fsync: true,
        }
    }
}

/// Options of [`Guard::append_with`].
#[derive(Clone, Copy, Debug)]
pub struct AppendOptions {
    pub create: bool,
}

impl Default for AppendOptions {
    fn default() -> Self {
        AppendOptions { create: true }
    }
}

/// Options of [`Guard::create_dir_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DirOptions {
    pub parents: bool,
    pub exist_ok: bool,
    /// Write the ownership marker into the new directory (spec 10.2).
    pub marker: bool,
}

/// Options of [`Guard::copy_with`] and [`Guard::rename_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct MoveOptions {
    pub overwrite: bool,
}

/// Options of [`Guard::delete_file_with`] and [`Guard::delete_dir_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DeleteOptions {
    /// Delete for real even when a trash directory is configured.
    pub permanent: bool,
}

/// Options of [`Guard::delete_tree_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct TreeOptions {
    pub max_files: Option<u64>,
    pub max_bytes: Option<u64>,
    pub require_marker: Option<bool>,
    pub contents_only: bool,
    pub missing_ok: bool,
    pub permanent: bool,
}

/// What `delete_tree` deleted (or would delete in dry-run mode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeleteStats {
    /// Non-directory entries (files, links, others).
    pub files: u64,
    pub dirs: u64,
    /// Sizes of regular files.
    pub bytes: u64,
}

/// Result of [`Guard::metadata`]; a final link is not followed.
#[derive(Clone, Debug)]
pub struct Metadata {
    pub kind: Kind,
    /// Size of a regular file; 0 for everything else.
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub readonly: bool,
}

/// One entry of [`Guard::list_dir`].
#[derive(Clone, Debug)]
pub struct DirEntry {
    /// The stored name.
    pub name: OsString,
    /// The `path` argument exactly as passed, joined with `name` (spec 6.1).
    pub path: PathBuf,
    pub kind: Kind,
}

/// Result of [`Guard::explain`].
#[derive(Clone, Debug)]
pub struct Decision {
    pub allowed: bool,
    pub code: Code,
    pub op: Op,
    pub path: PathBuf,
    pub target: Option<PathBuf>,
    pub root: Option<String>,
    pub required: Vec<&'static str>,
    pub granted: Vec<&'static str>,
    pub message: String,
}

/// Passed to the audit hook once per operation, after the decision and before acting.
#[derive(Clone, Debug)]
pub struct Event {
    pub op: Op,
    pub path: PathBuf,
    pub target: Option<PathBuf>,
    pub allowed: bool,
    pub code: Code,
    pub root: Option<String>,
    pub dry_run: bool,
}

/// Result of [`Guard::apply_kernel_sandbox`].
#[derive(Clone, Debug)]
pub struct SandboxStatus {
    pub applied: bool,
    /// Landlock ABI version when applied.
    pub abi: u32,
    pub reason: String,
}

/// One root of [`Description`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RootDescription {
    pub name: String,
    /// The canonical path.
    pub path: PathBuf,
    /// [`Kind::Dir`] or [`Kind::File`].
    pub kind: Kind,
    pub perms: Perms,
    /// The root's own deny patterns (without the global ones).
    pub deny: Vec<String>,
    pub quota_bytes: Option<u64>,
    pub backup: bool,
    /// Registered through [`Guard::grant`].
    pub grant: bool,
}

/// The configuration of a guard (spec section 2, [`Guard::describe`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Description {
    /// The roots in registration order.
    pub roots: Vec<RootDescription>,
    pub dry_run: bool,
    pub marker_id: String,
    pub require_marker: bool,
    pub max_delete_files: u64,
    pub max_delete_bytes: u64,
    /// The canonical path of the trash directory.
    pub trash_dir: Option<PathBuf>,
    /// The temp root, if [`Guard::enable_temp`] created one.
    pub temp: Option<PathBuf>,
    /// Deny patterns that apply to every root.
    pub deny: Vec<String>,
}

type Hook = Arc<dyn Fn(&Event) -> Result<(), String> + Send + Sync>;

#[derive(Debug)]
pub(crate) struct Root {
    name: String,
    /// The canonical path `R`.
    path: PathBuf,
    prefix_folded: Vec<u32>,
    comps: Vec<OsString>,
    folded: Vec<Vec<u32>>,
    is_file: bool,
    /// A directory root's identity, or a file root's parent directory's.
    id: Id,
    /// A file root's stored name.
    file_name: Option<OsString>,
    perms: Perms,
    deny: Vec<Pattern>,
    grant: bool,
    quota: Option<u64>,
    backup: bool,
    usage: Mutex<Option<u64>>,
}

impl Root {
    fn depth(&self) -> usize {
        self.comps.len()
    }

    /// Whether the root's canonical path lies strictly below `prefix` + `comps` under the
    /// lenient comparison (spec 4.5 step 5).
    fn lies_below(&self, prefix_folded: &[u32], folded: &[Vec<u32>]) -> bool {
        self.folded.len() > folded.len()
            && self.prefix_folded == prefix_folded
            && self.folded.iter().zip(folded).all(|(a, b)| a == b)
    }
}

#[derive(Clone)]
struct Options {
    dry_run: bool,
    require_marker: bool,
    max_delete_files: u64,
    max_delete_bytes: u64,
    /// The canonical path of the trash directory.
    trash_dir: Option<PathBuf>,
    marker_id: String,
}

#[derive(Clone)]
struct Policy {
    roots: Vec<Arc<Root>>,
    global_deny: Vec<Pattern>,
    opts: Options,
    hook: Option<Hook>,
}

impl Policy {
    fn any_patterns(&self) -> bool {
        !self.global_deny.is_empty() || self.roots.iter().any(|r| !r.deny.is_empty())
    }

    fn marker_content(&self) -> Vec<u8> {
        format!("fsguard-owned:{}\n", self.opts.marker_id).into_bytes()
    }
}

struct Inner {
    policy: RwLock<Arc<Policy>>,
    temp: Mutex<Option<PathBuf>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(mut t) = self.temp.lock() {
            if let Some(p) = t.take() {
                let _ = remove_tree_unchecked(&p);
            }
        }
    }
}

/// The file-system guard. Deny by default: a guard without roots allows nothing.
///
/// Cheap to clone; clones share roots, options and the audit hook.
///
/// ```no_run
/// use fsguard::{Guard, Perms, RootOptions};
/// let guard = Guard::new();
/// guard.add_root_with("/srv/app/data", RootOptions::new(Perms::READ_WRITE).deny([".git"]))?;
/// guard.write("/srv/app/data/state.json", b"{}")?;
/// # Ok::<(), fsguard::Error>(())
/// ```
#[derive(Clone)]
pub struct Guard {
    inner: Arc<Inner>,
}

impl Default for Guard {
    fn default() -> Self {
        Guard::new()
    }
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pol = self.policy();
        f.debug_struct("Guard")
            .field(
                "roots",
                &pol.roots
                    .iter()
                    .map(|r| (&r.name, &r.path, r.perms))
                    .collect::<Vec<_>>(),
            )
            .field("dry_run", &pol.opts.dry_run)
            .finish()
    }
}

/// A scoped grant; revoked when dropped (spec 10.1).
#[derive(Debug)]
pub struct Grant {
    guard: Guard,
    name: String,
    active: bool,
}

impl Grant {
    /// The root name of the grant.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Unregisters the grant now.
    pub fn revoke(mut self) {
        self.release();
    }

    fn release(&mut self) {
        if self.active {
            self.active = false;
            let _ = self.guard.remove_root(&self.name);
        }
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.release();
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn random_hex(len: usize) -> String {
    let mut out = String::new();
    while out.len() < len {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        h.write_u32(std::process::id());
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out.truncate(len);
    out
}

fn utc_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The location of an entry addressed through its parent (used for roots themselves).
fn entry_loc(p: &Path, parent_id: Option<Id>) -> Loc {
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(name)) => Loc {
            base: parent.to_path_buf(),
            rel: vec![name.to_os_string()],
            base_id: parent_id,
        },
        _ => Loc {
            base: p.to_path_buf(),
            rel: Vec::new(),
            base_id: None,
        },
    }
}

fn root_loc(root: &Root) -> Loc {
    if root.is_file {
        return entry_loc(&root.path, Some(root.id));
    }
    Loc {
        base: root.path.clone(),
        rel: Vec::new(),
        base_id: Some(root.id),
    }
}

fn remove_tree_unchecked(p: &Path) -> io::Result<()> {
    fn rm(dir: &sys::Dir) -> io::Result<()> {
        for (name, info) in dir.entries()? {
            if info.kind == Kind::Dir {
                rm(&dir.child(&name)?)?;
                dir.remove(&name, true)?;
            } else {
                dir.remove(&name, false)?;
            }
        }
        Ok(())
    }
    let loc = entry_loc(p, None);
    rm(&sys::open_dir(&loc)?)?;
    sys::remove(&loc, true)
}

/// The folded name of the ownership marker.
fn marker_folded() -> Vec<u32> {
    crate::fold::fold_units(&units_of_str(MARKER))
}

impl Guard {
    /// A guard without roots; it allows nothing until roots are registered.
    pub fn new() -> Self {
        Guard {
            inner: Arc::new(Inner {
                policy: RwLock::new(Arc::new(Policy {
                    roots: Vec::new(),
                    global_deny: Vec::new(),
                    opts: Options {
                        dry_run: false,
                        require_marker: false,
                        max_delete_files: DEFAULT_MAX_DELETE_FILES,
                        max_delete_bytes: DEFAULT_MAX_DELETE_BYTES,
                        trash_dir: None,
                        marker_id: DEFAULT_MARKER_ID.to_string(),
                    },
                    hook: None,
                })),
                temp: Mutex::new(None),
            }),
        }
    }

    fn policy(&self) -> Arc<Policy> {
        self.inner
            .policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn update<T>(&self, f: impl FnOnce(&mut Policy) -> Result<T, Error>) -> Result<T, Error> {
        let mut guard = self.inner.policy.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        let out = f(&mut next)?;
        *guard = Arc::new(next);
        Ok(out)
    }

    // ---------------------------------------------------------------- registration

    /// Registers a root with the given permissions and returns its name.
    pub fn add_root(&self, path: impl AsRef<Path>, perms: Perms) -> Result<String, Error> {
        self.add_root_with(path, RootOptions::new(perms))
    }

    /// Registers a root with options and returns its name.
    ///
    /// Registration leaves the file system unchanged when it fails: every check that needs no
    /// file-system access runs first, and directories created for `create` are removed again.
    pub fn add_root_with(
        &self,
        path: impl AsRef<Path>,
        opts: RootOptions,
    ) -> Result<String, Error> {
        self.register(Op::AddRoot, path.as_ref(), opts, false)
    }

    fn register(
        &self,
        op: Op,
        raw: &Path,
        opts: RootOptions,
        grant: bool,
    ) -> Result<String, Error> {
        let n = path::normalize(raw).map_err(|c| Error::new(c, op, raw))?;
        if let Some(name) = &opts.name {
            if name.is_empty() {
                return Err(Error::policy(op, &n, "the root name is empty"));
            }
        }
        let mut deny = Vec::new();
        for d in &opts.deny {
            deny.push(Pattern::parse(d).map_err(|m| Error::policy(op, &n, m))?);
        }
        let pol = self.policy();
        if let Some(name) = &opts.name {
            if pol.roots.iter().any(|r| &r.name == name) {
                return Err(Error::policy(
                    op,
                    &n,
                    format!("a root named '{name}' exists"),
                ));
            }
        }
        if pol.roots.iter().any(|r| path::is_proc(&r.path)) || !path::is_proc(&n) {
            // A root below /proc is allowed only explicitly; nothing to check otherwise.
        }
        let exists = sys::identity(&n)
            .map_err(|e| Error::policy(op, &n, format!("cannot inspect the root: {e}")))?
            .is_some()
            || std::fs::metadata(&n).is_ok();
        let mut created: Vec<PathBuf> = Vec::new();
        if !exists {
            if !opts.create {
                return Err(Error::policy(op, &n, "the root does not exist"));
            }
            if pol.opts.dry_run {
                return Err(Error::policy(
                    op,
                    &n,
                    "the root does not exist and a dry-run guard creates nothing",
                ));
            }
            // Checks on the would-be canonical path before anything is created.
            let would = decide::canonical_target(&n);
            self.registration_checks(op, &pol, &n, &would, &deny, &opts, None)?;
            created = create_dirs(&n)
                .map_err(|e| Error::policy(op, &n, format!("cannot create the root: {e}")))?;
        }
        let res = self.register_existing(op, &n, opts, deny, grant);
        if res.is_err() {
            for d in created.iter().rev() {
                let _ = std::fs::remove_dir(d);
            }
        }
        res
    }

    fn register_existing(
        &self,
        op: Op,
        n: &Path,
        opts: RootOptions,
        deny: Vec<Pattern>,
        grant: bool,
    ) -> Result<String, Error> {
        let canonical = sys::canonicalize(n)
            .map_err(|e| Error::policy(op, n, format!("cannot resolve the root: {e}")))?;
        let meta = std::fs::metadata(&canonical)
            .map_err(|e| Error::policy(op, n, format!("cannot inspect the root: {e}")))?;
        let is_file = if meta.is_dir() {
            false
        } else if meta.is_file() {
            true
        } else {
            return Err(Error::policy(
                op,
                n,
                "the root is neither a directory nor a regular file",
            ));
        };
        let (prefix, comps) = path::split_abs(&canonical);
        let (id, file_name) = if is_file {
            let parent = canonical
                .parent()
                .ok_or_else(|| Error::policy(op, n, "a file root needs a parent directory"))?;
            let pid = sys::identity(parent)
                .ok()
                .flatten()
                .ok_or_else(|| Error::policy(op, n, "cannot identify the root's parent"))?;
            (pid, comps.last().cloned())
        } else {
            let id = sys::identity(&canonical)
                .ok()
                .flatten()
                .ok_or_else(|| Error::policy(op, n, "cannot identify the root"))?;
            (id, None)
        };
        let name = opts
            .name
            .clone()
            .unwrap_or_else(|| canonical.to_string_lossy().into_owned());
        let root = Arc::new(Root {
            name: name.clone(),
            prefix_folded: fold_os(&prefix),
            folded: comps.iter().map(|c| fold_os(c)).collect(),
            comps,
            path: canonical.clone(),
            is_file,
            id,
            file_name,
            perms: opts.perms,
            deny,
            grant,
            quota: opts.quota_bytes,
            backup: opts.backup,
            usage: Mutex::new(None),
        });
        self.update(|p| {
            self.registration_checks(op, p, n, &canonical, &root.deny, &opts, Some(&root))?;
            p.roots.push(root);
            Ok(())
        })?;
        Ok(name)
    }

    /// The registration rules of spec section 2 that need the canonical path.
    #[allow(clippy::too_many_arguments)]
    fn registration_checks(
        &self,
        op: Op,
        pol: &Policy,
        n: &Path,
        canonical: &Path,
        deny: &[Pattern],
        opts: &RootOptions,
        new: Option<&Arc<Root>>,
    ) -> Result<(), Error> {
        let (prefix, comps) = path::split_abs(canonical);
        if comps.is_empty() && !opts.allow_filesystem_root {
            return Err(Error::policy(
                op,
                n,
                "a file-system root needs allow_filesystem_root (an empty variable in the path?)",
            ));
        }
        let name = opts
            .name
            .clone()
            .unwrap_or_else(|| canonical.to_string_lossy().into_owned());
        if pol.roots.iter().any(|r| r.name == name) {
            return Err(Error::policy(
                op,
                n,
                format!("a root named '{name}' exists"),
            ));
        }
        let prefix_folded = fold_os(&prefix);
        let folded: Vec<Vec<u32>> = comps.iter().map(|c| fold_os(c)).collect();
        if let Some(new) = new {
            if let Some(r) = pol.roots.iter().find(|r| {
                r.is_file == new.is_file && r.id == new.id && r.file_name == new.file_name
            }) {
                return Err(Error::policy(
                    op,
                    n,
                    format!("this location is already registered as '{}'", r.name),
                ));
            }
        }
        // A nested root or a grant must not unmask what an enclosing root denies, and a new
        // root's patterns must not cover an existing root.
        let mut ids = decide::IdCache::new(&prefix, &comps);
        for r in &pol.roots {
            if r.is_file {
                continue;
            }
            let k = r.depth();
            if folded.len() >= k
                && r.prefix_folded == prefix_folded
                && r.folded.iter().zip(&folded).all(|(a, b)| a == b)
                && (new.is_none() || ids.get(k) == Some(r.id))
            {
                let rel = &folded[k..];
                if r.deny
                    .iter()
                    .chain(&pol.global_deny)
                    .any(|p| p.matches(rel))
                {
                    return Err(
                        Error::new(Code::DeniedByPattern, op, n).with_detail(format!(
                            "the root lies in an area denied by root '{}'",
                            r.name
                        )),
                    );
                }
            }
        }
        let new_is_dir = new.is_none_or(|r| !r.is_file);
        if new_is_dir {
            for r in &pol.roots {
                if r.prefix_folded == prefix_folded
                    && r.folded.len() > folded.len()
                    && r.folded.iter().zip(&folded).all(|(a, b)| a == b)
                {
                    let rel = &r.folded[folded.len()..];
                    if deny.iter().chain(&pol.global_deny).any(|p| p.matches(rel)) {
                        return Err(
                            Error::new(Code::DeniedByPattern, op, n).with_detail(format!(
                                "root '{}' lies in an area the new root denies",
                                r.name
                            )),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Unregisters a root by name. The temp root is removed only by [`Guard::close`].
    pub fn remove_root(&self, name: &str) -> Result<(), Error> {
        if name == "temp" && self.temp_path().is_some() {
            return Err(Error::policy(
                Op::RemoveRoot,
                name,
                "the temp root is removed by close()",
            ));
        }
        self.remove_root_unchecked(name)
    }

    fn remove_root_unchecked(&self, name: &str) -> Result<(), Error> {
        self.update(|p| {
            let before = p.roots.len();
            p.roots.retain(|r| r.name != name);
            if p.roots.len() == before {
                return Err(Error::policy(
                    Op::RemoveRoot,
                    name,
                    format!("no root named '{name}'"),
                ));
            }
            Ok(())
        })
    }

    /// Registers a one-off root (typically a single user-picked file) that is removed again when
    /// the returned [`Grant`] is dropped or revoked.
    pub fn grant(&self, path: impl AsRef<Path>, perms: Perms) -> Result<Grant, Error> {
        let name = self.register(Op::Grant, path.as_ref(), RootOptions::new(perms), true)?;
        Ok(Grant {
            guard: self.clone(),
            name,
            active: true,
        })
    }

    /// Names, canonical paths and permissions of the registered roots.
    pub fn roots(&self) -> Vec<(String, PathBuf, Perms)> {
        self.policy()
            .roots
            .iter()
            .map(|r| (r.name.clone(), r.path.clone(), r.perms))
            .collect()
    }

    /// The current configuration (spec section 2). Touches nothing and reports no event.
    pub fn describe(&self) -> Description {
        let pol = self.policy();
        Description {
            roots: pol
                .roots
                .iter()
                .map(|r| RootDescription {
                    name: r.name.clone(),
                    path: r.path.clone(),
                    kind: if r.is_file { Kind::File } else { Kind::Dir },
                    perms: r.perms,
                    deny: r.deny.iter().map(|p| p.source().to_string()).collect(),
                    quota_bytes: r.quota,
                    backup: r.backup,
                    grant: r.grant,
                })
                .collect(),
            dry_run: pol.opts.dry_run,
            marker_id: pol.opts.marker_id.clone(),
            require_marker: pol.opts.require_marker,
            max_delete_files: pol.opts.max_delete_files,
            max_delete_bytes: pol.opts.max_delete_bytes,
            trash_dir: pol.opts.trash_dir.clone(),
            temp: self.temp_path(),
            deny: pol
                .global_deny
                .iter()
                .map(|p| p.source().to_string())
                .collect(),
        }
    }

    // ---------------------------------------------------------------- options

    pub fn set_dry_run(&self, on: bool) {
        let _ = self.update(|p| {
            p.opts.dry_run = on;
            Ok(())
        });
    }

    pub fn set_require_marker(&self, on: bool) {
        let _ = self.update(|p| {
            p.opts.require_marker = on;
            Ok(())
        });
    }

    /// Sets the marker id (spec 10.2): 1 to 64 characters from `A-Z a-z 0-9 . _ -`.
    pub fn set_marker_id(&self, id: &str) -> Result<(), Error> {
        policy::check_marker_id(id).map_err(|m| Error::policy(Op::LoadPolicy, id, m))?;
        self.update(|p| {
            p.opts.marker_id = id.to_string();
            Ok(())
        })
    }

    pub fn set_max_delete_files(&self, n: u64) {
        let _ = self.update(|p| {
            p.opts.max_delete_files = n;
            Ok(())
        });
    }

    pub fn set_max_delete_bytes(&self, n: u64) {
        let _ = self.update(|p| {
            p.opts.max_delete_bytes = n;
            Ok(())
        });
    }

    /// Adds deny patterns that apply to every root.
    pub fn add_global_deny<I, S>(&self, patterns: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for p in patterns {
            let p = p.as_ref();
            parsed.push(Pattern::parse(p).map_err(|m| Error::policy(Op::LoadPolicy, p, m))?);
        }
        self.update(|pol| {
            pol.global_deny.extend(parsed);
            Ok(())
        })
    }

    /// Deletes move entries into `dir` (inside a root that grants `create`) unless `permanent`.
    pub fn set_trash_dir(&self, dir: Option<&Path>) -> Result<(), Error> {
        let resolved = match dir {
            None => None,
            Some(d) => {
                let pol = self.policy();
                let t = self
                    .resolve(&pol, Op::LoadPolicy, d)
                    .map_err(|e| Error::policy(Op::LoadPolicy, d, format!("trash_dir: {e}")))?;
                if !t.root.perms.contains(Perms::CREATE) || t.root.is_file {
                    return Err(Error::policy(
                        Op::LoadPolicy,
                        d,
                        "trash_dir must lie inside a directory root that grants create",
                    ));
                }
                Some(t.r.c)
            }
        };
        self.update(|p| {
            p.opts.trash_dir = resolved;
            Ok(())
        })
    }

    /// Sets the trash directory without the checks of 10.5 (the test helper mirrors a guard
    /// whose trash directory no longer satisfies them).
    #[cfg(feature = "testing")]
    pub(crate) fn set_trash_dir_unchecked(&self, dir: &Path) {
        let c = path::normalize(dir)
            .map(|n| decide::canonical_target(&n))
            .unwrap_or_else(|_| dir.to_path_buf());
        let _ = self.update(|p| {
            p.opts.trash_dir = Some(c);
            Ok(())
        });
    }

    #[cfg(feature = "testing")]
    pub(crate) fn has_hook(&self) -> bool {
        self.policy().hook.is_some()
    }

    /// Installs the audit hook (spec 9.1). Returning `Err` vetoes the operation.
    pub fn on_event<F>(&self, hook: F)
    where
        F: Fn(&Event) -> Result<(), String> + Send + Sync + 'static,
    {
        let hook: Hook = Arc::new(hook);
        let _ = self.update(|p| {
            p.hook = Some(hook);
            Ok(())
        });
    }

    pub fn clear_event_hook(&self) {
        let _ = self.update(|p| {
            p.hook = None;
            Ok(())
        });
    }

    // ---------------------------------------------------------------- policy files

    /// Builds a guard from a policy document (spec 10.7). Without a policy file only absolute
    /// root paths are accepted.
    pub fn from_policy_json(json: &str, vars: &HashMap<String, String>) -> Result<Guard, Error> {
        let v =
            crate::json::parse(json).map_err(|m| Error::policy(Op::LoadPolicy, "<policy>", m))?;
        Guard::from_policy_value(&v, vars, None)
    }

    /// Builds a guard from a policy file; relative root paths are resolved against its directory.
    pub fn from_policy_file(
        file: impl AsRef<Path>,
        vars: &HashMap<String, String>,
    ) -> Result<Guard, Error> {
        let file = file.as_ref();
        let bytes = std::fs::read(file)
            .map_err(|e| Error::policy(Op::LoadPolicy, file, format!("cannot read: {e}")))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::policy(Op::LoadPolicy, file, "the policy is not UTF-8"))?;
        let v = crate::json::parse(&text).map_err(|m| Error::policy(Op::LoadPolicy, file, m))?;
        let base = std::path::absolute(file)
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        Guard::from_policy_value(&v, vars, base.as_deref())
    }

    /// Builds a guard from an already parsed policy document. Prefer
    /// [`from_policy_json`](Guard::from_policy_json): a parsed value cannot show duplicate keys.
    pub fn from_policy_value(
        doc: &serde_json::Value,
        vars: &HashMap<String, String>,
        base_dir: Option<&Path>,
    ) -> Result<Guard, Error> {
        let spec = policy::parse(doc, vars, base_dir)
            .map_err(|m| Error::policy(Op::LoadPolicy, "<policy>", m))?;
        let g = Guard::new();
        g.add_global_deny(&spec.deny)?;
        let _ = g.update(|p| {
            if let Some(n) = spec.max_delete_files {
                p.opts.max_delete_files = n;
            }
            if let Some(n) = spec.max_delete_bytes {
                p.opts.max_delete_bytes = n;
            }
            if let Some(b) = spec.require_marker {
                p.opts.require_marker = b;
            }
            if let Some(b) = spec.dry_run {
                p.opts.dry_run = b;
            }
            if let Some(m) = &spec.marker_id {
                p.opts.marker_id = m.clone();
            }
            Ok(())
        });
        // Every failure of a policy is invalid-policy (spec 10.7), whatever registration said.
        let as_policy = |e: Error| match e.code() {
            Code::InvalidPolicy => Error::policy(
                Op::LoadPolicy,
                e.path(),
                e.detail().unwrap_or("invalid root").to_string(),
            ),
            _ => Error::policy(Op::LoadPolicy, e.path(), e.to_string()),
        };
        for r in spec.roots {
            g.add_root_with(&r.path, r.opts).map_err(as_policy)?;
        }
        if let Some(t) = spec.trash_dir {
            g.set_trash_dir(Some(&t)).map_err(as_policy)?;
        }
        if spec.temp {
            g.enable_temp().map_err(as_policy)?;
        }
        Ok(g)
    }

    /// Registers a root from a policy root object (the shape used in policy files).
    pub fn add_root_value(
        &self,
        root: &serde_json::Value,
        vars: &HashMap<String, String>,
    ) -> Result<String, Error> {
        let spec = policy::parse_root(root, vars, None)
            .map_err(|m| Error::policy(Op::AddRoot, "<root>", m))?;
        self.add_root_with(&spec.path, spec.opts)
    }

    // ---------------------------------------------------------------- temp root

    fn temp_path(&self) -> Option<PathBuf> {
        self.inner
            .temp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Creates a private temp root (`fsguard-<random>` in the system temp directory, mode `0700`)
    /// and returns its path; later calls return the same path.
    pub fn enable_temp(&self) -> Result<PathBuf, Error> {
        self.enable_temp_in(std::env::temp_dir())
    }

    /// [`enable_temp`](Guard::enable_temp) with another parent directory (the test helper's
    /// mirror guard keeps its temp root inside the mirror).
    pub(crate) fn enable_temp_in(&self, base: PathBuf) -> Result<PathBuf, Error> {
        let mut t = self.inner.temp.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = t.as_ref() {
            return Ok(p.clone());
        }
        let op = Op::TempDir;
        if self.policy().roots.iter().any(|r| r.name == "temp") {
            return Err(Error::policy(op, &base, "a root named 'temp' exists"));
        }
        for _ in 0..16 {
            let p = base.join(format!("fsguard-{}", random_hex(12)));
            match create_private_dir(&p) {
                Ok(()) => {
                    // Registered without dry run's "creates nothing" rule: the directory exists.
                    match self.register(
                        op,
                        &p,
                        RootOptions::new(Perms::READ_WRITE).name("temp"),
                        false,
                    ) {
                        Ok(_) => {}
                        Err(e) => {
                            // Never leave the directory behind (a name clash after all).
                            let _ = std::fs::remove_dir(&p);
                            return Err(e);
                        }
                    }
                    let canonical = self
                        .policy()
                        .roots
                        .iter()
                        .find(|r| r.name == "temp")
                        .map(|r| r.path.clone())
                        .unwrap_or(p);
                    *t = Some(canonical.clone());
                    return Ok(canonical);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::io(op, &p, None, e)),
            }
        }
        Err(Error::new(Code::IoError, op, base))
    }

    /// The temp root, enabled on first use (spec 10.6).
    fn temp_root(&self) -> Result<PathBuf, Error> {
        match self.temp_path() {
            Some(p) => Ok(p),
            None => self.enable_temp(),
        }
    }

    /// Deletes the temp root (if one was created) and unregisters it.
    pub fn close(&self) -> Result<(), Error> {
        let taken = self
            .inner
            .temp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(p) = taken {
            let _ = self.remove_root_unchecked("temp");
            remove_tree_unchecked(&p).map_err(|e| Error::io(Op::TempDir, &p, None, e))?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- kernel sandbox

    /// Asks the kernel to enforce a coarse copy of the policy for the rest of the process's life
    /// (Linux Landlock; irreversible). Elsewhere it returns `applied: false` with the reason.
    pub fn apply_kernel_sandbox(&self, restrict_reads: bool) -> SandboxStatus {
        let pol = self.policy();
        let rules: Vec<(PathBuf, bool, u8)> = pol
            .roots
            .iter()
            .map(|r| (r.path.clone(), r.is_file, r.perms.bits()))
            .collect();
        match sys::landlock(&rules, restrict_reads) {
            Ok(abi) => SandboxStatus {
                applied: true,
                abi,
                reason: "Landlock ruleset applied".into(),
            },
            Err(reason) => SandboxStatus {
                applied: false,
                abi: 0,
                reason,
            },
        }
    }

    /// Joins untrusted names below a registered root (see [`safe_join`](crate::safe_join)).
    pub fn join<I, S>(&self, root_name: &str, parts: I) -> Result<PathBuf, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let pol = self.policy();
        let root = pol
            .roots
            .iter()
            .find(|r| r.name == root_name)
            .ok_or_else(|| Error::policy(Op::SafeJoin, root_name, "no such root"))?;
        crate::safe_join(&root.path, parts)
    }
}

/// Creates the missing directories of `p` and returns them, outermost first.
fn create_dirs(p: &Path) -> io::Result<Vec<PathBuf>> {
    let mut missing = Vec::new();
    let mut cur = Some(p);
    while let Some(c) = cur {
        if std::fs::symlink_metadata(c).is_ok() || std::fs::metadata(c).is_ok() {
            break;
        }
        missing.push(c.to_path_buf());
        cur = c.parent();
    }
    missing.reverse();
    let mut created = Vec::new();
    for d in missing {
        match std::fs::create_dir(&d) {
            Ok(()) => created.push(d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                for c in created.iter().rev() {
                    let _ = std::fs::remove_dir(c);
                }
                return Err(e);
            }
        }
    }
    Ok(created)
}

fn create_private_dir(p: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(p)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(p)
    }
}

fn limit_error(n: &Path, stats: &DeleteStats, max_files: u64, max_bytes: u64) -> Error {
    Error::new(Code::DeleteLimitExceeded, Op::DeleteTree, n).with_detail(format!(
        "at least {} files / {} bytes, limit {max_files} files / {max_bytes} bytes (max_files / max_bytes); raise them if intended",
        stats.files, stats.bytes
    ))
}

fn scan_size_loc(loc: &Loc) -> io::Result<u64> {
    fn walk(dir: &sys::Dir) -> io::Result<u64> {
        let mut total = 0;
        for (name, info) in dir.entries()? {
            match info.kind {
                Kind::Dir => total += walk(&dir.child(&name)?)?,
                Kind::File => total += info.size,
                _ => {}
            }
        }
        Ok(total)
    }
    walk(&sys::open_dir(loc)?)
}

fn scan_size(root: &Root) -> io::Result<u64> {
    if root.is_file {
        return Ok(sys::lstat(&root_loc(root))?.map_or(0, |i| i.size));
    }
    scan_size_loc(&root_loc(root))
}

/// Whether `name` is the reserved marker name under the folding (spec 10.2).
fn is_marker_name(name: &OsStr) -> bool {
    fold_os(name) == marker_folded()
}
