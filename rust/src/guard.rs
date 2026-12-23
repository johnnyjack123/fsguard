use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Code, Error, Op, OpenMode};
use crate::path;
use crate::pattern::{lower, Pattern};
use crate::perms::Perms;
use crate::policy;
use crate::sys::{self, Create, Info, Kind, Loc, OpenSpec};

/// Name of the ownership marker file (spec 10.2).
pub const MARKER: &str = ".fsguard-owned";

const DEFAULT_MAX_DELETE_FILES: u64 = 10_000;
const DEFAULT_MAX_DELETE_BYTES: u64 = 1 << 30;

/// Options of a registered root (spec section 2). Least privilege: the default is read-only.
#[derive(Clone, Debug)]
pub struct RootOptions {
    pub perms: Perms,
    pub name: Option<String>,
    pub deny: Vec<String>,
    pub quota_bytes: Option<u64>,
    pub create: bool,
    pub backup: bool,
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
    pub name: OsString,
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

type Hook = Arc<dyn Fn(&Event) -> Result<(), String> + Send + Sync>;

#[derive(Debug)]
struct Root {
    name: String,
    path: PathBuf,
    depth: usize,
    is_file: bool,
    perms: Perms,
    deny: Vec<Pattern>,
    quota: Option<u64>,
    backup: bool,
    usage: Mutex<Option<u64>>,
}

#[derive(Clone)]
struct Options {
    dry_run: bool,
    require_marker: bool,
    max_delete_files: u64,
    max_delete_bytes: u64,
    trash_dir: Option<PathBuf>,
}

#[derive(Clone)]
struct Policy {
    roots: Vec<Arc<Root>>,
    global_deny: Vec<Pattern>,
    opts: Options,
    hook: Option<Hook>,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Only,
    Source,
    Dest,
}

#[derive(Clone, Copy, Default)]
struct Ctx {
    overwrite: bool,
    atomic: bool,
    contents_only: bool,
    /// The delete moves entries into the trash directory.
    to_trash: bool,
    /// Bytes the operation adds; `None` skips the quota check.
    add_bytes: Option<u64>,
}

/// A path after resolution (spec 4.3, 4.4).
struct Target {
    path: PathBuf,
    root: Arc<Root>,
    rel: Vec<OsString>,
}

/// A path that passed the decision pipeline.
struct Checked {
    t: Target,
    info: Option<Info>,
    loc: Loc,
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

fn root_loc(root: &Root) -> Loc {
    if !root.is_file {
        return Loc {
            base: root.path.clone(),
            rel: Vec::new(),
        };
    }
    entry_loc(&root.path)
}

/// The location of an entry addressed through its parent (used for roots themselves).
fn entry_loc(p: &Path) -> Loc {
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(name)) => Loc {
            base: parent.to_path_buf(),
            rel: vec![name.to_os_string()],
        },
        _ => Loc {
            base: p.to_path_buf(),
            rel: Vec::new(),
        },
    }
}

fn loc_of(t: &Target) -> Loc {
    if t.root.is_file || t.rel.is_empty() {
        return entry_loc(&t.root.path);
    }
    Loc {
        base: t.root.path.clone(),
        rel: t.rel.clone(),
    }
}

fn lower_rel(rel: &[OsString]) -> Vec<String> {
    rel.iter().map(|c| lower(&c.to_string_lossy())).collect()
}

fn requirement(op: Op, role: Role, exists: bool, overwrite: bool) -> Perms {
    match (op, role) {
        (Op::Copy, Role::Source) => Perms::READ,
        (Op::Rename, Role::Source) => Perms::RENAME,
        (Op::Read | Op::ListDir | Op::Metadata | Op::Exists | Op::Open(OpenMode::Read), _) => {
            Perms::READ
        }
        (Op::Write | Op::Copy | Op::Rename, _) => {
            if exists && overwrite {
                Perms::MODIFY
            } else {
                Perms::CREATE
            }
        }
        (Op::Append | Op::Open(OpenMode::Write | OpenMode::Append), _) => {
            if exists {
                Perms::MODIFY
            } else {
                Perms::CREATE
            }
        }
        (Op::Open(OpenMode::ReadWrite), _) => Perms::READ | Perms::MODIFY,
        (Op::DeleteFile | Op::DeleteDir | Op::DeleteTree, _) => Perms::DELETE,
        _ => Perms::CREATE,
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
    let loc = entry_loc(p);
    rm(&sys::open_dir(&loc)?)?;
    sys::remove(&loc, true)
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
    pub fn add_root_with(
        &self,
        path: impl AsRef<Path>,
        opts: RootOptions,
    ) -> Result<String, Error> {
        let raw = path.as_ref();
        let op = Op::AddRoot;
        let n = path::normalize(raw)
            .map_err(|c| Error::policy(op, raw, format!("invalid root path: {}", c.as_str())))?;
        if std::fs::metadata(&n).is_err() {
            if !opts.create {
                return Err(Error::policy(op, &n, "the root does not exist"));
            }
            std::fs::create_dir_all(&n)
                .map_err(|e| Error::policy(op, &n, format!("cannot create the root: {e}")))?;
        }
        let canonical = sys::canonicalize(&n)
            .map_err(|e| Error::policy(op, &n, format!("cannot resolve the root: {e}")))?;
        let is_file = std::fs::metadata(&canonical)
            .map(|m| !m.is_dir())
            .unwrap_or(false);
        let mut deny = Vec::new();
        for d in &opts.deny {
            deny.push(Pattern::parse(d).ok_or_else(|| {
                Error::policy(op, &canonical, format!("invalid deny pattern '{d}'"))
            })?);
        }
        let name = opts
            .name
            .clone()
            .unwrap_or_else(|| canonical.to_string_lossy().into_owned());
        let root = Arc::new(Root {
            depth: canonical.components().count(),
            name: name.clone(),
            path: canonical.clone(),
            is_file,
            perms: opts.perms,
            deny,
            quota: opts.quota_bytes,
            backup: opts.backup,
            usage: Mutex::new(None),
        });
        self.update(|p| {
            if p.roots.iter().any(|r| r.name == name) {
                return Err(Error::policy(
                    op,
                    &canonical,
                    format!("a root named '{name}' exists"),
                ));
            }
            if let Some(r) = p
                .roots
                .iter()
                .find(|r| path::same_path(&r.path, &canonical))
            {
                return Err(Error::policy(
                    op,
                    &canonical,
                    format!("this location is already registered as '{}'", r.name),
                ));
            }
            p.roots.push(root);
            Ok(())
        })?;
        Ok(name)
    }

    /// Unregisters a root by name.
    pub fn remove_root(&self, name: &str) -> Result<(), Error> {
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
        let name = self.add_root(path, perms)?;
        Ok(Grant {
            guard: self.clone(),
            name,
            active: true,
        })
    }

    /// Names and canonical paths of the registered roots.
    pub fn roots(&self) -> Vec<(String, PathBuf, Perms)> {
        self.policy()
            .roots
            .iter()
            .map(|r| (r.name.clone(), r.path.clone(), r.perms))
            .collect()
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
            parsed.push(
                Pattern::parse(p)
                    .ok_or_else(|| Error::policy(Op::LoadPolicy, p, "invalid deny pattern"))?,
            );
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
                    .map_err(|e| Error::policy(Op::LoadPolicy, d, format!("trash_dir: {}", e)))?;
                if !t.root.perms.contains(Perms::CREATE) || t.root.is_file {
                    return Err(Error::policy(
                        Op::LoadPolicy,
                        &t.path,
                        "trash_dir must lie inside a directory root that grants create",
                    ));
                }
                Some(t.path)
            }
        };
        self.update(|p| {
            p.opts.trash_dir = resolved;
            Ok(())
        })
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

    /// Builds a guard from a policy document (spec 10.7). Relative root paths are resolved
    /// against the current directory.
    pub fn from_policy_json(json: &str, vars: &HashMap<String, String>) -> Result<Guard, Error> {
        let v: serde_json::Value = serde_json::from_str(json)
            .map_err(|e| Error::policy(Op::LoadPolicy, "<policy>", format!("invalid JSON: {e}")))?;
        Guard::from_policy_value(&v, vars, None)
    }

    /// Builds a guard from a policy file; relative root paths are resolved against its directory.
    pub fn from_policy_file(
        file: impl AsRef<Path>,
        vars: &HashMap<String, String>,
    ) -> Result<Guard, Error> {
        let file = file.as_ref();
        let text = std::fs::read_to_string(file)
            .map_err(|e| Error::policy(Op::LoadPolicy, file, format!("cannot read: {e}")))?;
        let v: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| Error::policy(Op::LoadPolicy, file, format!("invalid JSON: {e}")))?;
        let base = std::path::absolute(file)
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        Guard::from_policy_value(&v, vars, base.as_deref())
    }

    /// Builds a guard from an already parsed policy document.
    pub fn from_policy_value(
        doc: &serde_json::Value,
        vars: &HashMap<String, String>,
        base_dir: Option<&Path>,
    ) -> Result<Guard, Error> {
        let spec = policy::parse(doc, vars, base_dir)
            .map_err(|m| Error::policy(Op::LoadPolicy, "<policy>", m))?;
        let g = Guard::new();
        g.add_global_deny(&spec.deny)?;
        for r in spec.roots {
            g.add_root_with(&r.path, r.opts).map_err(|e| {
                Error::policy(
                    Op::LoadPolicy,
                    e.path(),
                    e.detail().unwrap_or("invalid root").to_string(),
                )
            })?;
        }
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
            Ok(())
        });
        if let Some(t) = spec.trash_dir {
            g.set_trash_dir(Some(&t))?;
        }
        if spec.temp {
            g.enable_temp()
                .map_err(|e| Error::policy(Op::LoadPolicy, e.path(), e.to_string()))?;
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

    // ---------------------------------------------------------------- decision pipeline

    fn most_specific(&self, pol: &Policy, p: &Path) -> Option<(Arc<Root>, Vec<OsString>)> {
        let mut best: Option<(Arc<Root>, Vec<OsString>)> = None;
        for r in &pol.roots {
            if let Some(rel) = path::rel_under(&r.path, p) {
                if r.is_file && !rel.is_empty() {
                    continue;
                }
                if best.as_ref().is_none_or(|(b, _)| r.depth > b.depth) {
                    best = Some((r.clone(), rel));
                }
            }
        }
        best
    }

    /// Spec 4.3: resolve every component but the last.
    fn canonical_target(n: &Path) -> PathBuf {
        let (parent, name) = match (n.parent(), n.file_name()) {
            (Some(p), Some(nm)) => (p, nm),
            _ => return sys::canonicalize(n).unwrap_or_else(|_| n.to_path_buf()),
        };
        if std::fs::symlink_metadata(n).is_ok() {
            if let Ok(cp) = sys::canonicalize(parent) {
                let full = cp.join(name);
                let fixed = sys::on_disk_name(&full).unwrap_or_else(|| name.to_os_string());
                return cp.join(fixed);
            }
        }
        let mut rest: Vec<&OsStr> = vec![name];
        let mut cur = parent;
        loop {
            if let Ok(c) = sys::canonicalize(cur) {
                let mut out = c;
                for r in rest.iter().rev() {
                    out.push(r);
                }
                return out;
            }
            match (cur.parent(), cur.file_name()) {
                (Some(p), Some(nm)) => {
                    rest.push(nm);
                    cur = p;
                }
                _ => return n.to_path_buf(),
            }
        }
    }

    fn resolve(&self, pol: &Policy, op: Op, raw: &Path) -> Result<Target, Error> {
        let n = path::normalize(raw).map_err(|c| Error::new(c, op, raw))?;
        let proc_root = pol.roots.iter().any(|r| path::is_proc(&r.path));
        if path::is_proc(&n) && !proc_root {
            return Err(Error::new(Code::ProcPath, op, n));
        }
        let c = Guard::canonical_target(&n);
        if path::is_proc(&c) && !proc_root {
            return Err(Error::new(Code::ProcPath, op, c));
        }
        match self.most_specific(pol, &c) {
            Some((root, rel)) => Ok(Target { path: c, root, rel }),
            None => Err(Error::new(Code::OutsideRoots, op, c)),
        }
    }

    fn is_denied(pol: &Policy, root: &Root, rel: &[OsString]) -> bool {
        if rel.is_empty() {
            return false;
        }
        let low = lower_rel(rel);
        root.deny
            .iter()
            .chain(pol.global_deny.iter())
            .any(|p| p.matches(&low))
    }

    fn deny_detail(pol: &Policy, root: &Root, rel: &[OsString]) -> String {
        let low = lower_rel(rel);
        root.deny
            .iter()
            .chain(pol.global_deny.iter())
            .find(|p| p.matches(&low))
            .map(|p| format!("pattern '{}' of root '{}'", p.source(), root.name))
            .unwrap_or_default()
    }

    fn check_one(
        &self,
        pol: &Policy,
        op: Op,
        role: Role,
        raw: &Path,
        ctx: &Ctx,
    ) -> Result<Checked, Error> {
        let t = self.resolve(pol, op, raw)?;
        let fail = |code: Code| Error::new(code, op, &t.path);
        if Guard::is_denied(pol, &t.root, &t.rel) {
            return Err(
                fail(Code::DeniedByPattern).with_detail(Guard::deny_detail(pol, &t.root, &t.rel))
            );
        }
        let is_root_itself = !t.root.is_file && t.rel.is_empty();
        let protects_self = match op {
            Op::DeleteDir | Op::Rename => true,
            Op::DeleteTree => !ctx.contents_only,
            _ => false,
        };
        if protects_self && is_root_itself {
            return Err(fail(Code::RootProtected).with_detail(format!("root '{}'", t.root.name)));
        }
        if ctx.to_trash && matches!(op, Op::DeleteTree | Op::DeleteDir) {
            if let Some(trash) = &pol.opts.trash_dir {
                if path::rel_under(&t.path, trash).is_some() {
                    return Err(fail(Code::RootProtected)
                        .with_detail("contains the trash directory; use permanent to delete it"));
                }
            }
        }
        if matches!(op, Op::DeleteTree) || (op == Op::Rename && role == Role::Source) {
            if let Some(r) = pol.roots.iter().find(|r| {
                !r.is_file && path::rel_under(&t.path, &r.path).is_some_and(|rel| !rel.is_empty())
            }) {
                return Err(
                    fail(Code::RootProtected).with_detail(format!("contains root '{}'", r.name))
                );
            }
        }
        let loc = loc_of(&t);
        let info = sys::lstat(&loc).map_err(|e| Error::io(op, &t.path, None, e))?;
        if info.as_ref().is_some_and(|i| i.kind == Kind::Link) {
            let content = matches!(
                op,
                Op::Read | Op::ListDir | Op::Open(_) | Op::Write | Op::Append
            ) || (op == Op::Copy);
            if content {
                return Err(fail(Code::LinkInPath));
            }
        }
        let required = requirement(op, role, info.is_some(), ctx.overwrite);
        if !t.root.perms.contains(required) {
            return Err(fail(Code::PermissionMissing).with_detail(format!(
                "needs {}, root '{}' grants {}",
                required.minus(t.root.perms),
                t.root.name,
                t.root.perms
            )));
        }
        if let Some(i) = &info {
            let in_place = match op {
                Op::Append => true,
                Op::Write => !ctx.atomic || t.root.is_file,
                Op::Open(m) => {
                    matches!(m, OpenMode::Write | OpenMode::Append | OpenMode::ReadWrite)
                }
                _ => false,
            };
            if in_place && i.kind == Kind::File && i.nlink > 1 {
                return Err(fail(Code::HardLink));
            }
        }
        if let (Some(add), Some(quota)) = (ctx.add_bytes, t.root.quota) {
            let replaced = match (&info, op) {
                (Some(i), Op::Write | Op::Copy | Op::Rename)
                    if ctx.overwrite && i.kind == Kind::File =>
                {
                    i.size
                }
                _ => 0,
            };
            let used = self
                .usage(&t.root)
                .map_err(|e| Error::io(op, &t.path, None, e))?;
            if used.saturating_sub(replaced).saturating_add(add) > quota {
                return Err(fail(Code::QuotaExceeded).with_detail(format!(
                    "root '{}' uses {used} of {quota} bytes",
                    t.root.name
                )));
            }
        }
        Ok(Checked { t, info, loc })
    }

    fn audit(
        &self,
        pol: &Policy,
        op: Op,
        path: &Path,
        target: Option<&Path>,
        root: Option<&str>,
        outcome: Result<(), Code>,
    ) -> Result<(), Error> {
        if let Some(h) = &pol.hook {
            let ev = Event {
                op,
                path: path.to_path_buf(),
                target: target.map(Path::to_path_buf),
                allowed: outcome.is_ok(),
                code: outcome.err().unwrap_or(Code::Allowed),
                root: root.map(str::to_string),
                dry_run: pol.opts.dry_run,
            };
            if let Err(msg) = h(&ev) {
                return Err(Error::new(Code::Vetoed, op, path)
                    .with_target(target)
                    .with_detail(msg));
            }
        }
        Ok(())
    }

    /// Runs the decision for one path and reports it to the hook.
    fn decide(&self, pol: &Policy, op: Op, raw: &Path, ctx: Ctx) -> Result<Checked, Error> {
        match self.check_one(pol, op, Role::Only, raw, &ctx) {
            Ok(c) => {
                self.audit(pol, op, &c.t.path, None, Some(&c.t.root.name), Ok(()))?;
                Ok(c)
            }
            Err(e) => {
                self.audit(pol, op, e.path(), None, None, Err(e.code()))?;
                Err(e)
            }
        }
    }

    /// Runs the decision for source and destination and reports it to the hook.
    fn decide_pair(
        &self,
        pol: &Policy,
        op: Op,
        src: &Path,
        dst: &Path,
        sctx: Ctx,
        dctx: impl FnOnce(&Checked) -> Result<Ctx, Error>,
    ) -> Result<(Checked, Checked), Error> {
        let res = self
            .check_one(pol, op, Role::Source, src, &sctx)
            .and_then(|a| {
                let ctx = dctx(&a)?;
                match self.check_one(pol, op, Role::Dest, dst, &ctx) {
                    Ok(b) => Ok((a, b)),
                    Err(e) => {
                        let t = e.path().to_path_buf();
                        Err(Error::new(e.code(), op, &a.t.path)
                            .with_target(Some(&t))
                            .with_detail(e.detail().unwrap_or("").to_string()))
                    }
                }
            });
        match &res {
            Ok((a, b)) => self.audit(
                pol,
                op,
                &a.t.path,
                Some(&b.t.path),
                Some(&a.t.root.name),
                Ok(()),
            )?,
            Err(e) => self.audit(pol, op, e.path(), e.target(), None, Err(e.code()))?,
        }
        res
    }

    fn usage(&self, root: &Root) -> io::Result<u64> {
        let mut g = root.usage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = *g {
            return Ok(u);
        }
        let u = scan_size(root)?;
        *g = Some(u);
        Ok(u)
    }

    fn adjust_usage(root: &Root, delta: i128) {
        let mut g = root.usage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = g.as_mut() {
            *u = (*u as i128 + delta).max(0) as u64;
        }
    }

    fn forget_usage(root: &Root) {
        *root.usage.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Rescans a root's usage for its quota (changes by other programs are only seen then).
    pub fn refresh_usage(&self, root_name: &str) -> Result<u64, Error> {
        let pol = self.policy();
        let root = pol
            .roots
            .iter()
            .find(|r| r.name == root_name)
            .ok_or_else(|| Error::policy(Op::Metadata, root_name, "no such root"))?;
        Guard::forget_usage(root);
        self.usage(root)
            .map_err(|e| Error::io(Op::Metadata, &root.path, None, e))
    }

    // ---------------------------------------------------------------- explain

    /// Says whether an operation would be allowed and why, without changing anything.
    pub fn explain(&self, op: Op, path: impl AsRef<Path>, target: Option<&Path>) -> Decision {
        let pol = self.policy();
        let raw = path.as_ref();
        let ctx = Ctx {
            overwrite: matches!(op, Op::Write),
            atomic: true,
            contents_only: false,
            to_trash: false,
            add_bytes: Some(0),
        };
        let first_role = if target.is_some() {
            Role::Source
        } else {
            Role::Only
        };
        let first = self.check_one(&pol, op, first_role, raw, &ctx);
        let second = match (&first, target) {
            (Ok(_), Some(t)) => {
                let dctx = Ctx {
                    overwrite: false,
                    ..ctx
                };
                Some(self.check_one(&pol, op, Role::Dest, t, &dctx))
            }
            _ => None,
        };
        let (main_raw, role, err) = match (&first, &second) {
            (Err(e), _) => (raw, first_role, Some(e)),
            (Ok(_), Some(Err(e))) => (target.unwrap_or(raw), Role::Dest, Some(e)),
            _ => (raw, first_role, None),
        };
        let (rpath, root, required, granted) = match self.resolve(&pol, op, main_raw) {
            Ok(t) => {
                let exists = sys::lstat(&loc_of(&t)).ok().flatten().is_some();
                let req = requirement(op, role, exists, role != Role::Dest && ctx.overwrite);
                (
                    t.path,
                    Some(t.root.name.clone()),
                    req.names(),
                    t.root.perms.names(),
                )
            }
            Err(e) => (e.path().to_path_buf(), None, Vec::new(), Vec::new()),
        };
        let resolved = |r: &Result<Checked, Error>| match r {
            Ok(c) => Some(c.t.path.clone()),
            Err(e) => Some(e.path().to_path_buf()),
        };
        Decision {
            allowed: err.is_none(),
            code: err.map_or(Code::Allowed, |e| e.code()),
            op,
            path: match &first {
                Ok(c) => c.t.path.clone(),
                Err(_) if role == Role::Dest => raw.to_path_buf(),
                Err(_) => rpath.clone(),
            },
            target: second.as_ref().and_then(resolved),
            root,
            required,
            granted,
            message: match err {
                Some(e) => e.to_string(),
                None => format!(
                    "fsguard: {} {}: allowed",
                    op.decision_name(),
                    rpath.display()
                ),
            },
        }
    }

    /// Returns the error `explain` describes. For paths that must be handed to code outside
    /// the guard; the gap between check and use is then the caller's responsibility.
    pub fn check(
        &self,
        op: Op,
        path: impl AsRef<Path>,
        target: Option<&Path>,
    ) -> Result<PathBuf, Error> {
        let pol = self.policy();
        let ctx = Ctx {
            overwrite: matches!(op, Op::Write),
            atomic: true,
            contents_only: false,
            to_trash: false,
            add_bytes: Some(0),
        };
        match target {
            None => self.decide(&pol, op, path.as_ref(), ctx).map(|c| c.t.path),
            Some(t) => self
                .decide_pair(&pol, op, path.as_ref(), t, ctx, |_| {
                    Ok(Ctx {
                        overwrite: false,
                        ..ctx
                    })
                })
                .map(|(a, _)| a.t.path),
        }
    }

    // ---------------------------------------------------------------- reading

    /// Reads a whole file.
    pub fn read(&self, path: impl AsRef<Path>) -> Result<Vec<u8>, Error> {
        let pol = self.policy();
        let op = Op::Read;
        let c = self.decide(&pol, op, path.as_ref(), Ctx::default())?;
        let mut f = open_regular(op, &c)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|e| Error::io(op, &c.t.path, None, e))?;
        Ok(buf)
    }

    /// Reads a whole file as UTF-8 text.
    pub fn read_to_string(&self, path: impl AsRef<Path>) -> Result<String, Error> {
        let bytes = self.read(path.as_ref())?;
        String::from_utf8(bytes).map_err(|e| {
            Error::new(Code::IoError, Op::Read, path.as_ref())
                .with_source(io::Error::new(io::ErrorKind::InvalidData, e))
        })
    }

    /// Lists a directory, sorted by name, without denied entries and the ownership marker.
    pub fn list_dir(&self, path: impl AsRef<Path>) -> Result<Vec<DirEntry>, Error> {
        let pol = self.policy();
        let op = Op::ListDir;
        let c = self.decide(&pol, op, path.as_ref(), Ctx::default())?;
        match &c.info {
            None => return Err(Error::new(Code::NotFound, op, &c.t.path)),
            Some(i) if i.kind != Kind::Dir => {
                return Err(Error::new(Code::NotADirectory, op, &c.t.path))
            }
            _ => {}
        }
        let entries = sys::list(&c.loc).map_err(|e| Error::io(op, &c.t.path, None, e))?;
        let mut out: Vec<DirEntry> = entries
            .into_iter()
            .filter(|(name, _)| name != MARKER)
            .filter_map(|(name, info)| {
                let p = c.t.path.join(&name);
                if let Some((root, rel)) = self.most_specific(&pol, &p) {
                    if Guard::is_denied(&pol, &root, &rel) {
                        return None;
                    }
                }
                Some(DirEntry {
                    name,
                    path: p,
                    kind: info.kind,
                })
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Metadata of an entry, without following a final link.
    pub fn metadata(&self, path: impl AsRef<Path>) -> Result<Metadata, Error> {
        let pol = self.policy();
        let c = self.decide(&pol, Op::Metadata, path.as_ref(), Ctx::default())?;
        match c.info {
            None => Err(Error::new(Code::NotFound, Op::Metadata, &c.t.path)),
            Some(i) => Ok(Metadata {
                kind: i.kind,
                size: if i.kind == Kind::File { i.size } else { 0 },
                modified: i.modified,
                readonly: i.readonly,
            }),
        }
    }

    /// Whether an entry exists (a dangling link exists). Outside the roots this is an error.
    pub fn exists(&self, path: impl AsRef<Path>) -> Result<bool, Error> {
        let pol = self.policy();
        Ok(self
            .decide(&pol, Op::Exists, path.as_ref(), Ctx::default())?
            .info
            .is_some())
    }

    // ---------------------------------------------------------------- writing

    /// Writes a file atomically (temporary file and rename), replacing an existing one.
    pub fn write(&self, path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> Result<(), Error> {
        self.write_with(path, data, WriteOptions::default())
    }

    pub fn write_with(
        &self,
        path: impl AsRef<Path>,
        data: impl AsRef<[u8]>,
        opts: WriteOptions,
    ) -> Result<(), Error> {
        let data = data.as_ref();
        let pol = self.policy();
        let op = Op::Write;
        let ctx = Ctx {
            overwrite: opts.overwrite,
            atomic: opts.atomic,
            contents_only: false,
            to_trash: false,
            add_bytes: Some(data.len() as u64),
        };
        let c = self.decide(&pol, op, path.as_ref(), ctx)?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let ioerr = |e: io::Error| Error::io(op, &c.t.path, None, e);
        let old = match &c.info {
            Some(i) if i.kind == Kind::Dir => {
                return Err(Error::new(Code::IsADirectory, op, &c.t.path))
            }
            Some(_) if !opts.overwrite => {
                return Err(Error::new(Code::AlreadyExists, op, &c.t.path))
            }
            Some(i) => Some(i.size),
            None => None,
        };
        if opts.create_parents && old.is_none() {
            make_parents(&c.loc).map_err(ioerr)?;
        }
        if old.is_some() && opts.backup.unwrap_or(c.t.root.backup) && !c.t.root.is_file {
            let mut bak_name = c.loc.name().to_os_string();
            bak_name.push(".bak");
            let (mut src, _, _) = sys::open_file(&c.loc, &read_spec()).map_err(ioerr)?;
            sys::write_atomic(&c.loc.sibling(&bak_name), &mut src, true, opts.fsync)
                .map_err(ioerr)?;
            Guard::forget_usage(&c.t.root);
        }
        if c.t.root.is_file || !opts.atomic {
            let create = match (old.is_some(), opts.overwrite) {
                (true, _) => Create::No,
                (false, true) => Create::IfMissing,
                (false, false) => Create::New,
            };
            let spec = OpenSpec {
                read: false,
                write: true,
                append: false,
                create,
            };
            let (mut f, info, created) = sys::open_file(&c.loc, &spec).map_err(ioerr)?;
            if !created && info.nlink > 1 {
                return Err(Error::new(Code::HardLink, op, &c.t.path));
            }
            if info.kind == Kind::Dir {
                return Err(Error::new(Code::IsADirectory, op, &c.t.path));
            }
            // A new file is empty; truncating it would need Landlock's TRUNCATE right.
            if !created {
                f.set_len(0).map_err(ioerr)?;
            }
            f.write_all(data).map_err(ioerr)?;
            if opts.fsync {
                f.sync_all().map_err(ioerr)?;
            }
        } else {
            sys::write_atomic(&c.loc, &mut &data[..], opts.overwrite, opts.fsync).map_err(ioerr)?;
        }
        Guard::adjust_usage(&c.t.root, data.len() as i128 - old.unwrap_or(0) as i128);
        Ok(())
    }

    /// Appends to a file, creating it if missing.
    pub fn append(&self, path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> Result<(), Error> {
        self.append_with(path, data, AppendOptions::default())
    }

    pub fn append_with(
        &self,
        path: impl AsRef<Path>,
        data: impl AsRef<[u8]>,
        opts: AppendOptions,
    ) -> Result<(), Error> {
        let data = data.as_ref();
        let pol = self.policy();
        let op = Op::Append;
        let ctx = Ctx {
            add_bytes: Some(data.len() as u64),
            ..Ctx::default()
        };
        let c = self.decide(&pol, op, path.as_ref(), ctx)?;
        if pol.opts.dry_run {
            return Ok(());
        }
        match &c.info {
            Some(i) if i.kind == Kind::Dir => {
                return Err(Error::new(Code::IsADirectory, op, &c.t.path))
            }
            None if !opts.create => return Err(Error::new(Code::NotFound, op, &c.t.path)),
            _ => {}
        }
        let ioerr = |e: io::Error| Error::io(op, &c.t.path, None, e);
        let spec = OpenSpec {
            read: false,
            write: true,
            append: true,
            create: if opts.create {
                Create::IfMissing
            } else {
                Create::No
            },
        };
        let (mut f, info, created) = sys::open_file(&c.loc, &spec).map_err(ioerr)?;
        if !created && info.nlink > 1 {
            return Err(Error::new(Code::HardLink, op, &c.t.path));
        }
        f.write_all(data).map_err(ioerr)?;
        Guard::adjust_usage(&c.t.root, data.len() as i128);
        Ok(())
    }

    /// Creates one directory.
    pub fn create_dir(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        self.create_dir_with(path, DirOptions::default())
    }

    pub fn create_dir_with(&self, path: impl AsRef<Path>, opts: DirOptions) -> Result<(), Error> {
        let pol = self.policy();
        let op = Op::CreateDir;
        let c = self.decide(&pol, op, path.as_ref(), Ctx::default())?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let ioerr = |e: io::Error| Error::io(op, &c.t.path, None, e);
        if let Some(i) = &c.info {
            if i.kind == Kind::Dir && opts.exist_ok {
                return Ok(());
            }
            return Err(Error::new(Code::AlreadyExists, op, &c.t.path));
        }
        if opts.parents {
            make_parents(&c.loc).map_err(ioerr)?;
        }
        match sys::mkdir(&c.loc) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && opts.exist_ok => return Ok(()),
            Err(e) => return Err(ioerr(e)),
        }
        if opts.marker {
            let spec = OpenSpec {
                read: false,
                write: true,
                append: false,
                create: Create::New,
            };
            sys::open_file(&c.loc.child(OsStr::new(MARKER)), &spec).map_err(ioerr)?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- copy and rename

    /// Copies a regular file; an existing destination is an error.
    pub fn copy(&self, src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<(), Error> {
        self.copy_with(src, dst, MoveOptions::default())
    }

    pub fn copy_with(
        &self,
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        opts: MoveOptions,
    ) -> Result<(), Error> {
        let pol = self.policy();
        let op = Op::Copy;
        let (a, b) =
            self.decide_pair(&pol, op, src.as_ref(), dst.as_ref(), Ctx::default(), |a| {
                Ok(Ctx {
                    overwrite: opts.overwrite,
                    atomic: true,
                    contents_only: false,
                    to_trash: false,
                    add_bytes: Some(a.info.as_ref().map_or(0, |i| i.size)),
                })
            })?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let ioerr = |e: io::Error| Error::io(op, &a.t.path, Some(&b.t.path), e);
        let fail = |code: Code| Error::new(code, op, &a.t.path).with_target(Some(&b.t.path));
        let size = match &a.info {
            None => return Err(fail(Code::NotFound)),
            Some(i) if i.kind == Kind::Dir => return Err(fail(Code::IsADirectory)),
            Some(i) => i.size,
        };
        let old = match &b.info {
            Some(i) if i.kind == Kind::Dir => return Err(fail(Code::IsADirectory)),
            Some(_) if !opts.overwrite => return Err(fail(Code::AlreadyExists)),
            Some(i) => i.size,
            None => 0,
        };
        let mut f = open_regular(op, &a)?;
        if b.t.root.is_file {
            let spec = OpenSpec {
                read: false,
                write: true,
                append: false,
                create: Create::IfMissing,
            };
            let (mut out, info, created) = sys::open_file(&b.loc, &spec).map_err(ioerr)?;
            if !created && info.nlink > 1 {
                return Err(fail(Code::HardLink));
            }
            if !created {
                out.set_len(0).map_err(ioerr)?;
            }
            io::copy(&mut f, &mut out).map_err(ioerr)?;
        } else {
            sys::write_atomic(&b.loc, &mut f, opts.overwrite, true).map_err(ioerr)?;
        }
        Guard::adjust_usage(&b.t.root, size as i128 - old as i128);
        Ok(())
    }

    /// Moves or renames a file, link or directory; an existing destination is an error.
    pub fn rename(&self, src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<(), Error> {
        self.rename_with(src, dst, MoveOptions::default())
    }

    pub fn rename_with(
        &self,
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        opts: MoveOptions,
    ) -> Result<(), Error> {
        let pol = self.policy();
        let op = Op::Rename;
        let dst_path = dst.as_ref();
        let (a, b) = self.decide_pair(&pol, op, src.as_ref(), dst_path, Ctx::default(), |a| {
            let dst_root = self.resolve(&pol, op, dst_path).ok().map(|t| t.root);
            let cross = dst_root
                .as_ref()
                .is_some_and(|r| !Arc::ptr_eq(r, &a.t.root) && r.quota.is_some());
            let add = if cross {
                Some(match &a.info {
                    Some(i) if i.kind == Kind::Dir => {
                        scan_size_loc(&a.loc).map_err(|e| Error::io(op, &a.t.path, None, e))?
                    }
                    Some(i) => i.size,
                    None => 0,
                })
            } else {
                None
            };
            Ok(Ctx {
                overwrite: opts.overwrite,
                atomic: true,
                contents_only: false,
                to_trash: false,
                add_bytes: add,
            })
        })?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let fail = |code: Code| Error::new(code, op, &a.t.path).with_target(Some(&b.t.path));
        let src_info = a.info.clone().ok_or_else(|| fail(Code::NotFound))?;
        match &b.info {
            Some(i) if i.kind == Kind::Dir => {
                return Err(fail(if opts.overwrite {
                    Code::IsADirectory
                } else {
                    Code::AlreadyExists
                }))
            }
            Some(_) if !opts.overwrite || src_info.kind == Kind::Dir => {
                return Err(fail(Code::AlreadyExists))
            }
            _ => {}
        }
        sys::rename(&a.loc, &b.loc, opts.overwrite)
            .map_err(|e| Error::io(op, &a.t.path, Some(&b.t.path), e))?;
        if !Arc::ptr_eq(&a.t.root, &b.t.root) || b.info.is_some() {
            if src_info.kind == Kind::File {
                Guard::adjust_usage(&a.t.root, -(src_info.size as i128));
                Guard::adjust_usage(&b.t.root, src_info.size as i128);
                if let Some(old) = &b.info {
                    Guard::adjust_usage(&b.t.root, -(old.size as i128));
                }
            } else {
                Guard::forget_usage(&a.t.root);
                Guard::forget_usage(&b.t.root);
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------- deleting

    fn trash_target(&self, pol: &Policy, op: Op, name: &OsStr) -> Result<Loc, Error> {
        let trash = pol.opts.trash_dir.as_ref().expect("trash configured");
        let t = self.resolve(pol, op, trash)?;
        let loc = loc_of(&t);
        if sys::lstat(&loc)
            .map_err(|e| Error::io(op, trash, None, e))?
            .is_none()
        {
            make_parents(&loc.child(OsStr::new("x"))).map_err(|e| Error::io(op, trash, None, e))?;
        }
        let mut entry = OsString::from(format!("{}-{}-", utc_stamp(), random_hex(6)));
        entry.push(name);
        Ok(loc.child(&entry))
    }

    fn use_trash(pol: &Policy, permanent: bool) -> bool {
        pol.opts.trash_dir.is_some() && !permanent
    }

    fn to_trash(&self, pol: &Policy, op: Op, c_path: &Path, loc: &Loc) -> Result<(), Error> {
        let dst = self.trash_target(pol, op, loc.name())?;
        sys::rename(loc, &dst, false).map_err(|e| Error::io(op, c_path, Some(&dst.full()), e))
    }

    /// Deletes a file or link (a directory link is deleted as a link).
    pub fn delete_file(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        self.delete_file_with(path, DeleteOptions::default())
    }

    pub fn delete_file_with(
        &self,
        path: impl AsRef<Path>,
        opts: DeleteOptions,
    ) -> Result<(), Error> {
        let pol = self.policy();
        let op = Op::DeleteFile;
        let c = self.decide(&pol, op, path.as_ref(), Ctx::default())?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let size = match &c.info {
            None => return Err(Error::new(Code::NotFound, op, &c.t.path)),
            Some(i) if i.kind == Kind::Dir => {
                return Err(Error::new(Code::IsADirectory, op, &c.t.path))
            }
            Some(i) => i.size,
        };
        if Guard::use_trash(&pol, opts.permanent) {
            self.to_trash(&pol, op, &c.t.path, &c.loc)?;
            Guard::forget_usage(&c.t.root);
        } else {
            sys::remove(&c.loc, false).map_err(|e| Error::io(op, &c.t.path, None, e))?;
            Guard::adjust_usage(&c.t.root, -(size as i128));
        }
        Ok(())
    }

    /// Deletes an empty directory (one that holds only the ownership marker counts as empty).
    pub fn delete_dir(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        self.delete_dir_with(path, DeleteOptions::default())
    }

    pub fn delete_dir_with(
        &self,
        path: impl AsRef<Path>,
        opts: DeleteOptions,
    ) -> Result<(), Error> {
        let pol = self.policy();
        let op = Op::DeleteDir;
        let ctx = Ctx {
            to_trash: Guard::use_trash(&pol, opts.permanent),
            ..Ctx::default()
        };
        let c = self.decide(&pol, op, path.as_ref(), ctx)?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let ioerr = |e: io::Error| Error::io(op, &c.t.path, None, e);
        match &c.info {
            None => return Err(Error::new(Code::NotFound, op, &c.t.path)),
            Some(i) if i.kind != Kind::Dir => {
                return Err(Error::new(Code::NotADirectory, op, &c.t.path))
            }
            _ => {}
        }
        let entries = sys::list(&c.loc).map_err(ioerr)?;
        let only_marker = entries
            .iter()
            .all(|(n, i)| n == MARKER && i.kind == Kind::File);
        if !only_marker {
            return Err(Error::new(Code::DirectoryNotEmpty, op, &c.t.path));
        }
        if Guard::use_trash(&pol, opts.permanent) {
            return self.to_trash(&pol, op, &c.t.path, &c.loc);
        }
        if !entries.is_empty() {
            sys::remove(&c.loc.child(OsStr::new(MARKER)), false).map_err(ioerr)?;
        }
        sys::remove(&c.loc, true).map_err(ioerr)
    }

    /// Deletes recursively without following links, with circuit breaker and marker checks.
    pub fn delete_tree(&self, path: impl AsRef<Path>) -> Result<DeleteStats, Error> {
        self.delete_tree_with(path, TreeOptions::default())
    }

    pub fn delete_tree_with(
        &self,
        path: impl AsRef<Path>,
        opts: TreeOptions,
    ) -> Result<DeleteStats, Error> {
        let pol = self.policy();
        let op = Op::DeleteTree;
        let trash = Guard::use_trash(&pol, opts.permanent);
        let ctx = Ctx {
            contents_only: opts.contents_only,
            to_trash: trash,
            ..Ctx::default()
        };
        let checked = self.check_one(&pol, op, Role::Only, path.as_ref(), &ctx);
        let max_files = opts.max_files.unwrap_or(pol.opts.max_delete_files);
        let max_bytes = opts.max_bytes.unwrap_or(pol.opts.max_delete_bytes);
        let require_marker = opts.require_marker.unwrap_or(pol.opts.require_marker);
        // Phase 1 belongs to the decision: a denied entry or an exceeded limit denies the call.
        let planned = checked.and_then(|c| {
            let stats = match &c.info {
                None if opts.missing_ok => DeleteStats::default(),
                None => return Err(Error::new(Code::NotFound, op, &c.t.path)),
                Some(i) if i.kind != Kind::Dir => DeleteStats {
                    files: 1,
                    dirs: 0,
                    bytes: if i.kind == Kind::File { i.size } else { 0 },
                },
                Some(_) => {
                    if require_marker {
                        let m = sys::lstat(&c.loc.child(OsStr::new(MARKER)))
                            .map_err(|e| Error::io(op, &c.t.path, None, e))?;
                        if !m.is_some_and(|m| m.kind == Kind::File) {
                            return Err(Error::new(Code::MarkerMissing, op, &c.t.path));
                        }
                    }
                    let mut stats = DeleteStats {
                        files: 0,
                        dirs: u64::from(!opts.contents_only),
                        bytes: 0,
                    };
                    let dir =
                        sys::open_dir(&c.loc).map_err(|e| Error::io(op, &c.t.path, None, e))?;
                    self.walk_tree(
                        &pol, &dir, &c.t.path, &mut stats, max_files, max_bytes, false,
                    )?;
                    stats
                }
            };
            if stats.files > max_files || stats.bytes > max_bytes {
                return Err(limit_error(&c.t.path, &stats, max_files, max_bytes));
            }
            Ok((c, stats))
        });
        let (c, stats) = match planned {
            Ok(x) => {
                self.audit(&pol, op, &x.0.t.path, None, Some(&x.0.t.root.name), Ok(()))?;
                x
            }
            Err(e) => {
                self.audit(&pol, op, e.path(), None, None, Err(e.code()))?;
                return Err(e);
            }
        };
        let Some(info) = &c.info else {
            return Ok(stats);
        };
        if pol.opts.dry_run {
            return Ok(stats);
        }
        let ioerr = |e: io::Error| Error::io(op, &c.t.path, None, e);
        if trash {
            if info.kind == Kind::Dir && opts.contents_only {
                for (name, _) in sys::list(&c.loc).map_err(ioerr)? {
                    let child = c.t.path.join(&name);
                    self.to_trash(&pol, op, &child, &c.loc.child(&name))?;
                }
            } else {
                self.to_trash(&pol, op, &c.t.path, &c.loc)?;
            }
            Guard::forget_usage(&c.t.root);
            return Ok(stats);
        }
        if info.kind != Kind::Dir {
            sys::remove(&c.loc, false).map_err(ioerr)?;
        } else {
            let dir = sys::open_dir(&c.loc).map_err(ioerr)?;
            let mut done = DeleteStats::default();
            self.walk_tree(&pol, &dir, &c.t.path, &mut done, max_files, max_bytes, true)?;
            drop(dir);
            if !opts.contents_only {
                sys::remove(&c.loc, true).map_err(ioerr)?;
            }
        }
        Guard::adjust_usage(&c.t.root, -(stats.bytes as i128));
        Ok(stats)
    }

    /// Walks a tree without following links; checks every entry; deletes bottom-up if `delete`.
    #[allow(clippy::too_many_arguments)]
    fn walk_tree(
        &self,
        pol: &Policy,
        dir: &sys::Dir,
        dir_path: &Path,
        stats: &mut DeleteStats,
        max_files: u64,
        max_bytes: u64,
        delete: bool,
    ) -> Result<(), Error> {
        let op = Op::DeleteTree;
        let entries = dir
            .entries()
            .map_err(|e| Error::io(op, dir_path, None, e))?;
        for (name, info) in entries {
            let p = dir_path.join(&name);
            let (root, rel) = self
                .most_specific(pol, &p)
                .ok_or_else(|| Error::new(Code::OutsideRoots, op, &p))?;
            if Guard::is_denied(pol, &root, &rel) {
                return Err(Error::new(Code::DeniedByPattern, op, &p)
                    .with_detail(Guard::deny_detail(pol, &root, &rel)));
            }
            if !root.is_file && rel.is_empty() {
                return Err(Error::new(Code::RootProtected, op, &p));
            }
            if !root.perms.contains(Perms::DELETE) {
                return Err(
                    Error::new(Code::PermissionMissing, op, &p).with_detail(format!(
                        "needs delete, root '{}' grants {}",
                        root.name, root.perms
                    )),
                );
            }
            if info.kind == Kind::Dir {
                stats.dirs += 1;
                let child = dir.child(&name).map_err(|e| Error::io(op, &p, None, e))?;
                self.walk_tree(pol, &child, &p, stats, max_files, max_bytes, delete)?;
                drop(child);
                if delete {
                    dir.remove(&name, true)
                        .map_err(|e| Error::io(op, &p, None, e))?;
                }
            } else {
                stats.files += 1;
                if info.kind == Kind::File {
                    stats.bytes += info.size;
                }
                if stats.files > max_files || stats.bytes > max_bytes {
                    return Err(limit_error(&p, stats, max_files, max_bytes));
                }
                if delete {
                    dir.remove(&name, false)
                        .map_err(|e| Error::io(op, &p, None, e))?;
                }
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------- streams

    /// Opens a file through the guard. In dry-run mode writing modes return the null device.
    pub fn open(&self, path: impl AsRef<Path>, mode: OpenMode) -> Result<File, Error> {
        let pol = self.policy();
        let op = Op::Open(mode);
        let ctx = Ctx {
            add_bytes: if mode.writes() { Some(0) } else { None },
            ..Ctx::default()
        };
        let c = self.decide(&pol, op, path.as_ref(), ctx)?;
        if pol.opts.dry_run && mode.writes() {
            return sys::null_device().map_err(|e| Error::io(op, &c.t.path, None, e));
        }
        let fail = |code: Code| Error::new(code, op, &c.t.path);
        match (&c.info, mode) {
            (None, OpenMode::Read | OpenMode::ReadWrite) => return Err(fail(Code::NotFound)),
            (Some(_), OpenMode::CreateNew) => return Err(fail(Code::AlreadyExists)),
            (Some(i), _) if i.kind == Kind::Dir => return Err(fail(Code::IsADirectory)),
            _ => {}
        }
        let spec = match mode {
            OpenMode::Read => read_spec(),
            OpenMode::Write => OpenSpec {
                read: false,
                write: true,
                append: false,
                create: Create::IfMissing,
            },
            OpenMode::Append => OpenSpec {
                read: false,
                write: true,
                append: true,
                create: Create::IfMissing,
            },
            OpenMode::CreateNew => OpenSpec {
                read: false,
                write: true,
                append: false,
                create: Create::New,
            },
            OpenMode::ReadWrite => OpenSpec {
                read: true,
                write: true,
                append: false,
                create: Create::No,
            },
        };
        let (f, info, created) =
            sys::open_file(&c.loc, &spec).map_err(|e| Error::io(op, &c.t.path, None, e))?;
        if info.kind == Kind::Dir {
            return Err(fail(Code::IsADirectory));
        }
        if mode.writes() && !created && info.nlink > 1 {
            return Err(fail(Code::HardLink));
        }
        if mode == OpenMode::Write && !created {
            f.set_len(0)
                .map_err(|e| Error::io(op, &c.t.path, None, e))?;
        }
        Guard::forget_usage(&c.t.root);
        Ok(f)
    }

    // ---------------------------------------------------------------- temp root

    /// Creates a private temp root (`fsguard-<random>` in the system temp directory) and returns
    /// its path; later calls return the same path.
    pub fn enable_temp(&self) -> Result<PathBuf, Error> {
        let mut t = self.inner.temp.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = t.as_ref() {
            return Ok(p.clone());
        }
        let base = std::env::temp_dir();
        for _ in 0..16 {
            let p = base.join(format!("fsguard-{}", random_hex(12)));
            match std::fs::create_dir(&p) {
                Ok(()) => {
                    self.add_root_with(&p, RootOptions::new(Perms::READ_WRITE).name("temp"))?;
                    let canonical = self
                        .roots()
                        .into_iter()
                        .find(|(n, _, _)| n == "temp")
                        .map(|(_, p, _)| p)
                        .unwrap_or(p);
                    *t = Some(canonical.clone());
                    return Ok(canonical);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::io(Op::TempDir, &p, None, e)),
            }
        }
        Err(Error::new(Code::IoError, Op::TempDir, base))
    }

    fn temp_root(&self, op: Op) -> Result<PathBuf, Error> {
        self.inner
            .temp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                Error::new(Code::Unsupported, op, "<temp>").with_detail("call enable_temp first")
            })
    }

    /// Creates an empty file in the temp root and returns its path.
    pub fn temp_file(&self, prefix: &str, suffix: &str) -> Result<PathBuf, Error> {
        let op = Op::TempFile;
        let base = self.temp_root(op)?;
        let pol = self.policy();
        for _ in 0..16 {
            let p = base.join(format!("{prefix}{}{suffix}", random_hex(12)));
            let c = self.decide(&pol, op, &p, Ctx::default())?;
            let spec = OpenSpec {
                read: false,
                write: true,
                append: false,
                create: Create::New,
            };
            match sys::open_file(&c.loc, &spec) {
                Ok(_) => return Ok(c.t.path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::io(op, &p, None, e)),
            }
        }
        Err(Error::new(Code::AlreadyExists, op, base))
    }

    /// Creates a directory in the temp root and returns its path.
    pub fn temp_dir(&self, prefix: &str) -> Result<PathBuf, Error> {
        let op = Op::TempDir;
        let base = self.temp_root(op)?;
        let pol = self.policy();
        for _ in 0..16 {
            let p = base.join(format!("{prefix}{}", random_hex(12)));
            let c = self.decide(&pol, op, &p, Ctx::default())?;
            match sys::mkdir(&c.loc) {
                Ok(()) => return Ok(c.t.path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::io(op, &p, None, e)),
            }
        }
        Err(Error::new(Code::AlreadyExists, op, base))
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
            let _ = self.remove_root("temp");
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

fn read_spec() -> OpenSpec {
    OpenSpec {
        read: true,
        write: false,
        append: false,
        create: Create::No,
    }
}

fn open_regular(op: Op, c: &Checked) -> Result<File, Error> {
    match &c.info {
        None => return Err(Error::new(Code::NotFound, op, &c.t.path)),
        Some(i) if i.kind == Kind::Dir => {
            return Err(Error::new(Code::IsADirectory, op, &c.t.path))
        }
        _ => {}
    }
    let (f, info, _) =
        sys::open_file(&c.loc, &read_spec()).map_err(|e| Error::io(op, &c.t.path, None, e))?;
    if info.kind == Kind::Dir {
        return Err(Error::new(Code::IsADirectory, op, &c.t.path));
    }
    Ok(f)
}

/// Creates the missing parents of `loc` below its base, one verified step at a time.
fn make_parents(loc: &Loc) -> io::Result<()> {
    for k in 1..loc.rel.len() {
        let sub = Loc {
            base: loc.base.clone(),
            rel: loc.rel[..k].to_vec(),
        };
        if sys::lstat(&sub)?.is_none() {
            match sys::mkdir(&sub) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn limit_error(p: &Path, stats: &DeleteStats, max_files: u64, max_bytes: u64) -> Error {
    Error::new(Code::DeleteLimitExceeded, Op::DeleteTree, p).with_detail(format!(
        "at least {} files / {} bytes, limit {max_files} files / {max_bytes} bytes; raise max_files or max_bytes if intended",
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
