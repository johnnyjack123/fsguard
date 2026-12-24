//! Resolution, root matching and the decision pipeline (spec 4.3 to 4.5).

use super::*;
use crate::error::OpenMode;
use crate::sys::Info;

/// A path after normalization and resolution (spec 4.2, 4.3).
pub(crate) struct Resolved {
    /// The normalized path `N`.
    pub n: PathBuf,
    /// The resolved path `C`, with stored names.
    pub c: PathBuf,
    pub prefix: OsString,
    pub prefix_folded: Vec<u32>,
    pub comps: Vec<OsString>,
    pub folded: Vec<Vec<u32>>,
}

/// A resolved path inside the roots (spec 4.4).
pub(crate) struct Target {
    pub r: Resolved,
    /// Every containing root with its depth, the governing root first.
    pub roots: Vec<(Arc<Root>, usize)>,
    pub root: Arc<Root>,
    /// The components of `C` below the governing root.
    pub rel: Vec<OsString>,
}

/// A path that passed the decision pipeline.
pub(super) struct Checked {
    pub t: Target,
    pub info: Option<Info>,
    pub loc: Loc,
    /// Folded relative paths of the entries below a directory that `rename` moves.
    pub subtree: Option<Arc<Vec<Vec<Vec<u32>>>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Role {
    Only,
    Source,
    Dest,
    /// The `.bak` target of a write (10.3).
    Backup,
    /// The place in the trash directory a delete moves an entry to (10.5).
    Trash,
}

#[derive(Clone, Default)]
pub(super) struct Ctx {
    pub overwrite: bool,
    pub atomic: bool,
    pub contents_only: bool,
    /// The delete moves entries into the trash directory.
    pub to_trash: bool,
    /// Bytes the operation adds; `None` skips the quota check.
    pub add_bytes: Option<u64>,
    /// Quota roots whose usage the operation does not change (they contain the source).
    pub exempt: Vec<Arc<Root>>,
    /// Entries that arrive below the target (a directory moved by `rename` or into the trash).
    pub subtree: Option<Arc<Vec<Vec<Vec<u32>>>>>,
    /// Whether a `write` keeps a backup of the target it replaces (10.3).
    pub backup: Backup,
}

/// The backup choice of a `write` (10.3); every other operation makes none.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) enum Backup {
    #[default]
    No,
    /// The governing root's `backup` setting decides.
    RootSetting,
    Yes,
}

/// Identities of the leading parts of a path, looked up once each.
pub(crate) struct IdCache<'a> {
    prefix: &'a OsStr,
    comps: &'a [OsString],
    ids: HashMap<usize, Option<Id>>,
}

impl<'a> IdCache<'a> {
    pub(crate) fn new(prefix: &'a OsStr, comps: &'a [OsString]) -> Self {
        IdCache {
            prefix,
            comps,
            ids: HashMap::new(),
        }
    }

    /// The identity of the entry at the first `k` components, not following a final link.
    pub(crate) fn get(&mut self, k: usize) -> Option<Id> {
        if k > self.comps.len() {
            return None;
        }
        let (prefix, comps) = (self.prefix, self.comps);
        *self.ids.entry(k).or_insert_with(|| {
            sys::identity(&path::join_abs(prefix, &comps[..k]))
                .ok()
                .flatten()
        })
    }
}

/// Spec 4.3: resolve every component but the last, with stored names.
pub(crate) fn canonical_target(n: &Path) -> PathBuf {
    let (prefix, comps) = path::split_abs(n);
    let Some((name, parents)) = comps.split_last() else {
        return sys::canonicalize(n).unwrap_or_else(|_| n.to_path_buf());
    };
    let mut k = parents.len();
    loop {
        let a = path::join_abs(&prefix, &parents[..k]);
        if let Ok(mut out) = sys::canonicalize(&a) {
            for c in &parents[k..] {
                out.push(c);
            }
            let last = if k == parents.len() {
                sys::stored_name(&out, name).unwrap_or_else(|| name.clone())
            } else {
                name.clone()
            };
            out.push(last);
            return out;
        }
        if k == 0 {
            return n.to_path_buf();
        }
        k -= 1;
    }
}

pub(super) fn loc_of(t: &Target) -> Loc {
    if t.root.is_file {
        return entry_loc(&t.root.path, Some(t.root.id));
    }
    if t.rel.is_empty() {
        // The root itself, opened through its verified identity.
        return root_loc(&t.root);
    }
    Loc {
        base: t.root.path.clone(),
        rel: t.rel.clone(),
        base_id: Some(t.root.id),
    }
}

/// The context of `explain` and `check`: a delete with a trash directory moves the entry there
/// by default (10.5), which needs `read` as well.
fn query_ctx(pol: &Policy, op: Op) -> Ctx {
    Ctx {
        overwrite: matches!(op, Op::Write),
        atomic: true,
        add_bytes: Some(0),
        to_trash: pol.opts.trash_dir.is_some()
            && matches!(op, Op::DeleteFile | Op::DeleteDir | Op::DeleteTree),
        // Default options: a write keeps a backup if its root says so (6.7).
        backup: if matches!(op, Op::Write) {
            Backup::RootSetting
        } else {
            Backup::No
        },
        ..Ctx::default()
    }
}

/// Whether a `write` replaces a regular file and keeps a backup of it, which needs `read` on the
/// target: the backup copies the old content into a new file that may be readable elsewhere (10.3).
fn makes_backup(op: Op, role: Role, ctx: &Ctx, root_backup: bool, info: Option<&Info>) -> bool {
    let wanted = match ctx.backup {
        Backup::No => false,
        Backup::RootSetting => root_backup,
        Backup::Yes => true,
    };
    op == Op::Write
        && role == Role::Only
        && ctx.overwrite
        && wanted
        && info.is_some_and(|i| i.kind == Kind::File)
}

pub(super) fn requirement(op: Op, role: Role, exists: bool, ctx: &Ctx) -> Perms {
    match role {
        Role::Backup => return if exists { Perms::MODIFY } else { Perms::CREATE },
        Role::Trash => return Perms::CREATE,
        _ => {}
    }
    match (op, role) {
        (Op::Copy, Role::Source) => Perms::READ,
        (Op::Rename, Role::Source) => Perms::RENAME,
        (Op::Read | Op::ListDir | Op::Metadata | Op::Exists | Op::Open(OpenMode::Read), _) => {
            Perms::READ
        }
        (Op::Write | Op::Copy | Op::Rename, _) => {
            if exists && ctx.overwrite {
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
        (Op::DeleteFile | Op::DeleteDir | Op::DeleteTree, _) => {
            if ctx.to_trash {
                Perms::DELETE | Perms::READ
            } else {
                Perms::DELETE
            }
        }
        _ => Perms::CREATE,
    }
}

/// Folded relative paths of the entries below a directory, without following links. Entries
/// with the reserved marker name travel with their directory and are left out.
pub(super) fn collect_subtree(loc: &Loc) -> io::Result<Vec<Vec<Vec<u32>>>> {
    fn walk(
        dir: &sys::Dir,
        prefix: &mut Vec<Vec<u32>>,
        out: &mut Vec<Vec<Vec<u32>>>,
    ) -> io::Result<()> {
        for (name, info) in dir.entries()? {
            if is_marker_name(&name) {
                continue;
            }
            prefix.push(fold_os(&name));
            out.push(prefix.clone());
            if info.kind == Kind::Dir {
                walk(&dir.child(&name)?, prefix, out)?;
            }
            prefix.pop();
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(&sys::open_dir(loc)?, &mut Vec::new(), &mut out)?;
    Ok(out)
}

/// Why a relative path is denied by one of `root`'s patterns or the global ones.
fn pattern_hit(pol: &Policy, root: &Root, rel: &[Vec<u32>]) -> Option<String> {
    root.deny
        .iter()
        .chain(pol.global_deny.iter())
        .find(|p| p.matches(rel))
        .map(|p| format!("pattern '{}' of root '{}'", p.source(), root.name))
}

impl Guard {
    pub(super) fn resolve_path(&self, pol: &Policy, op: Op, raw: &Path) -> Result<Resolved, Error> {
        let n = path::normalize(raw).map_err(|c| Error::new(c, op, raw))?;
        let proc_root = pol.roots.iter().any(|r| path::is_proc(&r.path));
        if path::is_proc(&n) && !proc_root {
            return Err(Error::new(Code::ProcPath, op, n));
        }
        let c = canonical_target(&n);
        if path::is_proc(&c) && !proc_root {
            return Err(Error::new(Code::ProcPath, op, &n).with_resolved(&c));
        }
        let (prefix, comps) = path::split_abs(&c);
        Ok(Resolved {
            prefix_folded: fold_os(&prefix),
            folded: comps.iter().map(|x| fold_os(x)).collect(),
            n,
            c,
            prefix,
            comps,
        })
    }

    /// Every root that contains the path (spec 4.4), the governing root first.
    pub(super) fn containing(pol: &Policy, r: &Resolved) -> Vec<(Arc<Root>, usize)> {
        let mut ids = IdCache::new(&r.prefix, &r.comps);
        let mut out: Vec<(Arc<Root>, usize)> = Vec::new();
        for root in &pol.roots {
            let k = root.depth();
            let fits = if root.is_file {
                r.comps.len() == k
            } else {
                r.comps.len() >= k
            };
            if !fits
                || root.prefix_folded != r.prefix_folded
                || !root.folded.iter().zip(&r.folded).all(|(a, b)| a == b)
            {
                continue;
            }
            let same = if root.is_file {
                k > 0
                    && ids.get(k - 1) == Some(root.id)
                    && root.file_name.as_ref() == r.comps.last()
            } else {
                ids.get(k) == Some(root.id)
            };
            if same {
                out.push((root.clone(), k));
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.1));
        out
    }

    pub(super) fn resolve(&self, pol: &Policy, op: Op, raw: &Path) -> Result<Target, Error> {
        let r = self.resolve_path(pol, op, raw)?;
        let roots = Guard::containing(pol, &r);
        let Some((root, k)) = roots.first().cloned() else {
            return Err(Error::new(Code::OutsideRoots, op, &r.n).with_resolved(&r.c));
        };
        let rel = r.comps[k..].to_vec();
        Ok(Target {
            r,
            roots,
            root,
            rel,
        })
    }

    /// Step 4 for one path: a pattern of a containing root, or the reserved marker name.
    pub(super) fn deny_reason(pol: &Policy, t: &Target) -> Option<String> {
        for (root, k) in &t.roots {
            if let Some(why) = pattern_hit(pol, root, &t.r.folded[*k..]) {
                return Some(why);
            }
        }
        if t.r.comps.last().is_some_and(|c| is_marker_name(c)) {
            return Some(format!(
                "the name {MARKER} is reserved for the ownership marker"
            ));
        }
        None
    }

    /// Step 4 for entries arriving below `base` (rename of a directory, trash moves).
    fn subtree_denied(
        pol: &Policy,
        roots: &[(Arc<Root>, usize)],
        base: &[Vec<u32>],
        entries: &[Vec<Vec<u32>>],
    ) -> Option<String> {
        for (root, k) in roots {
            if root.deny.is_empty() && pol.global_deny.is_empty() {
                continue;
            }
            let mut rel: Vec<Vec<u32>> = base[*k..].to_vec();
            let keep = rel.len();
            for e in entries {
                rel.truncate(keep);
                rel.extend(e.iter().cloned());
                if let Some(why) = pattern_hit(pol, root, &rel) {
                    return Some(format!("an entry below matches {why}"));
                }
            }
        }
        None
    }

    pub(super) fn check_one(
        &self,
        pol: &Policy,
        op: Op,
        role: Role,
        raw: &Path,
        ctx: &Ctx,
    ) -> Result<Checked, Error> {
        let t = self.resolve(pol, op, raw)?;
        let (n, c) = (t.r.n.clone(), t.r.c.clone());
        let fail = |code: Code| Error::new(code, op, &n).with_resolved(&c);
        let loc = loc_of(&t);
        let info = sys::lstat(&loc).map_err(|e| Error::io(op, &n, None, e).with_resolved(&c))?;

        // 4. denied-by-pattern
        if let Some(why) = Guard::deny_reason(pol, &t) {
            return Err(fail(Code::DeniedByPattern).with_detail(why));
        }
        let is_dir = info.as_ref().is_some_and(|i| i.kind == Kind::Dir);
        let mut subtree = None;
        if op == Op::Rename && role == Role::Source && is_dir && pol.any_patterns() {
            let entries =
                collect_subtree(&loc).map_err(|e| Error::io(op, &n, None, e).with_resolved(&c))?;
            if let Some(why) = Guard::subtree_denied(pol, &t.roots, &t.r.folded, &entries) {
                return Err(fail(Code::DeniedByPattern).with_detail(why));
            }
            subtree = Some(Arc::new(entries));
        }
        if let Some(entries) = &ctx.subtree {
            if let Some(why) = Guard::subtree_denied(pol, &t.roots, &t.r.folded, entries) {
                return Err(fail(Code::DeniedByPattern).with_detail(why));
            }
        }

        // 5. root-protected
        let is_root_itself = !t.root.is_file && t.rel.is_empty();
        let removes_itself = match (op, role) {
            (Op::DeleteDir, Role::Only) | (Op::Rename, Role::Source | Role::Dest) => true,
            (Op::DeleteTree, Role::Only) => !ctx.contents_only,
            _ => false,
        };
        if removes_itself && is_root_itself {
            return Err(fail(Code::RootProtected).with_detail(format!("root '{}'", t.root.name)));
        }
        let removes_below = matches!(
            (op, role),
            (Op::DeleteDir | Op::DeleteTree, Role::Only) | (Op::Rename, Role::Source | Role::Dest)
        );
        if removes_below {
            if let Some(r) = pol
                .roots
                .iter()
                .find(|r| r.lies_below(&t.r.prefix_folded, &t.r.folded))
            {
                return Err(
                    fail(Code::RootProtected).with_detail(format!("contains root '{}'", r.name))
                );
            }
        }
        if ctx.to_trash && role == Role::Only {
            if let Some(trash) = &pol.opts.trash_dir {
                if path::rel_under(&c, trash).is_some() {
                    return Err(fail(Code::RootProtected)
                        .with_detail("contains the trash directory; use permanent to delete it"));
                }
            }
        }

        // 6, 7. link-in-path, special-file
        if let Some(i) = &info {
            let content = matches!(
                (op, role),
                (Op::Read | Op::ListDir | Op::Open(_), _)
                    | (Op::Copy, Role::Source)
                    | (Op::Write | Op::Append, Role::Only)
                    | (_, Role::Backup)
            );
            let replaces = matches!((op, role), (Op::Copy, Role::Dest)) && ctx.overwrite;
            if i.kind == Kind::Link && (content || replaces) {
                return Err(fail(Code::LinkInPath));
            }
            let dest_special = matches!((op, role), (Op::Copy, Role::Dest));
            if i.kind == Kind::Other && (content || dest_special) {
                return Err(fail(Code::SpecialFile));
            }
        }

        // 8. permission-missing
        let mut required = requirement(op, role, info.is_some(), ctx);
        if makes_backup(op, role, ctx, t.root.backup, info.as_ref()) {
            required |= Perms::READ;
        }
        if !t.root.perms.contains(required) {
            return Err(fail(Code::PermissionMissing).with_detail(format!(
                "needs {}, root '{}' grants {}",
                required.minus(t.root.perms),
                t.root.name,
                t.root.perms
            )));
        }

        // 9. hard-link
        if let Some(i) = &info {
            let in_place = match (op, role) {
                (Op::Append, _) => true,
                (Op::Write, Role::Only) => !ctx.atomic || t.root.is_file,
                // A file root has no siblings, so copies and backups onto it are in place (6.2).
                (Op::Copy, Role::Dest) | (_, Role::Backup) => t.root.is_file,
                (Op::Open(m), _) => {
                    matches!(m, OpenMode::Write | OpenMode::Append | OpenMode::ReadWrite)
                }
                _ => false,
            };
            if in_place && i.kind == Kind::File && i.nlink > 1 {
                return Err(fail(Code::HardLink));
            }
        }

        // 10. quota-exceeded
        if let Some(add) = ctx.add_bytes {
            let replaces = match (op, role) {
                (_, Role::Backup) => true,
                (Op::Write | Op::Copy | Op::Rename, Role::Only | Role::Dest) => ctx.overwrite,
                _ => false,
            };
            let replaced = match &info {
                Some(i) if i.kind == Kind::File && replaces => i.size,
                _ => 0,
            };
            for (r, _) in &t.roots {
                let Some(quota) = r.quota else { continue };
                if ctx.exempt.iter().any(|e| Arc::ptr_eq(e, r)) {
                    continue;
                }
                let used = self
                    .usage(r)
                    .map_err(|e| Error::io(op, &n, None, e).with_resolved(&c))?;
                if used.saturating_sub(replaced).saturating_add(add) > quota {
                    return Err(fail(Code::QuotaExceeded)
                        .with_detail(format!("root '{}' uses {used} of {quota} bytes", r.name)));
                }
            }
        }
        Ok(Checked {
            t,
            info,
            loc,
            subtree,
        })
    }

    pub(super) fn audit(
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

    pub(super) fn audit_error(&self, pol: &Policy, op: Op, e: &Error) -> Result<(), Error> {
        let (p, t) = e.shown();
        self.audit(pol, op, &p, t.as_deref(), None, Err(e.code()))
    }

    /// Runs the decision for one path and reports it to the hook.
    pub(super) fn decide(
        &self,
        pol: &Policy,
        op: Op,
        raw: &Path,
        ctx: Ctx,
    ) -> Result<Checked, Error> {
        match self.check_one(pol, op, Role::Only, raw, &ctx) {
            Ok(c) => {
                self.audit(pol, op, &c.t.r.c, None, Some(&c.t.root.name), Ok(()))?;
                Ok(c)
            }
            Err(e) => {
                self.audit_error(pol, op, &e)?;
                Err(e)
            }
        }
    }

    /// Runs the decision for source and destination and reports it to the hook.
    pub(super) fn decide_pair(
        &self,
        pol: &Policy,
        op: Op,
        src: &Path,
        dst: &Path,
        sctx: Ctx,
        dctx: impl FnOnce(&Checked) -> Result<Ctx, Error>,
    ) -> Result<(Checked, Checked), Error> {
        let dst_n = path::normalize(dst).unwrap_or_else(|_| dst.to_path_buf());
        let res = match self.check_one(pol, op, Role::Source, src, &sctx) {
            Err(e) => Err(e.with_target(Some(&dst_n))),
            Ok(a) => match dctx(&a) {
                Err(e) => Err(e),
                Ok(ctx) => match self.check_one(pol, op, Role::Dest, dst, &ctx) {
                    Ok(b) => Ok((a, b)),
                    Err(e) => Err(e.into_target_of(&a.t.r.n, &a.t.r.c)),
                },
            },
        };
        match &res {
            Ok((a, b)) => self.audit(
                pol,
                op,
                &a.t.r.c,
                Some(&b.t.r.c),
                Some(&a.t.root.name),
                Ok(()),
            )?,
            Err(e) => self.audit_error(pol, op, e)?,
        }
        res
    }

    pub(super) fn usage(&self, root: &Root) -> io::Result<u64> {
        let mut g = root.usage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = *g {
            return Ok(u);
        }
        let u = scan_size(root)?;
        *g = Some(u);
        Ok(u)
    }

    pub(super) fn adjust_usage(root: &Root, delta: i128) {
        let mut g = root.usage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = g.as_mut() {
            *u = (*u as i128 + delta).max(0) as u64;
        }
    }

    /// Adjusts the usage of every containing root, except those in `except`.
    pub(super) fn adjust_all(
        roots: &[(Arc<Root>, usize)],
        except: &[(Arc<Root>, usize)],
        delta: i128,
    ) {
        for (r, _) in roots {
            if !except.iter().any(|(e, _)| Arc::ptr_eq(e, r)) {
                Guard::adjust_usage(r, delta);
            }
        }
    }

    pub(super) fn forget_usage(root: &Root) {
        *root.usage.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(super) fn forget_all(roots: &[(Arc<Root>, usize)]) {
        for (r, _) in roots {
            Guard::forget_usage(r);
        }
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

    // ---------------------------------------------------------------- explain, check, canonical

    /// Says whether an operation would be allowed and why, without changing anything.
    pub fn explain(&self, op: Op, path: impl AsRef<Path>, target: Option<&Path>) -> Decision {
        let pol = self.policy();
        let raw = path.as_ref();
        let ctx = query_ctx(&pol, op);
        let first_role = if target.is_some() {
            Role::Source
        } else {
            Role::Only
        };
        let first = self.check_one(&pol, op, first_role, raw, &ctx);
        let second = match (&first, target) {
            (Ok(a), Some(t)) => {
                let dctx = Ctx {
                    overwrite: false,
                    subtree: a.subtree.clone(),
                    exempt: a.t.roots.iter().map(|(r, _)| r.clone()).collect(),
                    ..ctx.clone()
                };
                Some(
                    self.check_one(&pol, op, Role::Dest, t, &dctx)
                        .map_err(|e| e.into_target_of(&a.t.r.n, &a.t.r.c)),
                )
            }
            _ => None,
        };
        let (main_raw, role) = match (&first, &second) {
            (Ok(_), Some(Err(_))) => (target.unwrap_or(raw), Role::Dest),
            _ => (raw, first_role),
        };
        let err = match (&first, &second) {
            (Err(e), _) => Some(e),
            (Ok(_), Some(Err(e))) => Some(e),
            _ => None,
        };
        let (root, required, granted) = match self.resolve(&pol, op, main_raw) {
            Ok(t) => {
                let info = sys::lstat(&loc_of(&t)).ok().flatten();
                let rctx = if role == Role::Dest {
                    Ctx {
                        overwrite: false,
                        ..ctx.clone()
                    }
                } else {
                    ctx.clone()
                };
                let mut required = requirement(op, role, info.is_some(), &rctx);
                if makes_backup(op, role, &rctx, t.root.backup, info.as_ref()) {
                    required |= Perms::READ;
                }
                (
                    Some(t.root.name.clone()),
                    required.names(),
                    t.root.perms.names(),
                )
            }
            Err(_) => (None, Vec::new(), Vec::new()),
        };
        let (shown_path, shown_target) = match (&first, &second, err) {
            (Ok(a), Some(Ok(b)), _) => (a.t.r.c.clone(), Some(b.t.r.c.clone())),
            (Ok(a), None, _) => (a.t.r.c.clone(), None),
            (_, _, Some(e)) => {
                let (p, t) = e.shown();
                (p, if second.is_some() { t } else { None })
            }
            _ => (raw.to_path_buf(), None),
        };
        Decision {
            allowed: err.is_none(),
            code: err.map_or(Code::Allowed, |e| e.code()),
            op,
            message: match err {
                Some(e) => e.to_string(),
                None => format!(
                    "fsguard: {} {}: allowed",
                    op.decision_name(),
                    shown_path.display()
                ),
            },
            path: shown_path,
            target: shown_target,
            root,
            required,
            granted,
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
        let ctx = query_ctx(&pol, op);
        // Like explain, check is not an operation and does not call the audit hook.
        let role = if target.is_some() {
            Role::Source
        } else {
            Role::Only
        };
        let a = self.check_one(&pol, op, role, path.as_ref(), &ctx)?;
        if let Some(t) = target {
            let dctx = Ctx {
                overwrite: false,
                subtree: a.subtree.clone(),
                exempt: a.t.roots.iter().map(|(r, _)| r.clone()).collect(),
                ..ctx
            };
            self.check_one(&pol, op, Role::Dest, t, &dctx)
                .map_err(|e| e.into_target_of(&a.t.r.n, &a.t.r.c))?;
        }
        Ok(a.t.r.c)
    }

    /// The resolved path `C` of spec 4.3: links in intermediate components followed, 8.3 names
    /// expanded, every existing component in its stored spelling, the last component not
    /// followed. Needs no permission and reports no event; fails like the decision pipeline up
    /// to `denied-by-pattern`.
    pub fn canonical(&self, path: impl AsRef<Path>) -> Result<PathBuf, Error> {
        let pol = self.policy();
        let op = Op::Canonical;
        let t = self.resolve(&pol, op, path.as_ref())?;
        if let Some(why) = Guard::deny_reason(&pol, &t) {
            return Err(Error::new(Code::DeniedByPattern, op, &t.r.n).with_detail(why));
        }
        Ok(t.r.c)
    }
}
