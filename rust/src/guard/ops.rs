//! The operations of spec sections 6 and 10.6.

use std::fs::File;
use std::io::{Read, Write};

use super::decide::{collect_subtree, Backup, Checked, Ctx, Role};
use super::*;
use crate::error::OpenMode;
use crate::sys::{Create, Info, Mode, OpenSpec};

fn read_spec() -> OpenSpec {
    OpenSpec {
        read: true,
        write: false,
        append: false,
        create: Create::No,
        mode: 0o666,
        expect: None,
    }
}

/// Mode of a file root that a copy or backup creates: private until it gets the source's bits,
/// not even readable for a moment by others (spec 6.2).
const PRIVATE_NEW: u32 = 0o600;

fn write_spec(create: Create, append: bool, mode: u32) -> OpenSpec {
    OpenSpec {
        read: false,
        write: true,
        append,
        create,
        mode,
        expect: None,
    }
}

/// Opens the target of an in-place modification as the decision saw it (spec 8): an existing
/// file without creating one (gone by now: not-found) and only while it is still the checked file
/// at the checked name, a missing one only exclusively, so that nothing that appears meanwhile is
/// taken over. `mode` is the mode a missing file is created with.
fn open_in_place(
    loc: &Loc,
    seen: Option<&Info>,
    read: bool,
    append: bool,
    mode: u32,
) -> io::Result<(File, Info, bool)> {
    let expect = match seen {
        Some(i) => Some(i.id.ok_or_else(|| sys::race("the checked file has no identity"))?),
        None => None,
    };
    let create = if seen.is_some() {
        Create::No
    } else {
        Create::New
    };
    let spec = OpenSpec {
        read,
        expect,
        ..write_spec(create, append, mode)
    };
    match sys::open_file(loc, &spec) {
        Err(e) if seen.is_none() && e.kind() == io::ErrorKind::AlreadyExists => {
            Err(sys::race("an entry appeared at the checked path"))
        }
        r => r,
    }
}

/// A copy or backup that creates its file root gives it the source's permission bits, like every
/// file a copy writes (spec 6.3, 10.3). The file is created with [`PRIVATE_NEW`] and gets the
/// source's bits before the first byte, so it is never more readable than its source.
fn chmod_created(f: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = (f, mode);
        Ok(())
    }
}

impl Checked {
    fn fail(&self, code: Code, op: Op) -> Error {
        Error::new(code, op, &self.t.r.n).with_resolved(&self.t.r.c)
    }

    fn io(&self, op: Op, e: io::Error) -> Error {
        Error::io(op, &self.t.r.n, None, e).with_resolved(&self.t.r.c)
    }

    fn name(&self) -> OsString {
        self.t.r.comps.last().cloned().unwrap_or_default()
    }

    fn root_list(&self) -> Vec<Arc<Root>> {
        self.t.roots.iter().map(|(r, _)| r.clone()).collect()
    }
}

fn pair_io(op: Op, a: &Checked, b: &Checked, e: io::Error) -> Error {
    Error::io(op, &a.t.r.n, Some(&b.t.r.n), e).with_resolved(&a.t.r.c)
}

fn pair_fail(op: Op, a: &Checked, b: &Checked, code: Code) -> Error {
    Error::new(code, op, &a.t.r.n)
        .with_target(Some(&b.t.r.n))
        .with_resolved(&a.t.r.c)
}

fn open_regular(op: Op, c: &Checked) -> Result<(File, sys::Info), Error> {
    match &c.info {
        None => return Err(c.fail(Code::NotFound, op)),
        Some(i) if i.kind == Kind::Dir => return Err(c.fail(Code::IsADirectory, op)),
        _ => {}
    }
    let (f, info, _) = sys::open_file(&c.loc, &read_spec()).map_err(|e| c.io(op, e))?;
    if info.kind == Kind::Dir {
        return Err(c.fail(Code::IsADirectory, op));
    }
    Ok((f, info))
}

/// Creates the missing parents of `loc` below its base, one verified step at a time.
fn make_parents(loc: &Loc) -> io::Result<()> {
    for k in 1..loc.rel.len() {
        let sub = Loc {
            base: loc.base.clone(),
            rel: loc.rel[..k].to_vec(),
            base_id: loc.base_id,
        };
        if sys::lstat(&sub)?.is_none() {
            match sys::mkdir(&sub, 0o777) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// The caller's path joined with a stored name (spec 6.1: `DirEntry.path`).
fn join_caller(raw: &Path, name: &OsStr) -> PathBuf {
    let mut s = raw.as_os_str().to_os_string();
    let ends = {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            matches!(
                raw.as_os_str().encode_wide().last(),
                Some(0x5C) | Some(0x2F)
            )
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            raw.as_os_str().as_bytes().last() == Some(&b'/')
        }
    };
    if !ends {
        s.push(std::path::MAIN_SEPARATOR_STR);
    }
    s.push(name);
    PathBuf::from(s)
}

/// The longest name a component may have: UTF-16 units on Windows, bytes on POSIX (spec 4.1).
const NAME_MAX: usize = 255;
/// The longest extension a shortened trash name keeps, with its dot (spec 10.5).
const EXT_MAX: usize = 16;

/// Where to cut a name of `len` units so that it fits into `room` (spec 10.5): the length of the
/// kept head and the start of the kept extension, or `None` if the name fits unchanged. `dot` is
/// the position of the last `.`, `starts` the positions where characters start (and `len`).
fn trash_cut(
    room: usize,
    len: usize,
    dot: Option<usize>,
    starts: &[usize],
) -> Option<(usize, usize)> {
    if len <= room {
        return None;
    }
    let ext = match dot {
        Some(i) if i > 0 && len - i <= EXT_MAX => i,
        _ => len,
    };
    let budget = room.saturating_sub(len - ext);
    let keep = starts
        .iter()
        .copied()
        .filter(|&b| b <= budget && b <= ext)
        .max()
        .unwrap_or(0);
    Some((keep, ext))
}

/// The name of an entry in the trash, `prefix` followed by `name` (spec 10.5); a name that would
/// make it longer than a component may be keeps its extension and is cut at a character boundary.
pub(crate) fn trash_entry_name(prefix: &str, name: &OsStr) -> OsString {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let units: Vec<u16> = name.encode_wide().collect();
        let mut starts = Vec::with_capacity(units.len() + 1);
        let mut i = 0;
        while i < units.len() {
            starts.push(i);
            let pair = (0xD800..0xDC00).contains(&units[i])
                && units
                    .get(i + 1)
                    .is_some_and(|u| (0xDC00..0xE000).contains(u));
            i += if pair { 2 } else { 1 };
        }
        starts.push(units.len());
        let dot = units.iter().rposition(|&u| u == u16::from(b'.'));
        let mut out: Vec<u16> = prefix.encode_utf16().collect();
        match trash_cut(
            NAME_MAX.saturating_sub(out.len()),
            units.len(),
            dot,
            &starts,
        ) {
            None => out.extend_from_slice(&units),
            Some((keep, ext)) => {
                out.extend_from_slice(&units[..keep]);
                out.extend_from_slice(&units[ext..]);
            }
        }
        OsString::from_wide(&out)
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = name.as_bytes();
        let mut starts = Vec::with_capacity(bytes.len() + 1);
        let mut at = 0;
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                starts.push(at);
                at += c.len_utf8();
            }
            // Every byte that is not valid UTF-8 counts as one character.
            for _ in chunk.invalid() {
                starts.push(at);
                at += 1;
            }
        }
        starts.push(bytes.len());
        let dot = bytes.iter().rposition(|&b| b == b'.');
        let mut out = prefix.as_bytes().to_vec();
        match trash_cut(
            NAME_MAX.saturating_sub(out.len()),
            bytes.len(),
            dot,
            &starts,
        ) {
            None => out.extend_from_slice(bytes),
            Some((keep, ext)) => {
                out.extend_from_slice(&bytes[..keep]);
                out.extend_from_slice(&bytes[ext..]);
            }
        }
        OsString::from_vec(out)
    }
}

/// Whether `name` in `dir` is a valid marker of this guard (spec 10.2).
fn valid_marker(dir: &sys::Dir, name: &OsStr, expected: &[u8]) -> bool {
    if name != MARKER {
        return false;
    }
    let Ok((f, info)) = dir.open_read(name) else {
        return false;
    };
    if info.kind != Kind::File || info.nlink != 1 || info.size != expected.len() as u64 {
        return false;
    }
    let mut buf = Vec::new();
    f.take(expected.len() as u64 + 1)
        .read_to_end(&mut buf)
        .is_ok()
        && buf == expected
}

/// Whether the directory `c` (opened as `dir`) is a mount point: `delete_tree` never descends
/// into one, also not when it is the top of the tree (spec 6.4). A root itself is trusted.
fn mount_point(c: &Checked, info: &sys::Info, dir: &sys::Dir) -> io::Result<bool> {
    if c.loc.rel.is_empty() {
        return Ok(false);
    }
    if info.mount_root {
        return Ok(true);
    }
    let parent = Loc {
        base: c.loc.base.clone(),
        rel: c.loc.rel[..c.loc.rel.len() - 1].to_vec(),
        base_id: c.loc.base_id,
    };
    let pdev = sys::lstat(&parent)?.map_or(0, |p| p.dev);
    let dev = dir.dev()?;
    Ok(pdev != 0 && dev != 0 && pdev != dev)
}

/// Phase 1 and phase 2 of `delete_tree` (spec 6.4).
struct Walk<'a> {
    pol: &'a Policy,
    roots: &'a [(Arc<Root>, usize)],
    top: &'a [Vec<u32>],
    n: &'a Path,
    max_files: u64,
    max_bytes: u64,
    marker: Vec<u8>,
    stats: DeleteStats,
    delete: bool,
}

impl Walk<'_> {
    fn err(&self, code: Code) -> Error {
        Error::new(code, Op::DeleteTree, self.n)
    }

    fn io(&self, e: io::Error) -> Error {
        Error::io(Op::DeleteTree, self.n, None, e)
    }

    fn limits(&self) -> Result<(), Error> {
        if self.stats.files > self.max_files || self.stats.bytes > self.max_bytes {
            return Err(limit_error(
                self.n,
                &self.stats,
                self.max_files,
                self.max_bytes,
            ));
        }
        Ok(())
    }

    fn walk(&mut self, dir: &sys::Dir, below: &mut Vec<Vec<u32>>) -> Result<(), Error> {
        let dev = dir.dev().map_err(|e| self.io(e))?;
        let marker_name = marker_folded();
        for (name, info) in dir.entries().map_err(|e| self.io(e))? {
            let folded = fold_os(&name);
            if folded == marker_name {
                if info.kind == Kind::File && valid_marker(dir, &name, &self.marker) {
                    self.stats.files += 1;
                    self.stats.bytes += info.size;
                    self.limits()?;
                    if self.delete {
                        dir.remove(&name, false).map_err(|e| self.io(e))?;
                    }
                    continue;
                }
                return Err(self.err(Code::DeniedByPattern).with_detail(format!(
                    "an entry below is named like the ownership marker ({MARKER}) but is not a valid marker"
                )));
            }
            below.push(folded);
            for (root, k) in self.roots {
                let mut rel: Vec<Vec<u32>> = self.top[*k..].to_vec();
                rel.extend(below.iter().cloned());
                if let Some(p) = root
                    .deny
                    .iter()
                    .chain(self.pol.global_deny.iter())
                    .find(|p| p.matches(&rel))
                {
                    return Err(self.err(Code::DeniedByPattern).with_detail(format!(
                        "an entry below matches pattern '{}' of root '{}'",
                        p.source(),
                        root.name
                    )));
                }
            }
            if info.kind == Kind::Dir {
                if info.mount_root || (dev != 0 && info.dev != 0 && info.dev != dev) {
                    return Err(self
                        .err(Code::CrossDevice)
                        .with_detail("the tree contains a mount point or another device"));
                }
                self.stats.dirs += 1;
                let child = dir.child(&name).map_err(|e| self.io(e))?;
                self.walk(&child, below)?;
                drop(child);
                if self.delete {
                    dir.remove(&name, true).map_err(|e| self.io(e))?;
                }
            } else {
                self.stats.files += 1;
                if info.kind == Kind::File {
                    self.stats.bytes += info.size;
                }
                self.limits()?;
                if self.delete {
                    dir.remove(&name, false).map_err(|e| self.io(e))?;
                }
            }
            below.pop();
        }
        Ok(())
    }
}

impl Guard {
    fn use_trash(pol: &Policy, permanent: bool) -> bool {
        pol.opts.trash_dir.is_some() && !permanent
    }

    /// Checks the place in the trash an entry would move to, like a rename destination (10.5).
    fn check_trash(
        &self,
        pol: &Policy,
        op: Op,
        src: &Checked,
        name: &OsStr,
        add: u64,
        subtree: Option<Arc<Vec<Vec<Vec<u32>>>>>,
    ) -> Result<Checked, Error> {
        let trash = pol.opts.trash_dir.as_ref().expect("trash configured");
        let entry = trash_entry_name(&format!("{}-{}-", utc_stamp(), random_hex(6)), name);
        let ctx = Ctx {
            add_bytes: Some(add),
            exempt: src.root_list(),
            subtree,
            ..Ctx::default()
        };
        self.check_one(pol, op, Role::Trash, &trash.join(&entry), &ctx)
            .map_err(|e| e.into_target_of(&src.t.r.n, &src.t.r.c))
    }

    fn move_to_trash(
        &self,
        op: Op,
        src: &Checked,
        src_loc: &Loc,
        dst: &Checked,
    ) -> Result<(), Error> {
        make_parents(&dst.loc).map_err(|e| pair_io(op, src, dst, e))?;
        sys::rename(src_loc, &dst.loc, false).map_err(|e| pair_io(op, src, dst, e))
    }

    /// Reports the outcome of a decision that consists of several checks.
    fn finish<T>(
        &self,
        pol: &Policy,
        op: Op,
        res: Result<T, Error>,
        main: impl Fn(&T) -> &Checked,
    ) -> Result<T, Error> {
        match &res {
            Ok(x) => {
                let c = main(x);
                self.audit(pol, op, &c.t.r.c, None, Some(&c.t.root.name), Ok(()))?;
            }
            Err(e) => self.audit_error(pol, op, e)?,
        }
        res
    }

    // ---------------------------------------------------------------- reading

    /// Reads a whole file.
    pub fn read(&self, path: impl AsRef<Path>) -> Result<Vec<u8>, Error> {
        let pol = self.policy();
        let op = Op::Read;
        let c = self.decide(&pol, op, path.as_ref(), Ctx::default())?;
        let (mut f, _) = open_regular(op, &c)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).map_err(|e| c.io(op, e))?;
        Ok(buf)
    }

    /// Reads a whole file as UTF-8 text.
    pub fn read_to_string(&self, path: impl AsRef<Path>) -> Result<String, Error> {
        let bytes = self.read(path.as_ref())?;
        String::from_utf8(bytes).map_err(|e| {
            let n = path::normalize(path.as_ref()).unwrap_or_else(|_| path.as_ref().to_path_buf());
            Error::new(Code::IoError, Op::Read, n)
                .with_source(io::Error::new(io::ErrorKind::InvalidData, e))
        })
    }

    /// Lists a directory, sorted by name, without denied entries and the ownership marker.
    /// Each entry's `path` is the argument as passed joined with the stored name.
    pub fn list_dir(&self, path: impl AsRef<Path>) -> Result<Vec<DirEntry>, Error> {
        let pol = self.policy();
        let op = Op::ListDir;
        let raw = path.as_ref();
        let c = self.decide(&pol, op, raw, Ctx::default())?;
        match &c.info {
            None => return Err(c.fail(Code::NotFound, op)),
            Some(i) if i.kind != Kind::Dir => return Err(c.fail(Code::NotADirectory, op)),
            _ => {}
        }
        let entries = sys::list(&c.loc).map_err(|e| c.io(op, e))?;
        let mut out: Vec<DirEntry> = entries
            .into_iter()
            .filter(|(name, _)| !is_marker_name(name))
            .filter(|(name, _)| {
                let folded = fold_os(name);
                !c.t.roots.iter().any(|(root, k)| {
                    let mut rel: Vec<Vec<u32>> = c.t.r.folded[*k..].to_vec();
                    rel.push(folded.clone());
                    root.deny
                        .iter()
                        .chain(pol.global_deny.iter())
                        .any(|p| p.matches(&rel))
                })
            })
            .map(|(name, info)| DirEntry {
                path: join_caller(raw, &name),
                name,
                kind: info.kind,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Metadata of an entry, without following a final link.
    pub fn metadata(&self, path: impl AsRef<Path>) -> Result<Metadata, Error> {
        let pol = self.policy();
        let op = Op::Metadata;
        let c = self.decide(&pol, op, path.as_ref(), Ctx::default())?;
        match &c.info {
            None => Err(c.fail(Code::NotFound, op)),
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
            add_bytes: Some(data.len() as u64),
            backup: match opts.backup {
                None => Backup::RootSetting,
                Some(true) => Backup::Yes,
                Some(false) => Backup::No,
            },
            ..Ctx::default()
        };
        // The target (with `read` when it is backed up), then the backup target (10.3), all
        // before anything changes.
        let decided = self
            .check_one(&pol, op, Role::Only, path.as_ref(), &ctx)
            .and_then(|c| {
                let old = c
                    .info
                    .as_ref()
                    .filter(|i| i.kind == Kind::File)
                    .map(|i| i.size);
                let wants = opts.backup.unwrap_or(c.t.root.backup) && opts.overwrite;
                let bak = match old {
                    Some(size) if wants => {
                        let mut b = c.t.r.n.clone().into_os_string();
                        b.push(".bak");
                        let bctx = Ctx {
                            add_bytes: Some(size),
                            ..Ctx::default()
                        };
                        Some(self.check_one(&pol, op, Role::Backup, Path::new(&b), &bctx)?)
                    }
                    _ => None,
                };
                Ok((c, bak))
            });
        let (c, bak) = self.finish(&pol, op, decided, |x| &x.0)?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let old = match &c.info {
            Some(i) if i.kind == Kind::Dir => return Err(c.fail(Code::IsADirectory, op)),
            Some(_) if !opts.overwrite => return Err(c.fail(Code::AlreadyExists, op)),
            Some(i) => Some(i.size),
            None => None,
        };
        if opts.create_parents && old.is_none() {
            make_parents(&c.loc).map_err(|e| c.io(op, e))?;
        }
        if let Some(b) = &bak {
            let (mut src, sinfo) = open_regular(op, &c)?;
            let old_bak = b.info.as_ref().map_or(0, |i| i.size);
            if b.t.root.is_file {
                // A backup that is itself a file root has no siblings for a temporary file.
                let (mut out, info, created) =
                    open_in_place(&b.loc, b.info.as_ref(), false, false, PRIVATE_NEW)
                        .map_err(|e| b.io(op, e))?;
                if !created && info.nlink > 1 {
                    return Err(b.fail(Code::HardLink, op));
                }
                // A new file is empty; truncating it would need Landlock's TRUNCATE right.
                if created {
                    chmod_created(&out, sinfo.mode).map_err(|e| b.io(op, e))?;
                } else {
                    out.set_len(0).map_err(|e| b.io(op, e))?;
                }
                io::copy(&mut src, &mut out).map_err(|e| b.io(op, e))?;
            } else {
                sys::write_atomic(&b.loc, &mut src, true, opts.fsync, Mode::Exact(sinfo.mode))
                    .map_err(|e| b.io(op, e))?;
            }
            Guard::adjust_all(&b.t.roots, &[], sinfo.size as i128 - old_bak as i128);
        }
        if c.t.root.is_file || !opts.atomic {
            let (mut f, info, created) =
                open_in_place(&c.loc, c.info.as_ref(), false, false, 0o666)
                    .map_err(|e| c.io(op, e))?;
            if !created && info.nlink > 1 {
                return Err(c.fail(Code::HardLink, op));
            }
            if info.kind == Kind::Dir {
                return Err(c.fail(Code::IsADirectory, op));
            }
            // A new file is empty; truncating it would need Landlock's TRUNCATE right.
            if !created {
                f.set_len(0).map_err(|e| c.io(op, e))?;
            }
            f.write_all(data).map_err(|e| c.io(op, e))?;
            if opts.fsync {
                f.sync_all().map_err(|e| c.io(op, e))?;
            }
        } else {
            sys::write_atomic(
                &c.loc,
                &mut &data[..],
                opts.overwrite,
                opts.fsync,
                Mode::Keep,
            )
            .map_err(|e| c.io(op, e))?;
        }
        Guard::adjust_all(
            &c.t.roots,
            &[],
            data.len() as i128 - old.unwrap_or(0) as i128,
        );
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
            Some(i) if i.kind == Kind::Dir => return Err(c.fail(Code::IsADirectory, op)),
            None if !opts.create => return Err(c.fail(Code::NotFound, op)),
            _ => {}
        }
        let (mut f, info, created) =
            open_in_place(&c.loc, c.info.as_ref(), false, true, 0o666).map_err(|e| c.io(op, e))?;
        if info.kind == Kind::Dir {
            return Err(c.fail(Code::IsADirectory, op));
        }
        if !created && info.nlink > 1 {
            return Err(c.fail(Code::HardLink, op));
        }
        f.write_all(data).map_err(|e| c.io(op, e))?;
        Guard::adjust_all(&c.t.roots, &[], data.len() as i128);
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
        if let Some(i) = &c.info {
            if i.kind == Kind::Dir && opts.exist_ok {
                return Ok(());
            }
            return Err(c.fail(Code::AlreadyExists, op));
        }
        if opts.parents {
            make_parents(&c.loc).map_err(|e| c.io(op, e))?;
        }
        match sys::mkdir(&c.loc, 0o777) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && opts.exist_ok => return Ok(()),
            Err(e) => return Err(c.io(op, e)),
        }
        if opts.marker {
            let content = pol.marker_content();
            let (mut f, _, _) = sys::open_file(
                &c.loc.child(OsStr::new(MARKER)),
                &write_spec(Create::New, false, 0o666),
            )
            .map_err(|e| c.io(op, e))?;
            f.write_all(&content).map_err(|e| c.io(op, e))?;
            Guard::adjust_all(&c.t.roots, &[], content.len() as i128);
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
                    add_bytes: Some(a.info.as_ref().map_or(0, |i| i.size)),
                    ..Ctx::default()
                })
            })?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let size = match &a.info {
            None => return Err(pair_fail(op, &a, &b, Code::NotFound)),
            Some(i) if i.kind == Kind::Dir => {
                return Err(pair_fail(op, &a, &b, Code::IsADirectory))
            }
            Some(i) => i.size,
        };
        let old = match &b.info {
            Some(i) if i.kind == Kind::Dir => {
                return Err(pair_fail(op, &a, &b, Code::IsADirectory))
            }
            Some(_) if !opts.overwrite => return Err(pair_fail(op, &a, &b, Code::AlreadyExists)),
            Some(i) => i.size,
            None => 0,
        };
        let (mut f, sinfo) = open_regular(op, &a).map_err(|e| e.with_target(Some(&b.t.r.n)))?;
        if b.t.root.is_file {
            let (mut out, info, created) =
                open_in_place(&b.loc, b.info.as_ref(), false, false, PRIVATE_NEW)
                    .map_err(|e| pair_io(op, &a, &b, e))?;
            if !created && info.nlink > 1 {
                return Err(pair_fail(op, &a, &b, Code::HardLink));
            }
            if created {
                chmod_created(&out, sinfo.mode).map_err(|e| pair_io(op, &a, &b, e))?;
            } else {
                out.set_len(0).map_err(|e| pair_io(op, &a, &b, e))?;
            }
            io::copy(&mut f, &mut out).map_err(|e| pair_io(op, &a, &b, e))?;
        } else {
            sys::write_atomic(
                &b.loc,
                &mut f,
                opts.overwrite,
                true,
                Mode::Exact(sinfo.mode),
            )
            .map_err(|e| pair_io(op, &a, &b, e))?;
        }
        Guard::adjust_all(&b.t.roots, &[], size as i128 - old as i128);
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
            let exempt = a.root_list();
            let quota_elsewhere = self.resolve(&pol, op, dst_path).ok().is_some_and(|t| {
                t.roots
                    .iter()
                    .any(|(r, _)| r.quota.is_some() && !exempt.iter().any(|e| Arc::ptr_eq(e, r)))
            });
            let add = if quota_elsewhere {
                Some(match &a.info {
                    Some(i) if i.kind == Kind::Dir => {
                        scan_size_loc(&a.loc).map_err(|e| a.io(op, e))?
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
                add_bytes: add,
                exempt,
                subtree: a.subtree.clone(),
                ..Ctx::default()
            })
        })?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let src_info = a
            .info
            .clone()
            .ok_or_else(|| pair_fail(op, &a, &b, Code::NotFound))?;
        match &b.info {
            Some(i) if i.kind == Kind::Dir => {
                return Err(pair_fail(
                    op,
                    &a,
                    &b,
                    if opts.overwrite {
                        Code::IsADirectory
                    } else {
                        Code::AlreadyExists
                    },
                ))
            }
            Some(_) if !opts.overwrite || src_info.kind == Kind::Dir => {
                return Err(pair_fail(op, &a, &b, Code::AlreadyExists))
            }
            _ => {}
        }
        sys::rename(&a.loc, &b.loc, opts.overwrite).map_err(|e| pair_io(op, &a, &b, e))?;
        if src_info.kind == Kind::File {
            Guard::adjust_all(&a.t.roots, &b.t.roots, -(src_info.size as i128));
            Guard::adjust_all(&b.t.roots, &a.t.roots, src_info.size as i128);
            if let Some(old) = &b.info {
                Guard::adjust_all(&b.t.roots, &[], -(old.size as i128));
            }
        } else if src_info.kind == Kind::Dir {
            Guard::forget_all(&a.t.roots);
            Guard::forget_all(&b.t.roots);
        }
        Ok(())
    }

    // ---------------------------------------------------------------- deleting

    /// Deletes a file, link or special file (a directory link is deleted as a link).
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
        let trash = Guard::use_trash(&pol, opts.permanent);
        let ctx = Ctx {
            to_trash: trash,
            ..Ctx::default()
        };
        let decided = self
            .check_one(&pol, op, Role::Only, path.as_ref(), &ctx)
            .and_then(|c| {
                let dst = match (&c.info, trash) {
                    (Some(i), true) if i.kind != Kind::Dir => {
                        let size = if i.kind == Kind::File { i.size } else { 0 };
                        Some(self.check_trash(&pol, op, &c, &c.name(), size, None)?)
                    }
                    _ => None,
                };
                Ok((c, dst))
            });
        let (c, dst) = self.finish(&pol, op, decided, |x| &x.0)?;
        if pol.opts.dry_run {
            return Ok(());
        }
        let size = match &c.info {
            None => return Err(c.fail(Code::NotFound, op)),
            Some(i) if i.kind == Kind::Dir => return Err(c.fail(Code::IsADirectory, op)),
            Some(i) => i.size,
        };
        if let Some(d) = dst {
            self.move_to_trash(op, &c, &c.loc, &d)?;
            Guard::adjust_all(&c.t.roots, &d.t.roots, -(size as i128));
            Guard::adjust_all(&d.t.roots, &c.t.roots, size as i128);
        } else {
            sys::remove(&c.loc, false).map_err(|e| c.io(op, e))?;
            Guard::adjust_all(&c.t.roots, &[], -(size as i128));
        }
        Ok(())
    }

    /// Deletes an empty directory (one whose only entry is a valid ownership marker counts as
    /// empty).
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
        let trash = Guard::use_trash(&pol, opts.permanent);
        let ctx = Ctx {
            to_trash: trash,
            ..Ctx::default()
        };
        let decided = self
            .check_one(&pol, op, Role::Only, path.as_ref(), &ctx)
            .and_then(|c| {
                let dst = match (&c.info, trash) {
                    (Some(i), true) if i.kind == Kind::Dir => {
                        let bytes = scan_size_loc(&c.loc).map_err(|e| c.io(op, e))?;
                        Some(self.check_trash(&pol, op, &c, &c.name(), bytes, None)?)
                    }
                    _ => None,
                };
                Ok((c, dst))
            });
        let (c, dst) = self.finish(&pol, op, decided, |x| &x.0)?;
        if pol.opts.dry_run {
            return Ok(());
        }
        match &c.info {
            None => return Err(c.fail(Code::NotFound, op)),
            Some(i) if i.kind != Kind::Dir => return Err(c.fail(Code::NotADirectory, op)),
            _ => {}
        }
        let dir = sys::open_dir(&c.loc).map_err(|e| c.io(op, e))?;
        let entries = dir.entries().map_err(|e| c.io(op, e))?;
        let content = pol.marker_content();
        let marker_only = match entries.as_slice() {
            [] => false,
            [(name, info)] => info.kind == Kind::File && valid_marker(&dir, name, &content),
            _ => return Err(c.fail(Code::DirectoryNotEmpty, op)),
        };
        if !entries.is_empty() && !marker_only {
            return Err(c.fail(Code::DirectoryNotEmpty, op));
        }
        if let Some(d) = dst {
            drop(dir);
            self.move_to_trash(op, &c, &c.loc, &d)?;
            Guard::forget_all(&c.t.roots);
            Guard::forget_all(&d.t.roots);
            return Ok(());
        }
        if marker_only {
            dir.remove(OsStr::new(MARKER), false)
                .map_err(|e| c.io(op, e))?;
            Guard::adjust_all(&c.t.roots, &[], -(content.len() as i128));
        }
        drop(dir);
        sys::remove(&c.loc, true).map_err(|e| c.io(op, e))
    }

    /// Deletes recursively without following links or crossing devices, with circuit breaker
    /// and marker checks.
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
        let max_files = opts.max_files.unwrap_or(pol.opts.max_delete_files);
        let max_bytes = opts.max_bytes.unwrap_or(pol.opts.max_delete_bytes);
        let require_marker = opts.require_marker.unwrap_or(pol.opts.require_marker);
        let content = pol.marker_content();
        // Phase 1 belongs to the decision: a denied entry or an exceeded limit denies the call.
        let decided = self
            .check_one(&pol, op, Role::Only, path.as_ref(), &ctx)
            .and_then(|c| {
                let mut dsts: Vec<(OsString, Checked)> = Vec::new();
                let stats = match &c.info {
                    None if opts.missing_ok => DeleteStats::default(),
                    None => return Err(c.fail(Code::NotFound, op)),
                    Some(_)
                        if require_marker
                            && c.info.as_ref().is_some_and(|i| i.kind != Kind::Dir) =>
                    {
                        return Err(c
                            .fail(Code::MarkerMissing, op)
                            .with_detail("only a directory can carry the ownership marker"))
                    }
                    Some(i) if i.kind != Kind::Dir => {
                        let stats = DeleteStats {
                            files: 1,
                            dirs: 0,
                            bytes: if i.kind == Kind::File { i.size } else { 0 },
                        };
                        if trash {
                            dsts.push((
                                c.name(),
                                self.check_trash(&pol, op, &c, &c.name(), stats.bytes, None)?,
                            ));
                        }
                        stats
                    }
                    Some(i) => {
                        let dir = sys::open_dir(&c.loc).map_err(|e| c.io(op, e))?;
                        if mount_point(&c, i, &dir).map_err(|e| c.io(op, e))? {
                            return Err(c
                                .fail(Code::CrossDevice, op)
                                .with_detail("the tree is a mount point"));
                        }
                        if require_marker {
                            let has =
                                dir.entries()
                                    .map_err(|e| c.io(op, e))?
                                    .iter()
                                    .any(|(n, i)| {
                                        i.kind == Kind::File && valid_marker(&dir, n, &content)
                                    });
                            if !has {
                                return Err(c.fail(Code::MarkerMissing, op));
                            }
                        }
                        let mut walk = Walk {
                            pol: &pol,
                            roots: &c.t.roots,
                            top: &c.t.r.folded,
                            n: &c.t.r.n,
                            max_files,
                            max_bytes,
                            marker: content.clone(),
                            stats: DeleteStats {
                                files: 0,
                                dirs: u64::from(!opts.contents_only),
                                bytes: 0,
                            },
                            delete: false,
                        };
                        walk.walk(&dir, &mut Vec::new())?;
                        let stats = walk.stats;
                        if trash {
                            if opts.contents_only {
                                for (name, info) in dir.entries().map_err(|e| c.io(op, e))? {
                                    let child = c.loc.child(&name);
                                    let (bytes, subtree) = if info.kind == Kind::Dir {
                                        (
                                            scan_size_loc(&child).map_err(|e| c.io(op, e))?,
                                            Some(Arc::new(
                                                collect_subtree(&child).map_err(|e| c.io(op, e))?,
                                            )),
                                        )
                                    } else {
                                        (info.size, None)
                                    };
                                    let d =
                                        self.check_trash(&pol, op, &c, &name, bytes, subtree)?;
                                    dsts.push((name, d));
                                }
                            } else {
                                let subtree =
                                    Arc::new(collect_subtree(&c.loc).map_err(|e| c.io(op, e))?);
                                let d = self.check_trash(
                                    &pol,
                                    op,
                                    &c,
                                    &c.name(),
                                    stats.bytes,
                                    Some(subtree),
                                )?;
                                dsts.push((c.name(), d));
                            }
                        }
                        stats
                    }
                };
                if stats.files > max_files || stats.bytes > max_bytes {
                    return Err(limit_error(&c.t.r.n, &stats, max_files, max_bytes));
                }
                Ok((c, stats, dsts))
            });
        let (c, stats, dsts) = self.finish(&pol, op, decided, |x| &x.0)?;
        let Some(info) = &c.info else {
            return Ok(stats);
        };
        if pol.opts.dry_run {
            return Ok(stats);
        }
        if trash {
            for (name, d) in &dsts {
                let src_loc = if opts.contents_only && info.kind == Kind::Dir {
                    c.loc.child(name)
                } else {
                    c.loc.clone()
                };
                self.move_to_trash(op, &c, &src_loc, d)?;
                Guard::forget_all(&d.t.roots);
            }
            Guard::forget_all(&c.t.roots);
            return Ok(stats);
        }
        if info.kind != Kind::Dir {
            sys::remove(&c.loc, false).map_err(|e| c.io(op, e))?;
        } else {
            let dir = sys::open_dir(&c.loc).map_err(|e| c.io(op, e))?;
            let mut walk = Walk {
                pol: &pol,
                roots: &c.t.roots,
                top: &c.t.r.folded,
                n: &c.t.r.n,
                max_files: u64::MAX,
                max_bytes: u64::MAX,
                marker: content,
                stats: DeleteStats::default(),
                delete: true,
            };
            walk.walk(&dir, &mut Vec::new())?;
            drop(dir);
            if !opts.contents_only {
                sys::remove(&c.loc, true).map_err(|e| c.io(op, e))?;
            }
        }
        Guard::adjust_all(&c.t.roots, &[], -(stats.bytes as i128));
        Ok(stats)
    }

    // ---------------------------------------------------------------- streams

    /// Opens a file through the guard. In dry-run mode writing modes return the null device.
    ///
    /// On Windows a file opened in a writing mode cannot be deleted or renamed, by this guard or
    /// any other program, until the returned `File` is dropped (spec 8).
    pub fn open(&self, path: impl AsRef<Path>, mode: OpenMode) -> Result<File, Error> {
        let pol = self.policy();
        let op = Op::Open(mode);
        let ctx = Ctx {
            add_bytes: if mode.writes() { Some(0) } else { None },
            ..Ctx::default()
        };
        let c = self.decide(&pol, op, path.as_ref(), ctx)?;
        if pol.opts.dry_run && mode.writes() {
            return sys::null_device().map_err(|e| c.io(op, e));
        }
        match (&c.info, mode) {
            (None, OpenMode::Read | OpenMode::ReadWrite) => return Err(c.fail(Code::NotFound, op)),
            (Some(_), OpenMode::CreateNew) => return Err(c.fail(Code::AlreadyExists, op)),
            (Some(i), _) if i.kind == Kind::Dir => return Err(c.fail(Code::IsADirectory, op)),
            _ => {}
        }
        let opened = match mode {
            OpenMode::Read => sys::open_file(&c.loc, &read_spec()),
            OpenMode::Write | OpenMode::CreateNew => {
                open_in_place(&c.loc, c.info.as_ref(), false, false, 0o666)
            }
            OpenMode::Append => open_in_place(&c.loc, c.info.as_ref(), false, true, 0o666),
            OpenMode::ReadWrite => open_in_place(&c.loc, c.info.as_ref(), true, false, 0o666),
        };
        let (f, info, created) = opened.map_err(|e| c.io(op, e))?;
        if info.kind == Kind::Dir {
            return Err(c.fail(Code::IsADirectory, op));
        }
        if mode.writes() && !created && info.nlink > 1 {
            return Err(c.fail(Code::HardLink, op));
        }
        if mode == OpenMode::Write && !created {
            f.set_len(0).map_err(|e| c.io(op, e))?;
        }
        if mode.writes() {
            Guard::forget_all(&c.t.roots);
        }
        Ok(f)
    }

    // ---------------------------------------------------------------- temp files

    fn check_affix(op: Op, s: &str) -> Result<(), Error> {
        if s.is_empty() {
            return Ok(());
        }
        if s.contains(['/', '\\']) {
            return Err(Error::new(Code::InvalidPath, op, s)
                .with_detail("a temp prefix or suffix must not contain a separator"));
        }
        if s == ".." {
            return Err(Error::new(Code::ParentReference, op, s));
        }
        path::check_component_portable(s).map_err(|code| Error::new(code, op, s))
    }

    /// Creates an empty file (mode `0600`) in the temp root and returns its path. Enables the temp
    /// root first if needed ([`enable_temp`](Guard::enable_temp)), also on a dry-run guard.
    pub fn temp_file(&self, prefix: &str, suffix: &str) -> Result<PathBuf, Error> {
        let op = Op::TempFile;
        Guard::check_affix(op, prefix)?;
        Guard::check_affix(op, suffix)?;
        let base = self.temp_root()?;
        let pol = self.policy();
        for _ in 0..16 {
            let p = base.join(format!("{prefix}{}{suffix}", random_hex(12)));
            let c = self.decide(&pol, op, &p, Ctx::default())?;
            match sys::open_file(&c.loc, &write_spec(Create::New, false, 0o600)) {
                Ok(_) => return Ok(c.t.r.c),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(c.io(op, e)),
            }
        }
        Err(Error::new(Code::AlreadyExists, op, base))
    }

    /// Creates a directory (mode `0700`) in the temp root and returns its path. Enables the temp
    /// root first if needed ([`enable_temp`](Guard::enable_temp)), also on a dry-run guard.
    pub fn temp_dir(&self, prefix: &str) -> Result<PathBuf, Error> {
        let op = Op::TempDir;
        Guard::check_affix(op, prefix)?;
        let base = self.temp_root()?;
        let pol = self.policy();
        for _ in 0..16 {
            let p = base.join(format!("{prefix}{}", random_hex(12)));
            let c = self.decide(&pol, op, &p, Ctx::default())?;
            match sys::mkdir(&c.loc, 0o700) {
                Ok(()) => return Ok(c.t.r.c),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(c.io(op, e)),
            }
        }
        Err(Error::new(Code::AlreadyExists, op, base))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "20261224T120000Z-abcdef-";

    fn units(s: &OsStr) -> usize {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            s.encode_wide().count()
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            s.as_bytes().len()
        }
    }

    fn trash(name: &str) -> String {
        let out = trash_entry_name(PREFIX, OsStr::new(name));
        assert!(units(&out) <= NAME_MAX, "{} units", units(&out));
        out.into_string().expect("valid Unicode")
    }

    #[test]
    fn trash_names_that_fit_stay() {
        assert_eq!(trash("a.txt"), format!("{PREFIX}a.txt"));
        let fits = "f".repeat(NAME_MAX - PREFIX.len());
        assert_eq!(trash(&fits), format!("{PREFIX}{fits}"));
    }

    #[test]
    fn trash_names_keep_a_short_extension() {
        let name = format!("{}.txt", "t".repeat(244));
        assert_eq!(trash(&name), format!("{PREFIX}{}.txt", "t".repeat(227)));
    }

    #[test]
    fn trash_names_drop_a_long_extension_and_a_leading_dot() {
        let name = format!("{}.{}", "t".repeat(200), "x".repeat(40));
        assert_eq!(
            trash(&name),
            format!("{PREFIX}{}.{}", "t".repeat(200), "x".repeat(30))
        );
        let dotted = format!(".{}", "h".repeat(240));
        assert_eq!(trash(&dotted), format!("{PREFIX}.{}", "h".repeat(230)));
        let no_ext = "d".repeat(240);
        assert_eq!(trash(&no_ext), format!("{PREFIX}{}", "d".repeat(231)));
    }

    #[test]
    fn trash_names_never_split_a_character() {
        #[cfg(windows)]
        {
            let name = format!("{}.txt", "\u{1F600}".repeat(122));
            assert_eq!(
                trash(&name),
                format!("{PREFIX}{}.txt", "\u{1F600}".repeat(113))
            );
        }
        #[cfg(unix)]
        {
            let name = format!("{}.txt", "\u{e9}".repeat(120));
            assert_eq!(
                trash(&name),
                format!("{PREFIX}{}.txt", "\u{e9}".repeat(113))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn trash_names_count_invalid_bytes_as_characters() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let mut name = vec![0xFFu8; 240];
        name.extend_from_slice(b".bin");
        let out = trash_entry_name(PREFIX, OsStr::from_bytes(&name)).into_vec();
        assert_eq!(out.len(), NAME_MAX);
        assert!(out.ends_with(b".bin"));
    }
}
