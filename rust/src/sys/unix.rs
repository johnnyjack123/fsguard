//! POSIX: walk from a trusted directory one component at a time without following links
//! (Linux: `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), then act relative to the
//! verified parent descriptor with the `*at` calls.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use super::{race, special, temp_name, Create, Id, Info, Kind, Loc, Mode, OpenSpec};

fn cstr(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn own(fd: libc::c_int) -> io::Result<OwnedFd> {
    let fd = check(fd)?;
    // SAFETY: a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

fn open_base(base: &Path, id: Option<Id>) -> io::Result<OwnedFd> {
    let c = cstr(base.as_os_str())?;
    // SAFETY: valid C string.
    let fd = own(unsafe { libc::open(c.as_ptr(), DIR_FLAGS) })?;
    if let Some(id) = id {
        let i = fstat(fd.as_raw_fd())?;
        if (i.dev, u128::from(i.ino)) != id {
            return Err(race("a root was replaced after registration"));
        }
    }
    Ok(fd)
}

/// Links and escapes during the walk mean the file system changed after the check.
fn walk_error(e: io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(libc::ELOOP) | Some(libc::EXDEV) => race("a link appeared below the root"),
        #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
        Some(libc::EMLINK) => race("a link appeared below the root"),
        _ => e,
    }
}

fn openat_dir(dir: &OwnedFd, name: &OsStr) -> io::Result<OwnedFd> {
    let c = cstr(name)?;
    // SAFETY: valid descriptor and C string.
    match own(unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), DIR_FLAGS | libc::O_NOFOLLOW) }) {
        Ok(fd) => Ok(fd),
        // Linux reports a link opened with O_NOFOLLOW | O_DIRECTORY as "not a directory".
        Err(e)
            if e.raw_os_error() == Some(libc::ENOTDIR)
                && fstatat(dir, name).is_ok_and(|i| i.kind == Kind::Link) =>
        {
            Err(race("a link appeared below the root"))
        }
        Err(e) => Err(walk_error(e)),
    }
}

#[cfg(target_os = "linux")]
fn openat2_beneath(dir: &OwnedFd, comps: &[OsString]) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    let joined = comps
        .iter()
        .map(|c| c.as_bytes())
        .collect::<Vec<_>>()
        .join(&b'/');
    let c = CString::new(joined).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // Without O_NOFOLLOW, RESOLVE_NO_SYMLINKS also rejects a link in the last component (ELOOP).
    let how = OpenHow {
        flags: DIR_FLAGS as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    for _ in 0..8 {
        // SAFETY: openat2(dirfd, path, &how, sizeof how).
        let r = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                c.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if r >= 0 {
            // SAFETY: a fresh descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) });
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EAGAIN) {
            return Err(e);
        }
    }
    Err(io::Error::from_raw_os_error(libc::EAGAIN))
}

/// Opens the directory `base/comps` without following any link below `base`.
fn walk(base: &Path, id: Option<Id>, comps: &[OsString]) -> io::Result<OwnedFd> {
    let fd = open_base(base, id)?;
    if comps.is_empty() {
        return Ok(fd);
    }
    #[cfg(target_os = "linux")]
    {
        match openat2_beneath(&fd, comps) {
            Ok(d) => return Ok(d),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOSYS)
                        | Some(libc::EPERM)
                        | Some(libc::EINVAL)
                        | Some(libc::E2BIG)
                        | Some(libc::EAGAIN)
                ) => {}
            Err(e) => return Err(walk_error(e)),
        }
    }
    let mut fd = fd;
    for c in comps {
        fd = openat_dir(&fd, c)?;
    }
    Ok(fd)
}

fn open_parent(loc: &Loc) -> io::Result<OwnedFd> {
    let n = loc.rel.len();
    walk(&loc.base, loc.base_id, &loc.rel[..n.saturating_sub(1)])
}

/// A stat result with the inode kept separately (Info has no room for it).
struct Stat {
    info: Info,
    ino: u64,
}

impl std::ops::Deref for Stat {
    type Target = Info;
    fn deref(&self) -> &Info {
        &self.info
    }
}

// `mode_t` is `u16` on macOS and `u32` on Linux.
#[allow(clippy::unnecessary_cast)]
fn kind_of_mode(mode: u32) -> Kind {
    match mode & libc::S_IFMT as u32 {
        m if m == libc::S_IFREG as u32 => Kind::File,
        m if m == libc::S_IFDIR as u32 => Kind::Dir,
        m if m == libc::S_IFLNK as u32 => Kind::Link,
        _ => Kind::Other,
    }
}

#[allow(clippy::unnecessary_cast)]
fn stat_from(st: &libc::stat) -> Stat {
    let kind = kind_of_mode(st.st_mode as u32);
    let modified = if st.st_mtime >= 0 {
        Some(UNIX_EPOCH + Duration::new(st.st_mtime as u64, st.st_mtime_nsec as u32))
    } else {
        None
    };
    Stat {
        info: Info {
            kind,
            size: if kind == Kind::File {
                st.st_size as u64
            } else {
                0
            },
            nlink: st.st_nlink as u64,
            modified,
            readonly: st.st_mode & 0o222 == 0,
            mode: (st.st_mode & 0o7777) as u32,
            dev: st.st_dev as u64,
            mount_root: false,
            id: Some((st.st_dev as u64, u128::from(st.st_ino as u64))),
        },
        ino: st.st_ino as u64,
    }
}

/// `fstatat` without following a link; on Linux through `statx`, which also reports mount roots
/// (a bind mount of the same file system has the same `st_dev`).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn fstatat_full(dir: &OwnedFd, name: &OsStr) -> io::Result<Stat> {
    let c = cstr(name)?;
    // SAFETY: zeroed POD out parameter.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::statx(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_BASIC_STATS,
            &mut sx,
        )
    };
    if r != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOSYS) {
            return fstatat_plain(dir, &c);
        }
        return Err(e);
    }
    let mode = u32::from(sx.stx_mode);
    let kind = kind_of_mode(mode);
    let modified = (sx.stx_mtime.tv_sec >= 0)
        .then(|| UNIX_EPOCH + Duration::new(sx.stx_mtime.tv_sec as u64, sx.stx_mtime.tv_nsec));
    let mount_attr = libc::STATX_ATTR_MOUNT_ROOT as u64;
    let dev = libc::makedev(sx.stx_dev_major, sx.stx_dev_minor) as u64;
    Ok(Stat {
        info: Info {
            kind,
            size: if kind == Kind::File { sx.stx_size } else { 0 },
            nlink: u64::from(sx.stx_nlink),
            modified,
            readonly: mode & 0o222 == 0,
            mode: mode & 0o7777,
            dev,
            mount_root: sx.stx_attributes_mask & mount_attr != 0
                && sx.stx_attributes & mount_attr != 0,
            id: Some((dev, u128::from(sx.stx_ino))),
        },
        ino: sx.stx_ino,
    })
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn fstatat_full(dir: &OwnedFd, name: &OsStr) -> io::Result<Stat> {
    fstatat_plain(dir, &cstr(name)?)
}

fn fstatat_plain(dir: &OwnedFd, c: &CStr) -> io::Result<Stat> {
    // SAFETY: zeroed POD out parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(stat_from(&st))
}

fn fstatat(dir: &OwnedFd, name: &OsStr) -> io::Result<Info> {
    fstatat_full(dir, name).map(|s| s.info)
}

fn fstat_full(fd: RawFd) -> io::Result<Stat> {
    // SAFETY: zeroed POD out parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(stat_from(&st))
}

struct FdInfo {
    dev: u64,
    ino: u64,
}

fn fstat(fd: RawFd) -> io::Result<FdInfo> {
    let s = fstat_full(fd)?;
    Ok(FdInfo {
        dev: s.info.dev,
        ino: s.ino,
    })
}

/// The identity of the entry at `p`, not following a final link; `None` if it does not exist.
pub(crate) fn identity(p: &Path) -> io::Result<Option<Id>> {
    match std::fs::symlink_metadata(p) {
        Ok(m) => {
            use std::os::unix::fs::MetadataExt;
            Ok(Some((m.dev(), u128::from(m.ino()))))
        }
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The platform canonicalization of spec 4.3 step 3 with stored names (step 5).
#[cfg(target_os = "macos")]
pub(crate) fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    let c = cstr(p.as_os_str())?;
    // O_NONBLOCK: the path may name a FIFO, which must not block. O_EVTONLY needs no read
    // permission.
    let mut fd = None;
    for flags in [libc::O_RDONLY, libc::O_EVTONLY] {
        // SAFETY: valid C string.
        let r = unsafe { libc::open(c.as_ptr(), flags | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if r >= 0 {
            // SAFETY: a fresh descriptor.
            fd = Some(unsafe { OwnedFd::from_raw_fd(r) });
            break;
        }
    }
    let Some(fd) = fd else {
        return std::fs::canonicalize(p);
    };
    let mut buf = vec![0u8; libc::PATH_MAX as usize + 1];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes and a NUL into the buffer.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } < 0 {
        return std::fs::canonicalize(p);
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf.truncate(len);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

#[cfg(target_os = "linux")]
pub(crate) fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    let c = std::fs::canonicalize(p)?;
    let (prefix, mut comps) = crate::path::split_abs(&c);
    for i in 0..comps.len() {
        let dir = crate::path::join_abs(&prefix, &comps[..i]);
        if case_insensitive_dir(&dir) {
            if let Some(s) = lookup_stored(&dir, &comps[i]) {
                comps[i] = s;
            }
        }
    }
    Ok(crate::path::join_abs(&prefix, &comps))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(p)
}

/// Whether a directory can reach an entry through another spelling: the casefold attribute of
/// ext4 and f2fs, or a case-insensitive file system (spec 4.3 step 5).
#[cfg(target_os = "linux")]
fn case_insensitive_dir(dir: &Path) -> bool {
    const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;
    const INSENSITIVE: &[i64] = &[
        0x4d44,                // vfat, msdos
        0x2011_bab0,           // exfat
        0xff53_4d42u32 as i64, // cifs
        0xfe53_4d42u32 as i64, // smb3
        0x517b,                // smbfs
        0x7366_746e,           // ntfs3
        0x5346_544e,           // ntfs
        0x9660,                // iso9660
        0x4244,                // hfs
        0x482b,                // hfsplus
    ];
    let Ok(c) = cstr(dir.as_os_str()) else {
        return false;
    };
    // SAFETY: valid C string.
    let Ok(fd) = own(unsafe { libc::open(c.as_ptr(), DIR_FLAGS | libc::O_NONBLOCK) }) else {
        return false;
    };
    // SAFETY: zeroed POD out parameter.
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    #[allow(clippy::unnecessary_cast)]
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut sf) } == 0
        && INSENSITIVE.contains(&(sf.f_type as i64 & 0xffff_ffff))
    {
        return true;
    }
    let mut flags: libc::c_int = 0;
    // SAFETY: FS_IOC_GETFLAGS writes an int-sized flag word into `flags` (despite its name).
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    r == 0 && flags & FS_CASEFOLD_FL != 0
}

/// The stored name of `name` in `dir`: the name itself if an entry has exactly that name, else
/// the entry with the same inode (and a name equal under the folding).
#[cfg(target_os = "linux")]
fn lookup_stored(dir: &Path, name: &OsStr) -> Option<OsString> {
    let fd = open_base(dir, None).ok()?;
    let target = fstatat_full(&fd, name).ok()?.ino;
    let want = crate::fold::fold_os(name);
    let mut by_inode = None;
    for (n, ino) in read_names(&fd).ok()? {
        if n == name {
            return Some(n);
        }
        if ino == target && by_inode.is_none() && crate::fold::fold_os(&n) == want {
            by_inode = Some(n);
        }
    }
    // Short-name aliases (vfat) fold differently from the long name; fall back to the inode.
    by_inode.or_else(|| {
        read_names(&fd)
            .ok()?
            .into_iter()
            .find(|(_, ino)| *ino == target)
            .map(|(n, _)| n)
    })
}

/// Names and inode numbers of a directory's entries without `.` and `..`.
fn read_names(fd: &OwnedFd) -> io::Result<Vec<(OsString, u64)>> {
    // SAFETY: fdopendir takes ownership of the duplicated descriptor; closedir releases it.
    let dup = check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
    let dirp = unsafe { libc::fdopendir(dup) };
    if dirp.is_null() {
        let e = io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(e);
    }
    // The duplicate shares its read position with `fd`: an earlier listing left it at the end.
    unsafe { libc::rewinddir(dirp) };
    let mut names = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        // SAFETY: readdir returned a valid entry that lives until the next call.
        let (name, ino) = unsafe { (CStr::from_ptr((*ent).d_name.as_ptr()), (*ent).d_ino) };
        let b = name.to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        #[allow(clippy::unnecessary_cast)]
        names.push((OsString::from_vec(b.to_vec()), ino as u64));
    }
    unsafe { libc::closedir(dirp) };
    Ok(names)
}

/// The stored spelling of an existing entry's name, not following it (spec 4.3 step 5).
#[cfg(target_os = "macos")]
pub(crate) fn stored_name(dir: &Path, name: &OsStr) -> Option<OsString> {
    let full = dir.join(name);
    let c = cstr(full.as_os_str()).ok()?;
    // SAFETY: attrlist is POD.
    let mut al: libc::attrlist = unsafe { std::mem::zeroed() };
    al.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    al.commonattr = libc::ATTR_CMN_NAME;
    let mut buf = vec![0u8; 4 + 8 + 1024 * 3 + 8];
    // SAFETY: buffer pointer and length match.
    let r = unsafe {
        libc::getattrlist(
            c.as_ptr(),
            &mut al as *mut libc::attrlist as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            libc::FSOPT_NOFOLLOW,
        )
    };
    if r != 0 {
        return None;
    }
    // Layout: u32 total length, then attrreference_t {i32 offset, u32 length} for the name.
    let off = i32::from_ne_bytes(buf[4..8].try_into().ok()?);
    let len = u32::from_ne_bytes(buf[8..12].try_into().ok()?) as usize;
    let start = 4usize.checked_add_signed(off as isize)?;
    let bytes = buf.get(start..start + len)?;
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    Some(OsString::from_vec(bytes.to_vec()))
}

#[cfg(target_os = "linux")]
pub(crate) fn stored_name(dir: &Path, name: &OsStr) -> Option<OsString> {
    if case_insensitive_dir(dir) {
        lookup_stored(dir, name)
    } else {
        None
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn stored_name(_dir: &Path, _name: &OsStr) -> Option<OsString> {
    None
}

pub(crate) fn lstat(loc: &Loc) -> io::Result<Option<Info>> {
    if loc.rel.is_empty() {
        let fd = open_base(&loc.base, loc.base_id)?;
        return fstat_full(fd.as_raw_fd()).map(|s| Some(s.info));
    }
    let dir = match open_parent(loc) {
        Ok(d) => d,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    match fstatat(&dir, loc.name()) {
        Ok(i) => Ok(Some(i)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn open_file(loc: &Loc, spec: &OpenSpec) -> io::Result<(File, Info, bool)> {
    let dir = open_parent(loc)?;
    open_in(&dir, loc.name(), spec)
}

/// Opens `name` in `dir` without following a link and without blocking (a FIFO must never hang
/// the program), then checks the type on the descriptor (spec 8).
fn open_in(dir: &OwnedFd, name_os: &OsStr, spec: &OpenSpec) -> io::Result<(File, Info, bool)> {
    let name = cstr(name_os)?;
    let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK;
    flags |= match (spec.read, spec.write || spec.append) {
        (true, true) => libc::O_RDWR,
        (false, true) => libc::O_WRONLY,
        _ => libc::O_RDONLY,
    };
    if spec.append {
        flags |= libc::O_APPEND;
    }
    let open = |extra: libc::c_int| -> io::Result<OwnedFd> {
        // SAFETY: valid descriptor and C string.
        let r = own(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | extra,
                spec.mode as libc::c_uint,
            )
        });
        match r {
            // A FIFO without a reader (ENXIO) or a socket cannot be opened.
            Err(e)
                if extra & libc::O_EXCL == 0
                    && e.raw_os_error() != Some(libc::ENOENT)
                    && fstatat(dir, name_os).is_ok_and(|i| i.kind == Kind::Other) =>
            {
                Err(special())
            }
            r => r,
        }
    };
    let (fd, created) = match spec.create {
        Create::No => (open(0)?, false),
        Create::New => (open(libc::O_CREAT | libc::O_EXCL)?, true),
    };
    let inf = fstat_full(fd.as_raw_fd())?.info;
    if inf.kind == Kind::Other {
        return Err(special());
    }
    if let Some(want) = spec.expect {
        if inf.id != Some(want) {
            return Err(race("the opened file is not the one that was checked"));
        }
        // With more than one link the caller refuses the file anyway (hard-link). The name
        // check must follow the count: a name removed after it was checked lowers the count.
        if inf.nlink <= 1 {
            still_at_name(dir, &fd, name_os)?;
        }
    }
    // SAFETY: valid descriptor; clears O_NONBLOCK again for normal I/O.
    unsafe {
        let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if fl >= 0 {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
    }
    Ok((File::from(fd), inf, created))
}

/// Whether /proc is not mounted: /proc/self/fd itself does not exist.
#[cfg(target_os = "linux")]
fn proc_missing() -> bool {
    matches!(std::fs::symlink_metadata("/proc/self/fd"), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// Whether `file`, opened through `name` in `dir`, still has that name (spec 8, "Hard links on
/// POSIX"). A process could link a file from outside the roots in at `name` and remove the link
/// right after the open: the count read on the handle is then 1 while the write would land in
/// the outside file.
#[cfg(target_os = "linux")]
fn still_at_name(dir: &OwnedFd, file: &OwnedFd, name: &OsStr) -> io::Result<()> {
    // Removing a name that does not exist takes the directory's lock, which an unlink holds until
    // the removed name has left the dentry cache; it lowers the link count before that, so without
    // the lock /proc could still show a name whose removal the count already reflects. No LSM
    // hook runs for a missing name.
    let probe = cstr(OsStr::new(&format!(
        ".fsguard-lock-{}",
        crate::guard::random_hex(32)
    )))?;
    // SAFETY: valid descriptor and C string.
    let r = unsafe { libc::unlinkat(dir.as_raw_fd(), probe.as_ptr(), 0) };
    if r == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
        return Err(race("the directory of the opened file could not be locked"));
    }
    let parent = match std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())) {
        Ok(parent) => parent,
        // Only a missing /proc skips the check, a documented limit (spec 8): the read fails with
        // ENOENT and /proc/self/fd itself does not exist. Any other failure fails closed: a
        // process that renames the directory's ancestors can push its path past PATH_MAX, and
        // the read then fails with ENAMETOOLONG.
        Err(e) if e.kind() == io::ErrorKind::NotFound && proc_missing() => return Ok(()),
        Err(_) => {
            return Err(race(
                "the path of the opened file's directory could not be read",
            ))
        }
    };
    let mut dir_path = parent.into_os_string().into_vec();
    if dir_path != b"/" {
        dir_path.push(b'/');
    }
    let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) else {
        return Err(race("the opened name could not be read"));
    };
    let path = path.into_os_string().into_vec();
    // A renamed name reads with its new path, a removed one with " (deleted)" appended. The name
    // itself is not compared: a case-insensitive directory may report another spelling of it.
    let in_place = path.strip_prefix(dir_path.as_slice()).is_some_and(|rest| {
        !rest.is_empty()
            && !rest.contains(&b'/')
            && (!rest.ends_with(b" (deleted)") || rest == name.as_bytes())
    });
    if in_place {
        Ok(())
    } else {
        Err(race("the opened name was removed or renamed"))
    }
}

/// See the Linux variant. Which name `F_GETPATH` reports for a file whose opened name was removed
/// is not documented (APFS: `ENOENT` while another name exists, another of its names, or the old
/// path once it has none), so the opened name is also looked up again and must name the file with
/// a link count of 1. The last component of `F_GETPATH` is not compared, because APFS may report
/// it in another case or normalization.
#[cfg(target_os = "macos")]
fn still_at_name(dir: &OwnedFd, file: &OwnedFd, name: &OsStr) -> io::Result<()> {
    fn get_path(fd: RawFd) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; libc::PATH_MAX as usize + 1];
        // SAFETY: F_GETPATH writes at most PATH_MAX bytes and a NUL into the buffer.
        if unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) } < 0 {
            return None;
        }
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(len);
        Some(buf)
    }
    let gone = || race("the opened name was removed or renamed");
    let path = get_path(file.as_raw_fd()).ok_or_else(gone)?;
    let parent = get_path(dir.as_raw_fd()).ok_or_else(gone)?;
    let cut = path.iter().rposition(|&b| b == b'/').ok_or_else(gone)?;
    let dir_part = if cut == 0 { &path[..1] } else { &path[..cut] };
    if dir_part != parent.as_slice() {
        return Err(gone());
    }
    let named = fstatat(dir, name).map_err(|_| gone())?;
    let opened = fstat(file.as_raw_fd()).map_err(|_| gone())?;
    if named.nlink == 1 && named.id == Some((opened.dev, u128::from(opened.ino))) {
        Ok(())
    } else {
        Err(gone())
    }
}

/// Other POSIX systems have no way to ask; the remaining window is a documented limit (spec 8).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn still_at_name(_dir: &OwnedFd, _file: &OwnedFd, _name: &OsStr) -> io::Result<()> {
    Ok(())
}

pub(crate) fn mkdir(loc: &Loc, mode: u32) -> io::Result<()> {
    let dir = open_parent(loc)?;
    let c = cstr(loc.name())?;
    // SAFETY: valid descriptor and C string.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), mode as libc::mode_t) }).map(|_| ())
}

fn unlinkat(dir: &OwnedFd, name: &OsStr, is_dir: bool) -> io::Result<()> {
    let c = cstr(name)?;
    let flag = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: valid descriptor and C string.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), flag) }).map(|_| ())
}

pub(crate) fn remove(loc: &Loc, dir: bool) -> io::Result<()> {
    let parent = open_parent(loc)?;
    let inf = fstatat(&parent, loc.name())?;
    match (dir, inf.kind) {
        (true, Kind::Dir) | (false, Kind::File | Kind::Link | Kind::Other) => {}
        (true, _) => return Err(io::ErrorKind::NotADirectory.into()),
        (false, Kind::Dir) => return Err(io::ErrorKind::IsADirectory.into()),
    }
    unlinkat(&parent, loc.name(), dir)
}

fn rename_at(
    sdir: &OwnedFd,
    sname: &OsStr,
    ddir: &OwnedFd,
    dname: &OsStr,
    replace: bool,
) -> io::Result<()> {
    let s = cstr(sname)?;
    let d = cstr(dname)?;
    if !replace {
        #[cfg(target_os = "linux")]
        {
            const RENAME_NOREPLACE: libc::c_uint = 1;
            // SAFETY: renameat2(olddirfd, oldpath, newdirfd, newpath, flags).
            let r = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    sdir.as_raw_fd(),
                    s.as_ptr(),
                    ddir.as_raw_fd(),
                    d.as_ptr(),
                    RENAME_NOREPLACE,
                )
            };
            if r == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
                return Err(e);
            }
        }
        #[cfg(target_os = "macos")]
        {
            // SAFETY: renameatx_np with RENAME_EXCL.
            let r = unsafe {
                libc::renameatx_np(
                    sdir.as_raw_fd(),
                    s.as_ptr(),
                    ddir.as_raw_fd(),
                    d.as_ptr(),
                    libc::RENAME_EXCL,
                )
            };
            if r == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENOTSUP) | Some(libc::EINVAL)) {
                return Err(e);
            }
        }
        // File systems without an atomic no-replace rename: check, then rename.
        if fstatat(ddir, dname).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
    }
    // SAFETY: valid descriptors and C strings.
    check(unsafe { libc::renameat(sdir.as_raw_fd(), s.as_ptr(), ddir.as_raw_fd(), d.as_ptr()) })
        .map(|_| ())
}

pub(crate) fn rename(src: &Loc, dst: &Loc, replace: bool) -> io::Result<()> {
    let sdir = open_parent(src)?;
    let ddir = open_parent(dst)?;
    rename_at(&sdir, src.name(), &ddir, dst.name(), replace)
}

/// An open directory reached without following links.
pub(crate) struct Dir {
    fd: OwnedFd,
}

pub(crate) fn open_dir(loc: &Loc) -> io::Result<Dir> {
    Ok(Dir {
        fd: walk(&loc.base, loc.base_id, &loc.rel)?,
    })
}

impl Dir {
    pub fn entries(&self) -> io::Result<Vec<(OsString, Info)>> {
        let names = read_names(&self.fd)?;
        let mut out = Vec::with_capacity(names.len());
        for (n, _) in names {
            match fstatat(&self.fd, &n) {
                Ok(i) => out.push((n, i)),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    pub fn child(&self, name: &OsStr) -> io::Result<Dir> {
        Ok(Dir {
            fd: openat_dir(&self.fd, name)?,
        })
    }

    pub fn remove(&self, name: &OsStr, dir: bool) -> io::Result<()> {
        unlinkat(&self.fd, name, dir)
    }

    /// Opens a regular file in this directory for reading (no link, no FIFO).
    pub fn open_read(&self, name: &OsStr) -> io::Result<(File, Info)> {
        let spec = OpenSpec {
            read: true,
            write: false,
            append: false,
            create: Create::No,
            mode: 0o666,
            expect: None,
        };
        open_in(&self.fd, name, &spec).map(|(f, i, _)| (f, i))
    }

    /// The device of this directory.
    pub fn dev(&self) -> io::Result<u64> {
        fstat(self.fd.as_raw_fd()).map(|i| i.dev)
    }
}

pub(crate) fn list(loc: &Loc) -> io::Result<Vec<(OsString, Info)>> {
    open_dir(loc)?.entries()
}

pub(crate) fn write_atomic(
    loc: &Loc,
    src: &mut dyn Read,
    replace: bool,
    fsync: bool,
    mode: Mode,
) -> io::Result<u64> {
    let dir = open_parent(loc)?;
    let existing = fstatat(&dir, loc.name()).ok();
    if existing.as_ref().is_some_and(|i| i.kind == Kind::Other) {
        return Err(special());
    }
    // A private file never becomes readable by others, not even for a moment: the temporary file
    // starts as 0600 and gets its final bits with fchmod before the rename (spec 6.2).
    let bits = match mode {
        Mode::Exact(b) => Some(b & 0o777),
        Mode::Keep => existing
            .as_ref()
            .filter(|i| i.kind == Kind::File)
            .map(|i| i.mode & 0o777),
    };
    for _ in 0..16 {
        let tmp = temp_name(loc.name(), "tmp");
        let c = cstr(&tmp)?;
        let create_mode = if bits.is_some() { 0o600 } else { 0o666 };
        // SAFETY: valid descriptor and C string.
        let fd = match own(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                create_mode as libc::c_uint,
            )
        }) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) => return Err(e),
        };
        let mut f = File::from(fd);
        let res = (|| {
            if let Some(b) = bits {
                // SAFETY: valid descriptor.
                check(unsafe { libc::fchmod(f.as_raw_fd(), b as libc::mode_t) })?;
            }
            let n = io::copy(src, &mut f)?;
            if fsync {
                f.sync_all()?;
            }
            drop(f);
            // A FIFO that appeared at the target meanwhile is never replaced.
            if fstatat(&dir, loc.name()).is_ok_and(|i| i.kind == Kind::Other) {
                return Err(special());
            }
            rename_at(&dir, &tmp, &dir, loc.name(), replace)?;
            if fsync {
                // SAFETY: valid descriptor.
                unsafe { libc::fsync(dir.as_raw_fd()) };
            }
            Ok(n)
        })();
        if res.is_err() {
            let _ = unlinkat(&dir, &tmp, false);
        }
        return res;
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Linux Landlock (spec section 11). `rules` are (path, is_file, perm bits).
#[cfg(target_os = "linux")]
pub(crate) fn landlock(rules: &[(PathBuf, bool, u8)], restrict_reads: bool) -> Result<u32, String> {
    crate::landlock::apply(rules, restrict_reads)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn landlock(
    _rules: &[(PathBuf, bool, u8)],
    _restrict_reads: bool,
) -> Result<u32, String> {
    Err("no kernel file-system sandbox is available on this platform".into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    // Ancestors renamed after the open can push the directory's path past PATH_MAX, so that
    // reading it through /proc fails with ENAMETOOLONG although /proc is mounted (spec 8). The
    // check must fail closed then, not treat the failure like a missing /proc.
    #[test]
    fn name_check_fails_closed_when_the_directory_path_is_too_long() {
        let base =
            std::env::temp_dir().join(format!("fsguard-long-{}", crate::guard::random_hex(8)));
        let levels = 17;
        let mut deep = base.clone();
        for i in 0..levels {
            deep.push(format!("c{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f.txt"), "x").unwrap();
        let dir = OwnedFd::from(std::fs::File::open(&deep).unwrap());
        let file = OwnedFd::from(
            std::fs::OpenOptions::new()
                .write(true)
                .open(deep.join("f.txt"))
                .unwrap(),
        );
        still_at_name(&dir, &file, OsStr::new("f.txt")).unwrap();

        // Bottom up, so every path renamed is still short; 17 components of 255 bytes.
        let short =
            |i: usize| -> PathBuf { (0..=i).fold(base.clone(), |p, j| p.join(format!("c{j}"))) };
        let long = |i: usize| format!("{i:02}{}", "l".repeat(253));
        for i in (0..levels).rev() {
            let from = short(i);
            std::fs::rename(&from, from.with_file_name(long(i))).unwrap();
        }
        let e = still_at_name(&dir, &file, OsStr::new("f.txt")).unwrap_err();
        // Top down, so every path renamed back is short again.
        let mut at = base.clone();
        for i in 0..levels {
            std::fs::rename(at.join(long(i)), at.join(format!("c{i}"))).unwrap();
            at.push(format!("c{i}"));
        }
        drop((dir, file));
        std::fs::remove_dir_all(&base).unwrap();
        assert!(crate::sys::is_race(&e), "{e}");
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    // F_GETPATH reports the opened path while the file has another name, so only the link count
    // of the second lookup shows that the opened file also lives outside (spec 8).
    #[test]
    fn name_check_refuses_a_file_with_another_name() {
        let base =
            std::env::temp_dir().join(format!("fsguard-links-{}", crate::guard::random_hex(8)));
        std::fs::create_dir_all(base.join("in")).unwrap();
        std::fs::write(base.join("in/f.txt"), "x").unwrap();
        let dir = OwnedFd::from(std::fs::File::open(base.join("in")).unwrap());
        let file = OwnedFd::from(
            std::fs::OpenOptions::new()
                .write(true)
                .open(base.join("in/f.txt"))
                .unwrap(),
        );
        still_at_name(&dir, &file, OsStr::new("f.txt")).unwrap();
        std::fs::hard_link(base.join("in/f.txt"), base.join("outside.txt")).unwrap();
        let e = still_at_name(&dir, &file, OsStr::new("f.txt")).unwrap_err();
        drop((dir, file));
        std::fs::remove_dir_all(&base).unwrap();
        assert!(crate::sys::is_race(&e), "{e}");
    }
}
