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

use super::{race, temp_name, Create, Info, Kind, Loc, OpenSpec};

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

fn open_base(base: &Path) -> io::Result<OwnedFd> {
    let c = cstr(base.as_os_str())?;
    // SAFETY: valid C string.
    own(unsafe { libc::open(c.as_ptr(), DIR_FLAGS) })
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
fn walk(base: &Path, comps: &[OsString]) -> io::Result<OwnedFd> {
    let fd = open_base(base)?;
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
    walk(&loc.base, &loc.rel[..n.saturating_sub(1)])
}

fn info_from(st: &libc::stat) -> Info {
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFLNK => Kind::Link,
        _ => Kind::Other,
    };
    #[allow(clippy::unnecessary_cast)]
    let modified = if st.st_mtime >= 0 {
        Some(UNIX_EPOCH + Duration::new(st.st_mtime as u64, st.st_mtime_nsec as u32))
    } else {
        None
    };
    #[allow(clippy::unnecessary_cast)]
    Info {
        kind,
        size: if kind == Kind::File {
            st.st_size as u64
        } else {
            0
        },
        nlink: st.st_nlink as u64,
        modified,
        readonly: st.st_mode & 0o222 == 0,
    }
}

fn fstatat(dir: &OwnedFd, name: &OsStr) -> io::Result<Info> {
    let c = cstr(name)?;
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
    Ok(info_from(&st))
}

fn fstat(fd: RawFd) -> io::Result<Info> {
    // SAFETY: zeroed POD out parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(info_from(&st))
}

pub(crate) fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(p)
}

/// The stored spelling of an entry's name on case-insensitive volumes (macOS), not following it.
#[cfg(target_os = "macos")]
pub(crate) fn on_disk_name(full: &Path) -> Option<OsString> {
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

#[cfg(not(target_os = "macos"))]
pub(crate) fn on_disk_name(_full: &Path) -> Option<OsString> {
    None
}

pub(crate) fn lstat(loc: &Loc) -> io::Result<Option<Info>> {
    if loc.rel.is_empty() {
        let fd = open_base(&loc.base)?;
        return fstat(fd.as_raw_fd()).map(Some);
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
    let name = cstr(loc.name())?;
    let mut flags = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY;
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
        own(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | extra,
                0o666 as libc::c_uint,
            )
        })
    };
    let (fd, created) = match spec.create {
        Create::No => (open(0)?, false),
        Create::New => (open(libc::O_CREAT | libc::O_EXCL)?, true),
        Create::IfMissing => loop {
            match open(0) {
                Ok(fd) => break (fd, false),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    match open(libc::O_CREAT | libc::O_EXCL) {
                        Ok(fd) => break (fd, true),
                        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        },
    };
    let inf = fstat(fd.as_raw_fd())?;
    Ok((File::from(fd), inf, created))
}

pub(crate) fn mkdir(loc: &Loc) -> io::Result<()> {
    let dir = open_parent(loc)?;
    let c = cstr(loc.name())?;
    // SAFETY: valid descriptor and C string.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o777) }).map(|_| ())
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
        fd: walk(&loc.base, &loc.rel)?,
    })
}

impl Dir {
    pub fn entries(&self) -> io::Result<Vec<(OsString, Info)>> {
        // SAFETY: fdopendir takes ownership of the duplicated descriptor; closedir releases it.
        let dup = check(unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            unsafe { libc::close(dup) };
            return Err(e);
        }
        let mut names = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let b = name.to_bytes();
            if b == b"." || b == b".." {
                continue;
            }
            names.push(OsString::from_vec(b.to_vec()));
        }
        unsafe { libc::closedir(dirp) };
        let mut out = Vec::with_capacity(names.len());
        for n in names {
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
}

pub(crate) fn list(loc: &Loc) -> io::Result<Vec<(OsString, Info)>> {
    open_dir(loc)?.entries()
}

pub(crate) fn write_atomic(
    loc: &Loc,
    src: &mut dyn Read,
    replace: bool,
    fsync: bool,
) -> io::Result<u64> {
    let dir = open_parent(loc)?;
    let existing_mode = fstatat_mode(&dir, loc.name());
    for _ in 0..16 {
        let tmp = temp_name(loc.name(), "tmp");
        let c = cstr(&tmp)?;
        // SAFETY: valid descriptor and C string.
        let fd = match own(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o666 as libc::c_uint,
            )
        }) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) => return Err(e),
        };
        if let Some(mode) = existing_mode {
            // SAFETY: valid descriptor.
            unsafe { libc::fchmod(fd.as_raw_fd(), mode) };
        }
        let mut f = File::from(fd);
        let res = (|| {
            let n = io::copy(src, &mut f)?;
            if fsync {
                f.sync_all()?;
            }
            drop(f);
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

fn fstatat_mode(dir: &OwnedFd, name: &OsStr) -> Option<libc::mode_t> {
    let c = cstr(name).ok()?;
    // SAFETY: zeroed POD out parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    (r == 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG).then_some(st.st_mode & 0o7777)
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
