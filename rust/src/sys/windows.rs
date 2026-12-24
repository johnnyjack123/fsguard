//! Windows: open with `FILE_FLAG_OPEN_REPARSE_POINT`, verify the handle with
//! `GetFinalPathNameByHandleW`, then act through the handle.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileAttributeTagInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileIdInfo,
    FileRenameInfo, FileRenameInfoEx, FindClose, FindExInfoBasic, FindExSearchNameMatch,
    FindFirstFileExW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, CREATE_NEW,
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FULL_DIR_INFO, FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_DATA, OPEN_EXISTING, SYNCHRONIZE, WIN32_FIND_DATAW,
};

use super::{race, special, temp_name, Create, Id, Info, Kind, Loc, Mode, OpenSpec};

const NAME_SURROGATE: u32 = 0x2000_0000;
const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;
const RENAME_REPLACE_IF_EXISTS: u32 = 1;
const RENAME_POSIX_SEMANTICS: u32 = 2;
const ERROR_INVALID_FUNCTION: i32 = 1;
const ERROR_NOT_SUPPORTED: i32 = 50;
const ERROR_INVALID_PARAMETER: i32 = 87;
const ERROR_NO_MORE_FILES: i32 = 18;

fn wide_of(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Strips the verbatim prefix so that results use the DOS form (`C:\…`, `\\server\share\…`).
fn strip_verbatim_path(p: PathBuf) -> PathBuf {
    let w: Vec<u16> = p.as_os_str().encode_wide().collect();
    let unc = wide_of(r"\\?\UNC\");
    let vb = wide_of(r"\\?\");
    if w.starts_with(&unc) {
        let mut out = wide_of(r"\\");
        out.extend_from_slice(&w[unc.len()..]);
        return PathBuf::from(OsString::from_wide(&out));
    }
    if w.starts_with(&vb) {
        let r = &w[vb.len()..];
        if r.len() >= 2 && r[1] == b':' as u16 && r[0] < 0x80 && (r[0] as u8).is_ascii_alphabetic()
        {
            return PathBuf::from(OsString::from_wide(r));
        }
    }
    p
}

/// A NUL-terminated verbatim path so that long paths work.
fn wide(p: &Path) -> Vec<u16> {
    let w: Vec<u16> = p.as_os_str().encode_wide().collect();
    let mut out = Vec::with_capacity(w.len() + 9);
    if w.starts_with(&wide_of(r"\\?\")) {
        out.extend_from_slice(&w);
    } else if w.starts_with(&wide_of(r"\\")) {
        out.extend(wide_of(r"\\?\UNC\"));
        out.extend_from_slice(&w[2..]);
    } else {
        out.extend(wide_of(r"\\?\"));
        out.extend_from_slice(&w);
    }
    out.push(0);
    out
}

fn raw(h: &impl AsRawHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

fn create(path: &Path, access: u32, disposition: u32) -> io::Result<OwnedHandle> {
    create_shared(
        path,
        access,
        disposition,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

fn create_shared(
    path: &Path,
    access: u32,
    disposition: u32,
    share: u32,
) -> io::Result<OwnedHandle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            share,
            std::ptr::null(),
            disposition,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle we own from here on.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// Opens a directory without delete sharing and verifies it. While the handle is held nobody can
/// rename or delete the directory, and NTFS also refuses to rename a directory above an open one,
/// so creations and renames in it cannot be redirected by swapping it for a link mid-operation.
fn pin_dir(path: &Path) -> io::Result<OwnedHandle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle we own from here on.
    let h = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
    verify(&h, path)?;
    match info(&h)?.kind {
        Kind::Dir => Ok(h),
        Kind::Link => Err(race("a link appeared at the checked path")),
        _ => Err(io::ErrorKind::NotADirectory.into()),
    }
}

fn pin_parent(full: &Path) -> io::Result<OwnedHandle> {
    pin_dir(full.parent().ok_or(io::ErrorKind::InvalidInput)?)
}

fn final_path(h: &impl AsRawHandle) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: buffer pointer and length match.
        let n = unsafe { GetFinalPathNameByHandleW(raw(h), buf.as_mut_ptr(), buf.len() as u32, 0) }
            as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            buf.truncate(n);
            return Ok(strip_verbatim_path(PathBuf::from(OsString::from_wide(
                &buf,
            ))));
        }
        buf.resize(n + 1, 0);
    }
}

fn verify(h: &impl AsRawHandle, expected: &Path) -> io::Result<()> {
    let actual = final_path(h)?;
    if crate::path::same_path(&actual, expected) {
        Ok(())
    } else {
        Err(race("the opened object is not at the checked path"))
    }
}

fn filetime(t: i64) -> Option<SystemTime> {
    let unix_100ns = t.checked_sub(116_444_736_000_000_000)?;
    if unix_100ns < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_nanos(unix_100ns as u64 * 100))
}

/// Every name-surrogate reparse point (symlink, junction, volume mount point, …) is a link
/// (spec 4.5 step 6); a Unix domain socket is a special file.
fn kind_of(attrs: u32, tag: u32) -> Kind {
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag & NAME_SURROGATE != 0 {
        Kind::Link
    } else if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag == IO_REPARSE_TAG_AF_UNIX {
        Kind::Other
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Kind::Dir
    } else {
        Kind::File
    }
}

fn info(h: &impl AsRawHandle) -> io::Result<Info> {
    // SAFETY: plain-old-data out parameters.
    let mut bh: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(raw(h), &mut bh) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attrs = bh.dwFileAttributes;
    let mut tag = 0;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let mut ti: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                FileAttributeTagInfo,
                &mut ti as *mut _ as *mut c_void,
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok != 0 {
            tag = ti.ReparseTag;
        }
    }
    let kind = kind_of(attrs, tag);
    let size = if kind == Kind::File {
        ((bh.nFileSizeHigh as u64) << 32) | bh.nFileSizeLow as u64
    } else {
        0
    };
    let ft = ((bh.ftLastWriteTime.dwHighDateTime as i64) << 32)
        | bh.ftLastWriteTime.dwLowDateTime as i64;
    Ok(Info {
        kind,
        size,
        nlink: bh.nNumberOfLinks as u64,
        modified: filetime(ft),
        readonly: attrs & FILE_ATTRIBUTE_READONLY != 0,
        ..Info::default()
    })
}

/// Volume serial number and file id (`FileIdInfo`, falling back to `nFileIndex`).
fn id_of(h: &impl AsRawHandle) -> io::Result<Id> {
    // SAFETY: plain-old-data out parameters of the sizes passed.
    let mut fi: FILE_ID_INFO = unsafe { zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw(h),
            FileIdInfo,
            &mut fi as *mut _ as *mut c_void,
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Ok((
            fi.VolumeSerialNumber,
            u128::from_le_bytes(fi.FileId.Identifier),
        ));
    }
    let mut bh: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(raw(h), &mut bh) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        u64::from(bh.dwVolumeSerialNumber),
        (u128::from(bh.nFileIndexHigh) << 32) | u128::from(bh.nFileIndexLow),
    ))
}

/// The identity of the entry at `p`, not following a final link; `None` if it does not exist.
pub(crate) fn identity(p: &Path) -> io::Result<Option<Id>> {
    match create(p, FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING) {
        Ok(h) => id_of(&h).map(Some),
        Err(e) if not_found_like(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn set_info(h: &impl AsRawHandle, class: i32, data: *const c_void, len: usize) -> io::Result<()> {
    // SAFETY: `data` points to `len` readable bytes of the structure `class` expects.
    if unsafe { SetFileInformationByHandle(raw(h), class, data, len as u32) } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn unsupported_variant(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(ERROR_INVALID_PARAMETER) | Some(ERROR_NOT_SUPPORTED) | Some(ERROR_INVALID_FUNCTION)
    )
}

/// Deletes the object behind the handle (POSIX semantics where the system supports them).
fn dispose(h: &impl AsRawHandle) -> io::Result<()> {
    let base = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
    for flags in [base | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, base] {
        let ex = FILE_DISPOSITION_INFO_EX { Flags: flags };
        match set_info(
            h,
            FileDispositionInfoEx,
            &ex as *const _ as *const c_void,
            size_of::<FILE_DISPOSITION_INFO_EX>(),
        ) {
            Ok(()) => return Ok(()),
            Err(e) if unsupported_variant(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    let delete: u8 = 1;
    set_info(
        h,
        FileDispositionInfo,
        &delete as *const u8 as *const c_void,
        1,
    )
}

fn set_rename(h: &impl AsRawHandle, target: &Path, replace: bool) -> io::Result<()> {
    let mut name = wide(target);
    name.pop();
    let name_bytes = name.len() * 2;
    let total = size_of::<FILE_RENAME_INFO>() + name_bytes;
    let attempt = |class: i32, flags: u32| -> io::Result<()> {
        let mut buf = vec![0u64; total.div_ceil(8)];
        let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFO;
        // SAFETY: the buffer is zeroed, 8-byte aligned and large enough for the header and the
        // name plus a terminating NUL.
        unsafe {
            if class == FileRenameInfo {
                (*info).Anonymous.ReplaceIfExists = replace as u8;
            } else {
                (*info).Anonymous.Flags = flags;
            }
            (*info).RootDirectory = std::ptr::null_mut();
            (*info).FileNameLength = name_bytes as u32;
            let dst = std::ptr::addr_of_mut!((*info).FileName) as *mut u16;
            std::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
        }
        set_info(h, class, buf.as_ptr() as *const c_void, total)
    };
    let replace_flag = if replace { RENAME_REPLACE_IF_EXISTS } else { 0 };
    for flags in [replace_flag | RENAME_POSIX_SEMANTICS, replace_flag] {
        match attempt(FileRenameInfoEx, flags) {
            Ok(()) => return Ok(()),
            Err(e) if unsupported_variant(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    attempt(FileRenameInfo, 0)
}

fn not_found_like(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
        || matches!(e.raw_os_error(), Some(2) | Some(3) | Some(267) | Some(123))
}

pub(crate) fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(p).map(strip_verbatim_path)
}

/// The stored spelling of an existing entry's name (long name, stored case), not following it.
pub(crate) fn stored_name(dir: &Path, name: &OsStr) -> Option<OsString> {
    let w = wide(&dir.join(name));
    // SAFETY: zeroed POD out parameter, NUL-terminated input.
    let mut data: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe {
        FindFirstFileExW(
            w.as_ptr(),
            FindExInfoBasic,
            &mut data as *mut _ as *mut c_void,
            FindExSearchNameMatch,
            std::ptr::null(),
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    unsafe { FindClose(h) };
    let len = data
        .cFileName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(data.cFileName.len());
    Some(OsString::from_wide(&data.cFileName[..len]))
}

pub(crate) fn lstat(loc: &Loc) -> io::Result<Option<Info>> {
    let full = loc.full();
    match create(&full, FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING) {
        Ok(h) => {
            verify(&h, &full)?;
            Ok(Some(info(&h)?))
        }
        Err(e) if not_found_like(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn open_file(loc: &Loc, spec: &OpenSpec) -> io::Result<(File, Info, bool)> {
    let full = loc.full();
    let mut access = 0u32;
    if spec.read {
        access |= GENERIC_READ;
    }
    if spec.append {
        access |= FILE_GENERIC_WRITE & !FILE_WRITE_DATA;
    } else if spec.write {
        access |= GENERIC_WRITE;
    }
    let _pin = match spec.create {
        Create::No => None,
        _ => Some(pin_parent(&full)?),
    };
    // Without delete sharing nobody can remove or rename the opened name while it is held: removing
    // a hard link right after the open would otherwise lower the link count read below to 1 while
    // the file keeps its name outside the root (spec 8). NTFS checks delete sharing per name, so
    // other names of the file stay removable; that only leaves the file with this name.
    let share = if spec.write || spec.append {
        FILE_SHARE_READ | FILE_SHARE_WRITE
    } else {
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    };
    let open = |disp: u32| {
        let extra = if disp == CREATE_NEW { DELETE } else { 0 };
        create_shared(&full, access | extra, disp, share)
    };
    let (h, created) = match spec.create {
        Create::No => (open(OPEN_EXISTING)?, false),
        Create::New => (open(CREATE_NEW)?, true),
        Create::IfMissing => loop {
            match open(OPEN_EXISTING) {
                Ok(h) => break (h, false),
                Err(e) if e.kind() == io::ErrorKind::NotFound => match open(CREATE_NEW) {
                    Ok(h) => break (h, true),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                },
                Err(e) => return Err(e),
            }
        },
    };
    if let Err(e) = verify(&h, &full) {
        if created {
            let _ = dispose(&h);
        }
        return Err(e);
    }
    let inf = info(&h)?;
    if inf.kind == Kind::Link {
        return Err(race("a link appeared at the checked path"));
    }
    if inf.kind == Kind::Other {
        return Err(special());
    }
    Ok((File::from(h), inf, created))
}

pub(crate) fn mkdir(loc: &Loc, _mode: u32) -> io::Result<()> {
    let full = loc.full();
    let _pin = pin_parent(&full)?;
    let w = wide(&full);
    // SAFETY: NUL-terminated path, default security.
    if unsafe { CreateDirectoryW(w.as_ptr(), std::ptr::null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let h = create(
        &full,
        FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE,
        OPEN_EXISTING,
    )?;
    let ok = verify(&h, &full).is_ok() && info(&h).map(|i| i.kind == Kind::Dir).unwrap_or(false);
    if !ok {
        let _ = dispose(&h);
        return Err(race("the new directory is not at the checked path"));
    }
    Ok(())
}

fn remove_path(full: &Path, dir: bool) -> io::Result<()> {
    let h = create(
        full,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        OPEN_EXISTING,
    )?;
    verify(&h, full)?;
    let inf = info(&h)?;
    match (dir, inf.kind) {
        (true, Kind::Dir) | (false, Kind::File | Kind::Link | Kind::Other) => {}
        (true, _) => return Err(io::ErrorKind::NotADirectory.into()),
        (false, Kind::Dir) => return Err(io::ErrorKind::IsADirectory.into()),
    }
    dispose(&h)
}

pub(crate) fn remove(loc: &Loc, dir: bool) -> io::Result<()> {
    remove_path(&loc.full(), dir)
}

pub(crate) fn rename(src: &Loc, dst: &Loc, replace: bool) -> io::Result<()> {
    let sf = src.full();
    let df = dst.full();
    let h = create(
        &sf,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        OPEN_EXISTING,
    )?;
    verify(&h, &sf)?;
    let _pin = pin_parent(&df)?;
    set_rename(&h, &df, replace)?;
    verify(&h, &df).map_err(|_| race("the renamed object is not at the checked destination"))
}

fn enumerate(h: &impl AsRawHandle) -> io::Result<Vec<(OsString, Info)>> {
    let mut out = Vec::new();
    let mut buf = vec![0u64; 8192];
    // The first query restarts the scan: a handle enumerated before would continue at its end.
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: buffer pointer and byte length match.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                raw(h),
                std::mem::replace(&mut class, FileFullDirectoryInfo),
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NO_MORE_FILES) {
                return Ok(out);
            }
            return Err(e);
        }
        let mut off = 0usize;
        loop {
            // SAFETY: the system wrote 8-byte aligned FILE_FULL_DIR_INFO records into `buf`,
            // chained by NextEntryOffset.
            let (next, name, attrs, ea, eof, mtime) = unsafe {
                let p = (buf.as_ptr() as *const u8).add(off) as *const FILE_FULL_DIR_INFO;
                let name_ptr = std::ptr::addr_of!((*p).FileName) as *const u16;
                let len = (*p).FileNameLength as usize / 2;
                (
                    (*p).NextEntryOffset as usize,
                    OsString::from_wide(std::slice::from_raw_parts(name_ptr, len)),
                    (*p).FileAttributes,
                    (*p).EaSize,
                    (*p).EndOfFile,
                    (*p).LastWriteTime,
                )
            };
            if name != "." && name != ".." {
                let tag = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    ea
                } else {
                    0
                };
                let kind = kind_of(attrs, tag);
                out.push((
                    name,
                    Info {
                        kind,
                        size: if kind == Kind::File { eof as u64 } else { 0 },
                        nlink: 1,
                        modified: filetime(mtime),
                        readonly: attrs & FILE_ATTRIBUTE_READONLY != 0,
                        ..Info::default()
                    },
                ));
            }
            if next == 0 {
                break;
            }
            off += next;
        }
    }
}

/// An open, verified directory.
pub(crate) struct Dir {
    h: OwnedHandle,
    path: PathBuf,
}

fn open_dir_path(full: &Path) -> io::Result<Dir> {
    let h = create(
        full,
        FILE_LIST_DIRECTORY | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
        OPEN_EXISTING,
    )?;
    verify(&h, full)?;
    match info(&h)?.kind {
        Kind::Dir => Ok(Dir {
            h,
            path: full.to_path_buf(),
        }),
        Kind::Link => Err(race("a link appeared at the checked path")),
        _ => Err(io::ErrorKind::NotADirectory.into()),
    }
}

pub(crate) fn open_dir(loc: &Loc) -> io::Result<Dir> {
    open_dir_path(&loc.full())
}

impl Dir {
    pub fn entries(&self) -> io::Result<Vec<(OsString, Info)>> {
        enumerate(&self.h)
    }

    pub fn child(&self, name: &OsStr) -> io::Result<Dir> {
        open_dir_path(&self.path.join(name))
    }

    pub fn remove(&self, name: &OsStr, dir: bool) -> io::Result<()> {
        remove_path(&self.path.join(name), dir)
    }

    /// Opens a regular file in this directory for reading (no link, no special file).
    pub fn open_read(&self, name: &OsStr) -> io::Result<(File, Info)> {
        let loc = Loc {
            base: self.path.clone(),
            rel: vec![name.to_os_string()],
            base_id: None,
        };
        let spec = OpenSpec {
            read: true,
            write: false,
            append: false,
            create: Create::No,
            mode: 0o666,
        };
        open_file(&loc, &spec).map(|(f, i, _)| (f, i))
    }

    /// Volume mount points are links on Windows; there is no device to compare.
    pub fn dev(&self) -> io::Result<u64> {
        Ok(0)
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
    _mode: Mode,
) -> io::Result<u64> {
    let full = loc.full();
    let dir = full.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let _pin = pin_dir(dir)?;
    if lstat(loc)?.is_some_and(|i| i.kind == Kind::Other) {
        return Err(special());
    }
    for _ in 0..16 {
        let tmp = dir.join(temp_name(loc.name(), "tmp"));
        let h = match create(&tmp, GENERIC_WRITE | DELETE | SYNCHRONIZE, CREATE_NEW) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        if verify(&h, &tmp).is_err() {
            let _ = dispose(&h);
            return Err(race("the temporary file is not at the checked path"));
        }
        let mut f = File::from(h);
        let res = (|| {
            let n = io::copy(src, &mut f)?;
            if fsync {
                f.sync_all()?;
            }
            set_rename(&f, &full, replace)?;
            Ok(n)
        })();
        return match res {
            Ok(n) => {
                verify(&f, &full)
                    .map_err(|_| race("the written file is not at the checked path"))?;
                Ok(n)
            }
            Err(e) => {
                let _ = dispose(&f);
                Err(e)
            }
        };
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Windows has no kernel file-system sandbox a process can apply to itself.
pub(crate) fn landlock(
    _rules: &[(PathBuf, bool, u8)],
    _restrict_reads: bool,
) -> Result<u32, String> {
    Err("not available on Windows; AppContainer can confine child processes".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_directory_and_its_ancestors_cannot_be_renamed() {
        let base = std::env::temp_dir().join(format!("fsguard-pin-{}", std::process::id()));
        let leaf = base.join("a").join("b");
        std::fs::create_dir_all(&leaf).unwrap();
        let canonical = canonicalize(&leaf).unwrap();
        let pin = pin_dir(&canonical).unwrap();
        let leaf_moved = std::fs::rename(&leaf, base.join("a").join("c"));
        let parent_moved = std::fs::rename(base.join("a"), base.join("x"));
        drop(pin);
        let _ = std::fs::remove_dir_all(&base);
        assert!(leaf_moved.is_err(), "the pinned directory was renamed");
        assert!(
            parent_moved.is_err(),
            "a directory above the pinned one was renamed"
        );
    }
}
