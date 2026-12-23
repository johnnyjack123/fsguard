//! Linux Landlock: a coarse kernel-level copy of the policy (spec section 11).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
/// Rights that apply to files (the rest only make sense on directories).
const FILE_RIGHTS: u64 = WRITE_FILE | READ_FILE | TRUNCATE;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

fn sys(nr: libc::c_long, a: usize, b: usize, c: usize) -> libc::c_long {
    // SAFETY: Landlock system calls with arguments prepared by the callers below.
    unsafe { libc::syscall(nr, a, b, c) }
}

fn errno() -> String {
    std::io::Error::last_os_error().to_string()
}

pub(crate) fn apply(rules: &[(PathBuf, bool, u8)], restrict_reads: bool) -> Result<u32, String> {
    let abi = sys(
        libc::SYS_landlock_create_ruleset,
        0,
        0,
        CREATE_RULESET_VERSION as usize,
    );
    if abi < 1 {
        return Err(format!("Landlock is not available: {}", errno()));
    }
    let abi = abi as u32;
    let mut handled = WRITE_FILE | MAKE_REG | MAKE_DIR | REMOVE_FILE | REMOVE_DIR;
    if abi >= 2 {
        handled |= REFER;
    }
    if abi >= 3 {
        handled |= TRUNCATE;
    }
    if restrict_reads {
        handled |= READ_FILE | READ_DIR;
    }
    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let fd = sys(
        libc::SYS_landlock_create_ruleset,
        &attr as *const RulesetAttr as usize,
        std::mem::size_of::<RulesetAttr>(),
        0,
    );
    if fd < 0 {
        return Err(format!("landlock_create_ruleset failed: {}", errno()));
    }
    let ruleset = fd as libc::c_int;
    let result = (|| {
        for (path, is_file, bits) in rules {
            let mut allowed = rights(*bits) & handled;
            if *is_file {
                allowed &= FILE_RIGHTS;
            }
            add_rule(ruleset, path, allowed)?;
        }
        add_rule(
            ruleset,
            Path::new("/dev/null"),
            (WRITE_FILE | TRUNCATE | READ_FILE) & handled,
        )?;
        // SAFETY: plain prctl call.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(format!("PR_SET_NO_NEW_PRIVS failed: {}", errno()));
        }
        if sys(libc::SYS_landlock_restrict_self, ruleset as usize, 0, 0) != 0 {
            return Err(format!("landlock_restrict_self failed: {}", errno()));
        }
        Ok(abi)
    })();
    // SAFETY: we own the ruleset descriptor.
    unsafe { libc::close(ruleset) };
    result
}

fn rights(bits: u8) -> u64 {
    let has = |x: crate::Perms| bits & x.bits() != 0;
    let mut r = 0;
    if has(crate::Perms::READ) {
        r |= READ_FILE | READ_DIR;
    }
    if has(crate::Perms::CREATE) {
        // Writing the new file is checked as WRITE_FILE, and the rename that completes an atomic
        // write as REMOVE_FILE.
        r |= MAKE_REG | MAKE_DIR | WRITE_FILE | REMOVE_FILE;
    }
    if has(crate::Perms::MODIFY) {
        // An atomic replace creates a temporary file and renames it over the target, which
        // Landlock sees as creating a regular file and removing one.
        r |= WRITE_FILE | TRUNCATE | MAKE_REG | REMOVE_FILE;
    }
    if has(crate::Perms::DELETE) {
        r |= REMOVE_FILE | REMOVE_DIR;
    }
    if has(crate::Perms::RENAME) {
        r |= REFER | REMOVE_FILE | REMOVE_DIR;
    }
    r
}

fn add_rule(ruleset: libc::c_int, path: &Path, allowed: u64) -> Result<(), String> {
    if allowed == 0 {
        return Ok(());
    }
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: valid C string.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("cannot open {}: {}", path.display(), errno()));
    }
    let attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: fd,
    };
    let r = sys(
        libc::SYS_landlock_add_rule,
        ruleset as usize,
        RULE_PATH_BENEATH as usize,
        &attr as *const PathBeneathAttr as usize,
    );
    let err = errno();
    // SAFETY: we own the descriptor.
    unsafe { libc::close(fd) };
    if r != 0 {
        return Err(format!(
            "landlock_add_rule for {} failed: {err}",
            path.display()
        ));
    }
    Ok(())
}
