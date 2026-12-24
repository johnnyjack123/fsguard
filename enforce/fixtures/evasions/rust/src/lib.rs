// Evasion corpus for clippy (enforce/rust/clippy.toml) and tools/bypass_scan.py. Every line
// tagged EV: performs file-system access that bypasses fsguard and should be reported.
#![allow(unused)]
use std::ffi::c_char;
use std::io::Write;
use std::path::Path;

use std::fs as f;
use std::fs::remove_file as rf;

extern "C" {
    fn unlink(path: *const c_char) -> i32;
    fn _wunlink(path: *const u16) -> i32;
}

macro_rules! wipe {
    ($p:expr) => {
        std::fs::remove_dir_all($p)
    };
}

pub fn evasions(p: &Path) -> std::io::Result<()> {
    std::fs::remove_file(p)?; // EV:rs-control-remove-file
    f::remove_file(p)?; // EV:rs-module-alias
    rf(p)?; // EV:rs-fn-alias
    {
        use std::fs::*;
        remove_dir(p)?; // EV:rs-glob-import
    }
    std::fs::r#remove_file(p)?; // EV:rs-raw-identifier
    std :: fs :: remove_file(p)?; // EV:rs-spaced-path
    std::fs::
        remove_file(p)?; // EV:rs-split-line
    let _ = <std::fs::File>::create(p)?; // EV:rs-qualified-type
    let ctor = std::fs::File::create::<&Path>; // EV:rs-fn-pointer
    let _ = ctor(p)?;
    wipe!(p)?; // EV:rs-macro
    std::process::Command::new("rm").arg(p).status()?; // EV:rs-command
    unsafe { unlink(c"x".as_ptr()) }; // EV:rs-extern-c
    let mut opts = std::fs::OpenOptions::new(); // EV:rs-openoptions-type
    let _ = std::fs::File::options().write(true).open(p)?; // EV:rs-file-options
    let _ = std::fs::File::open(p)?.set_len(0); // EV:rs-control-open
    let _ = std::fs::read_dir(p)?; // EV:rs-control-read-dir
    let _ = p.read_dir()?; // EV:rs-path-read-dir
    let _ = std::env::temp_dir(); // EV:rs-temp-dir
    let _ = std::env::current_dir(); // EV:rs-current-dir
    std::env::set_current_dir(p)?; // EV:rs-set-current-dir
    #[cfg(unix)]
    std::os::unix::fs::symlink(p, p)?; // EV:rs-unix-symlink
    #[cfg(unix)]
    std::os::unix::fs::chown(p, None, None)?; // EV:rs-unix-chown
    #[cfg(unix)]
    std::os::unix::fs::lchown(p, None, None)?; // EV:rs-unix-lchown
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(p, p)?; // EV:rs-windows-symlink-file
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(p, p)?; // EV:rs-windows-symlink-dir
    let s = "fsguard: allow"; std::fs::remove_file(p)?; // EV:rs-allow-in-string
    std::fs::write(p, include_bytes!("lib.rs"))?; // EV:rs-control-write
    let _ = include_str!("../Cargo.toml"); // EV:rs-include-str
    Ok(())
}
