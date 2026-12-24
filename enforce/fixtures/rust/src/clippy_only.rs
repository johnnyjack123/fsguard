// Bypasses only clippy (with enforce/rust/clippy.toml) is tested against; tools/bypass_scan.py reads
// lib.rs. CLIPPY marks lines clippy must flag everywhere, UNIX and WINDOWS lines it must flag only
// when compiling for that platform.
use std::path::Path;

pub fn bypasses(p: &Path) -> std::io::Result<()> {
    std::env::set_current_dir(p)?; // CLIPPY
    let _ = std::fs::File::options().read(true).open(p)?; // CLIPPY
    let _ = std::fs::metadata(p)?.len(); // CLIPPY
    let remove = std::fs::remove_file::<&Path>; // CLIPPY
    remove(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs as ufs;
        ufs::symlink(p, p)?; // UNIX
        ufs::chown(p, None, None)?; // UNIX
        ufs::lchown(p, None, None)?; // UNIX
        std::os::unix::fs::chroot(p)?; // UNIX
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::symlink_dir as link_dir;
        std::os::windows::fs::symlink_file(p, p)?; // WINDOWS
        link_dir(p, p)?; // WINDOWS
    }
    Ok(())
}

pub fn fine(p: &Path) -> std::io::Result<()> {
    // Reading the working directory is allowed; changing it is not.
    let _ = std::env::current_dir()?;
    let _ = std::process::Command::new("git").arg(p).status()?;
    let _ = include_str!("lib.rs");
    Ok(())
}
