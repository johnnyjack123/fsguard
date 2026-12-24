// Deliberate bypasses for the enforcement tests. BYPASS marks lines clippy (with
// enforce/rust/clippy.toml) and tools/bypass_scan.py must flag, SCAN lines only the scanner flags,
// READ marks read-only access the scanner skips with --writes-only.
use std::fs;
use std::fs::{File, OpenOptions}; // SCAN
use std::path::Path;

pub mod clippy_only;

pub fn bypasses(p: &Path) -> std::io::Result<()> {
    fs::write(p, b"x")?; // BYPASS
    let _ = fs::read_to_string(p)?; // BYPASS READ
    fs::remove_dir_all(p)?; // BYPASS
    fs::rename(p, p)?; // BYPASS
    let _f = File::create(p)?; // BYPASS
    let _g = OpenOptions::new().append(true).open(p)?; // BYPASS
    let _ = p.exists(); // BYPASS READ
    std::fs::create_dir_all(p)?; // BYPASS
    Ok(())
}

pub fn fine(p: &Path) -> bool {
    p.join("x").extension().is_some()
}
