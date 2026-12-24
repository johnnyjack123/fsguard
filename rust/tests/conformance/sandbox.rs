//! The sandbox of a vector: creation below the system temp directory, `setup` entries, `after`
//! checks and capability probes with plain file APIs, and a cleanup that never follows links.

use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::format::parse_mode;

fn random() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.write_u32(std::process::id());
    h.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

/// Creates `<system temp>/<prefix><random>`; the path is kept exactly as spelled by the OS.
pub fn create(prefix: &str) -> io::Result<PathBuf> {
    let temp = std::env::temp_dir();
    for _ in 0..16 {
        let p = temp.join(format!("{prefix}{:016x}", random()));
        match fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("no free sandbox name"))
}

/// `${S_REAL}`: `std::fs::canonicalize` without the verbatim prefix.
pub fn real_path(p: &Path) -> io::Result<String> {
    let c = fs::canonicalize(p)?;
    let s = c
        .to_str()
        .ok_or_else(|| io::Error::other("canonical sandbox path is not UTF-8"))?;
    Ok(if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.to_string()
    })
}

/// Joins a `/`-separated relative path below the sandbox.
pub fn rel(sandbox: &Path, r: &str) -> PathBuf {
    let mut p = sandbox.to_path_buf();
    for c in r.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
    }
    p
}

#[cfg(windows)]
fn symlink(target: &Path, link: &Path, dir: bool) -> io::Result<()> {
    if dir {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path, _dir: bool) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

fn junction(target: &Path, link: &Path) -> io::Result<()> {
    if !cfg!(windows) {
        return Err(io::Error::other("junctions exist only on Windows"));
    }
    let out = std::process::Command::new("cmd")
        .arg("/c")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

#[cfg(windows)]
fn set_mode(_p: &Path, _mode: u32) -> io::Result<()> {
    Err(io::Error::other("no POSIX permission bits on Windows"))
}

#[cfg(unix)]
fn mode_of(m: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o777
}

/// `st_mode & 0o777` of the entry itself.
#[cfg(unix)]
fn mode_bits(p: &Path) -> io::Result<u32> {
    Ok(mode_of(&fs::symlink_metadata(p)?))
}

#[cfg(windows)]
fn mode_bits(_p: &Path) -> io::Result<u32> {
    Err(io::Error::other("no POSIX permission bits on Windows"))
}

/// Mode 0444 on POSIX.
#[cfg(unix)]
fn set_readonly(p: &Path) -> io::Result<()> {
    set_mode(p, 0o444)
}

/// The read-only attribute on Windows.
#[cfg(windows)]
fn set_readonly(p: &Path) -> io::Result<()> {
    let mut perms = fs::metadata(p)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(p, perms)
}

/// Makes an entry that `remove_tree` already knows is no link deletable again.
fn make_deletable(p: &Path, m: &fs::Metadata) {
    #[cfg(unix)]
    if m.is_dir() && mode_of(m) & 0o700 != 0o700 {
        let _ = set_mode(p, 0o700);
    }
    #[cfg(windows)]
    if m.permissions().readonly() {
        let mut perms = m.permissions();
        // Clearing the attribute on Windows does not make the file world-writable.
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(p, perms);
    }
}

/// Removes a tree without following links: links and junctions are removed as entries.
pub fn remove_tree(p: &Path) {
    let Ok(m) = fs::symlink_metadata(p) else {
        return;
    };
    // Links (also junctions, which std reports as symlinks) are never directories here.
    if m.file_type().is_symlink() {
        if fs::remove_file(p).is_err() {
            let _ = fs::remove_dir(p);
        }
        return;
    }
    make_deletable(p, &m);
    if m.is_dir() {
        if let Ok(entries) = fs::read_dir(p) {
            for e in entries.flatten() {
                remove_tree(&e.path());
            }
        }
        let _ = fs::remove_dir(p);
    } else {
        let _ = fs::remove_file(p);
    }
}

fn parent_dirs(p: &Path) -> io::Result<()> {
    match p.parent() {
        Some(parent) => fs::create_dir_all(parent),
        None => Ok(()),
    }
}

/// Applies the `setup` entries in order (the format check has validated them).
pub fn setup(sandbox: &Path, entries: &[Value]) -> Result<(), String> {
    for s in entries {
        let str_of = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("");
        let flag = |k: &str| s.get(k).and_then(Value::as_bool).unwrap_or(false);
        let (what, result) = if s.get("symlink").is_some() {
            let link = rel(sandbox, str_of("symlink"));
            let r = parent_dirs(&link)
                .and_then(|()| symlink(&rel(sandbox, str_of("target")), &link, flag("dir")));
            ("symlink", r)
        } else if s.get("junction").is_some() {
            let link = rel(sandbox, str_of("junction"));
            let r =
                parent_dirs(&link).and_then(|()| junction(&rel(sandbox, str_of("target")), &link));
            ("junction", r)
        } else if s.get("hardlink").is_some() {
            let link = rel(sandbox, str_of("hardlink"));
            let r = parent_dirs(&link)
                .and_then(|()| fs::hard_link(rel(sandbox, str_of("target")), &link));
            ("hardlink", r)
        } else if s.get("chmod").is_some() {
            let p = rel(sandbox, str_of("chmod"));
            (
                "chmod",
                set_mode(&p, parse_mode(str_of("mode")).unwrap_or(0)),
            )
        } else if s.get("file").is_some() {
            let p = rel(sandbox, str_of("file"));
            let r = parent_dirs(&p)
                .and_then(|()| fs::write(&p, str_of("content")))
                .and_then(|()| {
                    if flag("readonly") {
                        set_readonly(&p)
                    } else {
                        Ok(())
                    }
                });
            ("file", r)
        } else {
            ("dir", fs::create_dir_all(rel(sandbox, str_of("dir"))))
        };
        result.map_err(|e| format!("setup {what} {}: {e}", s[what]))?;
    }
    Ok(())
}

/// Checks the `after` entries with plain file APIs, without following links.
pub fn after(sandbox: &Path, checks: &[Value]) -> Result<(), String> {
    for a in checks {
        let r = |k: &str| a.get(k).and_then(Value::as_str);
        if let Some(r) = r("exists") {
            if fs::symlink_metadata(rel(sandbox, r)).is_err() {
                return Err(format!("after: {r} should exist"));
            }
        } else if let Some(r) = r("missing") {
            if fs::symlink_metadata(rel(sandbox, r)).is_ok() {
                return Err(format!("after: {r} should be missing"));
            }
        } else if let Some(r) = r("content") {
            let p = rel(sandbox, r);
            let m = fs::symlink_metadata(&p).map_err(|e| format!("after: {r}: {e}"))?;
            if !m.is_file() {
                return Err(format!("after: {r} is not a regular file"));
            }
            let got = fs::read_to_string(&p).map_err(|e| format!("after: {r}: {e}"))?;
            if Some(got.as_str()) != a["equals"].as_str() {
                return Err(format!(
                    "after: {r} contains {got:?}, expected {}",
                    a["equals"]
                ));
            }
        } else if let Some(r) = r("count") {
            let p = rel(sandbox, r);
            let m = fs::symlink_metadata(&p).map_err(|e| format!("after: {r}: {e}"))?;
            if !m.is_dir() {
                return Err(format!("after: {r} is not a directory"));
            }
            let n = fs::read_dir(&p)
                .map_err(|e| format!("after: {r}: {e}"))?
                .count() as u64;
            if Some(n) != a["equals"].as_u64() {
                return Err(format!(
                    "after: {r} has {n} entries, expected {}",
                    a["equals"]
                ));
            }
        } else if let Some(r) = r("names") {
            let like = a["like"].as_str().unwrap_or_default();
            let p = rel(sandbox, r);
            let mut names = Vec::new();
            for e in fs::read_dir(&p).map_err(|e| format!("after: {r}: {e}"))? {
                names.push(e.map_err(|e| format!("after: {r}: {e}"))?.file_name());
            }
            if names.is_empty() {
                return Err(format!("after: {r} is empty"));
            }
            for n in &names {
                if !matches_like(&chars_of(n), &like.chars().collect::<Vec<_>>()) {
                    return Err(format!("after: {r}: {n:?} does not match {like:?}"));
                }
            }
        } else if let Some(r) = r("mode") {
            let want = a["equals"].as_str().and_then(parse_mode).unwrap_or(0);
            let got = mode_bits(&rel(sandbox, r)).map_err(|e| format!("after: {r}: {e}"))?;
            if got != want {
                return Err(format!("after: {r} has mode {got:o}, expected {want:o}"));
            }
        } else {
            return Err(format!("unsupported after entry {a}"));
        }
    }
    Ok(())
}

/// The characters of a name; `None` stands for a unit that is not valid Unicode (README, "names").
fn chars_of(name: &std::ffi::OsStr) -> Vec<Option<char>> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        char::decode_utf16(name.encode_wide())
            .map(Result::ok)
            .collect()
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut out = Vec::new();
        for chunk in name.as_bytes().utf8_chunks() {
            out.extend(chunk.valid().chars().map(Some));
            out.extend(chunk.invalid().iter().map(|_| None));
        }
        out
    }
}

/// `?` matches one character, `*` any run, everything else only itself.
fn matches_like(name: &[Option<char>], pattern: &[char]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((&'*', rest)) => (0..=name.len()).any(|i| matches_like(&name[i..], rest)),
        Some((&'?', rest)) => !name.is_empty() && matches_like(&name[1..], rest),
        Some((c, rest)) => name.first() == Some(&Some(*c)) && matches_like(&name[1..], rest),
    }
}

/// The capabilities of `conformance/capabilities.json` that the sandbox's file system offers.
pub fn capabilities() -> Vec<&'static str> {
    let mut caps = Vec::new();
    let Ok(probe) = create("fsguard-conf-probe-") else {
        return caps;
    };
    let _ = fs::create_dir(probe.join("d"));
    let _ = fs::write(probe.join("f.txt"), "x");
    if symlink(&probe.join("f.txt"), &probe.join("fl"), false).is_ok()
        && symlink(&probe.join("d"), &probe.join("dl"), true).is_ok()
    {
        caps.push("symlink");
    }
    if cfg!(windows) && junction(&probe.join("d"), &probe.join("j")).is_ok() {
        caps.push("junction");
    }
    if fs::hard_link(probe.join("f.txt"), probe.join("h.txt")).is_ok() {
        caps.push("hardlink");
    }
    if fs::create_dir(probe.join("LongDirectoryName")).is_ok()
        && fs::symlink_metadata(probe.join("LONGDI~1")).is_ok()
    {
        caps.push("shortnames");
    }
    if fs::create_dir(probe.join("CaseProbe")).is_ok() {
        if fs::symlink_metadata(probe.join("caseprobe")).is_ok() {
            caps.push("case-insensitive-fs");
        } else {
            caps.push("case-sensitive-fs");
        }
    }
    #[cfg(unix)]
    {
        let f = probe.join("f.txt");
        if set_mode(&f, 0o640).is_ok()
            && fs::symlink_metadata(&f).is_ok_and(|m| mode_of(&m) == 0o640)
        {
            caps.push("posix-modes");
        }
    }
    remove_tree(&probe);
    if std::env::var_os("FSGUARD_CONFORMANCE_EMPTY").is_some_and(|v| v.is_empty()) {
        caps.push("env-empty");
    }
    caps
}
