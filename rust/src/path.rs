//! Shape validation, lexical normalization and safe joining (spec 4.1, 4.2, 6.6).

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use crate::error::{Code, Error, Op};

/// Windows component rules (spec 4.1 rule 2.6), also applied by `safe_join` on every platform.
pub(crate) fn check_component_portable(c: &str) -> Result<(), Code> {
    if c.chars()
        .any(|ch| (ch as u32) < 0x20 || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(Code::InvalidPath);
    }
    if c.contains(':') {
        return Err(Code::AlternateDataStream);
    }
    if c.ends_with('.') || c.ends_with(' ') {
        return Err(Code::TrailingDotOrSpace);
    }
    if is_device_name(c) {
        return Err(Code::DeviceName);
    }
    Ok(())
}

fn is_device_name(c: &str) -> bool {
    let base = c.split('.').next().unwrap_or("").trim_end_matches(' ');
    let up = base.to_uppercase();
    if matches!(
        up.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if up.starts_with("COM") || up.starts_with("LPT") {
        let rest = &up[3..];
        let mut chars = rest.chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            return ch.is_ascii_digit() || matches!(ch, '¹' | '²' | '³');
        }
    }
    false
}

/// Joins untrusted relative names below `base` without touching the file system (spec 6.6).
///
/// Both `/` and `\` separate components on every platform, and the Windows naming rules apply
/// everywhere, so a name accepted here is safe on every operating system.
///
/// ```
/// let p = fsguard::safe_join("/srv/uploads", ["photos/cat.jpg"]).unwrap();
/// assert!(p.ends_with("cat.jpg"));
/// assert!(fsguard::safe_join("/srv/uploads", ["../etc/passwd"]).is_err());
/// ```
pub fn safe_join<B, I, S>(base: B, parts: I) -> Result<PathBuf, Error>
where
    B: AsRef<Path>,
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let base = base.as_ref();
    let mut comps: Vec<String> = Vec::new();
    for part in parts {
        let p = part.as_ref();
        let fail = |code: Code| Error::new(code, Op::SafeJoin, PathBuf::from(p));
        if p.is_empty() {
            return Err(fail(Code::InvalidPath));
        }
        let b = p.as_bytes();
        if b[0] == b'/'
            || b[0] == b'\\'
            || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        {
            return Err(fail(Code::AbsolutePath));
        }
        for c in p.split(['/', '\\']) {
            if c.is_empty() || c == "." {
                continue;
            }
            if c == ".." {
                return Err(fail(Code::ParentReference));
            }
            check_component_portable(c).map_err(fail)?;
            comps.push(c.to_string());
        }
    }
    if comps.is_empty() {
        return Err(Error::new(Code::InvalidPath, Op::SafeJoin, base));
    }
    let mut out = base.to_path_buf();
    for c in comps {
        out.push(c);
    }
    Ok(out)
}

/// Shape validation and lexical normalization: returns an absolute path without `.`/`..`.
#[cfg(windows)]
pub(crate) fn normalize(raw: &Path) -> Result<PathBuf, Code> {
    let s = raw.to_str().ok_or(Code::InvalidPath)?;
    if s.is_empty() || s.contains('\0') {
        return Err(Code::InvalidPath);
    }
    let mut s = s.replace('/', "\\");
    if s == r"\\." || s.starts_with(r"\\.\") || s.starts_with(r"\??\") {
        return Err(Code::DeviceNamespace);
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("UNC\\") {
            s = format!(r"\\{}", &rest[4..]);
        } else if is_drive(rest) && (rest.len() == 2 || rest.as_bytes()[2] == b'\\') {
            s = if rest.len() == 2 {
                format!("{rest}\\")
            } else {
                rest.to_string()
            };
        } else {
            return Err(Code::DeviceNamespace);
        }
    }

    let (prefix, user, mut stack) = if let Some(rest) = s.strip_prefix(r"\\") {
        let mut it = rest.splitn(3, '\\');
        let server = it.next().unwrap_or("");
        let share = it.next().unwrap_or("");
        if server.is_empty() || share.is_empty() {
            return Err(Code::InvalidPath);
        }
        (
            format!(r"\\{server}\{share}"),
            it.next().unwrap_or("").to_string(),
            Vec::new(),
        )
    } else if is_drive(&s) {
        if s.len() < 3 || s.as_bytes()[2] != b'\\' {
            return Err(Code::AmbiguousPath);
        }
        (s[..2].to_string(), s[3..].to_string(), Vec::new())
    } else if s.starts_with('\\') {
        return Err(Code::AmbiguousPath);
    } else {
        let cwd = std::env::current_dir().map_err(|_| Code::InvalidPath)?;
        let (p, comps) = split_trusted(&cwd).ok_or(Code::InvalidPath)?;
        (p, s.clone(), comps)
    };

    for c in user.split('\\') {
        if c.is_empty() || c == "." || c == ".." {
            continue;
        }
        check_component_portable(c)?;
    }
    for c in user.split('\\') {
        match c {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            c => stack.push(c.to_string()),
        }
    }
    let mut out = prefix;
    out.push('\\');
    out.push_str(&stack.join("\\"));
    Ok(PathBuf::from(out))
}

#[cfg(windows)]
fn is_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Splits a trusted absolute Windows path (the current directory) into prefix and components.
#[cfg(windows)]
fn split_trusted(p: &Path) -> Option<(String, Vec<String>)> {
    let s = crate::sys::strip_verbatim(p.to_str()?);
    let s = s.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\") {
        let mut it = rest.splitn(3, '\\');
        let server = it.next()?;
        let share = it.next()?;
        let comps = it
            .next()
            .unwrap_or("")
            .split('\\')
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect();
        return Some((format!(r"\\{server}\{share}"), comps));
    }
    if is_drive(&s) {
        let comps = s[2..]
            .split('\\')
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect();
        return Some((s[..2].to_string(), comps));
    }
    None
}

#[cfg(unix)]
pub(crate) fn normalize(raw: &Path) -> Result<PathBuf, Code> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let b = raw.as_os_str().as_bytes();
    if b.is_empty() || b.contains(&0) {
        return Err(Code::InvalidPath);
    }
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| Code::InvalidPath)?
            .join(raw)
    };
    let mut stack: Vec<&[u8]> = Vec::new();
    for c in abs.as_os_str().as_bytes().split(|&x| x == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                stack.pop();
            }
            c => stack.push(c),
        }
    }
    let mut out = Vec::with_capacity(abs.as_os_str().len());
    out.push(b'/');
    out.extend_from_slice(&stack.join(&b'/'));
    Ok(PathBuf::from(OsStr::from_bytes(&out)))
}

/// Components of a path as comparable strings: the prefix and root as one element each.
fn parts(p: &Path) -> Vec<OsString> {
    p.components()
        .map(|c| match c {
            Component::Prefix(px) => px.as_os_str().to_os_string(),
            Component::RootDir => OsString::from("/"),
            Component::CurDir => OsString::from("."),
            Component::ParentDir => OsString::from(".."),
            Component::Normal(n) => n.to_os_string(),
        })
        .collect()
}

pub(crate) fn same_component(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        a == b || a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

/// The components of `path` below `root`, or `None` if `path` is not `root` or below it.
/// Comparison is case-insensitive on Windows and exact elsewhere (spec 4.4).
pub(crate) fn rel_under(root: &Path, path: &Path) -> Option<Vec<OsString>> {
    let r = parts(root);
    let p = parts(path);
    if p.len() < r.len() {
        return None;
    }
    for (a, b) in r.iter().zip(p.iter()) {
        if !same_component(a, b) {
            return None;
        }
    }
    Some(p[r.len()..].to_vec())
}

/// Whether two canonical paths name the same location.
pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    let pa = parts(a);
    let pb = parts(b);
    pa.len() == pb.len() && pa.iter().zip(pb.iter()).all(|(x, y)| same_component(x, y))
}

/// Linux `/proc` paths (spec 4.2).
pub(crate) fn is_proc(p: &Path) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let mut it = p.components();
    matches!(it.next(), Some(Component::RootDir))
        && matches!(it.next(), Some(Component::Normal(n)) if n == "proc")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names() {
        for n in [
            "CON", "nul.txt", "Com1", "LPT9.log", "conin$", "PRN .txt", "COM¹",
        ] {
            assert!(is_device_name(n), "{n}");
        }
        for n in ["console", "COM10", "nullable", "LPT", "a"] {
            assert!(!is_device_name(n), "{n}");
        }
    }

    #[test]
    fn rel_under_works() {
        let base = std::env::temp_dir();
        let child = base.join("a").join("b");
        assert_eq!(
            rel_under(&base, &child).unwrap(),
            vec![OsString::from("a"), OsString::from("b")]
        );
        assert!(rel_under(&child, &base).is_none());
        assert_eq!(rel_under(&base, &base).unwrap().len(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn windows_normalize() {
        assert_eq!(
            normalize(Path::new(r"\\?\C:\a\..\b")).unwrap(),
            PathBuf::from(r"C:\b")
        );
        assert_eq!(
            normalize(Path::new(r"\\?\UNC\srv\share\x")).unwrap(),
            PathBuf::from(r"\\srv\share\x")
        );
        assert_eq!(
            normalize(Path::new("C:root")).unwrap_err(),
            Code::AmbiguousPath
        );
        assert_eq!(
            normalize(Path::new(r"C:\a\b.")).unwrap_err(),
            Code::TrailingDotOrSpace
        );
        assert_eq!(
            normalize(Path::new(r"\\.\C:\x")).unwrap_err(),
            Code::DeviceNamespace
        );
    }
}
