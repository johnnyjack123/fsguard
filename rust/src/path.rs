//! Shape validation, lexical normalization and safe joining (spec 4.1, 4.2, 6.6).

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use crate::error::{Code, Error, Op};

/// Windows component rules (spec 4.1 rule 2.6) on UTF-16 code units; also applied by `safe_join`
/// on every platform. Unpaired surrogates are ordinary characters.
pub(crate) fn check_component_units(c: &[u16]) -> Result<(), Code> {
    if c.len() > 255
        || c.iter().any(|&u| {
            u < 0x20
                || matches!(
                    u,
                    0x3C /* < */ | 0x3E /* > */ | 0x22 /* " */ | 0x7C /* | */ | 0x3F /* ? */ | 0x2A /* * */
                )
        })
    {
        return Err(Code::InvalidPath);
    }
    if c.contains(&(b':' as u16)) {
        return Err(Code::AlternateDataStream);
    }
    if matches!(c.last(), Some(&0x2E) | Some(&0x20)) {
        return Err(Code::TrailingDotOrSpace);
    }
    if is_device_name(&String::from_utf16_lossy(c)) {
        return Err(Code::DeviceName);
    }
    Ok(())
}

fn is_device_name(c: &str) -> bool {
    let base = c.split('.').next().unwrap_or("").trim_end_matches(' ');
    let up = base.to_ascii_uppercase();
    if matches!(
        up.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if let Some(rest) = up.strip_prefix("COM").or_else(|| up.strip_prefix("LPT")) {
        let mut chars = rest.chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            return ch.is_ascii_digit() || matches!(ch, '\u{b9}' | '\u{b2}' | '\u{b3}');
        }
    }
    false
}

/// The component rules of `safe_join` (spec 6.6): too long means more than 255 UTF-16 code units
/// or more than 255 UTF-8 bytes.
pub(crate) fn check_component_portable(c: &str) -> Result<(), Code> {
    if c.len() > 255 {
        return Err(Code::InvalidPath);
    }
    check_component_units(&c.encode_utf16().collect::<Vec<u16>>())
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

/// Shape validation and lexical normalization (spec 4.1, 4.2): returns the normalized path `N`, an
/// absolute path without `.` and `..` in DOS form.
#[cfg(windows)]
pub(crate) fn normalize(raw: &Path) -> Result<PathBuf, Code> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    const BS: u16 = b'\\' as u16;
    let is_sep = |c: u16| c == BS || c == b'/' as u16;
    let w: Vec<u16> = raw.as_os_str().encode_wide().collect();
    if w.is_empty() || w.contains(&0) {
        return Err(Code::InvalidPath);
    }
    // Two separators and `.` or `?` and a separator, or `\??\` (any separators: fail closed).
    let device_prefix = |w: &[u16]| {
        (w.len() >= 4
            && is_sep(w[0])
            && is_sep(w[1])
            && (w[2] == b'.' as u16 || w[2] == b'?' as u16)
            && is_sep(w[3]))
            || (w.len() >= 4
                && is_sep(w[0])
                && w[1] == b'?' as u16
                && w[2] == b'?' as u16
                && is_sep(w[3]))
            || (w.len() == 3
                && is_sep(w[0])
                && is_sep(w[1])
                && (w[2] == b'.' as u16 || w[2] == b'?' as u16))
    };
    let mut s: Vec<u16> = w.clone();
    if device_prefix(&w) {
        let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
        if !w.starts_with(&verbatim) {
            return Err(Code::DeviceNamespace);
        }
        let rest = &w[4..];
        let is_unc = rest.len() >= 4
            && String::from_utf16_lossy(&rest[..3]).eq_ignore_ascii_case("UNC")
            && rest[3] == BS;
        if rest.len() >= 3 && is_drive_units(rest) && rest[2] == BS {
            s = rest.to_vec();
        } else if is_unc {
            s = vec![BS, BS];
            s.extend_from_slice(&rest[4..]);
        } else {
            return Err(Code::DeviceNamespace);
        }
        if device_prefix(&s) {
            return Err(Code::DeviceNamespace);
        }
    }
    for c in s.iter_mut() {
        if *c == b'/' as u16 {
            *c = BS;
        }
    }
    let split =
        |u: &[u16]| -> Vec<Vec<u16>> { u.split(|&c| c == BS).map(<[u16]>::to_vec).collect() };
    let (prefix, user, mut stack, unc) = if s.len() >= 2 && s[0] == BS && s[1] == BS {
        let mut it = s[2..].splitn(3, |&c| c == BS);
        let server = it.next().unwrap_or(&[]).to_vec();
        let share = it.next().unwrap_or(&[]).to_vec();
        if server == [b'.' as u16] || server == [b'?' as u16] {
            return Err(Code::DeviceNamespace);
        }
        if server.is_empty() || share.is_empty() {
            return Err(Code::InvalidPath);
        }
        let mut prefix = vec![BS, BS];
        prefix.extend_from_slice(&server);
        prefix.push(BS);
        prefix.extend_from_slice(&share);
        (prefix, split(it.next().unwrap_or(&[])), Vec::new(), true)
    } else if is_drive_units(&s) {
        if s.len() < 3 || s[2] != BS {
            return Err(Code::AmbiguousPath);
        }
        (s[..2].to_vec(), split(&s[3..]), Vec::new(), false)
    } else if s[0] == BS {
        return Err(Code::AmbiguousPath);
    } else {
        let cwd = std::env::current_dir().map_err(|_| Code::InvalidPath)?;
        let (p, comps, unc) = split_trusted(&cwd).ok_or(Code::InvalidPath)?;
        (p, split(&s), comps, unc)
    };
    for c in &user {
        if c.is_empty() || c == &[b'.' as u16] || c == &[b'.' as u16, b'.' as u16] {
            continue;
        }
        check_component_units(c)?;
    }
    for c in user {
        if c.is_empty() || c == [b'.' as u16] {
            continue;
        }
        if c == [b'.' as u16, b'.' as u16] {
            stack.pop();
        } else {
            stack.push(c);
        }
    }
    let mut out = prefix;
    out.push(BS);
    out.extend_from_slice(&stack.join(&BS));
    // The verbatim form (`\\?\` + path, or `\\?\UNC\` + path without its leading `\\`) must fit
    // a UNICODE_STRING; a longer path could wrap around to a short one.
    let verbatim_len = if unc { out.len() + 6 } else { out.len() + 4 };
    if verbatim_len > 32_767 {
        return Err(Code::InvalidPath);
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&out)))
}

#[cfg(windows)]
fn is_drive_units(s: &[u16]) -> bool {
    s.len() >= 2 && s[0] < 128 && (s[0] as u8).is_ascii_alphabetic() && s[1] == b':' as u16
}

/// Splits a trusted absolute Windows path (the current directory) into prefix and components.
#[cfg(windows)]
fn split_trusted(p: &Path) -> Option<(Vec<u16>, Vec<Vec<u16>>, bool)> {
    use std::os::windows::ffi::OsStrExt;
    let (prefix, comps) = split_abs(p);
    let mut pw: Vec<u16> = prefix.encode_wide().collect();
    if pw.last() == Some(&(b'\\' as u16)) {
        pw.pop();
    }
    let unc = pw.starts_with(&[b'\\' as u16, b'\\' as u16]);
    if !unc && !is_drive_units(&pw) {
        return None;
    }
    Some((
        pw,
        comps.iter().map(|c| c.encode_wide().collect()).collect(),
        unc,
    ))
}

#[cfg(unix)]
pub(crate) fn normalize(raw: &Path) -> Result<PathBuf, Code> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let b = raw.as_os_str().as_bytes();
    if b.is_empty() || b.contains(&0) {
        return Err(Code::InvalidPath);
    }
    if b.split(|&x| x == b'/').any(|c| c.len() > 255) {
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
    if out.len() > 4095 {
        return Err(Code::InvalidPath);
    }
    Ok(PathBuf::from(OsStr::from_bytes(&out)))
}

/// The prefix (`/`, `C:\`, `\\server\share\`) and the normal components of an absolute path.
pub(crate) fn split_abs(p: &Path) -> (OsString, Vec<OsString>) {
    let mut prefix = OsString::new();
    let mut comps = Vec::new();
    for c in p.components() {
        match c {
            Component::Prefix(px) => prefix.push(px.as_os_str()),
            Component::RootDir => prefix.push(std::path::MAIN_SEPARATOR_STR),
            Component::CurDir => {}
            Component::ParentDir => {
                comps.pop();
            }
            Component::Normal(n) => comps.push(n.to_os_string()),
        }
    }
    (prefix, comps)
}

/// Joins a prefix of [`split_abs`] and components.
pub(crate) fn join_abs(prefix: &OsStr, comps: &[OsString]) -> PathBuf {
    let mut p = PathBuf::from(prefix);
    for c in comps {
        p.push(c);
    }
    p
}

/// Whether two names are equal after the folding of Appendix B (the lenient comparison of 4.4).
pub(crate) fn lenient_eq(a: &OsStr, b: &OsStr) -> bool {
    a == b || crate::fold::fold_os(a) == crate::fold::fold_os(b)
}

/// Whether two absolute paths are leniently equal component by component.
#[cfg(feature = "testing")]
pub(crate) fn same_path_lenient(a: &Path, b: &Path) -> bool {
    same_path(a, b)
}

/// Whether two absolute paths are leniently equal component by component.
#[cfg_attr(all(unix, not(feature = "testing")), allow(dead_code))]
pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    let (pa, ca) = split_abs(a);
    let (pb, cb) = split_abs(b);
    ca.len() == cb.len()
        && lenient_eq(&pa, &pb)
        && ca.iter().zip(cb.iter()).all(|(x, y)| lenient_eq(x, y))
}

/// The components of `path` below `root` under the lenient comparison, or `None` if `path` is
/// not `root` or below it.
pub(crate) fn rel_under(root: &Path, path: &Path) -> Option<Vec<OsString>> {
    let (pr, cr) = split_abs(root);
    let (pp, cp) = split_abs(path);
    if cp.len() < cr.len() || !lenient_eq(&pr, &pp) {
        return None;
    }
    if !cr.iter().zip(cp.iter()).all(|(x, y)| lenient_eq(x, y)) {
        return None;
    }
    Some(cp[cr.len()..].to_vec())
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
        for dev in [
            r"\\.\C:\x",
            r"\\?\UNC\.\C:\x",
            r"\\?\UNC\?\x\y",
            r"//?/C:/x",
            r"\\?/C:\x",
            r"\\?\C:",
            r"\\?\\\?\C:\x",
            r"\??\C:\x",
            r"\\?\Volume{0}\x",
            r"\\.",
        ] {
            assert_eq!(
                normalize(Path::new(dev)).unwrap_err(),
                Code::DeviceNamespace,
                "{dev}"
            );
        }
        let long = format!(r"C:\{}", "a".repeat(256));
        assert_eq!(normalize(Path::new(&long)).unwrap_err(), Code::InvalidPath);
        let deep = format!(r"C:\{}", vec!["b".repeat(250); 131].join("\\"));
        assert_eq!(normalize(Path::new(&deep)).unwrap_err(), Code::InvalidPath);
    }
}
