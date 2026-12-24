//! The folding of spec Appendix B: `fold(s) = NFC(simple_case_fold(NFC(s)))` with the pinned
//! Unicode 15.1.0 data of `unicode_tables.rs`, never the data of the Rust standard library, so that
//! every implementation denies the same names.
//!
//! Names are folded as sequences of `u32` units: Unicode scalar values, unpaired UTF-16 surrogates
//! (Windows names) and invalid UTF-8 bytes (POSIX names, mapped above U+10FFFF). The latter two are
//! starters that never decompose, compose or fold.

use crate::unicode_tables::{
    CCC_CLASSES, CCC_CODE_POINTS, COMPOSE_FIRST, COMPOSE_RESULT, COMPOSE_SECOND,
    DECOMP_CODE_POINTS, DECOMP_FIRST, DECOMP_SECOND, FOLD_FROM, FOLD_TO,
};

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// Invalid UTF-8 byte `b` of a POSIX name is the unit `BYTE_BASE + b`, outside every table.
const BYTE_BASE: u32 = 0x11_0000;

fn ccc(cp: u32) -> u8 {
    match CCC_CODE_POINTS.binary_search(&cp) {
        Ok(i) => CCC_CLASSES[i],
        Err(_) => 0,
    }
}

fn decompose(cp: u32, out: &mut Vec<u32>) {
    let s_index = cp.wrapping_sub(S_BASE);
    if s_index < S_COUNT {
        out.push(L_BASE + s_index / N_COUNT);
        out.push(V_BASE + (s_index % N_COUNT) / T_COUNT);
        if s_index % T_COUNT != 0 {
            out.push(T_BASE + s_index % T_COUNT);
        }
        return;
    }
    match DECOMP_CODE_POINTS.binary_search(&cp) {
        Ok(i) => {
            decompose(DECOMP_FIRST[i], out);
            if DECOMP_SECOND[i] != 0 {
                out.push(DECOMP_SECOND[i]);
            }
        }
        Err(_) => out.push(cp),
    }
}

/// Canonical ordering: a stable sort of every run of non-starters by combining class.
fn reorder(cps: &mut [u32]) {
    let mut i = 0;
    while i < cps.len() {
        if ccc(cps[i]) == 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < cps.len() && ccc(cps[j]) != 0 {
            j += 1;
        }
        cps[i..j].sort_by_key(|&cp| ccc(cp));
        i = j;
    }
}

fn compose_pair(first: u32, second: u32) -> Option<u32> {
    let l_index = first.wrapping_sub(L_BASE);
    if l_index < L_COUNT {
        let v_index = second.wrapping_sub(V_BASE);
        return (v_index < V_COUNT).then(|| S_BASE + (l_index * V_COUNT + v_index) * T_COUNT);
    }
    let s_index = first.wrapping_sub(S_BASE);
    if s_index < S_COUNT && s_index % T_COUNT == 0 {
        // T_BASE itself is not a trailing consonant; valid ones are T_BASE + 1 .. T_BASE + 27.
        let t_index = second.wrapping_sub(T_BASE);
        return (t_index > 0 && t_index < T_COUNT).then(|| first + t_index);
    }
    let lo = COMPOSE_FIRST.partition_point(|&f| f < first);
    let hi = lo + COMPOSE_FIRST[lo..].partition_point(|&f| f == first);
    COMPOSE_SECOND[lo..hi]
        .binary_search(&second)
        .ok()
        .map(|i| COMPOSE_RESULT[lo + i])
}

fn compose(cps: Vec<u32>) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(cps.len());
    let mut it = cps.into_iter();
    let Some(first) = it.next() else {
        return out;
    };
    out.push(first);
    let mut starter = 0usize;
    // A string that starts with a non-starter has no starter to compose with until the next one;
    // 256 is above every combining class, so nothing counts as unblocked.
    let mut last_class: u16 = if ccc(first) != 0 { 256 } else { 0 };
    for cp in it {
        let cp_class = u16::from(ccc(cp));
        if last_class < cp_class || last_class == 0 {
            if let Some(c) = compose_pair(out[starter], cp) {
                out[starter] = c;
                continue;
            }
        }
        if cp_class == 0 {
            starter = out.len();
        }
        last_class = cp_class;
        out.push(cp);
    }
    out
}

fn nfc(cps: &[u32]) -> Vec<u32> {
    let mut d = Vec::with_capacity(cps.len());
    for &cp in cps {
        decompose(cp, &mut d);
    }
    reorder(&mut d);
    compose(d)
}

/// Canonical decomposition (NFD) of a string, for the name variants of the test helper.
#[cfg(feature = "testing")]
pub(crate) fn nfd(s: &str) -> String {
    let mut d = Vec::with_capacity(s.len());
    for c in s.chars() {
        decompose(c as u32, &mut d);
    }
    reorder(&mut d);
    d.into_iter().filter_map(char::from_u32).collect()
}

fn simple_fold(cp: u32) -> u32 {
    match FOLD_FROM.binary_search(&cp) {
        Ok(i) => FOLD_TO[i],
        Err(_) => cp,
    }
}

/// `fold` of a sequence of units.
pub(crate) fn fold_units(units: &[u32]) -> Vec<u32> {
    let folded: Vec<u32> = nfc(units).into_iter().map(simple_fold).collect();
    nfc(&folded)
}

/// The units of a string.
pub(crate) fn units_of_str(s: &str) -> Vec<u32> {
    s.chars().map(u32::from).collect()
}

/// The units of a native name: UTF-16 with unpaired surrogates kept (Windows), UTF-8 with
/// invalid bytes kept (POSIX).
pub(crate) fn units_of_os(s: &std::ffi::OsStr) -> Vec<u32> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = s.encode_wide().collect();
        char::decode_utf16(wide.iter().copied())
            .map(|r| {
                r.map(u32::from)
                    .unwrap_or_else(|e| u32::from(e.unpaired_surrogate()))
            })
            .collect()
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        units_of_bytes(s.as_bytes())
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn units_of_bytes(mut b: &[u8]) -> Vec<u32> {
    let mut out = Vec::with_capacity(b.len());
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.extend(s.chars().map(u32::from));
                return out;
            }
            Err(e) => {
                let (ok, rest) = b.split_at(e.valid_up_to());
                out.extend(
                    std::str::from_utf8(ok)
                        .unwrap_or_default()
                        .chars()
                        .map(u32::from),
                );
                let bad = e.error_len().unwrap_or(rest.len()).max(1);
                out.extend(rest[..bad].iter().map(|&x| BYTE_BASE + u32::from(x)));
                b = &rest[bad..];
            }
        }
    }
}

/// The folded units of a native name.
pub(crate) fn fold_os(s: &std::ffi::OsStr) -> Vec<u32> {
    fold_units(&units_of_os(s))
}

/// Folds a string as in spec Appendix B: `NFC(simple_case_fold(NFC(s)))` with Unicode 15.1.0.
///
/// Deny patterns and the lenient root comparison compare names folded this way, on every
/// platform, independent of the Unicode version of the Rust standard library.
///
/// ```
/// assert_eq!(fsguard::fold("K\u{0301}ELVIN.TXT"), fsguard::fold("\u{1e31}elvin.txt"));
/// assert_eq!(fsguard::fold("\u{212a}"), "k");
/// ```
pub fn fold(s: &str) -> String {
    fold_units(&units_of_str(s))
        .into_iter()
        .map(|u| char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// [`fold`] on a sequence of code points that may include unpaired surrogates (which pass
/// through unchanged). Used by tests of the folding data.
#[doc(hidden)]
pub fn fold_code_points(cps: &[u32]) -> Vec<u32> {
    fold_units(cps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert_eq!(fold("Hello World.TXT"), "hello world.txt");
        assert_eq!(fold("\u{212a}"), "k");
        assert_eq!(fold("\u{3a3}IGMA"), "\u{3c3}igma");
        assert_eq!(fold("\u{3c2}"), "\u{3c3}");
        assert_eq!(fold("e\u{301}"), "\u{e9}");
        assert_eq!(fold("\u{d55c}"), "\u{d55c}");
        assert_eq!(
            fold_units(&[0x41, 0xDC00, 0x301]),
            vec![0x61, 0xDC00, 0x301]
        );
    }

    #[test]
    fn invalid_utf8_bytes_stay() {
        let u = units_of_bytes(b"A\xffb\xc3");
        assert_eq!(u, vec![0x41, BYTE_BASE + 0xff, 0x62, BYTE_BASE + 0xc3]);
        assert_eq!(fold_units(&u)[0], 0x61);
    }
}
