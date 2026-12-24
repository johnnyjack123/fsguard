//! Deny patterns (spec section 5): a strict gitignore subset, matched on folded names (Appendix B),
//! so case-insensitive and normalization-insensitive on every platform.

use crate::fold::{fold_units, units_of_str};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tok {
    Lit(u32),
    Star,
    One,
}

#[derive(Clone, Debug)]
enum Seg {
    GlobStar,
    Glob(Vec<Tok>),
}

#[derive(Clone, Debug)]
pub(crate) struct Pattern {
    source: String,
    anchored: bool,
    segs: Vec<Seg>,
}

impl Pattern {
    /// Parses one pattern; the error explains why it is not valid (`invalid-policy`).
    pub(crate) fn parse(src: &str) -> Result<Pattern, String> {
        let bad = |why: &str| Err(format!("invalid deny pattern {src:?}: {why}"));
        if src.is_empty() {
            return bad("empty");
        }
        if src.contains('\0') {
            return bad("contains NUL");
        }
        if src.starts_with('!') {
            return bad("negation (!) is not supported");
        }
        if src.contains(['[', ']', '{', '}']) {
            return bad("character classes and braces ([ ] { }) are not supported");
        }
        let norm = src.replace('\\', "/");
        let trimmed = norm.trim_end_matches('/');
        let anchored = trimmed.contains('/');
        let mut segs = Vec::new();
        for c in trimmed.split('/').filter(|c| !c.is_empty()) {
            if c == "." || c == ".." {
                return bad("a component . or .. is not allowed");
            }
            segs.push(if c == "**" {
                Seg::GlobStar
            } else {
                Seg::Glob(tokens(c))
            });
        }
        if segs.is_empty() {
            return bad("no component");
        }
        Ok(Pattern {
            source: src.to_string(),
            anchored,
            segs,
        })
    }

    /// Whether the pattern contains a `/` other than a trailing one (spec 5).
    #[cfg(feature = "testing")]
    pub(crate) fn anchored(&self) -> bool {
        self.anchored
    }

    pub(crate) fn source(&self) -> &str {
        &self.source
    }

    /// `rel` are the folded components below the root.
    pub(crate) fn matches(&self, rel: &[Vec<u32>]) -> bool {
        if rel.is_empty() {
            return false;
        }
        if !self.anchored {
            return match &self.segs[0] {
                Seg::GlobStar => true,
                Seg::Glob(g) => rel.iter().any(|c| glob(g, c)),
            };
        }
        (1..=rel.len()).any(|k| full(&self.segs, &rel[..k]))
    }
}

/// Literal runs folded on their own; `*` and `?` stay wildcards, `**` inside a component is `*`.
fn tokens(comp: &str) -> Vec<Tok> {
    fn flush(lit: &mut String, out: &mut Vec<Tok>) {
        if !lit.is_empty() {
            out.extend(fold_units(&units_of_str(lit)).into_iter().map(Tok::Lit));
            lit.clear();
        }
    }
    let mut out = Vec::new();
    let mut lit = String::new();
    for c in comp.chars() {
        match c {
            '*' => {
                flush(&mut lit, &mut out);
                if out.last() != Some(&Tok::Star) {
                    out.push(Tok::Star);
                }
            }
            '?' => {
                flush(&mut lit, &mut out);
                out.push(Tok::One);
            }
            _ => lit.push(c),
        }
    }
    flush(&mut lit, &mut out);
    out
}

fn full(segs: &[Seg], comps: &[Vec<u32>]) -> bool {
    match segs.split_first() {
        None => comps.is_empty(),
        Some((Seg::GlobStar, rest)) => (0..=comps.len()).any(|i| full(rest, &comps[i..])),
        Some((Seg::Glob(g), rest)) => match comps.split_first() {
            Some((c, more)) => glob(g, c) && full(rest, more),
            None => false,
        },
    }
}

/// Iterative glob matching that backtracks to the last `*`.
fn glob(p: &[Tok], s: &[u32]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while si < s.len() {
        match p.get(pi) {
            Some(Tok::Star) => {
                star = Some(pi);
                mark = si;
                pi += 1;
            }
            Some(Tok::One) => {
                pi += 1;
                si += 1;
            }
            Some(Tok::Lit(c)) if *c == s[si] => {
                pi += 1;
                si += 1;
            }
            _ => match star {
                Some(sp) => {
                    mark += 1;
                    pi = sp + 1;
                    si = mark;
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&Tok::Star) {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(p: &str) -> Vec<Vec<u32>> {
        p.split('/').map(|c| fold_units(&units_of_str(c))).collect()
    }

    fn m(pat: &str, path: &str) -> bool {
        Pattern::parse(pat).unwrap().matches(&rel(path))
    }

    #[test]
    fn syntax() {
        for bad in [
            "", "/", "//", "!a", "a[b]", "{a,b}", "a/./b", "..", "a/..", "x\0",
        ] {
            assert!(Pattern::parse(bad).is_err(), "{bad:?}");
        }
        for ok in [".git", "*.key", "/build", "build/", "a\\b", "**/x", "a/**"] {
            assert!(Pattern::parse(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn matching() {
        assert!(m(".git", "a/b/.git/config"));
        assert!(m("*.KEY", "x/id.key"));
        assert!(m("\u{3c3}.txt", "\u{3c2}.txt"));
        assert!(m("\u{3c3}.txt", "\u{3a3}.TXT"));
        assert!(m("k.key", "\u{212a}.key"));
        assert!(m("caf\u{e9}", "cafe\u{301}/x"));
        assert!(m("build/out", "build/out/x"));
        assert!(!m("build/out", "a/build/out"));
        assert!(m("/build", "build"));
        assert!(!m("/build", "a/build"));
        assert!(m("**/x", "a/b/x"));
        assert!(m("**/x", "x"));
        assert!(m("a/**/b", "a/b"));
        assert!(m("?.txt", "\u{e9}.txt"));
        assert!(!m("?.txt", "ab.txt"));
        assert!(m("a**b", "axxb"));
    }
}
