//! Deny patterns (spec section 5): a gitignore subset, matched case-insensitively.

#[derive(Clone, Debug)]
enum Seg {
    GlobStar,
    Glob(Vec<char>),
}

#[derive(Clone, Debug)]
pub(crate) struct Pattern {
    source: String,
    anchored: bool,
    segs: Vec<Seg>,
}

impl Pattern {
    pub(crate) fn parse(src: &str) -> Option<Pattern> {
        let norm = src.replace('\\', "/");
        let trimmed = norm.trim_end_matches('/');
        let anchored = trimmed.trim_start_matches('/').contains('/') || trimmed.starts_with('/');
        let segs: Vec<Seg> = trimmed
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s == "**" {
                    Seg::GlobStar
                } else {
                    Seg::Glob(s.chars().flat_map(char::to_lowercase).collect())
                }
            })
            .collect();
        if segs.is_empty() {
            return None;
        }
        Some(Pattern {
            source: src.to_string(),
            anchored,
            segs,
        })
    }

    pub(crate) fn source(&self) -> &str {
        &self.source
    }

    /// `rel` are the lowercased components below the root.
    pub(crate) fn matches(&self, rel: &[String]) -> bool {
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

fn full(segs: &[Seg], comps: &[String]) -> bool {
    match segs.split_first() {
        None => comps.is_empty(),
        Some((Seg::GlobStar, rest)) => (0..=comps.len()).any(|i| full(rest, &comps[i..])),
        Some((Seg::Glob(g), rest)) => match comps.split_first() {
            Some((c, more)) => glob(g, c) && full(rest, more),
            None => false,
        },
    }
}

fn glob(p: &[char], s: &str) -> bool {
    let s: Vec<char> = s.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub(crate) fn lower(c: &str) -> String {
    c.chars().flat_map(char::to_lowercase).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, rel: &str) -> bool {
        let rel: Vec<String> = rel.split('/').map(lower).collect();
        Pattern::parse(p).unwrap().matches(&rel)
    }

    #[test]
    fn patterns() {
        assert!(m(".git", ".git"));
        assert!(m(".git", "a/b/.git/config"));
        assert!(!m(".git", "gitx/file"));
        assert!(m("*.key", "A.KEY"));
        assert!(m("/build", "build/out.o"));
        assert!(!m("/build", "src/build/keep"));
        assert!(m("cfg/secret", "cfg/secret/key.txt"));
        assert!(!m("cfg/secret", "other/cfg/secret/key.txt"));
        assert!(m("**/cache/*.tmp", "cache/a.tmp"));
        assert!(m("**/cache/*.tmp", "x/y/cache/b.tmp"));
        assert!(!m("**/cache/*.tmp", "x/y/cache/c.txt"));
        assert!(m("data/**", "data"));
        assert!(m("data/**", "data/inner/file"));
        assert!(!m("data/**", "data2"));
        assert!(m("log?.txt", "log1.txt"));
        assert!(!m("log?.txt", "log12.txt"));
        assert!(m("a\\b", "a/b/c.txt"));
    }
}
