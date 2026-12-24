//! Strict format check of a vector (runner rule 2 of `conformance/README.md`). Mirrors
//! `lint_vector` in `tools/conformance.py`, plus the value types the runner relies on, so that a
//! field the runner would misread fails the vector instead of being ignored.

use serde_json::{Map, Value};

pub const PLATFORMS: &[&str] = &["windows", "linux", "macos"];

const TOP_KEYS: &[&str] = &[
    "id",
    "description",
    "platforms",
    "requires",
    "setup",
    "policy",
    "hook",
    "steps",
    "after",
];

/// Setup kinds in the order they are recognised (`dir` is also a flag of `symlink`).
const SETUP_KINDS: &[(&str, &[&str])] = &[
    ("symlink", &["symlink", "target", "dir"]),
    ("junction", &["junction", "target"]),
    ("hardlink", &["hardlink", "target"]),
    ("chmod", &["chmod", "mode"]),
    ("file", &["file", "content", "readonly"]),
    ("dir", &["dir"]),
];

const AFTER_KINDS: &[(&str, &[&str])] = &[
    ("exists", &["exists"]),
    ("missing", &["missing"]),
    ("content", &["content", "equals"]),
    ("count", &["count", "equals"]),
    ("mode", &["mode", "equals"]),
    ("names", &["names", "like"]),
];

const COMMON_STEP: &[&str] = &["op", "path", "expect"];

const OPS: &[(&str, &[&str])] = &[
    ("read", &[]),
    ("write", &["content", "options"]),
    ("append", &["content", "options"]),
    ("create_dir", &["options"]),
    ("list_dir", &[]),
    ("metadata", &[]),
    ("exists", &[]),
    ("copy", &["target", "options"]),
    ("rename", &["target", "options"]),
    ("delete_file", &["options"]),
    ("delete_dir", &["options"]),
    ("delete_tree", &["options"]),
    ("open", &["mode", "content"]),
    ("explain", &["for", "target"]),
    ("canonical", &[]),
    ("safe_join", &["base", "parts"]),
    ("add_root", &["root"]),
    ("remove_root", &["name"]),
    ("load_policy", &["policy", "policy_text", "vars"]),
    ("grant", &["perms", "as"]),
    ("revoke", &["grant"]),
    ("events", &[]),
    ("confinement", &[]),
];

/// Fields an op cannot do without (the lint leaves these to the runners).
const REQUIRED: &[(&str, &[&str])] = &[
    ("open", &["mode"]),
    ("explain", &["for"]),
    ("safe_join", &["base", "parts"]),
    ("add_root", &["root"]),
    ("remove_root", &["name"]),
    ("grant", &["as"]),
    ("revoke", &["grant"]),
];

const SUCCESS_FIELDS: &[(&str, &[&str])] = &[
    ("read", &["content"]),
    ("list_dir", &["entries", "paths"]),
    ("metadata", &["kind", "size"]),
    ("exists", &["value"]),
    ("delete_tree", &["stats"]),
    ("open", &["content"]),
    ("canonical", &["path"]),
    ("safe_join", &["path"]),
    ("events", &["events"]),
    ("confinement", &["failed"]),
];

#[derive(Clone, Copy)]
enum Ty {
    Bool,
    Uint,
}

/// The spec's options per operation (spec section 6).
const OPTIONS: &[(&str, &[(&str, Ty)])] = &[
    (
        "write",
        &[
            ("atomic", Ty::Bool),
            ("overwrite", Ty::Bool),
            ("create_parents", Ty::Bool),
            ("backup", Ty::Bool),
            ("fsync", Ty::Bool),
        ],
    ),
    ("append", &[("create", Ty::Bool)]),
    (
        "create_dir",
        &[
            ("parents", Ty::Bool),
            ("exist_ok", Ty::Bool),
            ("marker", Ty::Bool),
        ],
    ),
    ("copy", &[("overwrite", Ty::Bool)]),
    ("rename", &[("overwrite", Ty::Bool)]),
    ("delete_file", &[("permanent", Ty::Bool)]),
    ("delete_dir", &[("permanent", Ty::Bool)]),
    (
        "delete_tree",
        &[
            ("max_files", Ty::Uint),
            ("max_bytes", Ty::Uint),
            ("require_marker", Ty::Bool),
            ("contents_only", Ty::Bool),
            ("missing_ok", Ty::Bool),
            ("permanent", Ty::Bool),
        ],
    ),
];

const EVENT_KEYS: &[&str] = &[
    "op",
    "allowed",
    "code",
    "root",
    "dry_run",
    "path_end",
    "target_end",
];

const STATS_KEYS: &[&str] = &["files", "dirs", "bytes"];

pub const ERROR_CODES: &[&str] = &[
    "outside-roots",
    "permission-missing",
    "denied-by-pattern",
    "link-in-path",
    "hard-link",
    "proc-path",
    "root-protected",
    "special-file",
    "invalid-path",
    "ambiguous-path",
    "device-namespace",
    "alternate-data-stream",
    "trailing-dot-or-space",
    "device-name",
    "absolute-path",
    "parent-reference",
    "quota-exceeded",
    "delete-limit-exceeded",
    "marker-missing",
    "not-found",
    "already-exists",
    "is-a-directory",
    "not-a-directory",
    "directory-not-empty",
    "cross-device",
    "io-error",
    "race-detected",
    "invalid-policy",
    "unsupported",
    "vetoed",
];

fn lookup<'a, T>(table: &'a [(&str, T)], key: &str) -> Option<&'a T> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

/// Whether `s` is a non-empty string of octal digits that fits permission bits.
pub fn parse_mode(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(s, 8).ok().filter(|m| *m <= 0o7777)
}

struct Checker {
    errs: Vec<String>,
}

impl Checker {
    fn bad(&mut self, msg: impl Into<String>) {
        self.errs.push(msg.into());
    }

    fn string(&mut self, o: &Map<String, Value>, key: &str, what: &str) {
        if let Some(v) = o.get(key) {
            if !v.is_string() {
                self.bad(format!("{what}: '{key}' must be a string"));
            }
        }
    }

    fn boolean(&mut self, o: &Map<String, Value>, key: &str, what: &str) {
        if let Some(v) = o.get(key) {
            if !v.is_boolean() {
                self.bad(format!("{what}: '{key}' must be a boolean"));
            }
        }
    }

    fn uint(&mut self, o: &Map<String, Value>, key: &str, what: &str) {
        if let Some(v) = o.get(key) {
            if v.as_u64().is_none() {
                self.bad(format!("{what}: '{key}' must be a non-negative integer"));
            }
        }
    }

    fn string_list(&mut self, v: Option<&Value>, what: &str) -> Vec<String> {
        let Some(v) = v else {
            return Vec::new();
        };
        match v.as_array() {
            Some(a) if a.iter().all(Value::is_string) => a
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect(),
            _ => {
                self.bad(format!("{what} must be a list of strings"));
                Vec::new()
            }
        }
    }

    fn objects<'a>(&mut self, v: Option<&'a Value>, what: &str) -> Vec<&'a Map<String, Value>> {
        let Some(v) = v else {
            return Vec::new();
        };
        match v.as_array() {
            Some(a) if a.iter().all(Value::is_object) => {
                a.iter().filter_map(Value::as_object).collect()
            }
            _ => {
                self.bad(format!("{what} must be a list of objects"));
                Vec::new()
            }
        }
    }

    fn setup(&mut self, s: &Map<String, Value>, requires: &[String]) {
        let Some((kind, keys)) = SETUP_KINDS.iter().find(|(k, _)| s.contains_key(*k)) else {
            self.bad(format!(
                "unsupported setup entry {}",
                Value::Object(s.clone())
            ));
            return;
        };
        let what = format!("setup {kind}");
        for k in s.keys() {
            if !keys.contains(&k.as_str()) {
                self.bad(format!(
                    "unsupported setup entry {}",
                    Value::Object(s.clone())
                ));
                return;
            }
        }
        self.string(s, kind, &what);
        match *kind {
            "symlink" | "junction" | "hardlink" => {
                if !s.get("target").is_some_and(Value::is_string) {
                    self.bad(format!("{what}: 'target' must be a string"));
                }
                self.boolean(s, "dir", &what);
            }
            "chmod" => {
                if s.get("mode")
                    .and_then(Value::as_str)
                    .and_then(parse_mode)
                    .is_none()
                {
                    self.bad(format!("{what}: 'mode' must be an octal string"));
                }
                if !requires.iter().any(|r| r == "posix-modes") {
                    self.bad("chmod setup needs requires: posix-modes");
                }
            }
            "file" => {
                self.string(s, "content", &what);
                self.boolean(s, "readonly", &what);
            }
            _ => {}
        }
    }

    fn after(&mut self, a: &Map<String, Value>, requires: &[String]) {
        let found = AFTER_KINDS.iter().find(|(k, _)| a.contains_key(*k));
        let Some((kind, keys)) = found.filter(|(_, keys)| {
            a.len() == keys.len() && a.keys().all(|k| keys.contains(&k.as_str()))
        }) else {
            self.bad(format!(
                "unsupported after entry {}",
                Value::Object(a.clone())
            ));
            return;
        };
        let what = format!("after {kind}");
        self.string(a, kind, &what);
        if keys.contains(&"like") {
            self.string(a, "like", &what);
        }
        if keys.contains(&"equals") {
            match *kind {
                "content" => self.string(a, "equals", &what),
                "count" => self.uint(a, "equals", &what),
                _ => {
                    if a["equals"].as_str().and_then(parse_mode).is_none() {
                        self.bad(format!("{what}: 'equals' must be an octal string"));
                    }
                }
            }
        }
        if *kind == "mode" && !requires.iter().any(|r| r == "posix-modes") {
            self.bad("mode check needs requires: posix-modes");
        }
    }

    fn step(&mut self, i: usize, s: &Map<String, Value>) {
        let at = format!("step {}", i + 1);
        let Some(op) = s.get("op").and_then(Value::as_str) else {
            self.bad(format!("{at}: missing op"));
            return;
        };
        let Some(fields) = lookup(OPS, op) else {
            self.bad(format!("{at}: unknown op '{op}'"));
            return;
        };
        let at = format!("{at} ({op})");
        for k in s.keys() {
            if !COMMON_STEP.contains(&k.as_str()) && !fields.contains(&k.as_str()) {
                self.bad(format!("{at}: unknown field '{k}'"));
            }
        }
        for k in lookup(REQUIRED, op).copied().unwrap_or_default() {
            if !s.contains_key(*k) {
                self.bad(format!("{at}: missing field '{k}'"));
            }
        }
        for k in [
            "path", "target", "content", "mode", "for", "base", "name", "as", "grant",
        ] {
            self.string(s, k, &at);
        }
        if let Some(p) = s.get("parts") {
            if !p.as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
                self.bad(format!("{at}: 'parts' must be a list of strings"));
            }
        }
        if let Some(p) = s.get("perms") {
            let ok = p.is_string() || p.as_array().is_some_and(|a| a.iter().all(Value::is_string));
            if !ok {
                self.bad(format!(
                    "{at}: 'perms' must be a string or a list of strings"
                ));
            }
        }
        for k in ["root", "policy"] {
            if s.get(k).is_some_and(|v| !v.is_object()) {
                self.bad(format!("{at}: '{k}' must be an object"));
            }
        }
        self.string(s, "policy_text", &at);
        if let Some(v) = s.get("vars") {
            if !v
                .as_object()
                .is_some_and(|o| o.values().all(Value::is_string))
            {
                self.bad(format!("{at}: 'vars' must be an object of strings"));
            }
        }
        if op == "load_policy" && s.contains_key("policy") == s.contains_key("policy_text") {
            self.bad(format!(
                "{at}: load_policy needs exactly one of policy, policy_text"
            ));
        }
        if let Some(o) = s.get("options") {
            self.options(op, o, &at);
        }
        self.expect(op, s.get("expect"), &at);
    }

    fn options(&mut self, op: &str, o: &Value, at: &str) {
        let Some(o) = o.as_object() else {
            self.bad(format!("{at}: 'options' must be an object"));
            return;
        };
        let known = lookup(OPTIONS, op).copied().unwrap_or_default();
        for (k, v) in o {
            match lookup(known, k) {
                None => self.bad(format!("{at}: unknown option '{k}'")),
                Some(Ty::Bool) if !v.is_boolean() => {
                    self.bad(format!("{at}: option '{k}' must be a boolean"))
                }
                Some(Ty::Uint) if v.as_u64().is_none() => {
                    self.bad(format!("{at}: option '{k}' must be a non-negative integer"))
                }
                _ => {}
            }
        }
    }

    fn expect(&mut self, op: &str, exp: Option<&Value>, at: &str) {
        let Some(exp) = exp.and_then(Value::as_object).filter(|e| !e.is_empty()) else {
            self.bad(format!("{at}: missing expect"));
            return;
        };
        let what = format!("{at}: expect");
        if op == "explain" {
            if !exp.keys().all(|k| k == "allowed" || k == "code") {
                self.bad(format!("{at}: explain expects allowed/code"));
            }
            self.boolean(exp, "allowed", &what);
            self.string(exp, "code", &what);
            return;
        }
        if exp.contains_key("ok") {
            let fields = lookup(SUCCESS_FIELDS, op).copied().unwrap_or_default();
            let extra: Vec<&str> = exp
                .keys()
                .map(String::as_str)
                .filter(|k| *k != "ok" && !fields.contains(k))
                .collect();
            if exp["ok"] != Value::Bool(true) || !extra.is_empty() {
                self.bad(format!("{at}: unsupported success fields {extra:?}"));
            }
            self.success_types(exp, &what);
        } else if let Some(e) = exp.get("error") {
            let codes: Vec<&Value> = match e {
                Value::Array(a) => a.iter().collect(),
                other => vec![other],
            };
            if exp.len() != 1 || codes.is_empty() {
                self.bad(format!("{at}: malformed error expectation"));
            }
            for c in codes {
                match c.as_str() {
                    Some(c) if ERROR_CODES.contains(&c) => {}
                    _ => self.bad(format!("{at}: unknown error code {c}")),
                }
            }
        } else if !(exp.len() == 1 && exp.get("error_any") == Some(&Value::Bool(true))) {
            self.bad(format!(
                "{at}: malformed expect {}",
                Value::Object(exp.clone())
            ));
        }
    }

    fn success_types(&mut self, exp: &Map<String, Value>, what: &str) {
        for k in ["content", "kind", "path"] {
            self.string(exp, k, what);
        }
        self.uint(exp, "size", what);
        self.uint(exp, "failed", what);
        self.boolean(exp, "value", what);
        for k in ["entries", "paths"] {
            if exp.contains_key(k) {
                self.string_list(exp.get(k), &format!("{what} '{k}'"));
            }
        }
        if let Some(st) = exp.get("stats") {
            match st.as_object() {
                Some(o) if o.keys().all(|k| STATS_KEYS.contains(&k.as_str())) => {
                    for k in STATS_KEYS {
                        self.uint(o, k, &format!("{what} stats"));
                    }
                }
                _ => self.bad(format!(
                    "{what}: 'stats' must be an object of files, dirs, bytes"
                )),
            }
        }
        if exp.contains_key("events") {
            for e in self.objects(exp.get("events"), &format!("{what} events")) {
                let unknown: Vec<&str> = e
                    .keys()
                    .map(String::as_str)
                    .filter(|k| !EVENT_KEYS.contains(k))
                    .collect();
                if !unknown.is_empty() {
                    self.bad(format!("{what}: unknown event keys {unknown:?}"));
                }
                for k in ["op", "code", "root", "path_end", "target_end"] {
                    self.string(e, k, what);
                }
                for k in ["allowed", "dry_run"] {
                    self.boolean(e, k, what);
                }
            }
        }
    }
}

/// Returns everything about `v` that `conformance/README.md` does not define; empty if valid.
pub fn check(v: &Value, capabilities: &[String]) -> Vec<String> {
    let mut c = Checker { errs: Vec::new() };
    let Some(o) = v.as_object() else {
        return vec!["a vector must be an object".to_string()];
    };
    for k in o.keys() {
        if !TOP_KEYS.contains(&k.as_str()) {
            c.bad(format!("unknown top-level key '{k}'"));
        }
    }
    if !o
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        c.bad("missing id");
    }
    c.string(o, "description", "vector");
    for p in c.string_list(o.get("platforms"), "platforms") {
        if !PLATFORMS.contains(&p.as_str()) {
            c.bad(format!("unknown platform '{p}'"));
        }
    }
    let requires = c.string_list(o.get("requires"), "requires");
    for r in &requires {
        if !capabilities.contains(r) {
            c.bad(format!("unknown capability '{r}'"));
        }
    }
    for s in c.objects(o.get("setup"), "setup") {
        c.setup(s, &requires);
    }
    if o.get("policy").is_some_and(|p| !p.is_object()) {
        c.bad("policy must be an object");
    }
    if let Some(h) = o.get("hook") {
        match h.as_object() {
            Some(h) if h.keys().all(|k| k == "veto") => {
                c.string_list(h.get("veto"), "hook veto");
            }
            _ => c.bad("unsupported hook"),
        }
    }
    let steps = c.objects(o.get("steps"), "steps");
    if steps.is_empty() {
        c.bad("missing steps");
    }
    for (i, s) in steps.into_iter().enumerate() {
        c.step(i, s);
    }
    for a in c.objects(o.get("after"), "after") {
        c.after(a, &requires);
    }
    c.errs
}
