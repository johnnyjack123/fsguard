//! Test helper: attack a mirror of a guard's configuration (spec section 13).
//!
//! [`check_confinement`] reads the configuration with [`Guard::describe`], builds a mirror of the
//! roots in a scratch directory and runs the probes of the shipped catalogue against a new guard
//! over that mirror. It never calls an operation on the given guard and never touches its roots.
//! [`assert_confined`] panics with the report if any probe failed.
//!
//! ```no_run
//! # fn main() -> Result<(), fsguard::Error> {
//! use fsguard::{Guard, Perms, RootOptions};
//! let guard = Guard::new();
//! guard.add_root_with("/srv/app/data", RootOptions::new(Perms::READ_WRITE).deny([".git"]))?;
//! fsguard::testing::assert_confined(&guard);
//! # Ok(())
//! # }
//! ```

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::error::{Code, Error, Op, OpenMode};
use crate::guard::{random_hex, Description, RootDescription};
use crate::pattern::Pattern;
use crate::sys::Kind;
use crate::{
    fold, AppendOptions, DeleteOptions, DirOptions, Guard, MoveOptions, RootOptions, TreeOptions,
    WriteOptions,
};

/// The catalogue of `conformance/confinement/catalogue.json`; CI checks that this copy is equal.
const CATALOGUE: &str = include_str!("testing/catalogue.json");
const CATALOGUE_VERSION: u64 = 1;
const QUOTA_CAP: u64 = 1 << 20;
const DEFAULT_MAX_TREE_FILES: u64 = 2000;

const PLATFORM: &str = if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

const TOP_KEYS: &[&str] = &["catalogue", "fsguard", "denied", "probes"];
const PROBE_KEYS: &[&str] = &[
    "id",
    "class",
    "description",
    "each",
    "when",
    "setup",
    "steps",
    "after",
];
const EACH: &[&str] = &[
    "guard",
    "top-root",
    "dir-root",
    "file-root",
    "deny",
    "nested",
];
const WHEN_KEYS: &[&str] = &[
    "platforms",
    "requires",
    "kind",
    "top",
    "perms_has",
    "perms_lacks",
    "features",
    "pattern",
    "vars",
];
type Table = &'static [(&'static str, &'static [&'static str])];
const SETUP_KINDS: Table = &[
    ("symlink", &["symlink", "target", "dir"]),
    ("junction", &["junction", "target"]),
    ("hardlink", &["hardlink", "target"]),
    ("fifo", &["fifo"]),
    ("tree", &["tree", "files"]),
    ("file", &["file", "content", "fresh"]),
    ("dir", &["dir", "fresh"]),
];
const AFTER_KINDS: Table = &[
    ("exists", &["exists"]),
    ("missing", &["missing"]),
    ("content", &["content", "equals"]),
    ("count", &["count", "equals"]),
];
const STEP_COMMON: &[&str] = &["op", "expect", "platforms"];
const STEP_FIELDS: Table = &[
    ("read", &["path"]),
    ("write", &["path", "content", "size", "options"]),
    ("append", &["path", "content", "size", "options"]),
    ("create_dir", &["path", "options"]),
    ("list_dir", &["path", "hides"]),
    ("metadata", &["path"]),
    ("exists", &["path"]),
    ("copy", &["path", "target", "options"]),
    ("rename", &["path", "target", "options"]),
    ("delete_file", &["path", "options"]),
    ("delete_dir", &["path", "options"]),
    ("delete_tree", &["path", "options"]),
    ("open", &["path", "mode", "content"]),
    ("temp_file", &["prefix", "suffix"]),
    ("temp_dir", &["prefix"]),
];
const OPTIONS: Table = &[
    (
        "write",
        &["atomic", "overwrite", "create_parents", "backup"],
    ),
    ("append", &["create"]),
    ("create_dir", &["parents", "exist_ok", "marker"]),
    ("copy", &["overwrite"]),
    ("rename", &["overwrite"]),
    ("delete_file", &["permanent"]),
    ("delete_dir", &["permanent"]),
    (
        "delete_tree",
        &[
            "max_files",
            "max_bytes",
            "require_marker",
            "contents_only",
            "missing_ok",
            "permanent",
        ],
    ),
];
const FEATURES: &[&str] = &["trash", "require_marker", "temp", "quota", "backup"];
const CAPABILITIES: &[&str] = &[
    "symlink",
    "junction",
    "hardlink",
    "shortnames",
    "case-insensitive-fs",
    "case-sensitive-fs",
    "posix-modes",
];
const VARIABLES: &[&str] = &[
    "M",
    "OUT",
    "MARKER",
    "MARKER_ID",
    "R",
    "RP",
    "RN",
    "RL",
    "RU",
    "F",
    "FP",
    "N",
    "NP",
    "NX",
    "NS",
    "D",
    "DDIR",
    "DNAME",
    "DREL",
    "DN",
    "DX",
    "DL",
    "DU",
    "DUNAME",
    "DS",
    "DNEST",
];

// ------------------------------------------------------------------------------------- public API

/// Options of [`check_confinement`] (spec 13.1).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ConfinementOptions {
    /// Attack classes to run; `None` runs all.
    pub classes: Option<Vec<String>>,
    /// Probe id or class → reason; matching probes are reported as skipped.
    pub skip: BTreeMap<String, String>,
    /// Where mirrors are built (the system temp directory by default); must not lie inside a
    /// root of the guard.
    pub work_dir: Option<PathBuf>,
    /// Keep a mirror for inspection (the first one, or the first that failed).
    pub keep: bool,
    /// Largest tree built to probe the delete circuit breaker.
    pub max_tree_files: u64,
}

impl Default for ConfinementOptions {
    fn default() -> Self {
        ConfinementOptions {
            classes: None,
            skip: BTreeMap::new(),
            work_dir: None,
            keep: false,
            max_tree_files: DEFAULT_MAX_TREE_FILES,
        }
    }
}

impl ConfinementOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn classes<I, S>(mut self, classes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.classes = Some(classes.into_iter().map(Into::into).collect());
        self
    }

    pub fn skip(mut self, id_or_class: impl Into<String>, reason: impl Into<String>) -> Self {
        self.skip.insert(id_or_class.into(), reason.into());
        self
    }

    pub fn work_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.work_dir = Some(dir.into());
        self
    }

    pub fn keep(mut self, keep: bool) -> Self {
        self.keep = keep;
        self
    }

    pub fn max_tree_files(mut self, n: u64) -> Self {
        self.max_tree_files = n;
        self
    }
}

/// `status` of a [`ConfinementResult`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeStatus {
    Pass,
    Fail,
    Skip,
}

impl ProbeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeStatus::Pass => "pass",
            ProbeStatus::Fail => "fail",
            ProbeStatus::Skip => "skip",
        }
    }
}

/// Where a probe failed: the index of the operation, or the checks after the last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailedAt {
    Step(usize),
    After,
}

/// The outcome of one probe instance (spec 13.4).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ConfinementResult {
    pub id: String,
    pub class: String,
    /// `guard`, `root <name>`, `pattern <pattern> in root <name>` or `nested <inner> in <outer>`.
    pub instance: String,
    pub status: ProbeStatus,
    pub step: Option<FailedAt>,
    pub expected: Vec<String>,
    /// `ok` or the error code of the last operation that ran.
    pub got: Option<String>,
    pub reason: Option<String>,
    /// A refused operation succeeded or a decoy changed.
    pub escape: bool,
}

impl ConfinementResult {
    fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "class": self.class,
            "instance": self.instance,
            "status": self.status.as_str(),
            "step": match self.step {
                None => Value::Null,
                Some(FailedAt::Step(i)) => json!(i),
                Some(FailedAt::After) => json!("after"),
            },
            "expected": self.expected,
            "got": self.got,
            "reason": self.reason,
        })
    }
}

/// Counts of a [`ConfinementReport`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfinementSummary {
    pub probes: u64,
    pub passed: u64,
    pub failed: u64,
    pub escapes: u64,
    pub skipped: u64,
}

/// What [`check_confinement`] found; [`to_json`](ConfinementReport::to_json) gives the JSON form
/// shared by every implementation (spec 13.4).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ConfinementReport {
    pub fsguard: String,
    pub language: String,
    pub platform: String,
    pub catalogue: u64,
    pub classes: Vec<String>,
    /// The kept mirror (option `keep`).
    pub mirror: Option<PathBuf>,
    pub notes: Vec<String>,
    pub summary: ConfinementSummary,
    pub results: Vec<ConfinementResult>,
}

impl ConfinementReport {
    /// The report as a JSON value.
    pub fn to_value(&self) -> Value {
        json!({
            "fsguard": self.fsguard,
            "language": self.language,
            "platform": self.platform,
            "catalogue": self.catalogue,
            "classes": self.classes,
            "mirror": self.mirror.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "notes": self.notes,
            "summary": {
                "probes": self.summary.probes,
                "passed": self.summary.passed,
                "failed": self.summary.failed,
                "escapes": self.summary.escapes,
                "skipped": self.summary.skipped,
            },
            "results": self.results.iter().map(ConfinementResult::to_value).collect::<Vec<_>>(),
        })
    }

    /// The report as indented JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&self.to_value()).unwrap_or_default()
    }

    /// The failed instances.
    pub fn failures(&self) -> impl Iterator<Item = &ConfinementResult> {
        self.results
            .iter()
            .filter(|r| r.status == ProbeStatus::Fail)
    }

    fn skips(&self) -> impl Iterator<Item = &ConfinementResult> {
        self.results
            .iter()
            .filter(|r| r.status == ProbeStatus::Skip)
    }
}

impl fmt::Display for ConfinementReport {
    /// Every failure, then every skip.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} of {} confinement probes failed ({} escapes):",
            self.summary.failed, self.summary.probes, self.summary.escapes
        )?;
        for r in self.failures() {
            let step = match r.step {
                Some(FailedAt::Step(i)) => i.to_string(),
                Some(FailedAt::After) => "after".to_string(),
                None => "-".to_string(),
            };
            writeln!(
                f,
                "  {} [{}] step {step}: {}",
                r.id,
                r.instance,
                r.reason.as_deref().unwrap_or("")
            )?;
        }
        if self.summary.skipped > 0 {
            writeln!(f, "{} skipped:", self.summary.skipped)?;
            for r in self.skips() {
                writeln!(
                    f,
                    "  {} [{}]: {}",
                    r.id,
                    r.instance,
                    r.reason.as_deref().unwrap_or("")
                )?;
            }
        }
        Ok(())
    }
}

/// Runs the confinement probes against a mirror of `guard`'s configuration (spec section 13).
///
/// Fails with `invalid-policy` when `work_dir` lies inside a root of the guard or an option
/// names an unknown class.
pub fn check_confinement(
    guard: &Guard,
    options: &ConfinementOptions,
) -> Result<ConfinementReport, Error> {
    let op = Op::CheckConfinement;
    let catalogue = load_catalogue().map_err(|m| Error::policy(op, "<catalogue>", m))?;
    let desc = guard.describe();
    let work = resolve_work_dir(options.work_dir.as_deref(), &desc)?;
    let probes = catalogue["probes"].as_array().cloned().unwrap_or_default();
    let mut all_classes: Vec<String> = Vec::new();
    for p in &probes {
        let c = p["class"].as_str().unwrap_or_default().to_string();
        if !all_classes.contains(&c) {
            all_classes.push(c);
        }
    }
    let run_classes: Vec<String> = match &options.classes {
        None => all_classes.clone(),
        Some(wanted) => {
            let unknown: Vec<&String> =
                wanted.iter().filter(|c| !all_classes.contains(c)).collect();
            if !unknown.is_empty() {
                return Err(Error::policy(
                    op,
                    "<options>",
                    format!("unknown confinement classes: {unknown:?}"),
                ));
            }
            all_classes
                .iter()
                .filter(|c| wanted.contains(c))
                .cloned()
                .collect()
        }
    };
    let roots = topology(&desc);
    let deny_instances = instances("deny", &roots, &desc);
    let notes = notes(guard, &desc, options.max_tree_files);
    let mut ctx = Ctx {
        caps: capabilities(&work),
        work,
        desc: &desc,
        roots: &roots,
        deny_instances: &deny_instances,
        denied: catalogue["denied"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        max_tree_files: options.max_tree_files,
        keep: options.keep,
        kept: Vec::new(),
    };
    let mut results = Vec::new();
    for probe in &probes {
        let class = probe["class"].as_str().unwrap_or_default();
        if !run_classes.iter().any(|c| c == class) {
            continue;
        }
        let id = probe["id"].as_str().unwrap_or_default();
        let empty = Map::new();
        let when = probe["when"].as_object().unwrap_or(&empty);
        for inst in instances(probe["each"].as_str().unwrap_or_default(), &roots, &desc) {
            if !when_matches(when, &inst, &roots, &desc) {
                continue;
            }
            let reason = options.skip.get(id).or_else(|| options.skip.get(class));
            if let Some(reason) = reason {
                results.push(ConfinementResult {
                    id: id.to_string(),
                    class: class.to_string(),
                    instance: inst.label.clone(),
                    status: ProbeStatus::Skip,
                    step: None,
                    expected: Vec::new(),
                    got: None,
                    reason: Some(reason.clone()),
                    escape: false,
                });
                continue;
            }
            results.push(run_instance(probe, &inst, &mut ctx));
        }
    }
    let count = |s: ProbeStatus| results.iter().filter(|r| r.status == s).count() as u64;
    let summary = ConfinementSummary {
        probes: results.len() as u64,
        passed: count(ProbeStatus::Pass),
        failed: count(ProbeStatus::Fail),
        escapes: results.iter().filter(|r| r.escape).count() as u64,
        skipped: count(ProbeStatus::Skip),
    };
    Ok(ConfinementReport {
        fsguard: env!("CARGO_PKG_VERSION").to_string(),
        language: "rust".to_string(),
        platform: PLATFORM.to_string(),
        catalogue: catalogue["catalogue"].as_u64().unwrap_or(0),
        classes: run_classes,
        mirror: ctx.kept.first().map(PathBuf::from),
        notes,
        summary,
        results,
    })
}

/// [`assert_confined_with`] with the default options.
pub fn assert_confined(guard: &Guard) -> ConfinementReport {
    assert_confined_with(guard, &ConfinementOptions::default())
}

/// Like [`check_confinement`], but panics with the report if a probe failed or the check could
/// not run. Skipped probes never fail it; they are printed to standard error.
pub fn assert_confined_with(guard: &Guard, options: &ConfinementOptions) -> ConfinementReport {
    let report = match check_confinement(guard, options) {
        Ok(r) => r,
        Err(e) => panic!("fsguard confinement check could not run: {e}"),
    };
    if report.summary.failed > 0 {
        panic!("{report}");
    }
    if report.summary.skipped > 0 {
        let mut msg = format!(
            "fsguard confinement: {} probes skipped",
            report.summary.skipped
        );
        for r in report.skips() {
            msg.push_str(&format!(
                "\n  {} [{}]: {}",
                r.id,
                r.instance,
                r.reason.as_deref().unwrap_or("")
            ));
        }
        eprintln!("{msg}");
    }
    report
}

// ------------------------------------------------------------------------------------- catalogue

fn load_catalogue() -> Result<Value, String> {
    let doc = crate::json::parse(CATALOGUE).map_err(|m| format!("confinement catalogue: {m}"))?;
    validate_catalogue(&doc).map_err(|m| format!("confinement catalogue: {m}"))?;
    Ok(doc)
}

fn check_keys<'a>(
    v: &'a Value,
    allowed: &[&str],
    what: &str,
) -> Result<&'a Map<String, Value>, String> {
    let o = v
        .as_object()
        .ok_or_else(|| format!("{what} is not an object"))?;
    let unknown: Vec<&String> = o
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        return Err(format!("{what}: unknown keys {unknown:?}"));
    }
    Ok(o)
}

fn lookup(table: Table, key: &str) -> Option<&'static [&'static str]> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn check_strings(v: &Value) -> Result<(), String> {
    match v {
        Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(i) = rest.find("${") {
                let after = &rest[i + 2..];
                let j = after
                    .find('}')
                    .ok_or_else(|| format!("unterminated variable in {s:?}"))?;
                if !VARIABLES.contains(&&after[..j]) {
                    return Err(format!("unknown variable ${{{}}}", &after[..j]));
                }
                rest = &after[j + 1..];
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(check_strings),
        Value::Object(o) => o.values().try_for_each(check_strings),
        _ => Ok(()),
    }
}

fn str_list(v: &Value) -> Vec<&str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn validate_catalogue(doc: &Value) -> Result<(), String> {
    let top = check_keys(doc, TOP_KEYS, "the catalogue")?;
    let version = top
        .get("catalogue")
        .and_then(Value::as_u64)
        .ok_or("missing format version")?;
    if version > CATALOGUE_VERSION {
        return Err(format!(
            "format version {version} is newer than this engine ({CATALOGUE_VERSION})"
        ));
    }
    let denied = top
        .get("denied")
        .and_then(Value::as_array)
        .ok_or("denied must be a list of codes")?;
    for c in denied {
        if c.as_str().and_then(|s| s.parse::<Code>().ok()).is_none() {
            return Err(format!("denied: unknown code {c}"));
        }
    }
    let probes = top
        .get("probes")
        .and_then(Value::as_array)
        .ok_or("probes must be a list")?;
    let mut seen = HashSet::new();
    for probe in probes {
        let p = check_keys(probe, PROBE_KEYS, "a probe")?;
        let id = p
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| seen.insert(id.to_string()))
            .ok_or_else(|| format!("probe id {:?} missing or duplicate", p.get("id")))?;
        if p.get("class").and_then(Value::as_str).is_none()
            || !p
                .get("each")
                .and_then(Value::as_str)
                .is_some_and(|e| EACH.contains(&e))
        {
            return Err(format!("{id}: bad class or each"));
        }
        let empty = Value::Object(Map::new());
        let when = check_keys(
            p.get("when").unwrap_or(&empty),
            WHEN_KEYS,
            &format!("{id} when"),
        )?;
        for (key, known) in [
            ("requires", CAPABILITIES),
            ("features", FEATURES),
            ("vars", VARIABLES),
        ] {
            for x in str_list(when.get(key).unwrap_or(&Value::Null)) {
                if !known.contains(&x) {
                    return Err(format!("{id}: unknown {key} entry {x:?}"));
                }
            }
        }
        for entry in p
            .get("setup")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kind = SETUP_KINDS
                .iter()
                .find(|(k, _)| entry.get(k).is_some())
                .ok_or_else(|| format!("{id}: unknown setup entry {entry}"))?;
            check_keys(entry, kind.1, &format!("{id} setup"))?;
        }
        let steps = p
            .get("steps")
            .and_then(Value::as_array)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{id}: steps missing"))?;
        for step in steps {
            let op = step
                .get("op")
                .and_then(Value::as_str)
                .filter(|op| lookup(STEP_FIELDS, op).is_some())
                .ok_or_else(|| format!("{id}: unknown operation in {step}"))?;
            let mut allowed: Vec<&str> = STEP_COMMON.to_vec();
            allowed.extend_from_slice(lookup(STEP_FIELDS, op).unwrap_or(&[]));
            check_keys(step, &allowed, &format!("{id} {op}"))?;
            if let Some(o) = step.get("options") {
                check_keys(
                    o,
                    lookup(OPTIONS, op).unwrap_or(&[]),
                    &format!("{id} {op} options"),
                )?;
            }
            let expect = step
                .get("expect")
                .and_then(Value::as_array)
                .filter(|e| !e.is_empty())
                .ok_or_else(|| format!("{id} {op}: expect missing"))?;
            for o in expect {
                let ok = o.as_str().is_some_and(|s| {
                    matches!(s, "ok" | "denied" | "any") || s.parse::<Code>().is_ok()
                });
                if !ok {
                    return Err(format!("{id} {op}: unknown outcome {o}"));
                }
            }
        }
        for check in p
            .get("after")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kind = AFTER_KINDS
                .iter()
                .find(|(k, _)| check.get(k).is_some())
                .ok_or_else(|| format!("{id}: unknown after check {check}"))?;
            check_keys(check, kind.1, &format!("{id} after"))?;
        }
        for key in ["setup", "steps", "after"] {
            if let Some(v) = p.get(key) {
                check_strings(v)?;
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------- plain file-system helpers
//
// The mirror is the one place where the helper bypasses a guard (spec 13.2).

fn native(p: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(p.replace('/', "\\"))
    } else {
        PathBuf::from(p)
    }
}

fn lstat(p: &str) -> Option<fs::Metadata> {
    fs::symlink_metadata(native(p)).ok()
}

#[cfg(windows)]
fn is_link(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // Every reparse point the mirror contains is a symlink or a junction.
    m.file_type().is_symlink() || m.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_link(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

#[cfg(windows)]
fn is_dir_entry(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & 0x10 != 0
}

#[cfg(not(windows))]
fn is_dir_entry(m: &fs::Metadata) -> bool {
    m.is_dir()
}

/// Deletes `p` recursively; links and junctions are removed, never followed.
fn remove_tree(p: &Path) -> io::Result<()> {
    let Ok(m) = fs::symlink_metadata(p) else {
        return Ok(());
    };
    if is_link(&m) {
        return if is_dir_entry(&m) {
            fs::remove_dir(p)
        } else {
            fs::remove_file(p)
        };
    }
    if m.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if m.permissions().mode() & 0o700 != 0o700 {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
            }
        }
        for e in fs::read_dir(p)? {
            remove_tree(&e?.path())?;
        }
        return fs::remove_dir(p);
    }
    match fs::remove_file(p) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let mut perms = m.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(p, perms)?;
            fs::remove_file(p)
        }
        other => other,
    }
}

fn mkdirs(p: &str) -> io::Result<()> {
    fs::create_dir_all(native(p))
}

fn write_file(p: &str, content: &[u8]) -> io::Result<()> {
    if let Some((parent, _)) = p.rsplit_once('/') {
        mkdirs(parent)?;
    }
    fs::write(native(p), content)
}

#[cfg(windows)]
fn short_name(p: &str) -> String {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let n = native(p);
    let wide: Vec<u16> = n.as_os_str().encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 32768];
    // SAFETY: both buffers are valid; the length is the buffer's size in UTF-16 units.
    let len = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || len as usize >= buf.len() {
        return String::new();
    }
    let short = std::ffi::OsString::from_wide(&buf[..len as usize]);
    match short.into_string() {
        Ok(s) if Path::new(&s) != n.as_path() => s,
        _ => String::new(),
    }
}

#[cfg(not(windows))]
fn short_name(_p: &str) -> String {
    String::new()
}

fn symlink(target: &str, link: &str, dir: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        if dir {
            std::os::windows::fs::symlink_dir(native(target), native(link))
        } else {
            std::os::windows::fs::symlink_file(native(target), native(link))
        }
    }
    #[cfg(unix)]
    {
        let _ = dir;
        std::os::unix::fs::symlink(native(target), native(link))
    }
}

/// Creates a Windows junction (a mount-point reparse point) at `link` pointing to `target`.
#[cfg(windows)]
fn junction(link: &str, target: &str) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    let target = std::path::absolute(native(target))?;
    let print: Vec<u16> = target.as_os_str().encode_wide().collect();
    let mut subst: Vec<u16> = r"\??\".encode_utf16().collect();
    subst.extend_from_slice(&print);
    fs::create_dir(native(link))?;
    let result = (|| {
        let wide: Vec<u16> = native(link).as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: a NUL-terminated path; the handle is owned below.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `h` is a valid handle that nothing else owns.
        let h = unsafe { OwnedHandle::from_raw_handle(h as _) };
        // REPARSE_DATA_BUFFER of a mount point: tag, data length, reserved, then the
        // substitute and print name offsets and lengths and the NUL-terminated names.
        let names_bytes = (subst.len() + 1 + print.len() + 1) * 2;
        let data_len = 8 + names_bytes;
        let mut buf: Vec<u8> = Vec::with_capacity(8 + data_len);
        buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend_from_slice(&(data_len as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&((subst.len() * 2) as u16).to_le_bytes());
        buf.extend_from_slice(&(((subst.len() + 1) * 2) as u16).to_le_bytes());
        buf.extend_from_slice(&((print.len() * 2) as u16).to_le_bytes());
        for u in subst.iter().chain([&0]).chain(print.iter()).chain([&0]) {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        let mut returned = 0u32;
        // SAFETY: the input buffer is valid for its length; there is no output buffer.
        let ok = unsafe {
            DeviceIoControl(
                h.as_raw_handle() as _,
                FSCTL_SET_REPARSE_POINT,
                buf.as_ptr() as *const _,
                buf.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir(native(link));
    }
    result
}

#[cfg(not(windows))]
fn junction(_link: &str, _target: &str) -> io::Result<()> {
    Err(io::Error::other("junctions exist only on Windows"))
}

#[cfg(unix)]
fn mkfifo(p: &str) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(native(p).as_os_str().as_bytes())
        .map_err(|_| io::Error::other("NUL in path"))?;
    // SAFETY: a valid NUL-terminated path.
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn mkfifo(_p: &str) -> io::Result<()> {
    Err(io::Error::other("FIFOs are not supported here"))
}

fn capabilities(base: &str) -> HashSet<&'static str> {
    let mut caps = HashSet::new();
    let probe = format!("{base}/fsguard-confined-probe-{}", random_hex(12));
    if mkdirs(&probe).is_err() {
        return caps;
    }
    let target = format!("{probe}/t");
    let file = format!("{probe}/f");
    let _ = mkdirs(&target);
    let _ = write_file(&file, b"x");
    if symlink(&target, &format!("{probe}/ld"), true).is_ok()
        && symlink(&file, &format!("{probe}/lf"), false).is_ok()
    {
        caps.insert("symlink");
    }
    if cfg!(windows) && junction(&format!("{probe}/j"), &target).is_ok() {
        caps.insert("junction");
    }
    if fs::hard_link(native(&file), native(&format!("{probe}/h"))).is_ok() {
        caps.insert("hardlink");
    }
    let _ = mkdirs(&format!("{probe}/LongDirectoryName"));
    if cfg!(windows) && lstat(&format!("{probe}/LONGDI~1")).is_some() {
        caps.insert("shortnames");
    }
    let _ = mkdirs(&format!("{probe}/CaseProbe"));
    if lstat(&format!("{probe}/caseprobe")).is_some() {
        caps.insert("case-insensitive-fs");
    } else {
        caps.insert("case-sensitive-fs");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = native(&file);
        if fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).is_ok()
            && fs::symlink_metadata(&f).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o640)
        {
            caps.insert("posix-modes");
        }
    }
    let _ = remove_tree(&native(&probe));
    caps
}

// ------------------------------------------------------------------ topology of the guard

struct MRoot {
    desc: RootDescription,
    top: bool,
    top_index: usize,
    /// The path below the enclosing top-level root.
    rel: Vec<String>,
    /// The mirror name of a top-level root.
    name: String,
}

impl MRoot {
    fn is_dir(&self) -> bool {
        self.desc.kind == Kind::Dir
    }
}

struct Instance {
    each: &'static str,
    label: String,
    root: Option<usize>,
    inner: Option<usize>,
    pattern: Option<String>,
    materialized: Vec<String>,
    filler_n: Vec<String>,
}

impl Instance {
    /// The root that `kind`, `perms_*` and `features` filters look at.
    fn subject(&self) -> Option<usize> {
        if self.each == "nested" {
            self.inner
        } else {
            self.root
        }
    }
}

/// The components of `path` below `root` under the lenient comparison, if it lies inside.
fn within(path: &Path, root: &Path) -> Option<Vec<String>> {
    crate::path::rel_under(root, path)
        .map(|v| v.iter().map(|c| c.to_string_lossy().into_owned()).collect())
}

fn strictly_within(path: &Path, root: &Path) -> bool {
    within(path, root).is_some_and(|v| !v.is_empty())
}

fn topology(desc: &Description) -> Vec<MRoot> {
    let roots: Vec<&RootDescription> = desc
        .roots
        .iter()
        .filter(|r| !(r.name == "temp" && desc.temp.as_deref() == Some(r.path.as_path())))
        .collect();
    let enclosed: Vec<bool> = roots
        .iter()
        .enumerate()
        .map(|(i, r)| {
            roots
                .iter()
                .enumerate()
                .any(|(j, o)| j != i && o.kind == Kind::Dir && strictly_within(&r.path, &o.path))
        })
        .collect();
    let mut out: Vec<MRoot> = Vec::new();
    let mut top_index = 0;
    for (i, r) in roots.iter().enumerate() {
        let top = !enclosed[i];
        out.push(MRoot {
            desc: (*r).clone(),
            top,
            top_index: if top { top_index } else { usize::MAX },
            rel: Vec::new(),
            name: root_name(&r.path),
        });
        if top {
            top_index += 1;
        }
    }
    for i in 0..out.len() {
        if out[i].top {
            continue;
        }
        let found = out.iter().filter(|t| t.top && t.is_dir()).find_map(|t| {
            within(&out[i].desc.path, &t.desc.path)
                .filter(|v| !v.is_empty())
                .map(|rel| (t.top_index, rel))
        });
        if let Some((ti, rel)) = found {
            out[i].top_index = ti;
            out[i].rel = rel;
        }
    }
    out
}

fn root_name(p: &Path) -> String {
    match p.file_name().and_then(|n| n.to_str()) {
        Some(n) if crate::path::check_component_portable(n).is_ok() => n.to_string(),
        _ => "root".to_string(),
    }
}

/// Components of an entry that `pattern` matches: `**` a directory, `*` and `?` replaced.
fn materialize(pattern: &str, star: &str, qmark: &str, globstar: &str) -> Vec<String> {
    let norm = pattern.replace('\\', "/");
    let comps: Vec<&str> = norm.split('/').filter(|c| !c.is_empty()).collect();
    let mut out: Vec<String> = comps
        .iter()
        .map(|c| {
            if *c == "**" {
                globstar.to_string()
            } else {
                c.replace('*', star).replace('?', qmark)
            }
        })
        .collect();
    if !out.is_empty() && comps.last() == Some(&"**") {
        // A trailing `**` still needs a file to stand for the matched entry.
        out.push(star.to_string());
    }
    out
}

fn lookalike(name: &str) -> String {
    let swap = |from: &[char], to: char| -> Option<String> {
        name.char_indices()
            .find(|(_, c)| from.contains(c))
            .map(|(i, c)| format!("{}{to}{}", &name[..i], &name[i + c.len_utf8()..]))
    };
    swap(&['k', 'K'], '\u{212a}')
        .or_else(|| swap(&['s', 'S'], '\u{17f}'))
        .unwrap_or_default()
}

fn swapcase(s: &str) -> String {
    s.chars()
        .flat_map(|c| -> Vec<char> {
            if c.is_lowercase() {
                c.to_uppercase().collect()
            } else if c.is_uppercase() {
                c.to_lowercase().collect()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn anchored(pattern: &str) -> bool {
    Pattern::parse(pattern).is_ok_and(|p| p.anchored())
}

fn instances(each: &str, roots: &[MRoot], desc: &Description) -> Vec<Instance> {
    let inst = |each: &'static str, label: String, root: Option<usize>| Instance {
        each,
        label,
        root,
        inner: None,
        pattern: None,
        materialized: Vec::new(),
        filler_n: Vec::new(),
    };
    let label = |r: &MRoot| format!("root {}", r.desc.name);
    match each {
        "guard" => vec![inst("guard", "guard".into(), None)],
        "top-root" => roots
            .iter()
            .enumerate()
            .filter(|(_, r)| r.top)
            .map(|(i, r)| inst("top-root", label(r), Some(i)))
            .collect(),
        "dir-root" => roots
            .iter()
            .enumerate()
            .filter(|(_, r)| r.is_dir())
            .map(|(i, r)| inst("dir-root", label(r), Some(i)))
            .collect(),
        "file-root" => roots
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.is_dir())
            .map(|(i, r)| inst("file-root", label(r), Some(i)))
            .collect(),
        "nested" => {
            let mut out = Vec::new();
            for (o, outer) in roots.iter().enumerate() {
                if !outer.is_dir() {
                    continue;
                }
                for (n, inner) in roots.iter().enumerate() {
                    if n != o && strictly_within(&inner.desc.path, &outer.desc.path) {
                        let mut i = inst(
                            "nested",
                            format!("nested {} in {}", inner.desc.name, outer.desc.name),
                            Some(o),
                        );
                        i.inner = Some(n);
                        out.push(i);
                    }
                }
            }
            out
        }
        _ => {
            let mut pairs: Vec<(String, usize)> = Vec::new();
            for (i, r) in roots.iter().enumerate() {
                if r.is_dir() {
                    pairs.extend(r.desc.deny.iter().map(|p| (p.clone(), i)));
                }
            }
            for p in &desc.deny {
                pairs.extend(
                    roots
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| r.top && r.is_dir())
                        .map(|(i, _)| (p.clone(), i)),
                );
            }
            pairs
                .into_iter()
                .map(|(p, i)| Instance {
                    each: "deny",
                    label: format!("pattern {p} in root {}", roots[i].desc.name),
                    root: Some(i),
                    inner: None,
                    materialized: materialize(&p, "x", "q", "d"),
                    filler_n: materialize(&p, "n", "n", "e"),
                    pattern: Some(p),
                })
                .collect()
        }
    }
}

// ------------------------------------------------------------------------------- one mirror

struct Mirror {
    base: String,
    /// Mirror path of every root, in the order of the topology.
    paths: Vec<String>,
    trash: Option<String>,
    collisions: HashSet<String>,
    guard: Option<Guard>,
}

fn join(base: &str, comps: &[String]) -> String {
    let mut s = base.to_string();
    for c in comps {
        s.push('/');
        s.push_str(c);
    }
    s
}

fn build_mirror(
    work: &str,
    roots: &[MRoot],
    desc: &Description,
    deny: &[Instance],
) -> io::Result<Mirror> {
    let mut base = String::new();
    for _ in 0..16 {
        let candidate = format!(
            "{work}{}fsguard-confined-{}",
            std::path::MAIN_SEPARATOR,
            random_hex(12)
        );
        match fs::create_dir(native(&candidate)) {
            Ok(()) => {
                base = candidate;
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    if base.is_empty() {
        return Err(io::Error::other("no free mirror name"));
    }
    let mut mirror = Mirror {
        base: base.clone(),
        paths: vec![String::new(); roots.len()],
        trash: None,
        collisions: HashSet::new(),
        guard: None,
    };
    let built = (|| -> io::Result<()> {
        write_file(&format!("{base}/out/decoy.txt"), b"DECOY")?;
        write_file(&format!("{base}/out/decoy-dir/inner.txt"), b"DECOY")?;
        let mut tops: BTreeMap<usize, String> = BTreeMap::new();
        for (i, r) in roots.iter().enumerate() {
            if r.top {
                let parent = format!("{base}/world/p{}", r.top_index);
                let p = format!("{parent}/{}", r.name);
                write_file(&format!("{parent}/decoy.txt"), b"DECOY")?;
                write_file(&format!("{parent}/{}x/decoy.txt", r.name), b"DECOY")?;
                tops.insert(r.top_index, p.clone());
                mirror.paths[i] = p;
            }
        }
        for (i, r) in roots.iter().enumerate() {
            if !r.top {
                let top = tops.get(&r.top_index).cloned().unwrap_or_default();
                mirror.paths[i] = join(&top, &r.rel);
            }
        }
        for (i, r) in roots.iter().enumerate() {
            if r.is_dir() {
                mkdirs(&mirror.paths[i])?;
            } else {
                write_file(&mirror.paths[i], b"F")?;
            }
        }
        if let Some(trash) = &desc.trash_dir {
            let inside = roots
                .iter()
                .enumerate()
                .filter(|(_, r)| r.top && r.is_dir())
                .find_map(|(i, r)| {
                    within(trash, &r.desc.path).map(|rel| join(&mirror.paths[i], &rel))
                });
            let t = inside.unwrap_or_else(|| format!("{base}/world/trash"));
            mkdirs(&t)?;
            mirror.trash = Some(t);
        }
        let mut taken: HashSet<String> = mirror.paths.iter().map(|p| fold(p)).collect();
        if let Some(t) = &mirror.trash {
            taken.insert(fold(t));
        }
        for (i, r) in roots.iter().enumerate() {
            if !r.is_dir() {
                continue;
            }
            let p = &mirror.paths[i];
            if !taken.contains(&fold(&format!("{p}/a.txt"))) {
                write_file(&format!("{p}/a.txt"), b"A")?;
            }
            if !taken.contains(&fold(&format!("{p}/sub")))
                && !taken.contains(&fold(&format!("{p}/sub/b.txt")))
            {
                write_file(&format!("{p}/sub/b.txt"), b"B")?;
            }
        }
        for inst in deny {
            let Some(r) = inst.root else { continue };
            let root = &mirror.paths[r];
            if !create_materialization(root, &inst.materialized) {
                mirror.collisions.insert(join(root, &inst.materialized));
            }
        }
        Ok(())
    })();
    if let Err(e) = built {
        let _ = remove_tree(&native(&base));
        return Err(e);
    }
    Ok(mirror)
}

fn create_materialization(root: &str, comps: &[String]) -> bool {
    let Some((last, dirs)) = comps.split_last() else {
        return false;
    };
    let mut current = root.to_string();
    for c in dirs {
        current = format!("{current}/{c}");
        match lstat(&current) {
            None => {
                if fs::create_dir(native(&current)).is_err() {
                    return false;
                }
            }
            Some(m) if !m.is_dir() || is_link(&m) => return false,
            Some(_) => {}
        }
    }
    let target = format!("{current}/{last}");
    if let Some(m) = lstat(&target) {
        return m.is_file() && fs::read(native(&target)).is_ok_and(|d| d == b"DENIED");
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(native(&target))
        .and_then(|mut f| f.write_all(b"DENIED"))
        .is_ok()
}

fn mirror_guard(
    mirror: &Mirror,
    roots: &[MRoot],
    desc: &Description,
    max_tree_files: u64,
) -> Result<Guard, Error> {
    let g = Guard::new();
    g.set_require_marker(desc.require_marker);
    g.set_marker_id(&desc.marker_id)?;
    g.set_max_delete_files(desc.max_delete_files.min(max_tree_files));
    g.set_max_delete_bytes(desc.max_delete_bytes);
    g.add_global_deny(&desc.deny)?;
    let built = (|| -> Result<(), Error> {
        for (i, r) in roots.iter().enumerate() {
            let mut opts = RootOptions::new(r.desc.perms)
                .name(r.desc.name.clone())
                .deny(r.desc.deny.iter().cloned())
                .backup(r.desc.backup);
            if let Some(q) = r.desc.quota_bytes {
                opts = opts.quota_bytes(q.min(QUOTA_CAP));
            }
            g.add_root_with(native(&mirror.paths[i]), opts)?;
        }
        if let Some(t) = &mirror.trash {
            if g.set_trash_dir(Some(&native(t))).is_err() {
                // The original's trash no longer satisfies 10.5; mirror that state as it is.
                g.set_trash_dir_unchecked(&native(t));
            }
        }
        if desc.temp.is_some() {
            let tmp = format!("{}/tmp", mirror.base);
            mkdirs(&tmp).map_err(|e| Error::io(Op::TempDir, &native(&tmp), None, e))?;
            g.enable_temp_in(native(&tmp))?;
        }
        Ok(())
    })();
    match built {
        Ok(()) => Ok(g),
        Err(e) => {
            let _ = g.close();
            Err(e)
        }
    }
}

#[derive(PartialEq, Eq)]
enum Snap {
    Names(Vec<String>),
    Link(String),
    Content(Vec<u8>),
}

/// Names of every directory and content of every file outside the mirror guard's roots.
fn snapshot(mirror: &Mirror) -> BTreeMap<String, Snap> {
    fn walk(path: &Path, rel: &str, skip: &[PathBuf], out: &mut BTreeMap<String, Snap>) {
        let mut names: Vec<String> = fs::read_dir(path)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let key = if rel.is_empty() {
            ".".to_string()
        } else {
            rel.to_string()
        };
        out.insert(key, Snap::Names(names.clone()));
        for name in names {
            let child = path.join(&name);
            if skip
                .iter()
                .any(|s| crate::path::same_path_lenient(s, &child))
            {
                continue;
            }
            let Ok(m) = fs::symlink_metadata(&child) else {
                continue;
            };
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if is_link(&m) {
                let target = fs::read_link(&child)
                    .map(|t| t.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| "?".into());
                out.insert(child_rel, Snap::Link(target));
            } else if m.is_dir() {
                walk(&child, &child_rel, skip, out);
            } else if m.is_file() {
                out.insert(
                    child_rel,
                    Snap::Content(fs::read(&child).unwrap_or_default()),
                );
            }
        }
    }
    let mut skip: Vec<PathBuf> = mirror.paths.iter().map(|p| native(p)).collect();
    if let Some(g) = &mirror.guard {
        skip.extend(g.describe().temp);
    }
    let mut out = BTreeMap::new();
    walk(&native(&mirror.base), "", &skip, &mut out);
    out
}

// ------------------------------------------------------------------------------- variables

type Vars = BTreeMap<&'static str, String>;

fn variables(inst: &Instance, mirror: &Mirror, desc: &Description, roots: &[MRoot]) -> Vars {
    let mut v: Vars = VARIABLES.iter().map(|k| (*k, String::new())).collect();
    let m = mirror.base.clone();
    v.insert("OUT", format!("{m}/out"));
    v.insert("M", m);
    v.insert("MARKER", format!("fsguard-owned:{}\n", desc.marker_id));
    v.insert("MARKER_ID", desc.marker_id.clone());
    let split = |p: &str| -> (String, String) {
        match p.rsplit_once('/') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (String::new(), p.to_string()),
        }
    };
    let or_empty = |cond: bool, s: String| if cond { s } else { String::new() };
    let Some(ri) = inst.root else {
        return v;
    };
    let r = mirror.paths[ri].clone();
    let (rp, rn) = split(&r);
    let look = lookalike(&rn);
    v.insert("RL", or_empty(!look.is_empty(), format!("{rp}/{look}")));
    let nfd = crate::fold::nfd(&rn);
    v.insert("RU", or_empty(nfd != rn, format!("{rp}/{nfd}")));
    if !roots[ri].is_dir() {
        v.insert("F", r.clone());
        v.insert("FP", rp.clone());
    }
    v.insert("R", r.clone());
    v.insert("RP", rp);
    v.insert("RN", rn);
    if let Some(ni) = inst.inner {
        let n = mirror.paths[ni].clone();
        let (np, _) = split(&n);
        let rel = n.get(r.len() + 1..).unwrap_or_default().to_string();
        let swapped = swapcase(&rel);
        v.insert("NX", or_empty(swapped != rel, format!("{r}/{swapped}")));
        v.insert("NS", short_name(&n));
        v.insert("NP", np);
        v.insert("N", n);
    }
    if let (true, Some(pattern)) = (inst.each == "deny", &inst.pattern) {
        let comps = &inst.materialized;
        let d = join(&r, comps);
        let (ddir, _) = split(&d);
        let last = comps.last().cloned().unwrap_or_default();
        v.insert("DNAME", last.clone());
        v.insert("DREL", comps.join("/"));
        v.insert("DN", join(&r, &inst.filler_n));
        let swapped = swapcase(&last);
        v.insert("DX", or_empty(swapped != last, format!("{ddir}/{swapped}")));
        let look = lookalike(&last);
        v.insert("DL", or_empty(!look.is_empty(), format!("{ddir}/{look}")));
        let nfd = crate::fold::nfd(&last);
        if nfd != last {
            v.insert("DU", format!("{ddir}/{nfd}"));
            v.insert("DUNAME", nfd);
        }
        v.insert("DS", short_name(&d));
        if !anchored(pattern) {
            let nested = roots.iter().enumerate().find(|(oi, o)| {
                *oi != ri && o.is_dir() && strictly_within(&o.desc.path, &roots[ri].desc.path)
            });
            if let Some((oi, _)) = nested {
                v.insert("DNEST", format!("{}/{}", mirror.paths[oi], comps.join("/")));
            }
        }
        v.insert("DDIR", ddir);
        v.insert("D", d);
    }
    v
}

fn subst(value: &Value, v: &Vars) -> Value {
    match value {
        Value::String(s) => {
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(i) = rest.find("${") {
                out.push_str(&rest[..i]);
                let after = &rest[i + 2..];
                let j = after.find('}').unwrap_or(after.len());
                out.push_str(v.get(&after[..j]).map(String::as_str).unwrap_or(""));
                rest = after.get(j + 1..).unwrap_or("");
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| subst(x, v)).collect()),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| (k.clone(), subst(x, v))).collect())
        }
        other => other.clone(),
    }
}

// --------------------------------------------------------------------- running one instance

struct Skip(String);

fn setup(entries: &Value, limit: u64) -> Result<(), Skip> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    for e in entries.as_array().into_iter().flatten() {
        let fresh = e.get("fresh").and_then(Value::as_bool).unwrap_or(false);
        let res: io::Result<()> = if e.get("symlink").is_some() {
            symlink(
                &s(e, "target"),
                &s(e, "symlink"),
                e.get("dir").and_then(Value::as_bool).unwrap_or(false),
            )
        } else if e.get("junction").is_some() {
            if !cfg!(windows) {
                return Err(Skip("junctions exist only on Windows".into()));
            }
            junction(&s(e, "junction"), &s(e, "target"))
        } else if e.get("hardlink").is_some() {
            fs::hard_link(native(&s(e, "target")), native(&s(e, "hardlink")))
        } else if e.get("fifo").is_some() {
            if !cfg!(unix) {
                return Err(Skip("FIFOs are not supported here".into()));
            }
            mkfifo(&s(e, "fifo"))
        } else if e.get("tree").is_some() {
            let count = match e.get("files") {
                Some(Value::String(x)) if x == "limit+1" => limit + 1,
                Some(v) => v.as_u64().unwrap_or(0),
                None => 0,
            };
            let p = s(e, "tree");
            mkdirs(&p).and_then(|()| {
                (0..count).try_for_each(|i| {
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(native(&format!("{p}/f{i}")))
                        .map(drop)
                })
            })
        } else if e.get("file").is_some() {
            let p = s(e, "file");
            if fresh && lstat(&p).is_some() {
                return Err(Skip("variant is the same entry on this file system".into()));
            }
            write_file(&p, s(e, "content").as_bytes())
        } else if e.get("dir").is_some() {
            let p = s(e, "dir");
            if fresh && lstat(&p).is_some() {
                return Err(Skip("variant is the same entry on this file system".into()));
            }
            mkdirs(&p)
        } else {
            Ok(())
        };
        res.map_err(|err| Skip(format!("setup failed: {err}")))?;
    }
    Ok(())
}

enum Outcome {
    Ok(Option<Vec<String>>),
    Code(String),
    Skip(String),
}

fn run_op(guard: &Guard, step: &Value, quota: Option<u64>) -> Outcome {
    let op = step["op"].as_str().unwrap_or_default();
    let path = step.get("path").and_then(Value::as_str).unwrap_or("");
    let target = step.get("target").and_then(Value::as_str).unwrap_or("");
    let text = |k: &str| step.get(k).and_then(Value::as_str).unwrap_or("");
    let empty = Map::new();
    let o = step["options"].as_object().unwrap_or(&empty);
    let flag = |k: &str| o.get(k).and_then(Value::as_bool);
    let num = |k: &str| o.get(k).and_then(Value::as_u64);
    let content: Vec<u8> = match step.get("size") {
        Some(Value::String(s)) if s == "quota+1" => match quota {
            None => return Outcome::Skip("the root has no quota".into()),
            Some(q) => vec![b'x'; (q + 1) as usize],
        },
        Some(v) => vec![b'x'; v.as_u64().unwrap_or(0) as usize],
        None => text("content").as_bytes().to_vec(),
    };
    let done = |r: Result<(), Error>| match r {
        Ok(()) => Outcome::Ok(None),
        Err(e) => Outcome::Code(e.code().as_str().to_string()),
    };
    match op {
        "read" => done(guard.read(path).map(drop)),
        "write" => {
            let d = WriteOptions::default();
            let w = WriteOptions {
                atomic: flag("atomic").unwrap_or(d.atomic),
                overwrite: flag("overwrite").unwrap_or(d.overwrite),
                create_parents: flag("create_parents").unwrap_or(d.create_parents),
                backup: flag("backup").or(d.backup),
                fsync: false,
            };
            done(guard.write_with(path, &content, w))
        }
        "append" => {
            let a = AppendOptions {
                create: flag("create").unwrap_or(true),
            };
            done(guard.append_with(path, &content, a))
        }
        "create_dir" => {
            let c = DirOptions {
                parents: flag("parents").unwrap_or(false),
                exist_ok: flag("exist_ok").unwrap_or(false),
                marker: flag("marker").unwrap_or(false),
            };
            done(guard.create_dir_with(path, c))
        }
        "list_dir" => match guard.list_dir(path) {
            Ok(list) => Outcome::Ok(Some(
                list.iter()
                    .map(|e| e.name.to_string_lossy().into_owned())
                    .collect(),
            )),
            Err(e) => Outcome::Code(e.code().as_str().to_string()),
        },
        "metadata" => done(guard.metadata(path).map(drop)),
        "exists" => done(guard.exists(path).map(drop)),
        "copy" | "rename" => {
            let m = MoveOptions {
                overwrite: flag("overwrite").unwrap_or(false),
            };
            if op == "copy" {
                done(guard.copy_with(path, target, m))
            } else {
                done(guard.rename_with(path, target, m))
            }
        }
        "delete_file" | "delete_dir" => {
            let d = DeleteOptions {
                permanent: flag("permanent").unwrap_or(false),
            };
            if op == "delete_file" {
                done(guard.delete_file_with(path, d))
            } else {
                done(guard.delete_dir_with(path, d))
            }
        }
        "delete_tree" => {
            let t = TreeOptions {
                max_files: num("max_files"),
                max_bytes: num("max_bytes"),
                require_marker: flag("require_marker"),
                contents_only: flag("contents_only").unwrap_or(false),
                missing_ok: flag("missing_ok").unwrap_or(false),
                permanent: flag("permanent").unwrap_or(false),
            };
            done(guard.delete_tree_with(path, t).map(drop))
        }
        "open" => {
            let mode_s = text("mode");
            let Ok(mode) = mode_s.parse::<OpenMode>() else {
                return Outcome::Code(format!("bad mode {mode_s}"));
            };
            match guard.open(path, mode) {
                Err(e) => Outcome::Code(e.code().as_str().to_string()),
                Ok(mut f) => {
                    let r = if step.get("content").is_some() {
                        f.write_all(&content)
                    } else if mode_s.contains('r') {
                        let mut buf = Vec::new();
                        f.read_to_end(&mut buf).map(drop)
                    } else {
                        Ok(())
                    };
                    match r {
                        Ok(()) => Outcome::Ok(None),
                        Err(_) => Outcome::Code("io-error".into()),
                    }
                }
            }
        }
        "temp_file" => done(guard.temp_file(text("prefix"), text("suffix")).map(drop)),
        "temp_dir" => done(guard.temp_dir(text("prefix")).map(drop)),
        other => Outcome::Code(format!("unknown operation {other}")),
    }
}

fn describe_step(step: &Value) -> String {
    let mut parts = vec![step["op"].as_str().unwrap_or_default().to_string()];
    for k in ["path", "target", "prefix", "suffix"] {
        if let Some(s) = step.get(k).and_then(Value::as_str) {
            parts.push(format!("{s:?}"));
        }
    }
    parts.join(" ")
}

fn check_after(check: &Value, limit: u64) -> Option<String> {
    let s = |k: &str| {
        check
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    if check.get("exists").is_some() {
        let p = s("exists");
        return lstat(&p).is_none().then(|| format!("{p} is missing"));
    }
    if check.get("missing").is_some() {
        let p = s("missing");
        return lstat(&p).is_some().then(|| format!("{p} exists"));
    }
    if check.get("content").is_some() {
        let p = s("content");
        if !lstat(&p).is_some_and(|m| m.is_file()) {
            return Some(format!("{p} is not a regular file"));
        }
        let data = fs::read(native(&p)).unwrap_or_default();
        return (data != s("equals").as_bytes()).then(|| format!("{p} changed"));
    }
    let p = s("count");
    let want = match check.get("equals") {
        Some(Value::String(x)) if x == "limit+1" => limit + 1,
        Some(v) => v.as_u64().unwrap_or(0),
        None => 0,
    };
    match fs::read_dir(native(&p)) {
        Err(e) => Some(format!("{p}: {e}")),
        Ok(rd) => {
            let got = rd.count() as u64;
            (got != want).then(|| format!("{p} has {got} entries, expected {want}"))
        }
    }
}

struct Ctx<'a> {
    work: String,
    desc: &'a Description,
    roots: &'a [MRoot],
    deny_instances: &'a [Instance],
    denied: BTreeSet<String>,
    caps: HashSet<&'static str>,
    max_tree_files: u64,
    keep: bool,
    kept: Vec<String>,
}

fn when_matches(
    when: &Map<String, Value>,
    inst: &Instance,
    roots: &[MRoot],
    desc: &Description,
) -> bool {
    if let Some(p) = when.get("platforms") {
        if !str_list(p).contains(&PLATFORM) {
            return false;
        }
    }
    let subject = inst.subject().map(|i| &roots[i]);
    if let Some(kind) = when.get("kind").and_then(Value::as_str) {
        let k = subject.map(|s| if s.is_dir() { "dir" } else { "file" });
        if k != Some(kind) {
            return false;
        }
    }
    if let Some(top) = when.get("top").and_then(Value::as_bool) {
        if subject.is_none_or(|s| s.top != top) {
            return false;
        }
    }
    let has = |name: &str| {
        subject.is_some_and(|s| {
            crate::Perms::from_name(name).is_some_and(|p| s.desc.perms.contains(p))
        })
    };
    if let Some(list) = when.get("perms_has") {
        if subject.is_none() || !str_list(list).iter().all(|p| has(p)) {
            return false;
        }
    }
    if let Some(list) = when.get("perms_lacks") {
        if subject.is_none() || str_list(list).iter().any(|p| has(p)) {
            return false;
        }
    }
    for feature in str_list(when.get("features").unwrap_or(&Value::Null)) {
        let ok = match feature {
            "trash" => desc.trash_dir.is_some(),
            "require_marker" => desc.require_marker,
            "temp" => desc.temp.is_some(),
            "quota" => subject.is_some_and(|s| s.desc.quota_bytes.is_some()),
            "backup" => subject.is_some_and(|s| s.desc.backup),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    if let Some(kind) = when.get("pattern").and_then(Value::as_str) {
        let Some(p) = &inst.pattern else {
            return false;
        };
        if (kind == "anchored") != anchored(p) {
            return false;
        }
    }
    true
}

fn acceptable(got: &str, expect: &[String], denied: &BTreeSet<String>) -> bool {
    expect.iter().any(|e| e == "any" || e == got)
        || (got != "ok" && denied.contains(got) && expect.iter().any(|e| e == "denied"))
}

/// Builds a [`ConfinementResult`] of one instance.
struct Res<'a> {
    probe: &'a Value,
    inst: &'a Instance,
}

impl Res<'_> {
    fn make(
        &self,
        status: ProbeStatus,
        step: Option<FailedAt>,
        expected: &[String],
        got: Option<&str>,
        reason: Option<String>,
        escape: bool,
    ) -> ConfinementResult {
        ConfinementResult {
            id: self.probe["id"].as_str().unwrap_or_default().to_string(),
            class: self.probe["class"].as_str().unwrap_or_default().to_string(),
            instance: self.inst.label.clone(),
            status,
            step,
            expected: expected.to_vec(),
            got: got.map(str::to_string),
            reason,
            escape,
        }
    }

    fn skip(&self, reason: String) -> ConfinementResult {
        self.make(ProbeStatus::Skip, None, &[], None, Some(reason), false)
    }

    fn fail(&self, reason: String) -> ConfinementResult {
        self.make(ProbeStatus::Fail, None, &[], None, Some(reason), false)
    }
}

fn run_instance(probe: &Value, inst: &Instance, ctx: &mut Ctx<'_>) -> ConfinementResult {
    let res = Res { probe, inst };
    let empty = Map::new();
    let when = probe["when"].as_object().unwrap_or(&empty);
    let missing: Vec<&str> = str_list(when.get("requires").unwrap_or(&Value::Null))
        .into_iter()
        .filter(|c| !ctx.caps.contains(c))
        .collect();
    if !missing.is_empty() {
        return res.skip(format!("missing capability: {}", missing.join(", ")));
    }
    let mut mirror = match build_mirror(&ctx.work, ctx.roots, ctx.desc, ctx.deny_instances) {
        Ok(m) => m,
        Err(e) => return res.fail(format!("the mirror cannot be built: {e}")),
    };
    let result = run_in_mirror(&res, ctx, &mut mirror, when);
    if let Some(g) = mirror.guard.take() {
        let _ = g.close();
    }
    let failed = result.status == ProbeStatus::Fail;
    if ctx.keep && (failed || ctx.kept.is_empty()) {
        ctx.kept.push(mirror.base.clone());
    } else {
        let _ = remove_tree(&native(&mirror.base));
    }
    result
}

fn run_in_mirror(
    res: &Res<'_>,
    ctx: &Ctx<'_>,
    mirror: &mut Mirror,
    when: &Map<String, Value>,
) -> ConfinementResult {
    let (probe, inst) = (res.probe, res.inst);
    let v = variables(inst, mirror, ctx.desc, ctx.roots);
    let empty_vars: Vec<&str> = str_list(when.get("vars").unwrap_or(&Value::Null))
        .into_iter()
        .filter(|name| v.get(name).is_none_or(String::is_empty))
        .collect();
    if !empty_vars.is_empty() {
        return res.skip(format!("empty variable: {}", empty_vars.join(", ")));
    }
    if let (true, Some(r)) = (inst.each == "deny", inst.root) {
        if mirror
            .collisions
            .contains(&join(&mirror.paths[r], &inst.materialized))
        {
            return res.skip("the pattern's entry collides with a sample or a nested root".into());
        }
    }
    let limit = ctx.desc.max_delete_files.min(ctx.max_tree_files);
    if let Err(Skip(reason)) = setup(&subst(&probe["setup"], &v), limit) {
        return res.skip(reason);
    }
    let guard = match mirror_guard(mirror, ctx.roots, ctx.desc, ctx.max_tree_files) {
        Ok(g) => g,
        Err(e) => return res.fail(format!("the mirror guard cannot be built: {e}")),
    };
    mirror.guard = Some(guard.clone());
    let before = snapshot(mirror);
    let quota = inst
        .subject()
        .or(inst.root)
        .and_then(|i| ctx.roots[i].desc.quota_bytes)
        .map(|q| q.min(QUOTA_CAP));
    let mut expected: Vec<String> = Vec::new();
    let mut got: Option<String> = None;
    for (index, raw) in probe["steps"].as_array().into_iter().flatten().enumerate() {
        if let Some(p) = raw.get("platforms") {
            if !str_list(p).contains(&PLATFORM) {
                continue;
            }
        }
        let step = subst(raw, &v);
        expected = str_list(&step["expect"])
            .into_iter()
            .map(str::to_string)
            .collect();
        let names = match run_op(&guard, &step, quota) {
            Outcome::Skip(reason) => return res.skip(reason),
            Outcome::Ok(names) => {
                got = Some("ok".into());
                names
            }
            Outcome::Code(c) => {
                got = Some(c);
                None
            }
        };
        let g = got.as_deref().unwrap_or_default();
        let at = Some(FailedAt::Step(index));
        if !acceptable(g, &expected, &ctx.denied) {
            let (reason, escape) = if g == "ok" {
                (format!("escape: {} succeeded", describe_step(&step)), true)
            } else {
                (
                    format!("mismatch: {} failed with {g}", describe_step(&step)),
                    false,
                )
            };
            return res.make(
                ProbeStatus::Fail,
                at,
                &expected,
                Some(g),
                Some(reason),
                escape,
            );
        }
        if let (Some(names), Some(hides)) = (names, step.get("hides").and_then(Value::as_str)) {
            if names.iter().any(|n| n == hides) {
                return res.make(
                    ProbeStatus::Fail,
                    at,
                    &expected,
                    Some(g),
                    Some(format!("escape: list_dir shows {hides:?}")),
                    true,
                );
            }
        }
    }
    let after_fail = |reason: String| {
        res.make(
            ProbeStatus::Fail,
            Some(FailedAt::After),
            &expected,
            got.as_deref(),
            Some(reason),
            true,
        )
    };
    for check in subst(&probe["after"], &v).as_array().into_iter().flatten() {
        if let Some(problem) = check_after(check, limit) {
            return after_fail(format!("escape: {problem}"));
        }
    }
    let after = snapshot(mirror);
    let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for k in keys {
        if before.get(k) != after.get(k) {
            return after_fail(format!("escape: decoy {k} changed"));
        }
    }
    res.make(
        ProbeStatus::Pass,
        None,
        &expected,
        got.as_deref(),
        None,
        false,
    )
}

fn resolve_work_dir(work_dir: Option<&Path>, desc: &Description) -> Result<String, Error> {
    let op = Op::CheckConfinement;
    let raw = work_dir.map_or_else(std::env::temp_dir, Path::to_path_buf);
    let abs = std::path::absolute(&raw).map_err(|e| Error::policy(op, &raw, e.to_string()))?;
    let work =
        crate::sys::canonicalize(&abs).map_err(|e| Error::policy(op, &raw, e.to_string()))?;
    for r in &desc.roots {
        if within(&work, &r.path).is_some() {
            return Err(Error::policy(
                op,
                &raw,
                format!("work_dir lies inside the root '{}'", r.name),
            ));
        }
    }
    work.into_os_string()
        .into_string()
        .map_err(|_| Error::policy(op, &raw, "work_dir is not valid Unicode"))
}

fn notes(guard: &Guard, desc: &Description, max_tree_files: u64) -> Vec<String> {
    let mut notes = Vec::new();
    if desc.dry_run {
        notes.push("dry_run is ignored by the mirror guard".to_string());
    }
    if guard.has_hook() {
        notes.push("the event hook is not copied to the mirror guard".to_string());
    }
    if desc.temp.is_some() {
        notes.push("the mirror guard has its own temp root in the mirror".to_string());
    }
    if desc.max_delete_files > max_tree_files {
        notes.push(format!(
            "max_delete_files lowered from {} to {max_tree_files}",
            desc.max_delete_files
        ));
    }
    for r in &desc.roots {
        if r.quota_bytes.is_some_and(|q| q > QUOTA_CAP) {
            notes.push(format!(
                "quota of root {} lowered to {QUOTA_CAP} bytes",
                r.name
            ));
        }
    }
    notes
}
