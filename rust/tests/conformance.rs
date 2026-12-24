//! Runs the shared conformance vectors (`../conformance/vectors/*.json`) against this crate.
//! Runner rules and vector format: `conformance/README.md`.
//!
//! Environment:
//! - `FSGUARD_CONFORMANCE_STRICT=1`: a capability that `capabilities.json` expects on this
//!   platform but that is unavailable fails instead of skipping (set in CI).
//! - `FSGUARD_CONFORMANCE_FILTER=<regex>`, or a free argument as in
//!   `cargo test --test conformance -- delete`: only matching vector ids, without the count check.
//! - `FSGUARD_CONFORMANCE_DIR`: another `conformance/` directory (to test the runner itself).
//!
//! This target has no test harness (`harness = false`), so cargo never captures its output and
//! the `FSGUARD-CONFORMANCE` lines always reach the log.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fsguard::{
    AppendOptions, DeleteOptions, DirOptions, Event, Grant, Guard, MoveOptions, Op, OpenMode,
    Perms, TreeOptions, WriteOptions,
};
use serde_json::{json, Map, Value};

#[path = "conformance/format.rs"]
mod format;
#[path = "conformance/sandbox.rs"]
mod sandbox;

const LANGUAGE: &str = "rust";

const PLATFORM: &str = if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

// ------------------------------------------------------------------------------- variables

/// `${S}` and `${S_REAL}` of one vector (README, "Variables").
struct Vars {
    s: String,
    s_real: String,
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

impl Vars {
    fn text(&self, t: &str) -> String {
        t.replace("${S}", &self.s)
            .replace("${S_REAL}", &self.s_real)
    }

    /// For `policy_text`, which is parsed as JSON afterwards.
    fn json_text(&self, t: &str) -> String {
        t.replace("${S}", &json_escape(&self.s))
            .replace("${S_REAL}", &json_escape(&self.s_real))
    }

    fn value(&self, v: &Value) -> Value {
        match v {
            Value::String(x) => Value::String(self.text(x)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.value(x)).collect()),
            Value::Object(o) => {
                Value::Object(o.iter().map(|(k, x)| (k.clone(), self.value(x))).collect())
            }
            other => other.clone(),
        }
    }

    /// The variables handed to `from_policy` and `add_root`: `{S}`.
    fn policy_vars(&self) -> HashMap<String, String> {
        [("S".to_string(), self.s.clone())].into()
    }
}

// ------------------------------------------------------------------------------- one step

/// Why a step did not succeed: an fsguard error (code, message), or a problem of the runner or
/// the vector, which no `expect` accepts.
enum StepErr {
    Code(String, String),
    Fail(String),
}

fn code(e: fsguard::Error) -> StepErr {
    StepErr::Code(e.code().as_str().to_string(), e.to_string())
}

/// Errors of the native handle returned by `open`: an fsguard error inside, or `io-error`.
fn handle_error(e: std::io::Error) -> StepErr {
    match e.get_ref().and_then(|i| i.downcast_ref::<fsguard::Error>()) {
        Some(f) => StepErr::Code(f.code().as_str().to_string(), f.to_string()),
        None => StepErr::Code("io-error".to_string(), format!("file handle: {e}")),
    }
}

/// The state of one vector: the guard, named grants and the recording hook.
struct Run {
    guard: Guard,
    vars: Vars,
    grants: HashMap<String, Grant>,
    /// The ops the hook vetoes, when the vector installs a hook.
    veto: Option<Vec<String>>,
    events: Arc<Mutex<Vec<Event>>>,
}

impl Run {
    fn install_hook(&self) {
        let Some(veto) = self.veto.clone() else {
            return;
        };
        let sink = self.events.clone();
        self.guard.on_event(move |e| {
            sink.lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(e.clone());
            if veto.iter().any(|v| v == e.op.as_str()) {
                Err("vetoed by the conformance runner".into())
            } else {
                Ok(())
            }
        });
    }
}

fn event_json(e: &Event) -> Value {
    let slashes = |p: &Path| p.to_string_lossy().replace('\\', "/");
    json!({
        "op": e.op.as_str(),
        "allowed": e.allowed,
        "code": e.code.as_str(),
        "root": e.root,
        "dry_run": e.dry_run,
        "path": slashes(&e.path),
        "target": e.target.as_deref().map(slashes),
    })
}

fn perms_of(v: Option<&Value>) -> Result<Perms, StepErr> {
    let text = match v {
        None => return Ok(Perms::READ_ONLY),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
        Some(other) => return Err(StepErr::Fail(format!("bad perms {other}"))),
    };
    text.parse()
        .map_err(|_| StepErr::Fail(format!("bad perms {text:?}")))
}

fn str_of<'a>(step: &'a Value, k: &str) -> &'a str {
    step.get(k).and_then(Value::as_str).unwrap_or("")
}

/// `canonical(path)` (spec 4.3) and `check_confinement(guard)` (spec section 13).
fn phase2(run: &mut Run, op: &str, step: &Value) -> Result<Value, StepErr> {
    if op == "canonical" {
        let p = run.guard.canonical(str_of(step, "path")).map_err(code)?;
        return Ok(json!({ "path": p.to_string_lossy() }));
    }
    let report = fsguard::testing::check_confinement(
        &run.guard,
        &fsguard::testing::ConfinementOptions::default(),
    )
    .map_err(code)?;
    let s = report.summary;
    eprintln!(
        "confinement: {} probes, {} passed, {} failed, {} skipped",
        s.probes, s.passed, s.failed, s.skipped
    );
    if s.failed > 0 || std::env::var_os("FSGUARD_CONFINEMENT_REPORT").is_some() {
        eprintln!("{}", report.to_json());
    }
    Ok(json!({ "failed": report.summary.failed }))
}

/// Performs one step (variables already replaced); returns the success fields.
// `..d` in the option structs keeps the runner compiling when 1.0 adds option fields.
#[allow(clippy::needless_update)]
fn perform(run: &mut Run, step: &Value) -> Result<Value, StepErr> {
    let guard = &run.guard;
    let op = str_of(step, "op");
    let path = str_of(step, "path");
    let target = str_of(step, "target");
    let content = step.get("content").and_then(Value::as_str);
    let empty = Map::new();
    let o = step
        .get("options")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let flag = |k: &str| o.get(k).and_then(Value::as_bool);
    let num = |k: &str| o.get(k).and_then(Value::as_u64);
    let ok = json!({});
    match op {
        "read" => Ok(json!({ "content": guard.read_to_string(path).map_err(code)? })),
        "write" => {
            let d = WriteOptions::default();
            let w = WriteOptions {
                atomic: flag("atomic").unwrap_or(d.atomic),
                overwrite: flag("overwrite").unwrap_or(d.overwrite),
                create_parents: flag("create_parents").unwrap_or(d.create_parents),
                backup: flag("backup").or(d.backup),
                fsync: flag("fsync").unwrap_or(d.fsync),
                ..d
            };
            guard
                .write_with(path, content.unwrap_or(""), w)
                .map_err(code)?;
            Ok(ok)
        }
        "append" => {
            let d = AppendOptions::default();
            let a = AppendOptions {
                create: flag("create").unwrap_or(d.create),
                ..d
            };
            guard
                .append_with(path, content.unwrap_or(""), a)
                .map_err(code)?;
            Ok(ok)
        }
        "create_dir" => {
            let d = DirOptions::default();
            let c = DirOptions {
                parents: flag("parents").unwrap_or(d.parents),
                exist_ok: flag("exist_ok").unwrap_or(d.exist_ok),
                marker: flag("marker").unwrap_or(d.marker),
                ..d
            };
            guard.create_dir_with(path, c).map_err(code)?;
            Ok(ok)
        }
        "list_dir" => {
            let list = guard.list_dir(path).map_err(code)?;
            let entries: Vec<String> = list
                .iter()
                .map(|e| e.name.to_string_lossy().into_owned())
                .collect();
            let paths: Vec<String> = list
                .iter()
                .map(|e| e.path.to_string_lossy().into_owned())
                .collect();
            Ok(json!({ "entries": entries, "paths": paths }))
        }
        "metadata" => {
            let m = guard.metadata(path).map_err(code)?;
            Ok(json!({ "kind": m.kind.as_str(), "size": m.size }))
        }
        "exists" => Ok(json!({ "value": guard.exists(path).map_err(code)? })),
        "copy" | "rename" => {
            let d = MoveOptions::default();
            let m = MoveOptions {
                overwrite: flag("overwrite").unwrap_or(d.overwrite),
                ..d
            };
            if op == "copy" {
                guard.copy_with(path, target, m).map_err(code)?;
            } else {
                guard.rename_with(path, target, m).map_err(code)?;
            }
            Ok(ok)
        }
        "delete_file" | "delete_dir" => {
            let d = DeleteOptions::default();
            let del = DeleteOptions {
                permanent: flag("permanent").unwrap_or(d.permanent),
                ..d
            };
            if op == "delete_file" {
                guard.delete_file_with(path, del).map_err(code)?;
            } else {
                guard.delete_dir_with(path, del).map_err(code)?;
            }
            Ok(ok)
        }
        "delete_tree" => {
            let d = TreeOptions::default();
            let t = TreeOptions {
                max_files: num("max_files").or(d.max_files),
                max_bytes: num("max_bytes").or(d.max_bytes),
                require_marker: flag("require_marker").or(d.require_marker),
                contents_only: flag("contents_only").unwrap_or(d.contents_only),
                missing_ok: flag("missing_ok").unwrap_or(d.missing_ok),
                permanent: flag("permanent").unwrap_or(d.permanent),
                ..d
            };
            let s = guard.delete_tree_with(path, t).map_err(code)?;
            Ok(json!({ "stats": { "files": s.files, "dirs": s.dirs, "bytes": s.bytes } }))
        }
        "open" => {
            let mode: OpenMode = str_of(step, "mode")
                .parse()
                .map_err(|_| StepErr::Fail(format!("bad mode {:?}", str_of(step, "mode"))))?;
            let mut f = guard.open(path, mode).map_err(code)?;
            match content {
                Some(c) => {
                    f.write_all(c.as_bytes()).map_err(handle_error)?;
                    Ok(ok)
                }
                None => {
                    let mut s = String::new();
                    f.read_to_string(&mut s).map_err(handle_error)?;
                    Ok(json!({ "content": s }))
                }
            }
        }
        "explain" => {
            let for_op: Op = str_of(step, "for")
                .parse()
                .map_err(|_| StepErr::Fail(format!("bad op {:?}", str_of(step, "for"))))?;
            let t = step.get("target").map(|_| Path::new(target));
            let d = guard.explain(for_op, path, t);
            Ok(json!({ "allowed": d.allowed, "code": d.code.as_str() }))
        }
        "safe_join" => {
            let parts: Vec<&str> = step["parts"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let p = fsguard::safe_join(str_of(step, "base"), &parts).map_err(code)?;
            Ok(json!({ "path": p.to_string_lossy() }))
        }
        "add_root" => {
            guard
                .add_root_value(&step["root"], &run.vars.policy_vars())
                .map_err(code)?;
            Ok(ok)
        }
        "remove_root" => {
            guard.remove_root(str_of(step, "name")).map_err(code)?;
            Ok(ok)
        }
        "load_policy" => {
            let mut vars: HashMap<String, String> = step
                .get("vars")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                .collect();
            vars.entry("S".to_string())
                .or_insert_with(|| run.vars.s.clone());
            let text = match step.get("policy_text").and_then(Value::as_str) {
                Some(t) => t.to_string(),
                None => step["policy"].to_string(),
            };
            run.guard = Guard::from_policy_json(&text, &vars).map_err(code)?;
            run.install_hook();
            Ok(ok)
        }
        "grant" => {
            let g = guard
                .grant(path, perms_of(step.get("perms"))?)
                .map_err(code)?;
            run.grants.insert(str_of(step, "as").to_string(), g);
            Ok(ok)
        }
        "revoke" => {
            let name = str_of(step, "grant");
            run.grants
                .remove(name)
                .ok_or_else(|| StepErr::Fail(format!("no grant named {name:?}")))?
                .revoke();
            Ok(ok)
        }
        "canonical" | "confinement" => phase2(run, op, step),
        other => Err(StepErr::Fail(format!("unknown op {other}"))),
    }
}

/// Result paths are compared after `\` → `/` on Windows (README, "Steps").
fn norm_paths(v: &Value) -> Value {
    match v {
        Value::String(s) if cfg!(windows) => Value::String(s.replace('\\', "/")),
        Value::Array(a) => Value::Array(a.iter().map(norm_paths).collect()),
        other => other.clone(),
    }
}

/// Compares recorded events with the expected ones (README, "Audit hook").
fn check_events(got: &[Value], want: &[Value]) -> Result<(), String> {
    if got.len() != want.len() {
        return Err(format!(
            "expected {} events, got {}: {}",
            want.len(),
            got.len(),
            Value::Array(got.to_vec())
        ));
    }
    let fold = |s: &str| {
        if cfg!(windows) {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    };
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        for (k, wv) in w.as_object().into_iter().flatten() {
            let ok = match k.as_str() {
                "path_end" | "target_end" => {
                    let have = g[if k == "path_end" { "path" } else { "target" }].as_str();
                    let suffix = format!("/{}", wv.as_str().unwrap_or(""));
                    have.is_some_and(|h| fold(h).ends_with(&fold(&suffix)))
                }
                _ => g.get(k) == Some(wv),
            };
            if !ok {
                return Err(format!("event {}: {k} expected {wv}, got {g}", i + 1));
            }
        }
    }
    Ok(())
}

fn check_step(run: &mut Run, step: &Value) -> Result<(), String> {
    let op = str_of(step, "op");
    let empty = Map::new();
    let expect = step["expect"].as_object().unwrap_or(&empty);
    if op == "events" {
        if run.veto.is_none() {
            return Err("the vector installs no hook".to_string());
        }
        let recorded: Vec<Value> = run
            .events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
            .map(|e| event_json(&e))
            .collect();
        if !expect.contains_key("ok") {
            return Err("expected an error, but events cannot fail".to_string());
        }
        return match expect.get("events").and_then(Value::as_array) {
            Some(want) => check_events(&recorded, want),
            None => Ok(()),
        };
    }
    let result = perform(run, step);
    if op == "explain" {
        let got = match result {
            Ok(got) => got,
            Err(StepErr::Code(c, m)) => return Err(format!("explain failed with {c} ({m})")),
            Err(StepErr::Fail(m)) => return Err(m),
        };
        for (k, want) in expect {
            if got.get(k) != Some(want) {
                return Err(format!("{k}: expected {want}, got {}", got[k]));
            }
        }
        return Ok(());
    }
    if let Some(want) = expect.get("error") {
        let codes: Vec<&str> = match want {
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            other => other.as_str().into_iter().collect(),
        };
        let wanted = codes.join(" or ");
        return match result {
            Err(StepErr::Code(c, _)) if codes.contains(&c.as_str()) => Ok(()),
            Err(StepErr::Code(c, m)) => Err(format!("expected error {wanted}, got {c} ({m})")),
            Err(StepErr::Fail(m)) => Err(m),
            Ok(got) => Err(format!("expected error {wanted}, got success {got}")),
        };
    }
    if expect.contains_key("error_any") {
        return match result {
            Err(StepErr::Code(..)) => Ok(()),
            Err(StepErr::Fail(m)) => Err(m),
            Ok(got) => Err(format!("expected an error, got success {got}")),
        };
    }
    let got = match result {
        Ok(got) => got,
        Err(StepErr::Code(c, m)) => return Err(format!("expected success, got {c} ({m})")),
        Err(StepErr::Fail(m)) => return Err(m),
    };
    for (k, want) in expect {
        if k == "ok" {
            continue;
        }
        let have = got.get(k).cloned().unwrap_or(Value::Null);
        let same = match k.as_str() {
            "path" | "paths" => norm_paths(&have) == norm_paths(want),
            // Only the counters the vector names are compared.
            "stats" => want
                .as_object()
                .into_iter()
                .flatten()
                .all(|(sk, sv)| have.get(sk) == Some(sv)),
            _ => have == *want,
        };
        if !same {
            return Err(format!("{k}: expected {want}, got {have}"));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------- one vector

fn run_in(v: &Value, sandbox: &Path) -> Result<(), String> {
    let s = sandbox
        .to_str()
        .ok_or("sandbox path is not UTF-8")?
        .to_string();
    let s_real = sandbox::real_path(sandbox).map_err(|e| format!("sandbox: canonicalize: {e}"))?;
    let vars = Vars { s, s_real };
    sandbox::setup(
        sandbox,
        v["setup"].as_array().map(Vec::as_slice).unwrap_or(&[]),
    )?;
    let guard = match v.get("policy") {
        Some(p) => Guard::from_policy_json(&vars.value(p).to_string(), &vars.policy_vars())
            .map_err(|e| format!("policy: {} ({e})", e.code().as_str()))?,
        None => Guard::new(),
    };
    let veto = v.get("hook").map(|h| {
        h["veto"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    });
    let mut run = Run {
        guard,
        vars,
        grants: HashMap::new(),
        veto,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    run.install_hook();
    for (i, raw) in v["steps"].as_array().into_iter().flatten().enumerate() {
        let mut step = run.vars.value(raw);
        if let Some(t) = raw.get("policy_text").and_then(Value::as_str) {
            step["policy_text"] = Value::String(run.vars.json_text(t));
        }
        check_step(&mut run, &step).map_err(|e| {
            format!(
                "step {} ({} {}): {e}",
                i + 1,
                str_of(&step, "op"),
                str_of(&step, "path")
            )
        })?;
    }
    drop(run);
    sandbox::after(
        sandbox,
        v["after"].as_array().map(Vec::as_slice).unwrap_or(&[]),
    )
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

fn run_vector(v: &Value) -> Result<(), String> {
    let sandbox = sandbox::create("fsguard-conf-").map_err(|e| format!("sandbox: {e}"))?;
    // A panic in one vector must not stop the others (runner rule 4).
    let result = panic::catch_unwind(AssertUnwindSafe(|| run_in(v, &sandbox)))
        .unwrap_or_else(|p| Err(format!("panic: {}", panic_message(p.as_ref()))));
    sandbox::remove_tree(&sandbox);
    result
}

// ------------------------------------------------------------------------------- the suite

enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
}

struct Capabilities {
    /// Names defined in `capabilities.json`.
    known: Vec<String>,
    /// Names `capabilities.json` expects on this platform.
    expected: Vec<String>,
    /// Names the sandbox offers.
    present: Vec<&'static str>,
    strict: bool,
}

fn evaluate(v: &Value, caps: &Capabilities) -> Outcome {
    let errs = format::check(v, &caps.known);
    if !errs.is_empty() {
        return Outcome::Fail(format!("unsupported vector feature: {}", errs.join("; ")));
    }
    if let Some(p) = v.get("platforms").and_then(Value::as_array) {
        if !p.iter().any(|x| x == PLATFORM) {
            let names: Vec<&str> = p.iter().filter_map(Value::as_str).collect();
            return Outcome::Skip(format!("only on {}", names.join(", ")));
        }
    }
    let missing: Vec<&str> = v
        .get("requires")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|r| !caps.present.contains(r))
        .collect();
    if !missing.is_empty() {
        let expected: Vec<&str> = missing
            .iter()
            .copied()
            .filter(|m| caps.expected.iter().any(|e| e == m))
            .collect();
        if caps.strict && !expected.is_empty() {
            return Outcome::Fail(format!(
                "capability {} expected on {PLATFORM} but unavailable (FSGUARD_CONFORMANCE_STRICT=1)",
                expected.join(", ")
            ));
        }
        return Outcome::Skip(format!("missing capability {}", missing.join(", ")));
    }
    match run_vector(v) {
        Ok(()) => Outcome::Pass,
        Err(e) => Outcome::Fail(e),
    }
}

fn read_json(p: &Path) -> Result<Value, String> {
    let text = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))
}

/// One line, as runner rule 4 requires.
fn one_line(s: &str) -> String {
    const MAX: usize = 2000;
    let mut out: String = s
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if out.len() > MAX {
        let mut end = MAX;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str(" ...");
    }
    out
}

/// The vector filter: `FSGUARD_CONFORMANCE_FILTER`, else the first free argument (libtest-style
/// flags that take a value are skipped).
fn filter_source() -> Option<String> {
    if let Ok(f) = std::env::var("FSGUARD_CONFORMANCE_FILTER") {
        if !f.is_empty() {
            return Some(f);
        }
    }
    const WITH_VALUE: &[&str] = &[
        "--test-threads",
        "--format",
        "--color",
        "--skip",
        "--logfile",
        "--shuffle-seed",
        "-Z",
    ];
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if WITH_VALUE.contains(&a.as_str()) {
            args.next();
        } else if !a.starts_with('-') {
            return Some(a);
        }
    }
    None
}

/// Loads `vectors/*.json` and checks the files and counts against `suite.json` (rule 1).
fn load_vectors(conf: &Path, suite: &Value, errors: &mut Vec<String>) -> Vec<Value> {
    let dir = conf.join("vectors");
    let mut files: Vec<PathBuf> = match fs::read_dir(&dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect(),
        Err(e) => {
            errors.push(format!("{}: {e}", dir.display()));
            Vec::new()
        }
    };
    files.sort();
    let empty = Map::new();
    let listed = suite["files"].as_object().unwrap_or(&empty);
    let mut vectors = Vec::new();
    let mut seen = HashSet::new();
    for f in &files {
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        seen.insert(name.clone());
        let list = match read_json(f) {
            Ok(Value::Object(mut doc)) => match doc.remove("vectors") {
                Some(Value::Array(list)) => list,
                _ => {
                    errors.push(format!("{name}: no \"vectors\" array"));
                    continue;
                }
            },
            Ok(_) => {
                errors.push(format!("{name}: not a JSON object"));
                continue;
            }
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        match listed.get(&name).and_then(Value::as_u64) {
            None => errors.push(format!("{name} is not listed in suite.json")),
            Some(n) if n != list.len() as u64 => errors.push(format!(
                "{name} has {} vectors, suite.json says {n}",
                list.len()
            )),
            Some(_) => {}
        }
        vectors.extend(list);
    }
    for name in listed.keys() {
        if !seen.contains(name) {
            errors.push(format!("{name} is listed in suite.json but missing"));
        }
    }
    vectors
}

/// The ids listed in `expected-failures.json` for this language and platform (rule 5).
fn expected_failures(
    doc: &Value,
    ids: &HashSet<&str>,
    errors: &mut Vec<String>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let entries = match doc.get(LANGUAGE) {
        Some(Value::Object(entries)) => entries,
        _ => {
            errors.push(format!("expected-failures.json: no object for {LANGUAGE}"));
            return out;
        }
    };
    for (id, plats) in entries {
        if !ids.contains(id.as_str()) {
            errors.push(format!(
                "expected-failures.json: {LANGUAGE}: unknown vector {id}"
            ));
        }
        match plats.as_array() {
            Some(p) if p.iter().all(Value::is_string) => {
                if p.iter().any(|x| x == PLATFORM) {
                    out.insert(id.clone());
                }
            }
            _ => errors.push(format!(
                "expected-failures.json: {LANGUAGE}: {id}: platforms must be a list"
            )),
        }
    }
    out
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn main() {
    if std::env::args().any(|a| a == "--list") {
        println!("conformance: test");
        return;
    }
    let conf = std::env::var_os("FSGUARD_CONFORMANCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance"));
    let strict = std::env::var("FSGUARD_CONFORMANCE_STRICT").as_deref() == Ok("1");
    let filter = filter_source().map(|f| match regex_lite::Regex::new(&f) {
        Ok(r) => (f, r),
        Err(e) => {
            eprintln!("conformance: invalid filter {f:?}: {e}");
            std::process::exit(2);
        }
    });
    // Problems of the suite as a whole; each fails the run.
    let mut errors: Vec<String> = Vec::new();
    let mut load = |name: &str| {
        read_json(&conf.join(name)).unwrap_or_else(|e| {
            errors.push(e);
            Value::Null
        })
    };
    let suite_doc = load("suite.json");
    let caps_doc = load("capabilities.json");
    let xfail_doc = load("expected-failures.json");

    let vectors = load_vectors(&conf, &suite_doc, &mut errors);
    let total = suite_doc["total"].as_u64();
    if total.is_none() {
        errors.push("suite.json: no total".to_string());
    }
    let mut ids = HashSet::new();
    for v in &vectors {
        if let Some(id) = v.get("id").and_then(Value::as_str) {
            if !ids.insert(id) {
                errors.push(format!("duplicate vector id {id}"));
            }
        }
    }
    let xfail = expected_failures(&xfail_doc, &ids, &mut errors);

    let caps = Capabilities {
        known: caps_doc["capabilities"]
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default(),
        expected: strings(&caps_doc["expected"][PLATFORM]),
        present: sandbox::capabilities(),
        strict,
    };
    println!(
        "conformance: {LANGUAGE} on {PLATFORM}, capabilities [{}], strict {}",
        caps.present.join(", "),
        if strict { "on" } else { "off" }
    );
    let missing: Vec<&str> = caps
        .expected
        .iter()
        .map(String::as_str)
        .filter(|c| !caps.present.contains(c))
        .collect();
    if !missing.is_empty() {
        let msg = format!(
            "capabilities expected on {PLATFORM} but unavailable: {}",
            missing.join(", ")
        );
        if strict {
            errors.push(msg);
        } else {
            println!("conformance: {msg}; their vectors are skipped (FSGUARD_CONFORMANCE_STRICT=1 fails instead)");
        }
    }
    if let Some((f, _)) = &filter {
        println!("conformance: filter {f:?}; the count check is skipped");
    }

    let (mut pass, mut fail, mut xfailed, mut xpassed, mut skip) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for (index, v) in vectors.iter().enumerate() {
        let raw_id = v.get("id").and_then(Value::as_str).unwrap_or("");
        if let Some((_, re)) = &filter {
            if !re.is_match(raw_id) {
                continue;
            }
        }
        // The id is one field of the status line.
        let id = if raw_id.is_empty() {
            format!("<vector-{}>", index + 1)
        } else {
            raw_id.split_whitespace().collect::<Vec<_>>().join("_")
        };
        let listed = xfail.contains(raw_id);
        let (status, reason) = match evaluate(v, &caps) {
            Outcome::Pass if listed => {
                xpassed += 1;
                (
                    "XPASS",
                    Some("passes but is listed in expected-failures.json".to_string()),
                )
            }
            Outcome::Pass => {
                pass += 1;
                ("PASS", None)
            }
            Outcome::Fail(r) if listed => {
                xfailed += 1;
                ("XFAIL", Some(r))
            }
            Outcome::Fail(r) => {
                fail += 1;
                ("FAIL", Some(r))
            }
            Outcome::Skip(r) => {
                skip += 1;
                ("SKIP", Some(r))
            }
        };
        match reason {
            Some(r) => println!(
                "FSGUARD-CONFORMANCE {status} {LANGUAGE} {PLATFORM} {id} {}",
                one_line(&r)
            ),
            None => println!("FSGUARD-CONFORMANCE {status} {LANGUAGE} {PLATFORM} {id}"),
        }
    }

    // Rule 6: every vector of suite.json was run or skipped.
    let counted = pass + fail + xfailed + xpassed + skip;
    if let (None, Some(total)) = (&filter, total) {
        if counted != total {
            errors.push(format!(
                "{counted} vectors run or skipped, suite.json lists {total}"
            ));
        }
    }
    for e in &errors {
        println!("conformance: ERROR {e}");
    }
    println!(
        "conformance: {LANGUAGE} {PLATFORM}: {pass} passed, {fail} failed, {xfailed} xfail, {xpassed} xpass, {skip} skipped ({counted} vectors)"
    );
    if fail > 0 || xpassed > 0 || !errors.is_empty() {
        std::process::exit(1);
    }
}
