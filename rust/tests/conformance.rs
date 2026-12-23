//! Runs the shared conformance vectors (`../conformance/vectors/*.json`) against this crate.
//! Format: `conformance/README.md`.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fsguard::{
    AppendOptions, DeleteOptions, DirOptions, Event, Grant, Guard, MoveOptions, Op, OpenMode,
    Perms, TreeOptions, WriteOptions,
};
use serde_json::{json, Map, Value};

const PLATFORM: &str = if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

fn unique(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos:x}", std::process::id()))
}

fn rel(sandbox: &Path, r: &str) -> PathBuf {
    let mut p = sandbox.to_path_buf();
    for c in r.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
    }
    p
}

#[cfg(windows)]
fn symlink(target: &Path, link: &Path, dir: bool) -> std::io::Result<()> {
    if dir {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path, _dir: bool) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

fn junction(target: &Path, link: &Path) -> std::io::Result<()> {
    if !cfg!(windows) {
        return Err(std::io::Error::other("junctions exist only on Windows"));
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
        Err(std::io::Error::other(format!(
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )))
    }
}

/// The read-only attribute on Windows, mode 0444 (or back to 0644) on POSIX.
fn set_readonly(p: &Path, on: bool) -> std::io::Result<()> {
    let mut perms = fs::metadata(p)?.permissions();
    #[cfg(unix)]
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, if on { 0o444 } else { 0o644 });
    #[cfg(windows)]
    perms.set_readonly(on);
    fs::set_permissions(p, perms)
}

/// Clears the read-only flag that setup gave some files, without following links.
fn make_writable(p: &Path) {
    let Ok(m) = fs::symlink_metadata(p) else {
        return;
    };
    if m.is_dir() {
        for e in fs::read_dir(p).into_iter().flatten().flatten() {
            make_writable(&e.path());
        }
    } else if m.is_file() && m.permissions().readonly() {
        let _ = set_readonly(p, false);
    }
}

/// Removes a tree without following links (std's remove_dir_all removes links as links).
fn remove(p: &Path) {
    make_writable(p);
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            let _ = fs::remove_dir_all(p);
        }
        Ok(_) => {
            if fs::remove_file(p).is_err() {
                let _ = fs::remove_dir(p);
            }
        }
        Err(_) => {}
    }
}

fn capabilities() -> Vec<&'static str> {
    let probe = unique("fsguard-probe");
    let mut caps = Vec::new();
    if fs::create_dir_all(probe.join("d")).is_err() {
        return caps;
    }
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
    remove(&probe);
    caps
}

fn subst(v: &Value, s: &str) -> Value {
    match v {
        Value::String(x) => Value::String(x.replace("${S}", s)),
        Value::Array(a) => Value::Array(a.iter().map(|x| subst(x, s)).collect()),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| (k.clone(), subst(x, s))).collect())
        }
        other => other.clone(),
    }
}

fn setup(sandbox: &Path, entries: &[Value]) -> Result<(), String> {
    let e = |what: &str, err: std::io::Error| format!("setup {what}: {err}");
    for s in entries {
        if let Some(l) = s.get("symlink").and_then(Value::as_str) {
            let target = rel(sandbox, s["target"].as_str().unwrap_or(""));
            let dir = s.get("dir").and_then(Value::as_bool).unwrap_or(false);
            let link = rel(sandbox, l);
            fs::create_dir_all(link.parent().unwrap()).map_err(|x| e(l, x))?;
            symlink(&target, &link, dir).map_err(|x| e(l, x))?;
        } else if let Some(j) = s.get("junction").and_then(Value::as_str) {
            let link = rel(sandbox, j);
            fs::create_dir_all(link.parent().unwrap()).map_err(|x| e(j, x))?;
            junction(&rel(sandbox, s["target"].as_str().unwrap_or("")), &link)
                .map_err(|x| e(j, x))?;
        } else if let Some(h) = s.get("hardlink").and_then(Value::as_str) {
            let link = rel(sandbox, h);
            fs::create_dir_all(link.parent().unwrap()).map_err(|x| e(h, x))?;
            fs::hard_link(rel(sandbox, s["target"].as_str().unwrap_or("")), &link)
                .map_err(|x| e(h, x))?;
        } else if let Some(f) = s.get("file").and_then(Value::as_str) {
            let p = rel(sandbox, f);
            fs::create_dir_all(p.parent().unwrap()).map_err(|x| e(f, x))?;
            fs::write(&p, s.get("content").and_then(Value::as_str).unwrap_or(""))
                .map_err(|x| e(f, x))?;
            if s.get("readonly").and_then(Value::as_bool) == Some(true) {
                set_readonly(&p, true).map_err(|x| e(f, x))?;
            }
        } else if let Some(d) = s.get("dir").and_then(Value::as_str) {
            fs::create_dir_all(rel(sandbox, d)).map_err(|x| e(d, x))?;
        } else {
            return Err(format!("unknown setup entry {s}"));
        }
    }
    Ok(())
}

fn after(sandbox: &Path, checks: &[Value]) -> Result<(), String> {
    for a in checks {
        if let Some(r) = a.get("exists").and_then(Value::as_str) {
            if fs::symlink_metadata(rel(sandbox, r)).is_err() {
                return Err(format!("after: {r} should exist"));
            }
        } else if let Some(r) = a.get("missing").and_then(Value::as_str) {
            if fs::symlink_metadata(rel(sandbox, r)).is_ok() {
                return Err(format!("after: {r} should be missing"));
            }
        } else if let Some(r) = a.get("content").and_then(Value::as_str) {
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
        } else if let Some(r) = a.get("count").and_then(Value::as_str) {
            let n = fs::read_dir(rel(sandbox, r))
                .map_err(|e| format!("after: {r}: {e}"))?
                .count() as u64;
            if Some(n) != a["equals"].as_u64() {
                return Err(format!(
                    "after: {r} has {n} entries, expected {}",
                    a["equals"]
                ));
            }
        } else {
            return Err(format!("unknown after entry {a}"));
        }
    }
    Ok(())
}

fn opt_bool(o: &Map<String, Value>, k: &str) -> Option<bool> {
    o.get(k).and_then(Value::as_bool)
}

fn opt_u64(o: &Map<String, Value>, k: &str) -> Option<u64> {
    o.get(k).and_then(Value::as_u64)
}

fn str_of<'a>(step: &'a Value, k: &str) -> &'a str {
    step.get(k).and_then(Value::as_str).unwrap_or("")
}

/// The state of one vector: the guard, named grants and the recording hook.
struct Run {
    guard: Guard,
    vars: HashMap<String, String>,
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
            sink.lock().unwrap().push(e.clone());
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

fn perms_of(v: &Value) -> Result<Perms, String> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
        other => return Err(format!("bad perms {other}")),
    };
    text.parse().map_err(|_| format!("bad perms {text}"))
}

/// Performs one step; returns the success fields or the error code.
fn perform(run: &mut Run, step: &Value) -> Result<Value, String> {
    let guard = &run.guard;
    let vars = &run.vars;
    let op = str_of(step, "op");
    let path = str_of(step, "path");
    let target = str_of(step, "target");
    let content = step.get("content").and_then(Value::as_str);
    let empty = Map::new();
    let o = step
        .get("options")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let code = |e: fsguard::Error| e.code().as_str().to_string();
    let ok = json!({});
    match op {
        "read" => Ok(json!({ "content": guard.read_to_string(path).map_err(code)? })),
        "write" => {
            let d = WriteOptions::default();
            let opts = WriteOptions {
                atomic: opt_bool(o, "atomic").unwrap_or(d.atomic),
                overwrite: opt_bool(o, "overwrite").unwrap_or(d.overwrite),
                create_parents: opt_bool(o, "create_parents").unwrap_or(d.create_parents),
                backup: opt_bool(o, "backup"),
                fsync: opt_bool(o, "fsync").unwrap_or(d.fsync),
            };
            guard
                .write_with(path, content.unwrap_or(""), opts)
                .map_err(code)?;
            Ok(ok)
        }
        "append" => {
            let opts = AppendOptions {
                create: opt_bool(o, "create").unwrap_or(true),
            };
            guard
                .append_with(path, content.unwrap_or(""), opts)
                .map_err(code)?;
            Ok(ok)
        }
        "create_dir" => {
            let opts = DirOptions {
                parents: opt_bool(o, "parents").unwrap_or(false),
                exist_ok: opt_bool(o, "exist_ok").unwrap_or(false),
                marker: opt_bool(o, "marker").unwrap_or(false),
            };
            guard.create_dir_with(path, opts).map_err(code)?;
            Ok(ok)
        }
        "list_dir" => {
            let entries: Vec<String> = guard
                .list_dir(path)
                .map_err(code)?
                .into_iter()
                .map(|e| e.name.to_string_lossy().into_owned())
                .collect();
            Ok(json!({ "entries": entries }))
        }
        "metadata" => {
            let m = guard.metadata(path).map_err(code)?;
            Ok(json!({ "kind": m.kind.as_str(), "size": m.size }))
        }
        "exists" => Ok(json!({ "value": guard.exists(path).map_err(code)? })),
        "copy" | "rename" => {
            let opts = MoveOptions {
                overwrite: opt_bool(o, "overwrite").unwrap_or(false),
            };
            if op == "copy" {
                guard.copy_with(path, target, opts).map_err(code)?;
            } else {
                guard.rename_with(path, target, opts).map_err(code)?;
            }
            Ok(ok)
        }
        "delete_file" | "delete_dir" => {
            let opts = DeleteOptions {
                permanent: opt_bool(o, "permanent").unwrap_or(false),
            };
            if op == "delete_file" {
                guard.delete_file_with(path, opts).map_err(code)?;
            } else {
                guard.delete_dir_with(path, opts).map_err(code)?;
            }
            Ok(ok)
        }
        "delete_tree" => {
            let opts = TreeOptions {
                max_files: opt_u64(o, "max_files"),
                max_bytes: opt_u64(o, "max_bytes"),
                require_marker: opt_bool(o, "require_marker"),
                contents_only: opt_bool(o, "contents_only").unwrap_or(false),
                missing_ok: opt_bool(o, "missing_ok").unwrap_or(false),
                permanent: opt_bool(o, "permanent").unwrap_or(false),
            };
            let s = guard.delete_tree_with(path, opts).map_err(code)?;
            Ok(json!({ "stats": { "files": s.files, "dirs": s.dirs, "bytes": s.bytes } }))
        }
        "open" => {
            let mode: OpenMode = str_of(step, "mode")
                .parse()
                .map_err(|_| format!("bad mode {}", str_of(step, "mode")))?;
            let mut f = guard.open(path, mode).map_err(code)?;
            let io = |e: std::io::Error| format!("io-error ({e})");
            match content {
                Some(c) => {
                    f.write_all(c.as_bytes()).map_err(io)?;
                    Ok(ok)
                }
                None => {
                    let mut s = String::new();
                    f.read_to_string(&mut s).map_err(io)?;
                    Ok(json!({ "content": s }))
                }
            }
        }
        "explain" => {
            let for_op: Op = str_of(step, "for")
                .parse()
                .map_err(|_| format!("bad op {}", str_of(step, "for")))?;
            let t = (!target.is_empty()).then(|| Path::new(target));
            let d = guard.explain(for_op, path, t);
            Ok(json!({ "allowed": d.allowed, "code": d.code.as_str() }))
        }
        "safe_join" => {
            let parts: Vec<String> = step["parts"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let p = fsguard::safe_join(str_of(step, "base"), &parts).map_err(code)?;
            Ok(json!({ "path": p.to_string_lossy() }))
        }
        "add_root" => {
            guard.add_root_value(&step["root"], vars).map_err(code)?;
            Ok(ok)
        }
        "remove_root" => {
            guard.remove_root(str_of(step, "name")).map_err(code)?;
            Ok(ok)
        }
        "load_policy" => {
            run.guard = Guard::from_policy_value(&step["policy"], vars, None).map_err(code)?;
            run.install_hook();
            Ok(ok)
        }
        "grant" => {
            let g = guard.grant(path, perms_of(&step["perms"])?).map_err(code)?;
            run.grants.insert(str_of(step, "as").to_string(), g);
            Ok(ok)
        }
        "revoke" => {
            let name = str_of(step, "grant");
            run.grants
                .remove(name)
                .ok_or_else(|| format!("no grant named {name}"))?
                .revoke();
            Ok(ok)
        }
        "events" => {
            let recorded: Vec<Value> = run
                .events
                .lock()
                .unwrap()
                .drain(..)
                .map(|e| event_json(&e))
                .collect();
            Ok(json!({ "events": recorded }))
        }
        other => Err(format!("unknown op {other}")),
    }
}

fn norm_path(v: &Value) -> Value {
    match v.as_str() {
        Some(s) if cfg!(windows) => Value::String(s.replace('\\', "/")),
        _ => v.clone(),
    }
}

/// Compares recorded events with the expected ones (conformance/README.md, "Audit hook").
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
    let expect = &step["expect"];
    let result = perform(run, step);
    if str_of(step, "op") == "events" {
        let got = result?;
        let empty = Vec::new();
        return check_events(
            got["events"].as_array().unwrap_or(&empty),
            expect["events"].as_array().unwrap_or(&empty),
        );
    }
    if str_of(step, "op") == "explain" {
        let got = result?;
        if got["allowed"] != expect["allowed"] || got["code"] != expect["code"] {
            return Err(format!("expected {expect}, got {got}"));
        }
        return Ok(());
    }
    match (expect.get("error").and_then(Value::as_str), result) {
        (Some(want), Err(got)) if want == got => Ok(()),
        (Some(want), Err(got)) => Err(format!("expected error {want}, got {got}")),
        (Some(want), Ok(got)) => Err(format!("expected error {want}, got success {got}")),
        (None, Err(got)) => Err(format!("expected success, got {got}")),
        (None, Ok(got)) => {
            for (k, want) in expect.as_object().into_iter().flatten() {
                if k == "ok" {
                    continue;
                }
                let have = got.get(k).cloned().unwrap_or(Value::Null);
                let (have, want) = if k == "path" {
                    (norm_path(&have), norm_path(want))
                } else {
                    (have, want.clone())
                };
                if have != want {
                    return Err(format!("{k}: expected {want}, got {have}"));
                }
            }
            Ok(())
        }
    }
}

fn run_vector(v: &Value, steps_run: &mut usize) -> Result<(), String> {
    let sandbox = unique("fsguard-conf");
    fs::create_dir_all(&sandbox).map_err(|e| format!("sandbox: {e}"))?;
    let s = sandbox.to_string_lossy().into_owned();
    let vars: HashMap<String, String> = [("S".to_string(), s.clone())].into();
    let result = (|| {
        setup(
            &sandbox,
            v["setup"].as_array().map(Vec::as_slice).unwrap_or(&[]),
        )?;
        let guard = match v.get("policy") {
            Some(p) => {
                Guard::from_policy_value(p, &vars, None).map_err(|e| format!("policy: {e}"))?
            }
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
            vars: vars.clone(),
            grants: HashMap::new(),
            veto,
            events: Arc::new(Mutex::new(Vec::new())),
        };
        run.install_hook();
        for (i, raw) in v["steps"].as_array().into_iter().flatten().enumerate() {
            // Policies and roots keep `${S}` so that variable expansion is exercised.
            let step = match raw.get("op").and_then(Value::as_str) {
                Some("load_policy") | Some("add_root") => raw.clone(),
                _ => subst(raw, &s),
            };
            *steps_run += 1;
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
        after(
            &sandbox,
            v["after"].as_array().map(Vec::as_slice).unwrap_or(&[]),
        )
    })();
    remove(&sandbox);
    result
}

fn main() {
    let dir = std::env::var_os("FSGUARD_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance/vectors"));
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let caps = capabilities();
    println!("conformance: platform {PLATFORM}, capabilities {caps:?}");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let (mut passed, mut failed, mut skipped, mut steps) = (0, 0, 0, 0);
    for f in files {
        let doc: Value = serde_json::from_str(&fs::read_to_string(&f).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        for v in doc["vectors"].as_array().into_iter().flatten() {
            let id = str_of(v, "id");
            if filter.as_deref().is_some_and(|flt| !id.contains(flt)) {
                continue;
            }
            if let Some(p) = v.get("platforms").and_then(Value::as_array) {
                if !p.iter().any(|x| x == PLATFORM) {
                    println!("SKIP {id}: not for {PLATFORM}");
                    skipped += 1;
                    continue;
                }
            }
            let missing: Vec<&str> = v
                .get("requires")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|r| !caps.contains(r))
                .collect();
            if !missing.is_empty() {
                println!("SKIP {id}: missing capability {}", missing.join(", "));
                skipped += 1;
                continue;
            }
            match run_vector(v, &mut steps) {
                Ok(()) => passed += 1,
                Err(e) => {
                    println!("FAIL {id}: {e}");
                    failed += 1;
                }
            }
        }
    }
    println!(
        "conformance: {passed} passed, {failed} failed, {skipped} skipped ({steps} steps run)"
    );
    if failed > 0 {
        std::process::exit(1);
    }
}
