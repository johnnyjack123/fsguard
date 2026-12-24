//! Tier-2 driver for fsguard (Rust): runs a JSON request of operations, prints JSON results.
//! Protocol: conformance/system/README.md ("Drivers"). `prep` and the sync files deliberately use
//! `std::fs`: they belong to the harness, not to the code under test.
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;

use fsguard::{
    AppendOptions, DeleteOptions, DirOptions, Guard, MoveOptions, OpenMode, TreeOptions,
    WriteOptions,
};
use serde_json::{json, Map, Value};

fn b(o: &Map<String, Value>, k: &str) -> Option<bool> {
    o.get(k).and_then(Value::as_bool)
}
fn u(o: &Map<String, Value>, k: &str) -> Option<u64> {
    o.get(k).and_then(Value::as_u64)
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

#[cfg(unix)]
fn mode_of(p: &Path) -> Value {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p)
        .map(|m| json!(format!("0o{:o}", m.permissions().mode() & 0o7777)))
        .unwrap_or(Value::Null)
}
#[cfg(not(unix))]
fn mode_of(_p: &Path) -> Value {
    Value::Null
}

fn prep(cmds: &Value) {
    for c in cmds.as_array().into_iter().flatten() {
        if let Some(p) = c.get("mkdir").and_then(Value::as_str) {
            let _ = std::fs::create_dir_all(p);
        } else if let Some(p) = c.get("file").and_then(Value::as_str) {
            let _ = std::fs::write(p, s(c, "content"));
        } else if let Some(p) = c.get("remove").and_then(Value::as_str) {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Pause protocol with the attacker: no swap is in flight while `prep` runs.
fn sync_pause(dir: Option<&str>, i: u64) {
    if let Some(d) = dir {
        let _ = std::fs::write(Path::new(d).join(format!("pause.{i}")), "");
        let t = std::time::Instant::now();
        while !Path::new(d).join(format!("paused.{i}")).exists() && t.elapsed().as_secs() < 10 {
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }
}
fn sync_resume(dir: Option<&str>, i: u64) {
    if let Some(d) = dir {
        let _ = std::fs::remove_file(Path::new(d).join(format!("paused.{i}")));
        let _ = std::fs::remove_file(Path::new(d).join(format!("pause.{i}")));
    }
}

fn perform(g: &Guard, st: &Value) -> Result<Value, (String, String)> {
    let op = s(st, "op");
    let path = s(st, "path");
    let target = s(st, "target");
    let content = s(st, "content");
    let empty = Map::new();
    let o = st.get("options").and_then(Value::as_object).unwrap_or(&empty);
    let e = |e: fsguard::Error| (e.code().as_str().to_string(), e.to_string());
    let io = |x: std::io::Error| ("exception:io".to_string(), x.to_string());
    let ok = json!({});
    match op {
        "read" => Ok(json!({"content": String::from_utf8_lossy(&g.read(path).map_err(e)?)})),
        "write" => {
            let d = WriteOptions::default();
            g.write_with(
                path,
                content,
                WriteOptions {
                    atomic: b(o, "atomic").unwrap_or(d.atomic),
                    overwrite: b(o, "overwrite").unwrap_or(d.overwrite),
                    create_parents: b(o, "create_parents").unwrap_or(d.create_parents),
                    backup: b(o, "backup"),
                    fsync: b(o, "fsync").unwrap_or(false),
                },
            )
            .map_err(e)?;
            Ok(ok)
        }
        "append" => {
            g.append_with(path, content, AppendOptions { create: b(o, "create").unwrap_or(true) })
                .map_err(e)?;
            Ok(ok)
        }
        "create_dir" => {
            g.create_dir_with(
                path,
                DirOptions {
                    parents: b(o, "parents").unwrap_or(false),
                    exist_ok: b(o, "exist_ok").unwrap_or(false),
                    marker: b(o, "marker").unwrap_or(false),
                },
            )
            .map_err(e)?;
            Ok(ok)
        }
        "list_dir" => {
            let entries = g.list_dir(path).map_err(e)?;
            let names: Vec<String> =
                entries.iter().map(|x| x.name.to_string_lossy().into_owned()).collect();
            let kinds: Map<String, Value> = entries
                .iter()
                .map(|x| (x.name.to_string_lossy().into_owned(), json!(x.kind.as_str())))
                .collect();
            Ok(json!({"entries": names, "kinds": kinds}))
        }
        "metadata" => {
            let m = g.metadata(path).map_err(e)?;
            Ok(json!({"kind": m.kind.as_str(), "size": m.size}))
        }
        "exists" => Ok(json!({"value": g.exists(path).map_err(e)?})),
        "copy" => {
            g.copy_with(path, target, MoveOptions { overwrite: b(o, "overwrite").unwrap_or(false) })
                .map_err(e)?;
            Ok(ok)
        }
        "rename" => {
            g.rename_with(path, target, MoveOptions { overwrite: b(o, "overwrite").unwrap_or(false) })
                .map_err(e)?;
            Ok(ok)
        }
        "delete_file" => {
            g.delete_file_with(path, DeleteOptions { permanent: b(o, "permanent").unwrap_or(false) })
                .map_err(e)?;
            Ok(ok)
        }
        "delete_dir" => {
            g.delete_dir_with(path, DeleteOptions { permanent: b(o, "permanent").unwrap_or(false) })
                .map_err(e)?;
            Ok(ok)
        }
        "delete_tree" => {
            let r = g
                .delete_tree_with(
                    path,
                    TreeOptions {
                        max_files: u(o, "max_files"),
                        max_bytes: u(o, "max_bytes"),
                        require_marker: b(o, "require_marker"),
                        contents_only: b(o, "contents_only").unwrap_or(false),
                        missing_ok: b(o, "missing_ok").unwrap_or(false),
                        permanent: b(o, "permanent").unwrap_or(false),
                    },
                )
                .map_err(e)?;
            Ok(json!({"stats": {"files": r.files, "dirs": r.dirs, "bytes": r.bytes}}))
        }
        "open" => {
            let mode: OpenMode = s(st, "mode")
                .parse()
                .map_err(|_| ("exception:bad-mode".to_string(), String::new()))?;
            let mut f = g.open(path, mode).map_err(e)?;
            if st.get("content").is_some() {
                f.write_all(content.as_bytes()).map_err(io)?;
                Ok(ok)
            } else {
                let mut out = String::new();
                f.read_to_string(&mut out).map_err(io)?;
                Ok(json!({"content": out}))
            }
        }
        "temp_file" => {
            g.enable_temp().map_err(e)?;
            let p = g.temp_file("t", ".tmp").map_err(e)?;
            let parent = p.parent().map(mode_of).unwrap_or(Value::Null);
            Ok(json!({"path": p.to_string_lossy(), "mode": mode_of(&p), "parent_mode": parent}))
        }
        "temp_dir" => {
            g.enable_temp().map_err(e)?;
            let p = g.temp_dir("d").map_err(e)?;
            let parent = p.parent().map(mode_of).unwrap_or(Value::Null);
            Ok(json!({"path": p.to_string_lossy(), "mode": mode_of(&p), "parent_mode": parent}))
        }
        "close" => {
            g.close().map_err(e)?;
            Ok(ok)
        }
        "explain" => {
            let for_op: fsguard::Op = s(st, "for")
                .parse()
                .map_err(|_| ("exception:bad-op".to_string(), String::new()))?;
            let t = (!target.is_empty()).then(|| Path::new(target));
            let d = g.explain(for_op, path, t);
            Ok(json!({"allowed": d.allowed, "code": d.code.as_str(), "path": d.path.to_string_lossy()}))
        }
        other => Err(("exception:bad-op".to_string(), other.to_string())),
    }
}

fn main() {
    let arg = std::env::args().nth(1).expect("request file");
    let text = std::fs::read_to_string(arg).expect("readable request file");
    let req: Value = serde_json::from_str(&text).expect("request is JSON");
    let vars: HashMap<String, String> = HashMap::new();
    let g = match Guard::from_policy_value(&req["policy"], &vars, None) {
        Ok(g) => g,
        Err(x) => {
            println!("{}", json!({"policy_error": x.code().as_str(), "msg": x.to_string()}));
            return;
        }
    };
    let mut out = Vec::new();
    for st in req["steps"].as_array().into_iter().flatten() {
        let repeat = st.get("repeat").and_then(Value::as_u64).unwrap_or(1);
        let until = st.get("until_file").and_then(Value::as_str);
        if repeat == 1 && until.is_none() {
            prep(&st["prep"]);
            out.push(match perform(&g, st) {
                Ok(v) => json!({"ok": true, "value": v}),
                Err((c, m)) => json!({"error": c, "msg": m}),
            });
            continue;
        }
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut msgs: BTreeMap<String, String> = BTreeMap::new();
        let mut i = 0u64;
        while i < repeat && !until.is_some_and(|f| Path::new(f).exists()) {
            let sync = st.get("sync").and_then(Value::as_str);
            sync_pause(sync, i);
            prep(&st["prep"]);
            sync_resume(sync, i);
            let k = match perform(&g, st) {
                Ok(v) => match v.get("content").and_then(Value::as_str) {
                    Some(c) => format!("ok:{}", c.chars().take(16).collect::<String>()),
                    None => "ok".to_string(),
                },
                Err((c, m)) => {
                    msgs.entry(c.clone()).or_insert(m);
                    c
                }
            };
            *counts.entry(k).or_default() += 1;
            i += 1;
        }
        out.push(json!({"counts": counts, "msgs": msgs, "iterations": i}));
    }
    let _ = g.close();
    println!("{}", Value::Array(out));
}
