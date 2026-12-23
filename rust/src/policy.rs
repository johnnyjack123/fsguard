//! Policy documents (spec section 10.7).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::guard::RootOptions;
use crate::perms::Perms;

pub(crate) struct RootSpec {
    pub path: PathBuf,
    pub opts: RootOptions,
}

#[derive(Default)]
pub(crate) struct PolicySpec {
    pub roots: Vec<RootSpec>,
    pub deny: Vec<String>,
    pub max_delete_files: Option<u64>,
    pub max_delete_bytes: Option<u64>,
    pub require_marker: Option<bool>,
    pub dry_run: Option<bool>,
    pub trash_dir: Option<PathBuf>,
    pub temp: bool,
}

const TOP_KEYS: &[&str] = &[
    "$schema",
    "version",
    "roots",
    "deny",
    "max_delete_files",
    "max_delete_bytes",
    "require_marker",
    "dry_run",
    "trash_dir",
    "temp",
];
const ROOT_KEYS: &[&str] = &[
    "path",
    "name",
    "perms",
    "deny",
    "quota_bytes",
    "create",
    "backup",
];

pub(crate) fn parse(
    doc: &Value,
    vars: &HashMap<String, String>,
    base: Option<&Path>,
) -> Result<PolicySpec, String> {
    let obj = doc.as_object().ok_or("the policy must be a JSON object")?;
    for k in obj.keys() {
        if !TOP_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}'"));
        }
    }
    if obj.get("$schema").is_some_and(|v| !v.is_string()) {
        return Err("'$schema' must be a string".into());
    }
    match obj.get("version") {
        Some(v) if v.as_u64() == Some(1) => {}
        Some(_) => return Err("'version' must be 1".into()),
        None => return Err("'version' is required".into()),
    }
    let roots = obj
        .get("roots")
        .ok_or("'roots' is required")?
        .as_array()
        .ok_or("'roots' must be an array")?;
    let mut spec = PolicySpec {
        deny: string_list(obj.get("deny"), "deny")?,
        max_delete_files: opt_u64(obj.get("max_delete_files"), "max_delete_files")?,
        max_delete_bytes: opt_u64(obj.get("max_delete_bytes"), "max_delete_bytes")?,
        require_marker: opt_bool(obj.get("require_marker"), "require_marker")?,
        dry_run: opt_bool(obj.get("dry_run"), "dry_run")?,
        temp: opt_bool(obj.get("temp"), "temp")?.unwrap_or(false),
        ..PolicySpec::default()
    };
    if let Some(t) = obj.get("trash_dir") {
        let s = t
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("'trash_dir' must be a non-empty string")?;
        spec.trash_dir = Some(resolve_path(&expand(s, vars)?, base));
    }
    for (i, r) in roots.iter().enumerate() {
        spec.roots
            .push(parse_root(r, vars, base).map_err(|e| format!("roots[{i}]: {e}"))?);
    }
    Ok(spec)
}

/// Parses one root object (also used by `add_root` in the conformance runner).
pub(crate) fn parse_root(
    r: &Value,
    vars: &HashMap<String, String>,
    base: Option<&Path>,
) -> Result<RootSpec, String> {
    let o = r.as_object().ok_or("a root must be an object")?;
    for k in o.keys() {
        if !ROOT_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}'"));
        }
    }
    let path = o
        .get("path")
        .ok_or("'path' is required")?
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("'path' must be a non-empty string")?;
    let path = resolve_path(&expand(path, vars)?, base);
    let perms = match o.get("perms") {
        None => Perms::READ_ONLY,
        Some(Value::String(s)) => match s.as_str() {
            "read-only" => Perms::READ_ONLY,
            "read-write" => Perms::READ_WRITE,
            other => return Err(format!("unknown permission preset '{other}'")),
        },
        Some(Value::Array(items)) => {
            let mut p = Perms::NONE;
            for it in items {
                let name = it.as_str().ok_or("permission names must be strings")?;
                let one =
                    Perms::from_name(name).ok_or_else(|| format!("unknown permission '{name}'"))?;
                if p.contains(one) {
                    return Err(format!("permission '{name}' listed twice"));
                }
                p |= one;
            }
            p
        }
        Some(_) => return Err("'perms' must be a preset name or a list".into()),
    };
    let mut opts = RootOptions::new(perms)
        .deny(string_list(o.get("deny"), "deny")?)
        .create(opt_bool(o.get("create"), "create")?.unwrap_or(false))
        .backup(opt_bool(o.get("backup"), "backup")?.unwrap_or(false));
    if let Some(n) = o.get("name") {
        let n = n
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("'name' must be a non-empty string")?;
        opts = opts.name(n);
    }
    if let Some(q) = opt_u64(o.get("quota_bytes"), "quota_bytes")? {
        opts = opts.quota_bytes(q);
    }
    Ok(RootSpec { path, opts })
}

fn string_list(v: Option<&Value>, key: &str) -> Result<Vec<String>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|x| {
                x.as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| format!("'{key}' entries must be non-empty strings"))
            })
            .collect(),
        Some(_) => Err(format!("'{key}' must be a list of strings")),
    }
}

fn opt_u64(v: Option<&Value>, key: &str) -> Result<Option<u64>, String> {
    match v {
        None => Ok(None),
        Some(x) => x
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
    }
}

fn opt_bool(v: Option<&Value>, key: &str) -> Result<Option<bool>, String> {
    match v {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("'{key}' must be true or false")),
    }
}

fn resolve_path(s: &str, base: Option<&Path>) -> PathBuf {
    let p = PathBuf::from(s);
    if p.is_absolute() || looks_absolute(s) {
        return p;
    }
    match base {
        Some(b) => b.join(p),
        None => std::env::current_dir().map(|c| c.join(&p)).unwrap_or(p),
    }
}

/// Paths the shape validation should judge (UNC, rooted, drive-relative) are not joined.
fn looks_absolute(s: &str) -> bool {
    cfg!(windows)
        && (s.starts_with('\\') || s.starts_with('/') || s.as_bytes().get(1) == Some(&b':'))
}

/// Expands `${NAME}` and `${env:NAME}`.
pub(crate) fn expand(s: &str, vars: &HashMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("unterminated variable in '{s}'"))?;
        let name = &after[..end];
        let value = if let Some(env) = name.strip_prefix("env:") {
            std::env::var(env).map_err(|_| format!("environment variable '{env}' is not set"))?
        } else if let Some(v) = vars.get(name) {
            v.clone()
        } else {
            builtin(name).ok_or_else(|| format!("unknown variable '{name}'"))?
        };
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn home() -> Option<String> {
    if cfg!(windows) {
        env("USERPROFILE")
    } else {
        env("HOME")
    }
}

fn builtin(name: &str) -> Option<String> {
    let path_str = |p: PathBuf| p.to_str().map(str::to_string);
    match name {
        "HOME" => home(),
        "TEMP" => path_str(std::env::temp_dir()),
        "CWD" => std::env::current_dir().ok().and_then(path_str),
        "APPDATA" | "LOCALAPPDATA" | "PROGRAMDATA" if cfg!(windows) => env(name),
        "XDG_CONFIG_HOME" | "XDG_DATA_HOME" | "XDG_CACHE_HOME" | "XDG_STATE_HOME"
            if !cfg!(windows) =>
        {
            env(name).or_else(|| {
                let sub = match name {
                    "XDG_CONFIG_HOME" => ".config",
                    "XDG_DATA_HOME" => ".local/share",
                    "XDG_CACHE_HOME" => ".cache",
                    _ => ".local/state",
                };
                home().map(|h| format!("{h}/{sub}"))
            })
        }
        _ => None,
    }
}
