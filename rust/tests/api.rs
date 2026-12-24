//! Behaviour that the shared conformance vectors cannot express: hooks, dry run, temp roots,
//! grants, explain details, error values, policy files, threads, races and Landlock.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fsguard::{
    Code, DirOptions, Event, Guard, Kind, Op, OpenMode, Perms, RootOptions, TreeOptions,
    WriteOptions,
};

/// A fresh directory below the system temp directory, removed (without following links) on drop.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Sandbox {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "fsguard-api-{tag}-{}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        Sandbox(p)
    }

    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn file(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rw_guard(sb: &Sandbox) -> (Guard, PathBuf) {
    let root = sb.dir("root");
    let g = Guard::new();
    g.add_root_with(&root, RootOptions::new(Perms::READ_WRITE).name("root"))
        .unwrap();
    (g, root)
}

fn recorder(g: &Guard) -> Arc<Mutex<Vec<Event>>> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    g.on_event(move |e| {
        sink.lock().unwrap().push(e.clone());
        Ok(())
    });
    events
}

#[test]
fn guard_is_send_sync_and_clone() {
    fn assert_traits<T: Send + Sync + Clone + 'static>() {}
    assert_traits::<Guard>();
    fn assert_error<T: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<fsguard::Error>();
}

#[test]
fn audit_events_for_allowed_and_denied_operations() {
    let sb = Sandbox::new("audit");
    let (g, root) = rw_guard(&sb);
    let outside = sb.file("outside/s.txt", "secret");
    let events = recorder(&g);

    g.write(root.join("a.txt"), "a").unwrap();
    assert_eq!(
        g.read(outside.as_path()).unwrap_err().code(),
        Code::OutsideRoots
    );
    g.copy(root.join("a.txt"), root.join("b.txt")).unwrap();

    let ev = events.lock().unwrap().clone();
    assert_eq!(ev.len(), 3, "one event per operation: {ev:#?}");
    assert_eq!(ev[0].op, Op::Write);
    assert!(ev[0].allowed);
    assert_eq!(ev[0].code, Code::Allowed);
    assert_eq!(ev[0].root.as_deref(), Some("root"));
    assert!(!ev[0].dry_run);
    assert!(ev[0].path.ends_with("a.txt"));
    assert_eq!(ev[1].op, Op::Read);
    assert!(!ev[1].allowed);
    assert_eq!(ev[1].code, Code::OutsideRoots);
    assert_eq!(ev[1].root, None);
    assert_eq!(ev[2].op, Op::Copy);
    assert!(ev[2].target.as_ref().unwrap().ends_with("b.txt"));

    // A copy refused at its source still names the target.
    let err = g.copy(&outside, root.join("c.txt")).unwrap_err();
    assert!(err.target().unwrap().ends_with("c.txt"));
    // Checks, explanations, joins and root management are not operations.
    g.check(Op::Read, root.join("a.txt"), None).unwrap();
    g.explain(Op::Write, root.join("x.txt"), None);
    g.join("root", ["x.txt"]).unwrap();
    drop(g.grant(&outside, Perms::READ).unwrap());
    let ev = events.lock().unwrap().clone();
    assert_eq!(ev.len(), 4, "{ev:#?}");
    assert_eq!(ev[3].code, Code::OutsideRoots);
    assert!(ev[3].target.as_ref().unwrap().ends_with("c.txt"));
}

#[test]
fn hook_veto_aborts_before_the_file_system_is_touched() {
    let sb = Sandbox::new("veto");
    let (g, root) = rw_guard(&sb);
    let f = sb.file("root/keep.txt", "keep");
    g.on_event(|e| {
        if matches!(e.op, Op::DeleteFile | Op::Write) {
            Err(format!("{} is not allowed today", e.op))
        } else {
            Ok(())
        }
    });
    let err = g.delete_file(&f).unwrap_err();
    assert_eq!(err.code(), Code::Vetoed);
    assert_eq!(err.op(), Op::DeleteFile);
    assert!(
        err.to_string().contains("delete_file is not allowed today"),
        "{err}"
    );
    assert!(f.exists());
    assert_eq!(
        g.write(root.join("new.txt"), "x").unwrap_err().code(),
        Code::Vetoed
    );
    assert!(!root.join("new.txt").exists());
    assert_eq!(g.read_to_string(&f).unwrap(), "keep");
    g.clear_event_hook();
    g.delete_file(&f).unwrap();
}

#[test]
fn dry_run_reports_and_changes_nothing() {
    let sb = Sandbox::new("dry");
    let (g, root) = rw_guard(&sb);
    sb.file("root/tree/a.txt", "aaaa");
    sb.file("root/tree/sub/b.txt", "bb");
    let existing = sb.file("root/e.txt", "old");
    g.set_dry_run(true);
    let events = recorder(&g);

    g.write(root.join("new.txt"), "x").unwrap();
    g.append(&existing, "more").unwrap();
    g.create_dir(root.join("d")).unwrap();
    g.rename(&existing, root.join("moved.txt")).unwrap();
    g.delete_file(&existing).unwrap();
    let stats = g.delete_tree(root.join("tree")).unwrap();
    assert_eq!((stats.files, stats.dirs, stats.bytes), (2, 2, 6));
    let mut f = g.open(root.join("o.txt"), OpenMode::Write).unwrap();
    f.write_all(b"into the null device").unwrap();
    drop(f);
    assert_eq!(g.read_to_string(&existing).unwrap(), "old");
    assert_eq!(
        g.write(sb.0.join("outside.txt"), "x").unwrap_err().code(),
        Code::OutsideRoots
    );

    assert!(!root.join("new.txt").exists());
    assert!(!root.join("d").exists());
    assert!(!root.join("moved.txt").exists());
    assert!(!root.join("o.txt").exists());
    assert!(root.join("tree/sub/b.txt").exists());
    assert_eq!(fs::read_to_string(&existing).unwrap(), "old");
    let ev = events.lock().unwrap();
    assert_eq!(ev.len(), 9);
    assert!(ev.iter().all(|e| e.dry_run));
}

#[test]
fn temp_root_lifecycle() {
    // temp_file and temp_dir enable the temp root on first use (spec 10.6).
    let g = Guard::new();
    assert_eq!(g.temp_file("x/", "").unwrap_err().code(), Code::InvalidPath);
    assert!(
        !g.roots().iter().any(|(n, _, _)| n == "temp"),
        "a rejected prefix enables nothing"
    );
    let first = g.temp_file("x", ".txt").unwrap();
    let t = g.enable_temp().unwrap();
    assert!(first.starts_with(&t), "{first:?} lies in {t:?}");
    assert!(first.is_file());
    assert_eq!(g.enable_temp().unwrap(), t, "enable_temp is idempotent");
    assert!(t.is_dir());
    assert!(t
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("fsguard-"));
    assert!(g
        .roots()
        .iter()
        .any(|(n, _, p)| n == "temp" && *p == Perms::READ_WRITE));

    let f = g.temp_file("report-", ".csv").unwrap();
    let name = f.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        name.starts_with("report-") && name.ends_with(".csv"),
        "{name}"
    );
    assert!(f.starts_with(&t));
    g.write(&f, "a;b").unwrap();
    let d = g.temp_dir("work-").unwrap();
    g.write(d.join("x.bin"), [1u8, 2, 3]).unwrap();
    g.close().unwrap();
    assert!(!t.exists(), "close removes the temp root");
    assert!(!g.roots().iter().any(|(n, _, _)| n == "temp"));

    // The last clone cleans up on drop.
    let g = Guard::new();
    let t = g.enable_temp().unwrap();
    let g2 = g.clone();
    g2.write(t.join("f"), "x").unwrap();
    drop(g);
    assert!(t.exists());
    drop(g2);
    assert!(!t.exists(), "dropping the last clone removes the temp root");
}

#[test]
fn temp_dir_enables_the_temp_root_also_in_a_dry_run() {
    // A dry-run guard creates its temp root for real: it is guard-owned (spec 9.2, 10.6).
    let g = Guard::new();
    g.set_dry_run(true);
    let d = g.temp_dir("work-").unwrap();
    assert!(d.is_dir());
    let t = g.enable_temp().unwrap();
    assert_eq!(d.parent(), Some(t.as_path()));
    g.close().unwrap();
    assert!(!t.exists());
}

#[test]
fn grant_is_revoked_on_drop_and_revoke() {
    let sb = Sandbox::new("grant");
    let picked = sb.file("docs/picked.txt", "hello");
    let g = Guard::new();
    {
        let grant = g.grant(&picked, Perms::READ).unwrap();
        assert!(!grant.name().is_empty());
        assert_eq!(g.read_to_string(&picked).unwrap(), "hello");
        assert_eq!(
            g.write(&picked, "x").unwrap_err().code(),
            Code::PermissionMissing
        );
    }
    assert_eq!(g.read(&picked).unwrap_err().code(), Code::OutsideRoots);
    let grant = g.grant(&picked, Perms::READ | Perms::MODIFY).unwrap();
    g.write(&picked, "changed").unwrap();
    grant.revoke();
    assert_eq!(g.read(&picked).unwrap_err().code(), Code::OutsideRoots);
    assert_eq!(fs::read_to_string(&picked).unwrap(), "changed");
}

#[test]
fn explain_reports_root_required_and_granted() {
    let sb = Sandbox::new("explain");
    let cfg = sb.dir("cfg");
    sb.file("cfg/app.json", "{}");
    let g = Guard::new();
    g.add_root_with(
        &cfg,
        RootOptions::new(Perms::READ | Perms::CREATE).name("config"),
    )
    .unwrap();

    let d = g.explain(Op::Write, cfg.join("app.json"), None);
    assert!(!d.allowed);
    assert_eq!(d.code, Code::PermissionMissing);
    assert_eq!(d.root.as_deref(), Some("config"));
    assert_eq!(d.required, vec!["modify"]);
    assert_eq!(d.granted, vec!["read", "create"]);
    assert!(d.message.starts_with("fsguard: write "), "{}", d.message);
    assert!(d.message.contains("permission missing"), "{}", d.message);

    let d = g.explain(Op::Write, cfg.join("new.json"), None);
    assert!(d.allowed);
    assert_eq!(d.code, Code::Allowed);
    assert_eq!(d.required, vec!["create"]);
    assert!(d.path.ends_with("new.json"));

    let d = g.explain(Op::Read, sb.0.join("elsewhere.txt"), None);
    assert_eq!(d.code, Code::OutsideRoots);
    assert_eq!(d.root, None);
    assert!(d.granted.is_empty());

    let d = g.explain(Op::Copy, cfg.join("app.json"), Some(&cfg.join("copy.json")));
    assert!(d.allowed, "{}", d.message);
    assert!(d.target.unwrap().ends_with("copy.json"));

    assert!(g.check(Op::Read, cfg.join("app.json"), None).is_ok());
    assert_eq!(
        g.check(Op::DeleteFile, cfg.join("app.json"), None)
            .unwrap_err()
            .code(),
        Code::PermissionMissing
    );
}

#[test]
fn error_values_carry_code_op_paths_and_message() {
    let sb = Sandbox::new("errors");
    let (g, root) = rw_guard(&sb);
    let src = sb.file("root/a.txt", "a");
    let dst = sb.0.join("outside").join("b.txt");
    let err = g.rename(&src, &dst).unwrap_err();
    assert_eq!(err.code(), Code::OutsideRoots);
    assert_eq!(err.code().as_str(), "outside-roots");
    assert_eq!(err.op(), Op::Rename);
    assert!(err.path().ends_with("a.txt"));
    assert!(err.target().unwrap().ends_with("b.txt"));
    let msg = err.to_string();
    assert!(msg.starts_with("fsguard: rename "), "{msg}");
    assert!(msg.contains(" -> "), "{msg}");
    assert!(msg.contains("outside the registered roots"), "{msg}");
    let io: std::io::Error = err.into();
    assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied);

    let err = g.read(root.join("missing.txt")).unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    let io: std::io::Error = err.into();
    assert_eq!(io.kind(), std::io::ErrorKind::NotFound);

    let err = fsguard::safe_join(&root, ["../etc"]).unwrap_err();
    assert_eq!(err.code(), Code::ParentReference);
    assert_eq!(err.op(), Op::SafeJoin);
    assert_eq!(
        g.join("root", ["sub", "x.txt"]).unwrap(),
        g.roots()[0].1.join("sub").join("x.txt")
    );
    for c in ["outside-roots", "race-detected", "invalid-policy"] {
        assert_eq!(c.parse::<Code>().unwrap().as_str(), c);
    }
}

#[test]
fn policy_file_with_relative_paths_variables_and_environment() {
    let sb = Sandbox::new("policy");
    let base = sb.dir("app");
    sb.dir("app/data");
    sb.file("shared/lib.txt", "lib");
    let env_dir = sb.dir("from-env");
    let var = format!("FSGUARD_API_TEST_{}", std::process::id());
    std::env::set_var(&var, &env_dir);
    let policy = format!(
        r#"{{
  "$schema": "https://example.invalid/policy.schema.json",
  "version": 1,
  "deny": ["*.secret"],
  "max_delete_files": 2,
  "trash_dir": "data/.trash",
  "temp": true,
  "roots": [
    {{ "path": "data", "name": "data", "perms": "read-write", "quota_bytes": 100, "backup": true }},
    {{ "path": "${{SHARED}}", "name": "shared" }},
    {{ "path": "${{env:{var}}}/x", "name": "env", "perms": ["read", "create"], "create": true }}
  ]
}}"#
    );
    let file = base.join("fsguard.json");
    fs::write(&file, policy).unwrap();
    let vars: HashMap<String, String> = [(
        "SHARED".to_string(),
        sb.0.join("shared").to_string_lossy().into_owned(),
    )]
    .into();
    let g = Guard::from_policy_file(&file, &vars).unwrap();
    std::env::remove_var(&var);

    let roots = g.roots();
    let names: Vec<&str> = roots.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(names, ["data", "shared", "env", "temp"]);
    let data = &roots[0].1;
    assert!(data.ends_with("data") && data.is_absolute());
    assert!(env_dir.join("x").is_dir(), "create: true made the root");

    g.write(data.join("a.txt"), "first").unwrap();
    g.write(data.join("a.txt"), "second").unwrap();
    assert_eq!(fs::read_to_string(data.join("a.txt.bak")).unwrap(), "first");
    assert_eq!(
        g.write(data.join("k.secret"), "x").unwrap_err().code(),
        Code::DeniedByPattern
    );
    assert_eq!(
        g.write(data.join("big.bin"), vec![0u8; 200])
            .unwrap_err()
            .code(),
        Code::QuotaExceeded
    );
    assert_eq!(g.read_to_string(roots[1].1.join("lib.txt")).unwrap(), "lib");
    assert_eq!(
        g.write(roots[1].1.join("lib.txt"), "x").unwrap_err().code(),
        Code::PermissionMissing
    );
    g.delete_file(data.join("a.txt")).unwrap();
    assert!(!data.join("a.txt").exists());
    let trashed: Vec<_> = fs::read_dir(data.join(".trash")).unwrap().collect();
    assert_eq!(trashed.len(), 1, "deletes go to the trash");

    let bad = Guard::from_policy_json(r#"{"version": 1, "roots": [{"path": "${NOPE}"}]}"#, &vars);
    assert_eq!(bad.unwrap_err().code(), Code::InvalidPolicy);
    let t = g.enable_temp().unwrap();
    g.close().unwrap();
    assert!(!t.exists());
}

#[test]
fn delete_tree_marker_and_limits() {
    let sb = Sandbox::new("tree");
    let (g, root) = rw_guard(&sb);
    g.create_dir_with(
        root.join("cache"),
        DirOptions {
            marker: true,
            ..Default::default()
        },
    )
    .unwrap();
    for i in 0..5 {
        g.write(root.join(format!("cache/{i}.bin")), [0u8; 10])
            .unwrap();
    }
    let names: Vec<_> = g
        .list_dir(root.join("cache"))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names.len(), 5, "the marker is hidden");
    let strict = TreeOptions {
        require_marker: Some(true),
        max_files: Some(3),
        ..Default::default()
    };
    let err = g.delete_tree_with(root.join("cache"), strict).unwrap_err();
    assert_eq!(err.code(), Code::DeleteLimitExceeded);
    assert!(err.to_string().contains("max_files"), "{err}");
    assert_eq!(
        fs::read_dir(root.join("cache")).unwrap().count(),
        6,
        "nothing deleted"
    );
    sb.dir("root/unmarked");
    let err = g
        .delete_tree_with(
            root.join("unmarked"),
            TreeOptions {
                require_marker: Some(true),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code(), Code::MarkerMissing);
    let stats = g
        .delete_tree_with(
            root.join("cache"),
            TreeOptions {
                require_marker: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    // The marker counts as a file with its 22 bytes (spec 6.4).
    assert_eq!((stats.files, stats.dirs, stats.bytes), (6, 1, 72));
    assert!(!root.join("cache").exists());
}

#[test]
fn open_modes_and_metadata() {
    let sb = Sandbox::new("open");
    let (g, root) = rw_guard(&sb);
    let p = root.join("log.txt");
    g.open(&p, OpenMode::CreateNew)
        .unwrap()
        .write_all(b"one\n")
        .unwrap();
    assert_eq!(
        g.open(&p, OpenMode::CreateNew).unwrap_err().code(),
        Code::AlreadyExists
    );
    g.open(&p, OpenMode::Append)
        .unwrap()
        .write_all(b"two\n")
        .unwrap();
    let mut s = String::new();
    g.open(&p, OpenMode::Read)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "one\ntwo\n");
    let m = g.metadata(&p).unwrap();
    assert_eq!(m.kind, Kind::File);
    assert_eq!(m.size, 8);
    assert!(m.modified.is_some());
    assert_eq!(g.metadata(&root).unwrap().kind, Kind::Dir);
    assert!(g.exists(&p).unwrap());
    assert!(!g.exists(root.join("nope")).unwrap());
}

#[test]
fn long_paths_work() {
    let sb = Sandbox::new("long");
    let (g, root) = rw_guard(&sb);
    let mut deep = root.clone();
    for i in 0..8 {
        deep.push(format!("{i}-{}", "x".repeat(40)));
    }
    assert!(deep.as_os_str().len() > 300);
    g.create_dir_with(
        &deep,
        DirOptions {
            parents: true,
            ..Default::default()
        },
    )
    .unwrap();
    let f = deep.join("file.txt");
    g.write(&f, "deep").unwrap();
    assert_eq!(g.read_to_string(&f).unwrap(), "deep");
    assert_eq!(g.list_dir(&deep).unwrap().len(), 1);
    let first = root.join(format!("0-{}", "x".repeat(40)));
    let stats = g.delete_tree(&first).unwrap();
    assert_eq!((stats.files, stats.dirs), (1, 8));
}

#[test]
fn concurrent_use_from_many_threads() {
    let sb = Sandbox::new("threads");
    let (g, root) = rw_guard(&sb);
    let extra = sb.dir("extra");
    std::thread::scope(|s| {
        for t in 0..8 {
            let g = g.clone();
            let root = root.clone();
            let extra = extra.clone();
            s.spawn(move || {
                for i in 0..25 {
                    let p = root.join(format!("t{t}-{i}.txt"));
                    g.write(&p, format!("{t}/{i}")).unwrap();
                    assert_eq!(g.read_to_string(&p).unwrap(), format!("{t}/{i}"));
                    g.append(&p, "+").unwrap();
                    if t % 2 == 0 {
                        g.delete_file(&p).unwrap();
                    }
                    if t == 7 {
                        let grant = g.grant(&extra, Perms::READ).unwrap();
                        assert!(g.list_dir(&extra).unwrap().is_empty());
                        drop(grant);
                    }
                }
            });
        }
    });
    assert_eq!(fs::read_dir(&root).unwrap().count(), 4 * 25);
    assert_eq!(g.roots().len(), 1);
}

fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let r = std::os::windows::fs::symlink_dir(target, link);
    #[cfg(unix)]
    let r = std::os::unix::fs::symlink(target, link);
    match r {
        Ok(()) => true,
        Err(e) => {
            eprintln!("skipping: cannot create symbolic links here ({e})");
            false
        }
    }
}

/// Swaps a checked directory for a link to the outside between the decision and the action
/// (the audit hook runs exactly there). The operation must fail and leave the outside alone.
#[test]
fn directory_swapped_for_a_link_after_the_check() {
    let sb = Sandbox::new("race");
    let (g, root) = rw_guard(&sb);
    let outside = sb.file("outside/a.txt", "secret");
    let outside_dir = outside.parent().unwrap().to_path_buf();
    sb.file("root/sub/a.txt", "inner");
    let probe = sb.0.join("probe");
    if !try_symlink_dir(&outside_dir, &probe) {
        return;
    }
    fs::remove_dir(&probe)
        .or_else(|_| fs::remove_file(&probe))
        .unwrap();

    let sub = root.join("sub");
    let parked = root.join("parked");
    let swap = {
        let (sub, parked, outside_dir) = (sub.clone(), parked.clone(), outside_dir.clone());
        move || {
            fs::rename(&sub, &parked).unwrap();
            assert!(try_symlink_dir(&outside_dir, &sub));
        }
    };
    let armed = Arc::new(Mutex::new(false));
    {
        let armed = armed.clone();
        g.on_event(move |_| {
            let mut a = armed.lock().unwrap();
            if *a {
                *a = false;
                swap();
            }
            Ok(())
        });
    }
    let attempt = |name: &str, f: &dyn Fn() -> Result<(), fsguard::Error>| {
        if parked.exists() {
            fs::remove_dir(&sub)
                .or_else(|_| fs::remove_file(&sub))
                .unwrap();
            fs::rename(&parked, &sub).unwrap();
        }
        *armed.lock().unwrap() = true;
        let r = f();
        assert!(parked.exists(), "{name}: the hook did not run");
        let code = r.as_ref().err().map(|e| e.code());
        assert_eq!(code, Some(Code::RaceDetected), "{name}: {r:?}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "secret", "{name}");
        let names: Vec<_> = fs::read_dir(&outside_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["a.txt"], "{name} left something outside");
    };
    attempt("read", &|| g.read(sub.join("a.txt")).map(|_| ()));
    attempt("write new", &|| g.write(sub.join("new.txt"), "x"));
    attempt("overwrite", &|| g.write(sub.join("a.txt"), "pwned"));
    attempt("append", &|| g.append(sub.join("a.txt"), "pwned"));
    attempt("delete", &|| g.delete_file(sub.join("a.txt")));
    attempt("create_dir", &|| g.create_dir(sub.join("d")));
    attempt("list_dir", &|| g.list_dir(&sub).map(|_| ()));
    attempt("rename", &|| {
        g.rename(sub.join("a.txt"), root.join("moved.txt"))
    });
    assert_eq!(fs::read_to_string(parked.join("a.txt")).unwrap(), "inner");
}

/// A guarded call that returns nothing of interest, for the tables of the tests below.
type Call<'a> = (&'a str, &'a dyn Fn() -> Result<(), fsguard::Error>);

/// Spec 8: an in-place modification opens the file the decision saw. The audit hook runs between
/// the decision and the action and changes the file system there with plain file APIs: a file
/// put at the checked name is another file and stays untouched, and so does a file that appears
/// where the decision saw none. A checked file that is gone is not created again.
#[test]
fn in_place_modifications_open_the_checked_file() {
    let sb = Sandbox::new("in-place");
    let (g, root) = rw_guard(&sb);
    let target = root.join("f.txt");
    let parked = root.join("parked.txt");
    type Action = Box<dyn FnOnce() + Send>;
    let action: Arc<Mutex<Option<Action>>> = Arc::new(Mutex::new(None));
    {
        let action = action.clone();
        g.on_event(move |_| {
            if let Some(f) = action.lock().unwrap().take() {
                f();
            }
            Ok(())
        });
    }
    let arm = |f: Action| *action.lock().unwrap() = Some(f);
    let in_place = WriteOptions {
        atomic: false,
        ..WriteOptions::default()
    };
    let run = |name: &str, f: &dyn Fn() -> Result<(), fsguard::Error>, want: Code| {
        let r = f();
        assert!(
            action.lock().unwrap().is_none(),
            "{name}: the hook did not run"
        );
        let code = r.as_ref().err().map(|e| e.code());
        assert_eq!(code, Some(want), "{name}: {r:?}");
    };

    let replaced: [Call; 5] = [
        ("append", &|| g.append(&target, "pwned")),
        ("write", &|| g.write_with(&target, "pwned", in_place)),
        ("open r+", &|| {
            g.open(&target, OpenMode::ReadWrite).map(drop)
        }),
        ("open w", &|| g.open(&target, OpenMode::Write).map(drop)),
        ("open a", &|| g.open(&target, OpenMode::Append).map(drop)),
    ];
    for (name, f) in replaced {
        let _ = fs::remove_file(&parked);
        fs::write(&target, "checked").unwrap();
        // The checked file stays alive under another name, so the two cannot share an identity.
        let (t, p) = (target.clone(), parked.clone());
        arm(Box::new(move || {
            fs::rename(&t, &p).unwrap();
            fs::write(&t, "replacement").unwrap();
        }));
        run(name, f, Code::RaceDetected);
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "replacement",
            "{name}"
        );
        assert_eq!(fs::read_to_string(&parked).unwrap(), "checked", "{name}");
        fs::write(&target, "checked").unwrap();
        let t = target.clone();
        arm(Box::new(move || fs::remove_file(&t).unwrap()));
        run(name, f, Code::NotFound);
        assert!(!target.exists(), "{name} created the removed file again");
    }

    let appeared: [Call; 5] = [
        ("append", &|| g.append(&target, "pwned")),
        ("write", &|| g.write_with(&target, "pwned", in_place)),
        ("open w", &|| g.open(&target, OpenMode::Write).map(drop)),
        ("open a", &|| g.open(&target, OpenMode::Append).map(drop)),
        ("open x", &|| g.open(&target, OpenMode::CreateNew).map(drop)),
    ];
    for (name, f) in appeared {
        let _ = fs::remove_file(&target);
        let t = target.clone();
        arm(Box::new(move || fs::write(&t, "appeared").unwrap()));
        run(name, f, Code::RaceDetected);
        assert_eq!(fs::read_to_string(&target).unwrap(), "appeared", "{name}");
    }

    // Undisturbed, the same calls work.
    fs::remove_file(&target).unwrap();
    g.append(&target, "a").unwrap();
    g.write_with(&target, "b", in_place).unwrap();
    g.open(&target, OpenMode::Append)
        .unwrap()
        .write_all(b"c")
        .unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "bc");
}

#[cfg(target_os = "linux")]
#[test]
fn landlock_in_a_child_process() {
    const CHILD: &str = "FSGUARD_LANDLOCK_CHILD";
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = PathBuf::from(dir);
        let g = Guard::new();
        g.add_root(dir.join("root"), Perms::READ_WRITE).unwrap();
        g.add_root(dir.join("edit"), Perms::READ | Perms::MODIFY)
            .unwrap();
        g.add_root(dir.join("drop"), Perms::CREATE).unwrap();
        let status = g.apply_kernel_sandbox(false);
        if !status.applied {
            println!("LANDLOCK-UNSUPPORTED {}", status.reason);
            return;
        }
        fs::write(dir.join("root/inside.txt"), "ok").expect("inside the root");
        let denied = fs::write(dir.join("outside/escape.txt"), "x").unwrap_err();
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(fs::create_dir(dir.join("outside/d")).is_err());
        assert_eq!(fs::read_to_string(dir.join("outside/s.txt")).unwrap(), "s");
        // An atomic write in a modify-only root still works under the kernel rules.
        g.write(dir.join("edit/e.txt"), "edited").unwrap();
        g.write(dir.join("root/via-guard.txt"), "ok").unwrap();
        // So do new files, opens and copies in a create-only root.
        g.write(dir.join("drop/new.txt"), "new").unwrap();
        g.open(dir.join("drop/opened.txt"), OpenMode::Write)
            .unwrap()
            .write_all(b"opened")
            .unwrap();
        g.copy(dir.join("edit/e.txt"), dir.join("drop/copied.txt"))
            .unwrap();
        assert_eq!(
            g.write(dir.join("outside/s.txt"), "x").unwrap_err().code(),
            Code::OutsideRoots
        );
        println!("LANDLOCK-OK abi {}", status.abi);
        return;
    }
    let sb = Sandbox::new("landlock");
    sb.dir("root");
    sb.file("edit/e.txt", "e");
    sb.dir("drop");
    sb.file("outside/s.txt", "s");
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "landlock_in_a_child_process",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, &sb.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if let Some(line) = stdout
        .lines()
        .find(|l| l.starts_with("LANDLOCK-UNSUPPORTED"))
    {
        // CI sets this where the kernel is known to support Landlock, so a skip cannot hide a bug.
        assert!(
            std::env::var_os("FSGUARD_REQUIRE_LANDLOCK").is_none(),
            "Landlock required but {line}"
        );
        eprintln!("skipping: {line}");
        return;
    }
    assert!(stdout.contains("LANDLOCK-OK"), "{stdout}");
    assert!(sb.0.join("root/inside.txt").exists());
    assert!(!sb.0.join("outside/escape.txt").exists());
    assert_eq!(
        fs::read_to_string(sb.0.join("edit/e.txt")).unwrap(),
        "edited"
    );
    for (name, content) in [("new", "new"), ("opened", "opened"), ("copied", "edited")] {
        let p = sb.0.join("drop").join(format!("{name}.txt"));
        assert_eq!(fs::read_to_string(p).unwrap(), content);
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn kernel_sandbox_reports_unavailable() {
    let g = Guard::new();
    let s = g.apply_kernel_sandbox(false);
    assert!(!s.applied);
    assert!(!s.reason.is_empty());
}

#[test]
fn deletes_into_the_trash_cannot_swallow_the_trash() {
    let sb = Sandbox::new("trash");
    let (g, root) = rw_guard(&sb);
    sb.file("root/work/a.txt", "a");
    sb.dir("root/work/.trash");
    g.set_trash_dir(Some(&root.join("work/.trash"))).unwrap();
    let protected = |r: Result<(), fsguard::Error>| r.unwrap_err().code();
    assert_eq!(
        protected(g.delete_tree(root.join("work")).map(|_| ())),
        Code::RootProtected
    );
    let contents = TreeOptions {
        contents_only: true,
        ..Default::default()
    };
    assert_eq!(
        protected(g.delete_tree_with(root.join("work"), contents).map(|_| ())),
        Code::RootProtected
    );
    assert_eq!(
        protected(g.delete_dir(root.join("work/.trash"))),
        Code::RootProtected
    );
    assert!(root.join("work/a.txt").exists(), "nothing was moved");
    g.delete_file(root.join("work/a.txt")).unwrap();
    assert_eq!(fs::read_dir(root.join("work/.trash")).unwrap().count(), 1);
    let permanent = TreeOptions {
        permanent: true,
        ..Default::default()
    };
    let stats = g.delete_tree_with(root.join("work"), permanent).unwrap();
    assert_eq!((stats.files, stats.dirs), (1, 2));
    assert!(!root.join("work").exists());
}

/// Spec 8: an in-place modification holds its file without delete sharing on Windows, so the
/// opened hard link cannot be removed between the open and the link-count check. Delete sharing
/// is checked per name: the outside name stays removable, which only leaves the file inside.
#[cfg(windows)]
#[test]
fn writing_streams_keep_their_name_on_windows() {
    let sb = Sandbox::new("share");
    let (g, root) = rw_guard(&sb);
    let p = sb.file("root/a.txt", "inside");
    let outside = sb.0.join("outside.txt");
    fs::hard_link(&p, &outside).unwrap();
    for mode in [OpenMode::ReadWrite, OpenMode::Write, OpenMode::Append] {
        let f = g.open(&p, mode).unwrap_err();
        assert_eq!(f.code(), Code::HardLink, "{mode:?}");
    }
    fs::remove_file(&outside).unwrap();
    for mode in [OpenMode::ReadWrite, OpenMode::Write, OpenMode::Append] {
        let f = g.open(&p, mode).unwrap();
        let busy = fs::remove_file(&p).unwrap_err();
        assert_eq!(busy.raw_os_error(), Some(32), "{mode:?}: sharing violation");
        assert!(fs::rename(&p, root.join("b.txt")).is_err(), "{mode:?}");
        assert_eq!(
            g.delete_file(&p).unwrap_err().code(),
            Code::IoError,
            "{mode:?}: the guard's own delete waits for the stream too"
        );
        drop(f);
        assert!(p.exists(), "{mode:?}");
    }
    fs::hard_link(&p, &outside).unwrap();
    let r = g.open(&p, OpenMode::Read).unwrap();
    fs::remove_file(&outside).unwrap();
    fs::remove_file(&p).unwrap();
    drop(r);
    assert!(!p.exists());
}
