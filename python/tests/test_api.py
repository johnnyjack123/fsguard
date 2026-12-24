"""Unit tests for the Python API beyond the shared conformance vectors."""

from __future__ import annotations

import gc
import os
import pickle
import threading

import pytest

import fsguard
from fsguard import (
    MARKER_NAME,
    READ_ONLY,
    READ_WRITE,
    AccessDenied,
    AlreadyExists,
    Event,
    FileSystemError,
    FsGuardError,
    Guard,
    InvalidPath,
    LimitExceeded,
    NotFound,
    Perm,
    PolicyError,
)


def _file(path: str, content: str = "") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(content)
    return path


def _read(path: str) -> str:
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


@pytest.fixture
def root(sandbox: str) -> str:
    path = os.path.join(sandbox, "root")
    os.mkdir(path)
    return path


# --- errors --------------------------------------------------------------------------------------


def test_error_fields_and_message(sandbox: str, root: str) -> None:
    outside = _file(os.path.join(sandbox, "outside.txt"), "x")
    guard = Guard()
    guard.add_root(root, READ_ONLY, name="r")
    with pytest.raises(AccessDenied) as info:
        guard.read_bytes(outside)
    err = info.value
    assert err.code == "outside-roots"
    assert err.op == "read"
    assert err.path == outside
    assert err.target is None
    assert str(err) == f"fsguard: read {outside}: outside the registered roots"
    assert err.message == str(err)
    assert isinstance(err, PermissionError)
    assert isinstance(err, FsGuardError)


def test_error_subclasses_match_builtin_exceptions(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    missing = os.path.join(root, "missing.txt")
    with pytest.raises(FileNotFoundError) as nf:
        guard.read_bytes(missing)
    assert isinstance(nf.value, NotFound)
    assert nf.value.filename == missing
    _file(os.path.join(root, "a.txt"))
    with pytest.raises(FileExistsError) as ae:
        guard.write(os.path.join(root, "a.txt"), "x", overwrite=False)
    assert isinstance(ae.value, AlreadyExists)
    assert ae.value.code == "already-exists"
    with pytest.raises(InvalidPath) as ip:
        guard.read_bytes("")
    assert isinstance(ip.value, ValueError)
    assert ip.value.code == "invalid-path"


def test_error_two_paths_and_pickle(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_ONLY)
    src = _file(os.path.join(root, "a.txt"), "a")
    dst = os.path.join(root, "b.txt")
    with pytest.raises(AccessDenied) as info:
        guard.copy(src, dst)
    err = info.value
    assert (err.code, err.path, err.target) == ("permission-missing", src, dst)
    assert str(err) == f"fsguard: copy {src} -> {dst}: permission missing"
    clone = pickle.loads(pickle.dumps(err))
    assert type(clone) is type(err)
    assert (clone.code, clone.path, clone.target, str(clone)) == (
        err.code,
        err.path,
        err.target,
        str(err),
    )


def test_os_error_wraps_cause(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    os.mkdir(os.path.join(root, "d"))
    _file(os.path.join(root, "d", "x"))
    with pytest.raises(FsGuardError) as info:
        guard.delete_dir(os.path.join(root, "d"))
    assert info.value.code == "directory-not-empty"
    assert info.value.op == "delete_dir"


# --- registration and permissions ----------------------------------------------------------------


def test_perm_parsing_and_presets(root: str) -> None:
    guard = Guard()
    assert READ_ONLY == Perm.READ
    assert READ_WRITE == Perm.READ | Perm.CREATE | Perm.MODIFY | Perm.DELETE | Perm.RENAME
    guard.add_root(root, ["read", "create"], name="rc")
    assert guard.roots() == [("rc", root, ("read", "create"))]
    guard.remove_root("rc")
    guard.add_root(root, "read-write", name="rw")
    assert guard.roots()[0][2] == ("read", "create", "modify", "delete", "rename")
    with pytest.raises(PolicyError) as info:
        guard.add_root(root, ["read", "fly"], name="bad")
    assert info.value.code == "invalid-policy"


def test_add_root_errors(sandbox: str, root: str) -> None:
    guard = Guard()
    guard.add_root(root, name="a")
    with pytest.raises(PolicyError, match="already"):
        guard.add_root(root, name="b")
    with pytest.raises(PolicyError, match="already"):
        guard.add_root(os.path.join(sandbox, "x"), name="a", create=True)
    with pytest.raises(PolicyError, match="does not exist"):
        guard.add_root(os.path.join(sandbox, "nope"))
    with pytest.raises(PolicyError):
        guard.remove_root("unknown")
    created = os.path.join(sandbox, "made", "deep")
    guard.add_root(created, READ_WRITE, name="made", create=True)
    assert os.path.isdir(created)


def test_least_privilege_create_only(root: str) -> None:
    guard = Guard()
    guard.add_root(root, Perm.READ | Perm.CREATE)
    path = os.path.join(root, "new.txt")
    guard.write(path, "one")
    with pytest.raises(AccessDenied) as info:
        guard.write(path, "two")
    assert info.value.code == "permission-missing"
    assert _read(path) == "one"


def test_most_specific_root_wins(root: str) -> None:
    inner = os.path.join(root, "inner")
    os.mkdir(inner)
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    guard.add_root(inner, READ_ONLY)
    with pytest.raises(AccessDenied):
        guard.write(os.path.join(inner, "x"), "x")
    guard.write(os.path.join(root, "x"), "x")


def test_global_deny_patterns(root: str) -> None:
    guard = Guard(deny=["*.key"])
    guard.add_root(root, READ_WRITE)
    with pytest.raises(AccessDenied) as info:
        guard.write(os.path.join(root, "sub", "id.KEY"), "x", create_parents=True)
    assert info.value.code == "denied-by-pattern"


# --- explain, check and events -------------------------------------------------------------------


def test_explain_fields(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_ONLY, name="docs")
    path = os.path.join(root, "a.txt")
    d = guard.explain("write", path)
    assert not d.allowed
    assert d.code == "permission-missing"
    assert d.op == "write"
    assert d.path == path
    assert d.target is None
    assert d.root == "docs"
    assert d.required == ("create",)
    assert d.granted == ("read",)
    assert d.message == f"fsguard: write {path}: permission missing"
    ok = guard.explain("open:r", path)
    assert ok.allowed and ok.code == "allowed" and ok.message == "allowed"
    assert ok.op == "open:r" and ok.required == ("read",)
    assert not os.path.exists(path)
    with pytest.raises(ValueError):
        guard.explain("fly", path)


def test_check_raises_like_the_operation(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_ONLY)
    guard.check("read", os.path.join(root, "a.txt"))
    with pytest.raises(AccessDenied) as info:
        guard.check("delete_file", os.path.join(root, "a.txt"))
    assert info.value.op == "delete_file"


def test_events_for_allowed_and_denied(sandbox: str, root: str) -> None:
    events: list[Event] = []
    guard = Guard(on_event=events.append)
    guard.add_root(root, READ_WRITE, name="r")
    target = os.path.join(root, "a.txt")
    guard.write(target, "x")
    with pytest.raises(AccessDenied):
        guard.read_bytes(os.path.join(sandbox, "elsewhere"))
    assert [(e.op, e.allowed, e.code) for e in events] == [
        ("write", True, "allowed"),
        ("read", False, "outside-roots"),
    ]
    assert events[0].path == target and events[0].root == "r" and not events[0].dry_run


def test_events_one_per_call_and_none_from_queries(sandbox: str, root: str) -> None:
    events: list[Event] = []
    guard = Guard(on_event=events.append)
    guard.add_root(root, READ_WRITE, name="r", backup=True)
    path = _file(os.path.join(root, "a.txt"), "a")
    picked = _file(os.path.join(sandbox, "picked.txt"), "p")
    guard.trash_dir = os.path.join(root, ".trash")
    guard.explain("read", path)
    guard.check("read", path)
    guard.join("r", "x")
    fsguard.safe_join(root, "x")
    with guard.grant(picked):
        pass
    guard.enable_temp()
    assert events == []
    guard.read_text(path)
    guard.write(path, "b")  # the backup copy is part of the call
    guard.delete_file(path)  # so is the move into the trash
    guard.temp_file()
    guard.temp_dir()
    assert [e.op for e in events] == ["read", "write", "delete_file", "temp_file", "temp_dir"]
    assert all(e.allowed and e.code == "allowed" for e in events)
    guard.close()


def test_hook_veto_aborts_before_touching(root: str) -> None:
    class Veto(Exception):
        pass

    def hook(event: Event) -> None:
        if event.op == "delete_file":
            raise Veto(event.path)

    path = _file(os.path.join(root, "keep.txt"), "k")
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    guard.on_event(hook)
    with pytest.raises(Veto):
        guard.delete_file(path)
    assert os.path.exists(path)
    guard.on_event(None)
    guard.delete_file(path)
    assert not os.path.exists(path)


def test_dry_run(root: str) -> None:
    events: list[Event] = []
    path = _file(os.path.join(root, "a.txt"), "a")
    guard = Guard(dry_run=True, on_event=events.append)
    guard.add_root(root, READ_WRITE)
    guard.write(path, "changed")
    guard.write(path, "x", overwrite=False)  # reports success, nothing happens
    guard.delete_file(path)
    with guard.open(path, "w", encoding="utf-8") as f:
        f.write("into the void")
    with guard.open(path) as f:
        assert f.read() == b"a"
    assert _read(path) == "a"
    assert events and all(e.dry_run for e in events)
    temp = guard.temp_file()
    assert os.path.isfile(temp)
    guard.close()
    assert not os.path.exists(temp)


# --- reading, writing, text ----------------------------------------------------------------------


def test_text_round_trip_and_encodings(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    path = os.path.join(root, "t.txt")
    guard.write(path, "Grüße\r\nzweite")
    with open(path, "rb") as f:
        assert f.read() == "Grüße\r\nzweite".encode()
    assert guard.read_text(path) == "Grüße\r\nzweite"
    guard.write(path, "Grüße".encode("latin-1"))
    assert guard.read_text(path, encoding="latin-1") == "Grüße"
    with pytest.raises(UnicodeDecodeError):
        guard.read_text(path)
    assert guard.read_text(path, errors="replace") == "Gr\ufffd\ufffde"


def test_open_text_and_binary_modes(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    path = os.path.join(root, "o.txt")
    with guard.open(path, "x", encoding="utf-8", newline="") as f:
        f.write("eins\n")
    with guard.open(path, "a", encoding="utf-8", newline="") as f:
        f.write("zwei\n")
    with guard.open(path, "rt", encoding="utf-8") as f:
        assert f.read() == "eins\nzwei\n"
    with guard.open(path, "r+b") as f:
        f.write(b"E")
    with guard.open(path, "rb") as f:
        assert f.read() == b"Eins\nzwei\n"
    with pytest.raises(AlreadyExists):
        guard.open(path, "xb")
    with pytest.raises(ValueError):
        guard.open(path, "w+")


def test_append_and_create_flag(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    path = os.path.join(root, "log.txt")
    with pytest.raises(NotFound):
        guard.append(path, "x", create=False)
    guard.append(path, "a")
    guard.append(path, b"b")
    assert _read(path) == "ab"


def test_atomic_write_leaves_no_temp_files(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    path = os.path.join(root, "a.txt")
    for i in range(5):
        guard.write(path, str(i))
    guard.write(path, "plain", atomic=False, fsync=False)
    assert sorted(os.listdir(root)) == ["a.txt"]
    assert _read(path) == "plain"


def test_backup_before_overwrite(root: str) -> None:
    path = _file(os.path.join(root, "cfg.json"), "old")
    guard = Guard()
    guard.add_root(root, READ_WRITE, backup=True)
    guard.write(path, "new")
    assert _read(path) == "new"
    assert _read(path + ".bak") == "old"
    guard.write(path, "newer", backup=False)
    assert _read(path + ".bak") == "old"


def test_metadata_and_listing(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE, deny=["secret*"])
    guard.create_dir(os.path.join(root, "d"), marker=True)
    _file(os.path.join(root, "b.txt"), "bb")
    _file(os.path.join(root, "secret.txt"), "s")
    entries = guard.list_dir(root)
    assert [(e.name, e.kind) for e in entries] == [("b.txt", "file"), ("d", "dir")]
    assert entries[0].path == os.path.join(root, "b.txt")
    assert guard.list_dir(os.path.join(root, "d")) == []
    meta = guard.metadata(os.path.join(root, "b.txt"))
    assert (meta.kind, meta.size, meta.readonly) == ("file", 2, False)
    assert meta.modified > 0
    assert guard.metadata(root).kind == "dir"
    assert guard.exists(os.path.join(root, "b.txt"))
    assert not guard.exists(os.path.join(root, "zz"))


def test_marker_and_require_marker(root: str) -> None:
    guard = Guard(require_marker=True)
    guard.add_root(root, READ_WRITE)
    owned = os.path.join(root, "owned")
    plain = os.path.join(root, "plain")
    guard.create_dir(owned, marker=True)
    guard.create_dir(plain)
    _file(os.path.join(plain, "x"), "x")
    assert os.path.isfile(os.path.join(owned, MARKER_NAME))
    with pytest.raises(LimitExceeded) as info:
        guard.delete_tree(plain)
    assert info.value.code == "marker-missing"
    stats = guard.delete_tree(owned)
    assert (stats.files, stats.dirs) == (1, 1)
    assert not os.path.exists(owned)
    guard.create_dir(owned, marker=True)
    guard.delete_dir(owned)
    assert not os.path.exists(owned)


def test_delete_tree_limits(root: str) -> None:
    for i in range(5):
        _file(os.path.join(root, "t", f"{i}.txt"), "12345")
    guard = Guard(max_delete_files=4)
    guard.add_root(root, READ_WRITE)
    with pytest.raises(LimitExceeded) as info:
        guard.delete_tree(os.path.join(root, "t"))
    assert info.value.code == "delete-limit-exceeded"
    assert len(os.listdir(os.path.join(root, "t"))) == 5
    with pytest.raises(LimitExceeded):
        guard.delete_tree(os.path.join(root, "t"), max_files=10, max_bytes=24)
    stats = guard.delete_tree(os.path.join(root, "t"), max_files=10, contents_only=True)
    assert (stats.files, stats.dirs, stats.bytes) == (5, 0, 25)
    assert os.listdir(os.path.join(root, "t")) == []


def test_read_only_files_are_deleted(root: str) -> None:
    single = _file(os.path.join(root, "ro.txt"), "r")
    nested = _file(os.path.join(root, "objects", "ab", "cdef"), "git object")
    for path in (single, nested):
        os.chmod(path, 0o444)
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    guard.delete_file(single)
    stats = guard.delete_tree(os.path.join(root, "objects"))
    assert (stats.files, stats.dirs) == (1, 2)
    assert os.listdir(root) == []


def test_trash(sandbox: str, root: str) -> None:
    trash = os.path.join(root, ".trash")
    path = _file(os.path.join(root, "a.txt"), "a")
    _file(os.path.join(root, "d", "x"), "x")
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    guard.trash_dir = trash
    guard.delete_file(path)
    guard.delete_tree(os.path.join(root, "d"))
    names = sorted(os.listdir(trash))
    assert len(names) == 2
    assert names[0].endswith("-a.txt") or names[1].endswith("-a.txt")
    assert all(len(n.split("-")[0]) == 16 and n.split("-")[0].endswith("Z") for n in names)
    keep = _file(os.path.join(root, "b.txt"), "b")
    guard.delete_file(keep, permanent=True)
    assert len(os.listdir(trash)) == 2
    with pytest.raises(AccessDenied) as info:
        guard.delete_tree(root, contents_only=True)
    assert info.value.code == "root-protected"
    assert len(os.listdir(trash)) == 2
    nested = os.path.join(root, "box")
    guard.create_dir(nested)
    guard.trash_dir = os.path.join(nested, "trash")
    with pytest.raises(AccessDenied) as info:
        guard.delete_tree(nested)
    assert info.value.code == "root-protected"
    guard.delete_tree(nested, permanent=True)
    assert not os.path.exists(nested)
    with pytest.raises(PolicyError):
        guard.trash_dir = os.path.join(sandbox, "elsewhere")


def test_quota_and_refresh_usage(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE, name="q", quota_bytes=10)
    guard.write(os.path.join(root, "a"), "12345")
    with pytest.raises(LimitExceeded) as info:
        guard.write(os.path.join(root, "b"), "123456")
    assert info.value.code == "quota-exceeded"
    _file(os.path.join(root, "external"), "1234")  # written behind the guard's back
    assert guard.refresh_usage("q") == 9
    with pytest.raises(LimitExceeded):
        guard.append(os.path.join(root, "a"), "xx")
    guard.delete_file(os.path.join(root, "external"))
    guard.append(os.path.join(root, "a"), "xx")


# --- safe_join -----------------------------------------------------------------------------------


def test_safe_join_and_guard_join(root: str) -> None:
    assert fsguard.safe_join(root, "a", "b/c.txt") == os.path.join(root, "a", "b", "c.txt")
    for bad, code in [
        ("../x", "parent-reference"),
        ("/etc/passwd", "absolute-path"),
        ("C:\\x", "absolute-path"),
        ("con.txt", "device-name"),
        ("a:b", "absolute-path"),
        ("file.txt:stream", "alternate-data-stream"),
        ("", "invalid-path"),
    ]:
        with pytest.raises(FsGuardError) as info:
            fsguard.safe_join(root, bad)
        assert info.value.code == code, bad
        assert info.value.op == "safe_join"
    guard = Guard()
    guard.add_root(root, READ_WRITE, name="data")
    assert guard.join("data", "x", "y") == os.path.join(root, "x", "y")
    with pytest.raises(PolicyError):
        guard.join("nope", "x")


# --- temp, grants, lifecycle ---------------------------------------------------------------------


def test_temp_lifecycle() -> None:
    with Guard() as guard:
        base = guard.enable_temp()
        assert guard.enable_temp() == base
        assert os.path.basename(base).startswith("fsguard-")
        assert any(name == "temp" for name, _, _ in guard.roots())
        f = guard.temp_file(prefix="p-", suffix=".txt")
        d = guard.temp_dir(prefix="d-")
        assert os.path.dirname(f) == base and os.path.basename(f).startswith("p-")
        assert f.endswith(".txt") and os.path.isfile(f) and os.path.isdir(d)
        guard.write(os.path.join(d, "x"), "x")
    assert not os.path.exists(base)
    assert all(name != "temp" for name, _, _ in guard.roots())


def test_temp_removed_when_guard_is_collected() -> None:
    guard = Guard()
    base = guard.enable_temp()
    guard.write(os.path.join(base, "x"), "x")
    del guard
    gc.collect()
    assert not os.path.exists(base)


def test_grant_context_manager_and_revoke(sandbox: str) -> None:
    picked = _file(os.path.join(sandbox, "picked.txt"), "p")
    guard = Guard()
    with guard.grant(picked, READ_ONLY) as grant:
        assert grant.active and grant.path == picked
        assert guard.read_text(picked) == "p"
        with pytest.raises(AccessDenied):
            guard.write(picked, "x")
    assert guard.roots() == []
    with pytest.raises(AccessDenied):
        guard.read_text(picked)
    grant2 = guard.grant(picked, READ_WRITE)
    guard.write(picked, "q")
    grant2.revoke()
    grant2.revoke()
    assert guard.roots() == []
    # Garbage collection never revokes a grant (spec 10.1); close() does.
    name = guard.grant(picked).name
    gc.collect()
    assert [r[0] for r in guard.roots()] == [name]
    guard.close()
    assert guard.roots() == []


# --- concurrency and races -----------------------------------------------------------------------


def test_thread_safety_smoke(root: str) -> None:
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    errors: list[BaseException] = []

    def worker(n: int) -> None:
        try:
            for i in range(30):
                path = os.path.join(root, f"w{n}.txt")
                guard.write(path, f"{n}-{i}", fsync=False)
                assert guard.read_text(path) == f"{n}-{i}"
                extra = os.path.join(root, f"extra{n}")
                os.makedirs(extra, exist_ok=True)
                name = guard.add_root(extra, READ_ONLY, name=f"x{n}")
                guard.remove_root(name)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def _make_dir_link(link: str, target: str) -> None:
    if os.name == "nt":
        import _support

        _support.make_junction(link, target)
    else:
        os.symlink(target, link, target_is_directory=True)


def test_swap_to_link_after_check_is_caught(sandbox: str, root: str) -> None:
    """A directory replaced by a link between decision and action must not redirect the write."""
    outside = os.path.join(sandbox, "outside")
    victim = _file(os.path.join(outside, "f.txt"), "original")
    sub = os.path.join(root, "d")
    os.mkdir(sub)
    guard = Guard()
    guard.add_root(root, READ_WRITE)

    def swap(event: Event) -> None:
        if event.allowed:
            os.rename(sub, sub + ".old")
            _make_dir_link(sub, outside)

    guard.on_event(swap)
    with pytest.raises(FsGuardError) as info:
        guard.write(os.path.join(sub, "f.txt"), "evil")
    assert info.value.code in ("link-in-path", "race-detected")
    assert _read(victim) == "original"


def test_rename_into_swapped_directory_is_caught(sandbox: str, root: str) -> None:
    outside = os.path.join(sandbox, "outside")
    os.mkdir(outside)
    src = _file(os.path.join(root, "a.txt"), "a")
    dst_dir = os.path.join(root, "dst")
    os.mkdir(dst_dir)
    guard = Guard()
    guard.add_root(root, READ_WRITE)

    def swap(event: Event) -> None:
        if event.allowed:
            os.rename(dst_dir, dst_dir + ".old")
            _make_dir_link(dst_dir, outside)

    guard.on_event(swap)
    with pytest.raises(FsGuardError) as info:
        guard.rename(src, os.path.join(dst_dir, "a.txt"))
    assert info.value.code in ("link-in-path", "race-detected")
    assert os.listdir(outside) == []
    assert os.path.exists(src)


def test_delete_tree_never_follows_links(sandbox: str, root: str) -> None:
    outside = os.path.join(sandbox, "outside")
    victim = _file(os.path.join(outside, "keep.txt"), "keep")
    tree = os.path.join(root, "tree")
    _file(os.path.join(tree, "inner", "x.txt"), "x")
    guard = Guard()
    guard.add_root(root, READ_WRITE)

    def swap(event: Event) -> None:
        if event.allowed and event.op == "delete_tree":
            inner = os.path.join(tree, "inner")
            os.rename(inner, os.path.join(root, "moved"))
            _make_dir_link(inner, outside)

    guard.on_event(swap)
    guard.delete_tree(tree)
    assert not os.path.exists(tree)
    assert _read(victim) == "keep"


@pytest.mark.skipif(os.name != "nt", reason="delete sharing exists only on Windows")
def test_writing_streams_keep_their_name_on_windows(sandbox: str, root: str) -> None:
    """Spec 8: an in-place modification holds its file without delete sharing on Windows.

    The opened hard link can then not be removed between the open and the link-count check.
    Delete sharing is checked per name: the outside name stays removable, which only leaves the
    file inside the root.
    """
    path = _file(os.path.join(root, "a.txt"), "inside")
    outside = os.path.join(sandbox, "outside.txt")
    guard = Guard()
    guard.add_root(root, READ_WRITE)
    os.link(path, outside)
    for mode in ("r+b", "wb", "ab"):
        with pytest.raises(AccessDenied) as denied:
            guard.open(path, mode)
        assert denied.value.code == "hard-link", mode
    os.remove(outside)
    fresh = os.path.join(root, "fresh.txt")
    for mode, target in (("r+b", path), ("wb", path), ("ab", path), ("xb", fresh)):
        with guard.open(target, mode):
            with pytest.raises(PermissionError) as busy:
                os.remove(target)
            assert getattr(busy.value, "winerror", None) == 32, f"{mode}: sharing violation"
            with pytest.raises(OSError):
                os.rename(target, os.path.join(root, "b.txt"))
            with pytest.raises(FileSystemError) as own:
                guard.delete_file(target)
            assert own.value.code == "io-error", f"{mode}: the guard's own delete waits too"
        assert os.path.exists(target), mode
    os.link(path, outside)
    with guard.open(path, "rb"):
        os.remove(outside)
        os.remove(path)
    assert not os.path.exists(path)
