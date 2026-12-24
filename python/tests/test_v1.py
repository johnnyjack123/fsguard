"""Tests of the 1.0 additions: folding, describe, canonical, hooks and the test helper."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections.abc import Callable
from importlib import resources
from typing import Any

import pytest

from fsguard import READ_WRITE, Event, FsGuardError, Guard
from fsguard._fold import fold, loose_fold
from fsguard._paths import trash_name
from fsguard.testing import (
    ConfinementError,
    ConfinementReport,
    ConfinementResult,
    ConfinementSummary,
    assert_confined,
    check_confinement,
)

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir)


def _fold_cases() -> list[dict[str, Any]]:
    with open(os.path.join(REPO, "tools", "unicode", "fold-tests.json"), encoding="utf-8") as f:
        cases: list[dict[str, Any]] = json.load(f)
    return cases


def _text(case: dict[str, Any], key: str) -> str:
    # Lone surrogates are given as code point lists (``in_cps``), which JSON text cannot carry.
    if key in case:
        return str(case[key])
    return "".join(chr(cp) for cp in case[key + "_cps"])


@pytest.mark.parametrize("case", _fold_cases(), ids=lambda c: str(c.get("note", "")))
def test_fold_matches_reference(case: dict[str, Any]) -> None:
    assert fold(_text(case, "in")) == _text(case, "out")


def test_shipped_catalogue_equals_conformance_copy() -> None:
    shipped = resources.files("fsguard").joinpath("catalogue.json").read_bytes()
    path = os.path.join(REPO, "conformance", "confinement", "catalogue.json")
    with open(path, "rb") as f:
        reference = f.read()
    assert shipped.replace(b"\r\n", b"\n") == reference.replace(b"\r\n", b"\n")


def _file(path: str, text: str = "x") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def test_describe_reports_configuration(sandbox: str) -> None:
    data = os.path.join(sandbox, "data")
    os.mkdir(data)
    picked = _file(os.path.join(sandbox, "picked.txt"))
    guard = Guard(marker_id="app", deny=["*.pem"], max_delete_files=7)
    guard.add_root(data, "read-write", name="data", deny=[".git"], quota_bytes=100, backup=True)
    grant = guard.grant(picked)
    guard.trash_dir = os.path.join(data, ".trash")
    d = guard.describe()
    assert [r.name for r in d.roots] == ["data", grant.name]
    root = d.roots[0]
    assert (root.kind, root.deny, root.quota_bytes, root.backup, root.grant) == (
        "dir",
        (".git",),
        100,
        True,
        False,
    )
    assert "create" in root.perms
    assert d.roots[1].kind == "file" and d.roots[1].grant
    assert (d.marker_id, d.max_delete_files, d.deny) == ("app", 7, ("*.pem",))
    assert not d.temp_enabled
    assert d.trash_dir is not None and d.trash_dir.endswith(".trash")
    guard.enable_temp()
    assert guard.describe().temp_enabled
    assert any(r.temp for r in guard.describe().roots)
    guard.close()
    assert guard.describe().roots == d.roots[:1]


def test_canonical_resolves_without_permission_or_event(sandbox: str) -> None:
    data = os.path.join(sandbox, "Data")
    _file(os.path.join(data, "Sub", "f.txt"))
    events: list[Event] = []
    guard = Guard(on_event=events.append)
    guard.add_root(data, [], deny=["secret"])
    assert guard.canonical(os.path.join(data, "Sub", "..", "Sub", "f.txt")) == os.path.join(
        data, "Sub", "f.txt"
    )
    assert guard.canonical(os.path.join(data, "Sub", "new.txt")) == os.path.join(
        data, "Sub", "new.txt"
    )
    with pytest.raises(FsGuardError) as info:
        guard.canonical(os.path.join(data, "secret"))
    assert info.value.code == "denied-by-pattern" and info.value.op == "canonical"
    with pytest.raises(FsGuardError) as info:
        guard.canonical(os.path.join(sandbox, "elsewhere"))
    assert info.value.code == "outside-roots"
    assert events == []


def test_hook_returning_false_vetoes(sandbox: str) -> None:
    guard = Guard(on_event=lambda e: e.op != "write")
    guard.add_root(sandbox, "read-write")
    target = os.path.join(sandbox, "f.txt")
    with pytest.raises(FsGuardError) as info:
        guard.write(target, "x")
    assert info.value.code == "vetoed"
    assert not os.path.exists(target)
    assert guard.exists(target) is False


def test_hook_returning_none_or_truthy_values_allows(sandbox: str) -> None:
    results: list[Any] = [None, 0, "", True]
    guard = Guard(on_event=lambda e: results.pop(0))
    guard.add_root(sandbox, "read-write")
    for _ in range(4):
        guard.exists(os.path.join(sandbox, "f.txt"))


def test_async_hook_vetoes_and_is_closed(sandbox: str) -> None:
    started: list[bool] = []

    async def hook(event: Event) -> None:
        started.append(True)
        await asyncio.sleep(0)

    guard = Guard(on_event=hook)
    guard.add_root(sandbox, "read-write")
    with pytest.raises(FsGuardError) as info:
        guard.write(os.path.join(sandbox, "f.txt"), "x")
    assert info.value.code == "vetoed"
    assert started == []
    assert not os.path.exists(os.path.join(sandbox, "f.txt"))


def test_registration_validates_before_creating(sandbox: str) -> None:
    guard = Guard()
    target = os.path.join(sandbox, "new", "deeper")
    with pytest.raises(FsGuardError) as info:
        guard.add_root(target, "read-write", create=True, deny=["[x]"])
    assert info.value.code == "invalid-policy"
    assert not os.path.exists(os.path.join(sandbox, "new"))
    dry = Guard(dry_run=True)
    with pytest.raises(FsGuardError):
        dry.add_root(target, "read-write", create=True)
    assert not os.path.exists(os.path.join(sandbox, "new"))


def test_temp_prefix_is_validated_like_one_name() -> None:
    guard = Guard()
    guard.enable_temp()
    for prefix, suffix, code in (
        ("..", "", "parent-reference"),
        ("a/b", "", "invalid-path"),
        ("", "x:y", "alternate-data-stream"),
    ):
        with pytest.raises(FsGuardError) as info:
            guard.temp_file(prefix, suffix)
        assert info.value.code == code
    assert guard.temp_file(".x", ".txt").endswith(".txt")
    guard.close()


def test_loose_folding_reaches_full_case_folding() -> None:
    assert loose_fold("STRASSE.txt") == loose_fold("stra\u00dfe.txt")
    assert loose_fold("\u00e9") == loose_fold("E\u0301")
    assert loose_fold("a") != loose_fold("b")


def test_check_confinement_report_shape(sandbox: str) -> None:
    data = os.path.join(sandbox, "data")
    _file(os.path.join(data, "a.txt"))
    guard = Guard(dry_run=True)
    guard.add_root(data, "read-write", deny=["*.key"])
    report = check_confinement(guard, classes=["outside", "deny"], skip={"deny/deeper": "slow"})
    doc = json.loads(report.to_json())
    assert set(doc) == {
        "fsguard",
        "language",
        "platform",
        "catalogue",
        "classes",
        "mirror",
        "notes",
        "summary",
        "results",
    }
    assert doc["language"] == "python" and doc["catalogue"] == 1
    assert doc["classes"] == ["outside", "deny"]
    assert any("dry_run" in n for n in doc["notes"])
    assert doc["summary"]["failed"] == 0, report.describe_failures()
    skipped = [r for r in doc["results"] if r["id"] == "deny/deeper"]
    assert skipped and all(r["status"] == "skip" and r["reason"] == "slow" for r in skipped)
    assert set(doc["results"][0]) == {
        "id",
        "class",
        "instance",
        "status",
        "step",
        "expected",
        "got",
        "reason",
    }
    # The guard under test was never used: dry run stays on and no mirror is left behind.
    assert guard.describe().dry_run
    assert assert_confined(guard, classes=["outside"]).summary.failed == 0


def test_check_confinement_refuses_work_dir_inside_a_root(sandbox: str) -> None:
    guard = Guard()
    guard.add_root(sandbox, "read-only")
    with pytest.raises(FsGuardError) as info:
        check_confinement(guard, work_dir=os.path.join(sandbox, "w"))
    assert info.value.code == "invalid-policy"


def test_confinement_error_lists_failures() -> None:
    result = ConfinementResult(
        "outside/x", "outside", "guard", "fail", 0, ("denied",), "ok", "escape: read", True
    )
    report = ConfinementReport(
        "1.0.0",
        "python",
        "linux",
        1,
        ("outside",),
        None,
        (),
        ConfinementSummary(1, 0, 1, 1, 0),
        (result,),
    )
    error = ConfinementError(report)
    assert isinstance(error, AssertionError)
    assert "outside/x" in str(error) and error.report is report


# Re-verification of the release candidate (V1-01 to V1-05).

_STAMP = "20261224T120000Z-abcdef-"


def test_trash_name_unchanged_when_it_fits() -> None:
    assert trash_name(_STAMP, "a.txt", windows=False) == _STAMP + "a.txt"
    fits = "n" * (255 - len(_STAMP))
    assert trash_name(_STAMP, fits, windows=True) == _STAMP + fits


def test_trash_name_keeps_a_short_extension() -> None:
    got = trash_name(_STAMP, "t" * 244 + ".txt", windows=False)
    assert got == _STAMP + "t" * 227 + ".txt"


def test_trash_name_drops_a_long_extension_and_a_leading_dot() -> None:
    long_ext = "t" * 200 + "." + "x" * 40
    assert trash_name(_STAMP, long_ext, windows=True) == _STAMP + "t" * 200 + "." + "x" * 30
    dotted = "." + "h" * 240
    assert trash_name(_STAMP, dotted, windows=True) == _STAMP + "." + "h" * 230


def test_trash_name_never_splits_a_character() -> None:
    # POSIX counts UTF-8 bytes: 227 bytes leave room for 113 two-byte characters.
    got = trash_name(_STAMP, "\u00e9" * 120 + ".txt", windows=False)
    assert got == _STAMP + "\u00e9" * 113 + ".txt"
    # Windows counts UTF-16 units: a surrogate pair stays whole.
    got = trash_name(_STAMP, "\U0001f600" * 122 + ".txt", windows=True)
    assert got == _STAMP + "\U0001f600" * 113 + ".txt"
    # surrogateescape: an invalid byte counts as one character of one byte.
    got = trash_name(_STAMP, "\udcff" * 240, windows=False)
    assert got == _STAMP + "\udcff" * 231


def test_unknown_options_fail_at_the_call(sandbox: str) -> None:
    with pytest.raises(TypeError, match="dryrun"):
        Guard(dryrun=True)  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="trash_dir"):
        Guard(trash_dir=sandbox)  # type: ignore[call-arg]
    guard = Guard()
    guard.add_root(sandbox, "read-write")
    path = _file(os.path.join(sandbox, "a.txt"))
    with pytest.raises(TypeError, match="bakup"):
        guard.write(path, "new", bakup=True)  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="skips"):
        check_confinement(guard, skips={})  # type: ignore[call-arg]
    with pytest.raises(FsGuardError) as info:
        guard.add_root_from_policy({"path": sandbox, "perms": "read-only", "dry_run": True})
    assert info.value.code == "invalid-policy"
    # Variables are strings, used or not: settings passed in their place would be ignored.
    policy = {"version": 1, "roots": [{"path": "${S}", "perms": "read-write"}]}
    for variables in ({"S": sandbox, "dry_run": True}, {"S": 5}):
        with pytest.raises(FsGuardError) as info:
            Guard.from_policy(policy, variables)  # type: ignore[arg-type]
        assert info.value.code == "invalid-policy"
        if "dry_run" in variables:
            assert "did you mean the policy key 'dry_run'" in str(info.value)
    with open(path, encoding="utf-8") as f:
        assert f.read() == "x"


def test_backup_needs_read_also_in_explain_and_dry_run(sandbox: str) -> None:
    path = _file(os.path.join(sandbox, "w", "x.txt"), "old")
    guard = Guard(dry_run=True)
    guard.add_root(os.path.join(sandbox, "w"), ["create", "modify"], backup=True)
    decision = guard.explain("write", path)
    assert decision.code == "permission-missing" and "read" in decision.required
    with pytest.raises(FsGuardError) as info:
        guard.write(path, "new")
    assert info.value.code == "permission-missing"
    guard.write(path, "new", backup=False)
    assert not os.path.exists(path + ".bak")


# In-place modifications act only on the entry the decision saw (spec 8). The audit hook runs
# after the decision and before the file system is touched; it stands in for another process.

_EXISTING: dict[str, Callable[[Guard, str], object]] = {
    "append": lambda g, p: g.append(p, "evil"),
    "write-not-atomic": lambda g, p: g.write(p, "evil", atomic=False),
    "open-r+": lambda g, p: g.open(p, "r+b").close(),
    "open-w": lambda g, p: g.open(p, "wb").close(),
    "open-a": lambda g, p: g.open(p, "ab").close(),
}

_MISSING: dict[str, Callable[[Guard, str], object]] = {
    "append": lambda g, p: g.append(p, "evil"),
    "write-not-atomic": lambda g, p: g.write(p, "evil", atomic=False),
    "open-w": lambda g, p: g.open(p, "wb").close(),
    "open-a": lambda g, p: g.open(p, "ab").close(),
    "open-x": lambda g, p: g.open(p, "xb").close(),
}


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def _replace_with(path: str, text: str) -> None:
    """Put another file at ``path`` through plain file APIs, as another process would."""
    fresh = _file(path + ".fresh", text)
    os.replace(fresh, path)


def _after_decision(guard: Guard, action: Callable[[], object]) -> None:
    def hook(event: Event) -> None:
        if event.allowed:
            action()

    guard.on_event(hook)


@pytest.mark.parametrize("op", sorted(_EXISTING))
def test_in_place_modification_refuses_a_replaced_file(sandbox: str, op: str) -> None:
    target = _file(os.path.join(sandbox, "w", "a.txt"), "checked")
    guard = Guard()
    guard.add_root(os.path.join(sandbox, "w"), READ_WRITE)
    _after_decision(guard, lambda: _replace_with(target, "replacement"))
    with pytest.raises(FsGuardError) as info:
        _EXISTING[op](guard, target)
    assert info.value.code == "race-detected"
    assert _read(target) == "replacement"


@pytest.mark.parametrize("op", sorted(_EXISTING))
def test_in_place_modification_does_not_recreate_a_removed_file(sandbox: str, op: str) -> None:
    target = _file(os.path.join(sandbox, "w", "a.txt"), "checked")
    guard = Guard()
    guard.add_root(os.path.join(sandbox, "w"), READ_WRITE)
    _after_decision(guard, lambda: os.remove(target))
    with pytest.raises(FsGuardError) as info:
        _EXISTING[op](guard, target)
    assert info.value.code == "not-found"
    assert not os.path.exists(target)


@pytest.mark.parametrize("op", sorted(_MISSING))
def test_in_place_creation_refuses_a_file_that_appeared(sandbox: str, op: str) -> None:
    os.mkdir(os.path.join(sandbox, "w"))
    target = os.path.join(sandbox, "w", "new.txt")
    guard = Guard()
    guard.add_root(os.path.join(sandbox, "w"), READ_WRITE)
    _after_decision(guard, lambda: _file(target, "appeared"))
    with pytest.raises(FsGuardError) as info:
        _MISSING[op](guard, target)
    assert info.value.code == "race-detected"
    assert _read(target) == "appeared"


@pytest.mark.parametrize("op", sorted(_MISSING))
def test_in_place_creation_refuses_a_link_that_appeared(sandbox: str, op: str) -> None:
    os.mkdir(os.path.join(sandbox, "w"))
    outside = _file(os.path.join(sandbox, "outside.txt"), "outside")
    target = os.path.join(sandbox, "w", "new.txt")
    try:
        os.symlink(outside, os.path.join(sandbox, "probe"))
    except OSError:
        pytest.skip("creating symbolic links needs a privilege here")
    guard = Guard()
    guard.add_root(os.path.join(sandbox, "w"), READ_WRITE)
    _after_decision(guard, lambda: os.symlink(outside, target))
    with pytest.raises(FsGuardError) as info:
        _MISSING[op](guard, target)
    # Any entry that appears where the decision saw none is a race (spec 8), a link too.
    assert info.value.code == "race-detected"
    assert _read(outside) == "outside"


def test_file_root_modifications_refuse_a_replaced_file(sandbox: str) -> None:
    target = _file(os.path.join(sandbox, "f", "a.txt"), "checked")
    source = _file(os.path.join(sandbox, "s", "s.txt"), "source")
    guard = Guard()
    guard.add_root(target, READ_WRITE)
    guard.add_root(os.path.dirname(source), "read-only")
    _after_decision(guard, lambda: _replace_with(target, "replacement"))
    acts: list[tuple[str, Callable[[], object]]] = [
        ("write", lambda: guard.write(target, "evil")),
        ("copy", lambda: guard.copy(source, target, overwrite=True)),
    ]
    for name, act in acts:
        _replace_with(target, "checked")
        with pytest.raises(FsGuardError) as info:
            act()
        assert info.value.code == "race-detected", name
        assert _read(target) == "replacement", name


def test_backup_onto_a_file_root_refuses_a_replaced_file(sandbox: str) -> None:
    target = _file(os.path.join(sandbox, "w", "a.txt"), "current")
    bak = _file(target + ".bak", "old backup")
    guard = Guard()
    guard.add_root(target, READ_WRITE, backup=True)
    guard.add_root(bak, READ_WRITE)
    _after_decision(guard, lambda: _replace_with(bak, "replacement"))
    with pytest.raises(FsGuardError) as info:
        guard.write(target, "new")
    assert info.value.code == "race-detected"
    assert _read(bak) == "replacement"
    assert _read(target) == "current"


def test_name_check_sees_a_removed_or_moved_name(sandbox: str) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows keeps the opened name in place instead (no delete sharing)")
    else:
        from fsguard._errors import _Rejected
        from fsguard._posix import _check_name_in_place

        folder = os.path.join(sandbox, "d")
        path = _file(os.path.join(folder, "a.txt"))
        os.mkdir(os.path.join(folder, "sub"))
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        fd = os.open(path, os.O_WRONLY)
        try:
            _check_name_in_place(dir_fd, fd, "a.txt")
            # Another spelling passes: Linux compares only the directory, and the macOS runners'
            # case-insensitive APFS finds the file under the opened name.
            renamed = os.path.join(folder, "A.TXT")
            os.rename(path, renamed)
            _check_name_in_place(dir_fd, fd, "a.txt")
            moved = os.path.join(folder, "sub", "a.txt")
            os.rename(renamed, moved)
            with pytest.raises(_Rejected) as info:
                _check_name_in_place(dir_fd, fd, "a.txt")
            assert info.value.code == "race-detected"
            os.rename(moved, path)
            _check_name_in_place(dir_fd, fd, "a.txt")
            # A second name outside: macOS refuses it by the link count of the second lookup,
            # whatever F_GETPATH reports; Linux leaves link counts to the check on the handle.
            outside = os.path.join(sandbox, "outside.txt")
            os.link(path, outside)
            if sys.platform == "darwin":
                with pytest.raises(_Rejected) as info:
                    _check_name_in_place(dir_fd, fd, "a.txt")
                assert info.value.code == "race-detected"
            else:
                _check_name_in_place(dir_fd, fd, "a.txt")
            os.remove(outside)
            # APFS keeps reporting the removed name through F_GETPATH once no name is left.
            os.remove(path)
            with pytest.raises(_Rejected) as info:
                _check_name_in_place(dir_fd, fd, "a.txt")
            assert info.value.code == "race-detected"
            _file(path)
            with pytest.raises(_Rejected) as info:
                _check_name_in_place(dir_fd, fd, "a.txt")
            assert info.value.code == "race-detected"
        finally:
            os.close(fd)
            os.close(dir_fd)


def test_name_check_fails_closed_when_the_directory_path_is_too_long(sandbox: str) -> None:
    if not sys.platform.startswith("linux"):
        pytest.skip("the directory's path is read through /proc on Linux only")
    else:
        from fsguard._errors import _Rejected
        from fsguard._posix import _check_name_in_place

        # Ancestors renamed after the open can push the directory's path past PATH_MAX, so that
        # reading it through /proc fails with ENAMETOOLONG although /proc is mounted (spec 8).
        levels = 17

        def short(i: int) -> str:
            return os.path.join(sandbox, *[f"c{j}" for j in range(i + 1)])

        def long(i: int) -> str:
            return f"{i:02d}" + "l" * 253

        path = _file(os.path.join(short(levels - 1), "f.txt"))
        dir_fd = os.open(short(levels - 1), os.O_RDONLY | os.O_DIRECTORY)
        fd = os.open(path, os.O_WRONLY)
        try:
            _check_name_in_place(dir_fd, fd, "f.txt")
            # Bottom up, so every path renamed is still short.
            for i in reversed(range(levels)):
                os.rename(short(i), os.path.join(os.path.dirname(short(i)), long(i)))
            try:
                with pytest.raises(_Rejected) as info:
                    _check_name_in_place(dir_fd, fd, "f.txt")
                assert info.value.code == "race-detected"
            finally:
                at = sandbox
                for i in range(levels):
                    os.rename(os.path.join(at, long(i)), os.path.join(at, f"c{i}"))
                    at = os.path.join(at, f"c{i}")
        finally:
            os.close(fd)
            os.close(dir_fd)
