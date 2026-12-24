"""Tests of the 1.0 additions: folding, describe, canonical, hooks and the test helper."""

from __future__ import annotations

import asyncio
import json
import os
from importlib import resources
from typing import Any

import pytest

from fsguard import Event, FsGuardError, Guard
from fsguard._fold import fold, loose_fold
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
