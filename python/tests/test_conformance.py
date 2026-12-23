"""Runs the shared conformance vectors in ../../conformance/vectors against this package."""

from __future__ import annotations

import glob
import json
import os
from collections.abc import Iterator
from typing import Any

import pytest
from _support import (
    IS_WINDOWS,
    PLATFORM,
    capabilities,
    make_junction,
    make_sandbox,
    make_symlink,
    remove_tree,
)

import fsguard
from fsguard import Event, FsGuardError, Grant, Guard

VECTOR_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir, "conformance", "vectors"
)


def _load() -> list[dict[str, Any]]:
    vectors: list[dict[str, Any]] = []
    for path in sorted(glob.glob(os.path.join(VECTOR_DIR, "*.json"))):
        with open(path, encoding="utf-8") as f:
            vectors.extend(json.load(f)["vectors"])
    return vectors


VECTORS = _load()


def _native(sandbox: str, rel: str) -> str:
    return os.path.join(sandbox, *rel.split("/"))


def _subst(value: Any, sandbox: str) -> Any:
    if isinstance(value, str):
        return value.replace("${S}", sandbox)
    if isinstance(value, list):
        return [_subst(v, sandbox) for v in value]
    if isinstance(value, dict):
        return {k: _subst(v, sandbox) for k, v in value.items()}
    return value


def _setup(sandbox: str, entries: list[dict[str, Any]]) -> None:
    for entry in entries:
        if "dir" in entry and "symlink" not in entry:
            os.makedirs(_native(sandbox, entry["dir"]), exist_ok=True)
        elif "file" in entry:
            path = _native(sandbox, entry["file"])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(entry.get("content", "").encode("utf-8"))
            if entry.get("readonly"):
                # On Windows this sets the read-only attribute; remove_tree clears it again.
                os.chmod(path, 0o444)
        elif "symlink" in entry:
            link = _native(sandbox, entry["symlink"])
            os.makedirs(os.path.dirname(link), exist_ok=True)
            make_symlink(link, _native(sandbox, entry["target"]), bool(entry.get("dir")))
        elif "junction" in entry:
            link = _native(sandbox, entry["junction"])
            os.makedirs(os.path.dirname(link), exist_ok=True)
            make_junction(link, _native(sandbox, entry["target"]))
        elif "hardlink" in entry:
            link = _native(sandbox, entry["hardlink"])
            os.makedirs(os.path.dirname(link), exist_ok=True)
            os.link(_native(sandbox, entry["target"]), link)
        else:
            raise AssertionError(f"unknown setup entry {entry}")


def _norm_sep(path: str) -> str:
    return path.replace("\\", "/") if IS_WINDOWS else path


class Vetoed(Exception):
    """Raised by the recording hook for vetoed operations; reported as the code ``vetoed``."""


class Recorder:
    def __init__(self, spec: dict[str, Any]) -> None:
        self.veto = set(spec.get("veto", []))
        self.events: list[Event] = []

    def __call__(self, event: Event) -> None:
        self.events.append(event)
        if event.op in self.veto:
            raise Vetoed(event.op)


def _ends_with(value: str | None, end: str) -> bool:
    if value is None:
        return False
    got, want = _norm_sep(value), "/" + end
    if IS_WINDOWS:
        got, want = got.lower(), want.lower()
    return got.endswith(want)


def _check_events(recorder: Recorder | None, expected: list[dict[str, Any]], where: str) -> None:
    assert recorder is not None, f"{where}: vector has no hook"
    got = recorder.events
    recorder.events = []
    summary = [(e.op, e.allowed, e.code, e.path) for e in got]
    assert len(got) == len(expected), f"{where}: events {summary}, expected {expected}"
    for event, want in zip(got, expected, strict=True):
        for key, value in want.items():
            if key == "path_end":
                assert _ends_with(event.path, value), f"{where}: {event} path_end {value}"
            elif key == "target_end":
                assert _ends_with(event.target, value), f"{where}: {event} target_end {value}"
            else:
                assert getattr(event, key) == value, f"{where}: {event} {key} != {value!r}"


def _run_step(
    guard: Guard, step: dict[str, Any], sandbox: str, grants: dict[str, Grant]
) -> tuple[Guard, Any]:
    op = step["op"]
    opts = dict(step.get("options", {}))
    path: str = step.get("path", "")
    target: str = step.get("target", "")
    content = step.get("content", "")
    if op == "read":
        return guard, {"content": guard.read_text(path)}
    if op == "write":
        guard.write(path, content, **opts)
        return guard, {}
    if op == "append":
        guard.append(path, content, **opts)
        return guard, {}
    if op == "create_dir":
        guard.create_dir(path, **opts)
        return guard, {}
    if op == "list_dir":
        return guard, {"entries": sorted(e.name for e in guard.list_dir(path))}
    if op == "metadata":
        meta = guard.metadata(path)
        return guard, {"kind": meta.kind, "size": meta.size}
    if op == "exists":
        return guard, {"value": guard.exists(path)}
    if op == "copy":
        guard.copy(path, target, **opts)
        return guard, {}
    if op == "rename":
        guard.rename(path, target, **opts)
        return guard, {}
    if op == "delete_file":
        guard.delete_file(path, **opts)
        return guard, {}
    if op == "delete_dir":
        guard.delete_dir(path, **opts)
        return guard, {}
    if op == "delete_tree":
        stats = guard.delete_tree(path, **opts)
        return guard, {"stats": {"files": stats.files, "dirs": stats.dirs, "bytes": stats.bytes}}
    if op == "open":
        with guard.open(path, step["mode"] + "b") as f:
            if "content" in step:
                f.write(content.encode("utf-8"))
                return guard, {}
            return guard, {"content": f.read().decode("utf-8")}
    if op == "explain":
        decision = guard.explain(step["for"], path, target or None)
        return guard, {"allowed": decision.allowed, "code": decision.code}
    if op == "safe_join":
        return guard, {"path": fsguard.safe_join(step["base"], *step["parts"])}
    if op == "add_root":
        root = dict(step["root"])
        guard.add_root(
            root.pop("path"),
            root.pop("perms", "read-only"),
            name=root.pop("name", None),
            deny=root.pop("deny", ()),
            quota_bytes=root.pop("quota_bytes", None),
            create=root.pop("create", False),
            backup=root.pop("backup", False),
        )
        assert not root, f"unhandled root keys {root}"
        return guard, {}
    if op == "remove_root":
        guard.remove_root(step["name"])
        return guard, {}
    if op == "grant":
        grants[step["as"]] = guard.grant(path, step.get("perms", "read-only"))
        return guard, {}
    if op == "revoke":
        grants.pop(step["grant"]).revoke()
        return guard, {}
    if op == "load_policy":
        new = Guard.from_policy(step["policy"], {"S": sandbox})
        guard.close()
        return new, {}
    raise AssertionError(f"unknown op {op}")


def _check_after(sandbox: str, checks: list[dict[str, Any]]) -> None:
    for check in checks:
        if "exists" in check:
            os.lstat(_native(sandbox, check["exists"]))
        elif "missing" in check:
            with pytest.raises(FileNotFoundError):
                os.lstat(_native(sandbox, check["missing"]))
        elif "content" in check:
            with open(_native(sandbox, check["content"]), "rb") as f:
                assert f.read().decode("utf-8") == check["equals"], check
        elif "count" in check:
            assert len(os.listdir(_native(sandbox, check["count"]))) == check["equals"], check
        else:
            raise AssertionError(f"unknown after check {check}")


def _ids() -> Iterator[Any]:
    for vector in VECTORS:
        yield pytest.param(vector, id=vector["id"])


@pytest.mark.parametrize("vector", list(_ids()))
def test_vector(vector: dict[str, Any]) -> None:
    platforms = vector.get("platforms")
    if platforms and PLATFORM not in platforms:
        pytest.skip(f"only on {', '.join(platforms)}")
    missing = [r for r in vector.get("requires", []) if r not in capabilities()]
    if missing:
        pytest.skip(f"missing capability: {', '.join(missing)}")
    sandbox = make_sandbox()
    guard: Guard | None = None
    grants: dict[str, Grant] = {}
    recorder = Recorder(vector["hook"]) if "hook" in vector else None
    try:
        _setup(sandbox, vector.get("setup", []))
        policy = vector.get("policy")
        guard = Guard.from_policy(policy, {"S": sandbox}) if policy is not None else Guard()
        if recorder is not None:
            guard.on_event(recorder)
        for index, raw in enumerate(vector["steps"]):
            step = dict(raw)
            policy_doc = step.pop("policy", None)
            step = _subst(step, sandbox)
            if policy_doc is not None:
                step["policy"] = policy_doc
            expect = step["expect"]
            where = f"step {index} ({raw['op']} {raw.get('path', '')})"
            if step["op"] == "events":
                _check_events(recorder, expect["events"], where)
                continue
            try:
                previous = guard
                guard, result = _run_step(guard, step, sandbox, grants)
                if guard is not previous and recorder is not None:
                    guard.on_event(recorder)
            except Vetoed:
                assert expect.get("error") == "vetoed", f"{where}: unexpected veto"
                continue
            except FsGuardError as exc:
                if "error" not in expect:
                    raise AssertionError(f"{where}: unexpected error {exc.code}: {exc}") from exc
                assert exc.code == expect["error"], f"{where}: got {exc.code}: {exc}"
                continue
            assert "error" not in expect, f"{where}: expected {expect['error']}, got {result}"
            for key, want in expect.items():
                if key == "ok":
                    continue
                got = result.get(key)
                if key == "path":
                    want, got = _norm_sep(want), _norm_sep(got)
                assert got == want, f"{where}: {key} = {got!r}, expected {want!r}"
        _check_after(sandbox, vector.get("after", []))
    finally:
        for grant in grants.values():
            grant.revoke()
        if guard is not None:
            guard.close()
        remove_tree(sandbox)
