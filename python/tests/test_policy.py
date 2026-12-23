"""Policy files: validation, variables, relative paths."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest

from fsguard import AccessDenied, Guard, PolicyError


def _write_policy(directory: str, doc: dict[str, Any]) -> str:
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "policy.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    return path


def test_policy_file_relative_paths_vars_and_env(
    sandbox: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.mkdir(os.path.join(sandbox, "input"))
    monkeypatch.setenv("FSGUARD_TEST_OUT", os.path.join(sandbox, "out"))
    policy = _write_policy(
        os.path.join(sandbox, "cfg"),
        {
            "version": 1,
            "roots": [
                {"name": "data", "path": "data", "perms": "read-write", "create": True},
                {"name": "in", "path": "${BASE}/input", "deny": ["*.tmp"]},
                {
                    "name": "out",
                    "path": "${env:FSGUARD_TEST_OUT}",
                    "perms": ["create"],
                    "create": True,
                },
            ],
            "deny": [".git"],
            "max_delete_files": 3,
            "temp": True,
        },
    )
    guard = Guard.from_policy_file(policy, {"BASE": sandbox})
    try:
        roots = {name: (path, perms) for name, path, perms in guard.roots()}
        assert roots["data"] == (
            os.path.join(sandbox, "cfg", "data"),
            ("read", "create", "modify", "delete", "rename"),
        )
        assert roots["in"] == (os.path.join(sandbox, "input"), ("read",))
        assert roots["out"][1] == ("create",)
        assert "temp" in roots
        assert guard.max_delete_files == 3
        with pytest.raises(AccessDenied) as info:
            guard.write(os.path.join(sandbox, "cfg", "data", ".git", "x"), "x")
        assert info.value.code == "denied-by-pattern"
        assert not guard.explain("read", os.path.join(sandbox, "input", "a.tmp")).allowed
        guard.write(os.path.join(sandbox, "out", "new.txt"), "n")
    finally:
        guard.close()


def test_policy_text_and_builtin_vars(sandbox: str) -> None:
    text = json.dumps({"version": 1, "roots": [{"path": "${TEMP}"}]})
    guard = Guard.from_policy(text)
    assert len(guard.roots()) == 1


@pytest.mark.parametrize(
    "doc",
    [
        {"version": 2, "roots": []},
        {"version": 1, "roots": [], "unknown": 1},
        {"version": 1, "roots": [{"path": "${NOPE}/x"}]},
        {"version": 1, "roots": [{"path": "${env:FSGUARD_SURELY_UNSET_VARIABLE}"}]},
        {"version": 1, "roots": [{"path": "."}], "max_delete_files": -1},
        {"version": 1, "roots": [{"path": ".", "perms": "write"}]},
        {"version": 1, "roots": [{"path": ".", "perms": ["read", "read"]}]},
        {"version": 1, "roots": [{"path": ".", "quota_bytes": True}]},
        {"version": 1, "roots": [{"path": ".", "name": "a"}, {"path": "..", "name": "a"}]},
        {"version": 1, "roots": [{"path": "missing-dir-for-sure"}]},
        {"version": 1, "roots": [{"path": ".", "perms": "read-only"}], "trash_dir": "./t"},
        {"version": 1},
        [],
    ],
)
def test_invalid_policies(sandbox: str, doc: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(sandbox)
    with pytest.raises(PolicyError) as info:
        Guard.from_policy(doc)
    assert info.value.code == "invalid-policy"
    assert info.value.op == "load_policy"


def test_invalid_json_and_missing_file(sandbox: str) -> None:
    with pytest.raises(PolicyError):
        Guard.from_policy("{not json")
    with pytest.raises(PolicyError):
        Guard.from_policy_file(os.path.join(sandbox, "missing.json"))


def test_trash_dir_from_policy(sandbox: str) -> None:
    guard = Guard.from_policy(
        {
            "version": 1,
            "roots": [{"path": "${S}", "perms": "read-write"}],
            "trash_dir": "${S}/.trash",
        },
        {"S": sandbox},
    )
    assert guard.trash_dir == os.path.join(sandbox, ".trash")


def test_add_root_from_policy(sandbox: str) -> None:
    guard = Guard()
    name = guard.add_root_from_policy(
        {"path": "${S}", "perms": ["read", "create"], "name": "s"}, {"S": sandbox}
    )
    assert name == "s"
    assert guard.roots() == [("s", sandbox, ("read", "create"))]
