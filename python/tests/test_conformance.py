"""Runs the shared conformance vectors in ../../conformance against this package.

The runner follows the rules of conformance/README.md: it checks the vector files against
suite.json, fails vectors that use a feature it does not know, skips only for ``platforms`` and
``requires`` (failing instead with FSGUARD_CONFORMANCE_STRICT=1 when capabilities.json expects
the capability), applies expected-failures.json and records one ``FSGUARD-CONFORMANCE`` line per
vector. conftest.py prints the lines at the end of the session and runs the count check.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Mapping
from typing import Any

import pytest
from _support import (
    CONFORMANCE,
    IS_WINDOWS,
    PLATFORM,
    capabilities,
    make_junction,
    make_sandbox,
    make_symlink,
    one_line,
    remove_tree,
)

import fsguard
from fsguard import Event, FsGuardError, Grant, Guard

CONF_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir, "conformance"
)
VECTOR_DIR = os.path.join(CONF_DIR, "vectors")
STRICT = os.environ.get("FSGUARD_CONFORMANCE_STRICT") == "1"
FILTER = os.environ.get("FSGUARD_CONFORMANCE_FILTER") or None
PLATFORMS = ("windows", "linux", "macos")

# ---------------------------------------------------------------------------------------------
# Vector format (conformance/README.md, mirrored by lint_vector in tools/conformance.py)

TOP_KEYS = frozenset(
    {"id", "description", "platforms", "requires", "setup", "policy", "hook", "steps", "after"}
)
# Checked in this order: a symlink entry also carries "dir".
SETUP_KINDS: dict[str, frozenset[str]] = {
    "symlink": frozenset({"symlink", "target", "dir"}),
    "junction": frozenset({"junction", "target"}),
    "hardlink": frozenset({"hardlink", "target"}),
    "chmod": frozenset({"chmod", "mode"}),
    "file": frozenset({"file", "content", "readonly"}),
    "dir": frozenset({"dir"}),
}
AFTER_KINDS: dict[str, frozenset[str]] = {
    "exists": frozenset({"exists"}),
    "missing": frozenset({"missing"}),
    "content": frozenset({"content", "equals"}),
    "count": frozenset({"count", "equals"}),
    "mode": frozenset({"mode", "equals"}),
    "names": frozenset({"names", "like"}),
}
COMMON_STEP = frozenset({"op", "path", "expect"})
STEP_FIELDS: dict[str, frozenset[str]] = {
    "read": frozenset(),
    "write": frozenset({"content", "options"}),
    "append": frozenset({"content", "options"}),
    "create_dir": frozenset({"options"}),
    "list_dir": frozenset(),
    "metadata": frozenset(),
    "exists": frozenset(),
    "copy": frozenset({"target", "options"}),
    "rename": frozenset({"target", "options"}),
    "delete_file": frozenset({"options"}),
    "delete_dir": frozenset({"options"}),
    "delete_tree": frozenset({"options"}),
    "open": frozenset({"mode", "content"}),
    "explain": frozenset({"for", "target"}),
    "canonical": frozenset(),
    "safe_join": frozenset({"base", "parts"}),
    "add_root": frozenset({"root"}),
    "remove_root": frozenset({"name"}),
    "load_policy": frozenset({"policy", "policy_text", "vars"}),
    "grant": frozenset({"perms", "as"}),
    "revoke": frozenset({"grant"}),
    "events": frozenset(),
    "confinement": frozenset(),
}
SUCCESS_FIELDS: dict[str, frozenset[str]] = {
    "read": frozenset({"content"}),
    "list_dir": frozenset({"entries", "paths"}),
    "metadata": frozenset({"kind", "size"}),
    "exists": frozenset({"value"}),
    "delete_tree": frozenset({"stats"}),
    "open": frozenset({"content"}),
    "canonical": frozenset({"path"}),
    "safe_join": frozenset({"path"}),
    "events": frozenset({"events"}),
    "confinement": frozenset({"failed"}),
}
EVENT_KEYS = frozenset({"op", "allowed", "code", "root", "dry_run", "path_end", "target_end"})


def _read_json(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _load() -> tuple[list[dict[str, Any]], dict[str, int], list[str]]:
    """All vectors, the vector count per file and problems that make the suite fail."""
    vectors: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    problems: list[str] = []
    for name in sorted(os.listdir(VECTOR_DIR)):
        if not name.endswith(".json"):
            continue
        try:
            data = _read_json(os.path.join(VECTOR_DIR, name))
            items = data["vectors"]
            if not isinstance(items, list):
                raise TypeError("vectors is not a list")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append(f"{name}: cannot load: {exc}")
            continue
        counts[name] = len(items)
        for index, vector in enumerate(items):
            if not isinstance(vector, dict) or not isinstance(vector.get("id"), str):
                # Keeps the malformed vector so that it fails instead of vanishing.
                vector = {"id": f"{name}#{index}", "$malformed": vector}
            vectors.append(vector)
    return vectors, counts, problems


VECTORS, FILE_COUNTS, LOAD_PROBLEMS = _load()
SUITE: dict[str, Any] = _read_json(os.path.join(CONF_DIR, "suite.json"))
CAPS: dict[str, Any] = _read_json(os.path.join(CONF_DIR, "capabilities.json"))
KNOWN_CAPS = frozenset(CAPS["capabilities"])
EXPECTED_CAPS = frozenset(CAPS["expected"].get(PLATFORM, []))
XFAIL: dict[str, list[str]] = _read_json(os.path.join(CONF_DIR, "expected-failures.json")).get(
    "python", {}
)
XFAIL_HERE = frozenset(vid for vid, platforms in XFAIL.items() if PLATFORM in platforms)


def _suite_problems() -> list[str]:
    """Runner rules 1 and 5: files and counts as in suite.json, known ids in the xfail list."""
    problems = list(LOAD_PROBLEMS)
    want: dict[str, int] = SUITE["files"]
    for name in sorted(set(want) | set(FILE_COUNTS)):
        if name not in FILE_COUNTS:
            if not any(p.startswith(f"{name}:") for p in LOAD_PROBLEMS):
                problems.append(f"suite.json lists {name}, which is missing")
        elif name not in want:
            problems.append(f"{name} is not listed in suite.json")
        elif FILE_COUNTS[name] != want[name]:
            problems.append(f"{name} has {FILE_COUNTS[name]} vectors, suite.json says {want[name]}")
    if SUITE["total"] != sum(want.values()):
        problems.append(f"suite.json total {SUITE['total']} is not the sum of its files")
    seen: set[str] = set()
    for vector in VECTORS:
        if vector["id"] in seen:
            problems.append(f"duplicate vector id {vector['id']}")
        seen.add(vector["id"])
    for vid in sorted(set(XFAIL) - seen):
        problems.append(f"expected-failures.json names the unknown vector {vid}")
    return problems


SUITE_PROBLEMS = _suite_problems()
SELECTED = [v for v in VECTORS if FILTER is None or re.search(FILTER, v["id"])]
CONFORMANCE.total = SUITE["total"]
CONFORMANCE.filter = FILTER
CONFORMANCE.problems = list(SUITE_PROBLEMS)


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _step_problem(step: Any) -> str | None:
    if not isinstance(step, dict):
        return "not an object"
    op = step.get("op")
    if op not in STEP_FIELDS:
        return f"unknown op {op!r}"
    extra = set(step) - COMMON_STEP - STEP_FIELDS[op]
    if extra:
        return f"unknown field {sorted(extra)[0]!r} for {op}"
    if op == "load_policy":
        if ("policy" in step) == ("policy_text" in step):
            return "load_policy needs exactly one of policy, policy_text"
        if "policy_text" in step and not isinstance(step["policy_text"], str):
            return "policy_text is not a string"
        variables = step.get("vars", {})
        if not isinstance(variables, dict) or not all(
            isinstance(v, str) for v in variables.values()
        ):
            return "vars is not an object of strings"
    exp = step.get("expect")
    if not isinstance(exp, dict) or not exp:
        return "missing expect"
    if op == "explain":
        if not set(exp) <= {"allowed", "code"}:
            return f"explain expects only allowed and code, not {sorted(exp)}"
    elif "ok" in exp:
        if exp["ok"] is not True:
            return "ok must be true"
        extra = set(exp) - {"ok"} - SUCCESS_FIELDS.get(op, frozenset())
        if extra:
            return f"unknown expect field {sorted(extra)[0]!r} for {op}"
        events = exp.get("events", [])
        if not isinstance(events, list):
            return "events is not a list"
        for event in events:
            if not isinstance(event, dict) or not set(event) <= EVENT_KEYS:
                return f"unknown event keys in {event}"
    elif "error" in exp:
        codes = exp["error"]
        if set(exp) != {"error"}:
            return f"malformed error expectation {exp}"
        if not (isinstance(codes, str) or (_is_str_list(codes) and codes)):
            return f"malformed error expectation {exp}"
    elif exp != {"error_any": True}:
        return f"malformed expect {exp}"
    return None


def _vector_problem(vector: dict[str, Any]) -> str | None:
    """Runner rule 2: the first thing in ``vector`` the format does not define."""
    if "$malformed" in vector:
        return "the vector is not an object with an id"
    for key in vector:
        if key not in TOP_KEYS:
            return f"unknown top-level key {key!r}"
    steps = vector.get("steps")
    if not isinstance(steps, list) or not steps:
        return "missing steps"
    platforms = vector.get("platforms", [])
    if not _is_str_list(platforms):
        return "platforms is not a list of strings"
    for name in platforms:
        if name not in PLATFORMS:
            return f"unknown platform {name!r}"
    requires = vector.get("requires", [])
    if not _is_str_list(requires):
        return "requires is not a list of strings"
    for cap in requires:
        if cap not in KNOWN_CAPS:
            return f"unknown capability {cap!r}"
    setup = vector.get("setup", [])
    if not isinstance(setup, list):
        return "setup is not a list"
    for entry in setup:
        kind = next((k for k in SETUP_KINDS if isinstance(entry, dict) and k in entry), None)
        if kind is None or not set(entry) <= SETUP_KINDS[kind]:
            return f"unsupported setup entry {entry}"
        if kind == "chmod" and "posix-modes" not in requires:
            return "chmod setup without requires: posix-modes"
    after = vector.get("after", [])
    if not isinstance(after, list):
        return "after is not a list"
    for check in after:
        kind = next((k for k in AFTER_KINDS if isinstance(check, dict) and k in check), None)
        if kind is None or set(check) != AFTER_KINDS[kind]:
            return f"unsupported after entry {check}"
        if kind == "mode" and "posix-modes" not in requires:
            return "mode check without requires: posix-modes"
    hook = vector.get("hook", {})
    if not isinstance(hook, dict) or not set(hook) <= {"veto"}:
        return f"unsupported hook {hook}"
    if not _is_str_list(hook.get("veto", [])):
        return "veto is not a list of strings"
    for index, step in enumerate(steps):
        problem = _step_problem(step)
        if problem is not None:
            return f"step {index}: {problem}"
    return None


# ---------------------------------------------------------------------------------------------
# Running a vector


class VectorFailure(Exception):
    """A step or check did not behave as the vector expects; the message is the reason."""


class Vetoed(Exception):
    """Raised by the recording hook for vetoed operations; reported as the code ``vetoed``."""


class Recorder:
    def __init__(self, spec: Mapping[str, Any]) -> None:
        self.veto = set(spec.get("veto", []))
        self.events: list[Event] = []

    def __call__(self, event: Event) -> None:
        self.events.append(event)
        if event.op in self.veto:
            raise Vetoed(event.op)


def _native(sandbox: str, rel: str) -> str:
    return os.path.join(sandbox, *rel.split("/"))


def _json_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _subst(value: Any, variables: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        for name, replacement in variables.items():
            value = value.replace(name, replacement)
        return value
    if isinstance(value, list):
        return [_subst(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: _subst(v, variables) for k, v in value.items()}
    return value


def _setup(sandbox: str, entries: list[dict[str, Any]]) -> None:
    for entry in entries:
        if "symlink" in entry:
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
        elif "chmod" in entry:
            os.chmod(_native(sandbox, entry["chmod"]), int(entry["mode"], 8))
        elif "file" in entry:
            path = _native(sandbox, entry["file"])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(entry.get("content", "").encode("utf-8"))
            if entry.get("readonly"):
                # On Windows this sets the read-only attribute; remove_tree clears it again.
                os.chmod(path, 0o444)
        else:
            os.makedirs(_native(sandbox, entry["dir"]), exist_ok=True)


def _norm_sep(value: Any) -> Any:
    if IS_WINDOWS and isinstance(value, str):
        return value.replace("\\", "/")
    if IS_WINDOWS and isinstance(value, list):
        return [_norm_sep(v) for v in value]
    return value


def _same(got: Any, want: Any) -> bool:
    """JSON equality that, unlike ==, tells true from 1."""
    if isinstance(got, bool) or isinstance(want, bool):
        return type(got) is type(want) and got == want
    if isinstance(got, dict) and isinstance(want, dict):
        return got.keys() == want.keys() and all(_same(got[k], want[k]) for k in want)
    if isinstance(got, list) and isinstance(want, list):
        return len(got) == len(want) and all(_same(g, w) for g, w in zip(got, want, strict=True))
    return bool(got == want)


def _ends_with(value: str | None, end: str) -> bool:
    if value is None:
        return False
    got, want = _norm_sep(value), "/" + end
    if IS_WINDOWS:
        got, want = got.lower(), want.lower()
    return bool(got.endswith(want))


def _check_events(got: list[Event], expected: list[dict[str, Any]], where: str) -> None:
    summary = [(e.op, e.allowed, e.code, e.path) for e in got]
    if len(got) != len(expected):
        raise VectorFailure(f"{where}: {len(got)} events {summary}, expected {expected}")
    for index, (event, want) in enumerate(zip(got, expected, strict=True)):
        for key, value in want.items():
            if key == "path_end":
                ok = _ends_with(event.path, value)
            elif key == "target_end":
                ok = _ends_with(event.target, value)
            else:
                ok = _same(getattr(event, key), value)
            if not ok:
                raise VectorFailure(f"{where}: event {index} {event}: {key} is not {value!r}")


def _confinement(guard: Guard) -> dict[str, Any]:
    from fsguard.testing import check_confinement

    report = check_confinement(guard)
    failed = [r for r in report.results if r.status == "fail"]
    if failed:
        # The count is what the vector checks; the details make a failure readable.
        print("\n".join(f"{r.id} [{r.instance}] step {r.step}: {r.reason}" for r in failed))
    return {"failed": report.summary.failed}


def _run_step(
    guard: Guard, step: dict[str, Any], sandbox: str, grants: dict[str, Grant]
) -> tuple[Guard, dict[str, Any]]:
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
        entries = guard.list_dir(path)
        return guard, {"entries": [e.name for e in entries], "paths": [e.path for e in entries]}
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
            allow_filesystem_root=root.pop("allow_filesystem_root", False),
        )
        if root:
            raise VectorFailure(f"add_root: root keys this runner cannot pass: {sorted(root)}")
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
        variables = dict(step.get("vars", {}))
        variables.setdefault("S", sandbox)
        text = (
            step["policy_text"]
            if "policy_text" in step
            else json.dumps(step["policy"], ensure_ascii=False)
        )
        new = Guard.from_policy(text, variables)
        guard.close()
        return new, {}
    if op == "canonical":
        return guard, {"path": guard.canonical(path)}
    if op == "confinement":
        return guard, _confinement(guard)
    raise VectorFailure(f"unsupported vector feature: op {op}")


def _check_step(raw: dict[str, Any], index: int, ctx: _Context) -> None:
    """Runs one step on ``ctx.guard`` and compares the outcome with its ``expect``."""
    # policy_text is parsed as JSON afterwards, so its variables are inserted JSON-escaped.
    step = {
        key: _subst(value, ctx.escaped if key == "policy_text" else ctx.variables)
        for key, value in raw.items()
    }
    op = step["op"]
    expect: dict[str, Any] = step["expect"]
    where = f"step {index} ({op} {raw['path']})" if "path" in raw else f"step {index} ({op})"
    result: dict[str, Any] = {}
    code: str | None = None
    message = ""
    if op == "events":
        if ctx.recorder is None:
            raise VectorFailure(f"{where}: the vector has no hook")
        result = {"events": ctx.recorder.events}
        ctx.recorder.events = []
    else:
        try:
            assert ctx.guard is not None
            previous = ctx.guard
            ctx.guard, result = _run_step(previous, step, ctx.sandbox, ctx.grants)
            if ctx.guard is not previous and ctx.recorder is not None:
                ctx.guard.on_event(ctx.recorder)
        except Vetoed as exc:
            code, message = "vetoed", f"vetoed by the hook: {exc}"
        except FsGuardError as exc:
            code, message = exc.code, str(exc)
    if "error" in expect:
        codes = expect["error"] if isinstance(expect["error"], list) else [expect["error"]]
        if code is None:
            raise VectorFailure(f"{where}: expected error {'|'.join(codes)}, got success {result}")
        if code not in codes:
            raise VectorFailure(f"{where}: expected error {'|'.join(codes)}, got {code}: {message}")
        return
    if "error_any" in expect:
        if code is None:
            raise VectorFailure(f"{where}: expected an error, got success {result}")
        return
    if code is not None:
        raise VectorFailure(f"{where}: unexpected error {code}: {message}")
    for key, want in expect.items():
        if key == "ok":
            continue
        if key == "events":
            _check_events(result["events"], want, where)
            continue
        got = result.get(key)
        if key in ("path", "paths"):
            got, want = _norm_sep(got), _norm_sep(want)
        if not _same(got, want):
            raise VectorFailure(f"{where}: {key} = {got!r}, expected {want!r}")


def _check_after(sandbox: str, checks: list[dict[str, Any]]) -> None:
    for check in checks:
        if "exists" in check:
            try:
                os.lstat(_native(sandbox, check["exists"]))
            except FileNotFoundError:
                raise VectorFailure(f"after: {check['exists']} does not exist") from None
        elif "missing" in check:
            try:
                os.lstat(_native(sandbox, check["missing"]))
            except FileNotFoundError:
                continue
            raise VectorFailure(f"after: {check['missing']} exists")
        elif "content" in check:
            with open(_native(sandbox, check["content"]), "rb") as f:
                got = f.read().decode("utf-8")
            if got != check["equals"]:
                raise VectorFailure(f"after: {check['content']} contains {got!r}, expected {check}")
        elif "count" in check:
            count = len(os.listdir(_native(sandbox, check["count"])))
            if count != check["equals"]:
                raise VectorFailure(
                    f"after: {check['count']} has {count} entries, expected {check}"
                )
        elif "names" in check:
            names = os.listdir(_native(sandbox, check["names"]))
            pattern = _like(check["like"])
            wrong = [n for n in names if not pattern.fullmatch(n)]
            if not names or wrong:
                raise VectorFailure(
                    f"after: {check['names']} has {names!r}, expected names like {check['like']!r}"
                )
        else:
            mode = stat.S_IMODE(os.lstat(_native(sandbox, check["mode"])).st_mode)
            if mode != int(check["equals"], 8):
                raise VectorFailure(f"after: {check['mode']} has mode {mode:o}, expected {check}")


def _like(pattern: str) -> re.Pattern[str]:
    """``?`` is one character (one code point of the str), ``*`` any run, the rest literal."""
    parts = [{"?": ".", "*": ".*"}.get(ch, re.escape(ch)) for ch in pattern]
    return re.compile("".join(parts), re.DOTALL)


class _Context:
    """State one vector's steps share."""

    def __init__(self, sandbox: str, recorder: Recorder | None) -> None:
        self.sandbox = sandbox
        real = os.path.realpath(sandbox)
        self.variables = {"${S}": sandbox, "${S_REAL}": real}
        self.escaped = {name: _json_escape(value) for name, value in self.variables.items()}
        self.recorder = recorder
        self.grants: dict[str, Grant] = {}
        # The current guard; load_policy replaces it. Cleanup closes whatever is here.
        self.guard: Guard | None = None


def _execute(vector: dict[str, Any]) -> str | None:
    """Runs a valid vector in a fresh sandbox; returns why it failed, or None."""
    sandbox = make_sandbox()
    recorder = Recorder(vector["hook"]) if "hook" in vector else None
    ctx = _Context(sandbox, recorder)
    reason: str | None = None
    try:
        _setup(sandbox, vector.get("setup", []))
        policy = vector.get("policy")
        if policy is None:
            guard = Guard()
        else:
            try:
                guard = Guard.from_policy(_subst(policy, ctx.variables), {"S": sandbox})
            except FsGuardError as exc:
                raise VectorFailure(f"policy: unexpected error {exc.code}: {exc}") from None
        ctx.guard = guard
        if recorder is not None:
            guard.on_event(recorder)
        for index, raw in enumerate(vector["steps"]):
            _check_step(raw, index, ctx)
        _check_after(sandbox, vector.get("after", []))
    except VectorFailure as exc:
        reason = str(exc)
    except Exception as exc:
        reason = f"{type(exc).__name__}: {exc}"
    try:
        for grant in ctx.grants.values():
            grant.revoke()
        if ctx.guard is not None:
            ctx.guard.close()
        # A vector may leave paths beyond MAX_PATH behind, which only the verbatim form reaches
        # when long paths are not enabled system-wide.
        verbatim = IS_WINDOWS and not sandbox.startswith("\\\\")
        remove_tree("\\\\?\\" + os.path.abspath(sandbox) if verbatim else sandbox)
    except Exception as exc:
        failed = f"cleanup failed: {type(exc).__name__}: {exc}"
        reason = failed if reason is None else f"{reason}; {failed}"
    return reason


def _skip(vector: dict[str, Any]) -> tuple[str, str] | None:
    """Runner rule 3: SKIP for platforms and requires, FAIL for a missing expected capability."""
    platforms = vector.get("platforms")
    if platforms and PLATFORM not in platforms:
        return "SKIP", f"only on {', '.join(platforms)}"
    missing = [c for c in vector.get("requires", []) if c not in capabilities()]
    if not missing:
        return None
    expected = [c for c in missing if c in EXPECTED_CAPS]
    if STRICT and expected:
        return "FAIL", (
            f"capability {', '.join(expected)} is unavailable although capabilities.json "
            f"expects it on {PLATFORM} (FSGUARD_CONFORMANCE_STRICT=1)"
        )
    return "SKIP", f"missing capability: {', '.join(missing)}"


def classify(vector: dict[str, Any]) -> tuple[str, str]:
    """Status and reason of one vector after applying expected-failures.json."""
    problem = _vector_problem(vector)
    if problem is not None:
        reason: str | None = f"unsupported vector feature: {problem}"
    else:
        skip = _skip(vector)
        if skip is not None:
            return skip
        reason = _execute(vector)
    listed = vector["id"] in XFAIL_HERE
    if reason is None:
        if listed:
            return "XPASS", f"passed although expected-failures.json lists it for {PLATFORM}"
        return "PASS", ""
    return ("XFAIL" if listed else "FAIL"), reason


def test_suite_matches_suite_json() -> None:
    if SUITE_PROBLEMS:
        pytest.fail("\n".join(SUITE_PROBLEMS), pytrace=False)


@pytest.mark.parametrize("vector", [pytest.param(v, id=v["id"]) for v in SELECTED])
def test_vector(vector: dict[str, Any]) -> None:
    status, reason = classify(vector)
    CONFORMANCE.record(status, vector["id"], reason)
    # pytest writes these in the console encoding; the ASCII line cannot break the log.
    reason = one_line(reason)
    if status == "SKIP":
        pytest.skip(reason)
    if status == "XFAIL":
        pytest.xfail(reason)
    if status != "PASS":
        pytest.fail(f"{status}: {reason}", pytrace=False)
