#!/usr/bin/env python3
"""Maintenance tool for the conformance suite in ``conformance/``.

    python tools/conformance.py check              # everything CI checks (suite, lint, catalogue, matrix)
    python tools/conformance.py suite --write      # update conformance/suite.json
    python tools/conformance.py matrix --write     # regenerate conformance/vectors/matrix.json
    python tools/conformance.py lint               # strict format check of all vectors
    python tools/conformance.py catalogue          # format check of conformance/confinement/catalogue.json
    python tools/conformance.py xfail --from-logs log1.txt log2.txt [--write]

``xfail`` reads the ``FSGUARD-CONFORMANCE`` lines that the six runners print (see
conformance/README.md) and updates ``conformance/expected-failures.json``: vectors that failed
are added, vectors that passed although listed (XPASS) are removed. Lines for languages or
platforms that do not appear in the logs leave the existing entries alone.

Only the standard library is used; Python 3.8+.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONF = os.path.join(REPO, "conformance")
VECTORS = os.path.join(CONF, "vectors")
SUITE = os.path.join(CONF, "suite.json")
XFAIL = os.path.join(CONF, "expected-failures.json")
CAPS = os.path.join(CONF, "capabilities.json")
MATRIX = os.path.join(VECTORS, "matrix.json")
CATALOGUE = os.path.join(CONF, "confinement", "catalogue.json")

LANGUAGES = ["rust", "python", "node", "cpp", "dart", "csharp"]
PLATFORMS = ["windows", "linux", "macos"]


def read_text(path: str, errors: str = "strict") -> str:
    with open(path, encoding="utf-8", errors=errors) as f:  # fsguard: allow(maintenance tool for the repository's own files)
        return f.read()


def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:  # fsguard: allow(maintenance tool for the repository's own files)
        f.write(text)


def load_json(path: str) -> Any:
    return json.loads(read_text(path))


def dump_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def vector_files() -> List[str]:
    return sorted(n for n in os.listdir(VECTORS) if n.endswith(".json"))  # fsguard: allow(maintenance tool for the repository's own files)


# --------------------------------------------------------------------------------------------
# suite.json


def current_suite() -> Dict[str, Any]:
    files = {}
    for name in vector_files():
        files[name] = len(load_json(os.path.join(VECTORS, name))["vectors"])
    return {
        "$comment": "Vector files and their vector counts. Runners check this so that no vector can "
        "disappear unnoticed. Update with: python tools/conformance.py suite --write",
        "files": files,
        "total": sum(files.values()),
    }


def cmd_suite(write: bool) -> int:
    want = current_suite()
    if write:
        write_text(SUITE, dump_json(want))
        print(f"suite.json: {len(want['files'])} files, {want['total']} vectors")
        return 0
    try:
        have = load_json(SUITE)
    except FileNotFoundError:
        print("conformance/suite.json is missing; run: python tools/conformance.py suite --write")
        return 1
    if have.get("files") != want["files"] or have.get("total") != want["total"]:
        print("conformance/suite.json is out of date; run: python tools/conformance.py suite --write")
        return 1
    return 0


# --------------------------------------------------------------------------------------------
# Strict format check (mirrors runner rule 2 of conformance/README.md)

TOP_KEYS = {"id", "description", "platforms", "requires", "setup", "policy", "hook", "steps", "after"}
SETUP_KINDS = {
    "dir": {"dir"},
    "file": {"file", "content", "readonly"},
    "symlink": {"symlink", "target", "dir"},
    "junction": {"junction", "target"},
    "hardlink": {"hardlink", "target"},
    "chmod": {"chmod", "mode"},
}
AFTER_KINDS = {
    "exists": {"exists"},
    "missing": {"missing"},
    "content": {"content", "equals"},
    "count": {"count", "equals"},
    "mode": {"mode", "equals"},
    "names": {"names", "like"},
}
COMMON_STEP = {"op", "path", "expect"}
OPS = {
    "read": set(),
    "write": {"content", "options"},
    "append": {"content", "options"},
    "create_dir": {"options"},
    "list_dir": set(),
    "metadata": set(),
    "exists": set(),
    "copy": {"target", "options"},
    "rename": {"target", "options"},
    "delete_file": {"options"},
    "delete_dir": {"options"},
    "delete_tree": {"options"},
    "open": {"mode", "content"},
    "explain": {"for", "target"},
    "canonical": set(),
    "safe_join": {"base", "parts"},
    "add_root": {"root"},
    "remove_root": {"name"},
    "load_policy": {"policy", "policy_text", "vars"},
    "grant": {"perms", "as"},
    "revoke": {"grant"},
    "events": set(),
    "confinement": set(),
}
SUCCESS_FIELDS = {
    "read": {"content"},
    "list_dir": {"entries", "paths"},
    "metadata": {"kind", "size"},
    "exists": {"value"},
    "delete_tree": {"stats"},
    "open": {"content"},
    "canonical": {"path"},
    "safe_join": {"path"},
    "events": {"events"},
    "confinement": {"failed"},
}
EVENT_KEYS = {"op", "allowed", "code", "root", "dry_run", "path_end", "target_end"}
ERROR_CODES = {
    "outside-roots", "permission-missing", "denied-by-pattern", "link-in-path", "hard-link",
    "proc-path", "root-protected", "special-file", "invalid-path", "ambiguous-path",
    "device-namespace", "alternate-data-stream", "trailing-dot-or-space", "device-name",
    "absolute-path", "parent-reference", "quota-exceeded", "delete-limit-exceeded",
    "marker-missing", "not-found", "already-exists", "is-a-directory", "not-a-directory",
    "directory-not-empty", "cross-device", "io-error", "race-detected", "invalid-policy",
    "unsupported", "vetoed",
}


def lint_vector(v: Dict[str, Any], caps: Dict[str, Any]) -> List[str]:
    errs: List[str] = []

    def bad(msg: str) -> None:
        errs.append(f"{v.get('id', '?')}: {msg}")

    for k in v:
        if k not in TOP_KEYS:
            bad(f"unknown top-level key {k!r}")
    if not isinstance(v.get("id"), str) or not v["id"]:
        bad("missing id")
    if not isinstance(v.get("steps"), list) or not v["steps"]:
        bad("missing steps")
    for p in v.get("platforms", []):
        if p not in PLATFORMS:
            bad(f"unknown platform {p!r}")
    for c in v.get("requires", []):
        if c not in caps["capabilities"]:
            bad(f"unknown capability {c!r}")
    for s in v.get("setup", []):
        kind = next((k for k in ("symlink", "junction", "hardlink", "chmod", "file", "dir") if k in s), None)
        if kind is None or not set(s) <= SETUP_KINDS[kind]:
            bad(f"unsupported setup entry {s}")
        if kind == "chmod" and "posix-modes" not in v.get("requires", []):
            bad("chmod setup needs requires: posix-modes")
    for a in v.get("after", []):
        kind = next((k for k in AFTER_KINDS if k in a), None)
        if kind is None or set(a) != AFTER_KINDS[kind]:
            bad(f"unsupported after entry {a}")
        if kind == "mode" and "posix-modes" not in v.get("requires", []):
            bad("mode check needs requires: posix-modes")
    if "hook" in v and (not isinstance(v["hook"], dict) or not set(v["hook"]) <= {"veto"}):
        bad("unsupported hook")
    for i, s in enumerate(v.get("steps", [])):
        op = s.get("op")
        if op not in OPS:
            bad(f"step {i}: unknown op {op!r}")
            continue
        for k in s:
            if k not in COMMON_STEP | OPS[op]:
                bad(f"step {i}: unknown field {k!r} for {op}")
        if op == "load_policy" and ("policy" in s) == ("policy_text" in s):
            bad(f"step {i}: load_policy needs exactly one of policy, policy_text")
        exp = s.get("expect")
        if not isinstance(exp, dict) or not exp:
            bad(f"step {i}: missing expect")
            continue
        if op == "explain":
            if not set(exp) <= {"allowed", "code"}:
                bad(f"step {i}: explain expects allowed/code")
            continue
        if "ok" in exp:
            if exp["ok"] is not True or not set(exp) - {"ok"} <= SUCCESS_FIELDS.get(op, set()):
                bad(f"step {i}: unsupported success fields {sorted(set(exp) - {'ok'})}")
            for e in exp.get("events", []):
                if not set(e) <= EVENT_KEYS:
                    bad(f"step {i}: unknown event keys {sorted(set(e) - EVENT_KEYS)}")
        elif "error" in exp:
            codes = exp["error"] if isinstance(exp["error"], list) else [exp["error"]]
            if set(exp) != {"error"} or not codes:
                bad(f"step {i}: malformed error expectation")
            for c in codes:
                if c not in ERROR_CODES:
                    bad(f"step {i}: unknown error code {c!r}")
        elif exp != {"error_any": True}:
            bad(f"step {i}: malformed expect {exp}")
    return errs


def cmd_lint() -> int:
    caps = load_json(CAPS)
    errs: List[str] = []
    seen: Dict[str, str] = {}
    for c in (x for p in caps["expected"].values() for x in p):
        if c not in caps["capabilities"]:
            errs.append(f"capabilities.json: unknown capability {c!r} in expected")
    for name in vector_files():
        data = load_json(os.path.join(VECTORS, name))
        if set(data) != {"vectors"}:
            errs.append(f"{name}: top level must be {{\"vectors\": [...]}}")
        for v in data["vectors"]:
            errs.extend(f"{name}: {e}" for e in lint_vector(v, caps))
            vid = v.get("id")
            if vid in seen:
                errs.append(f"{name}: duplicate id {vid} (also in {seen[vid]})")
            seen[vid] = name
    xf = load_json(XFAIL)
    for lang, entries in xf.items():
        if lang.startswith("$"):
            continue
        if lang not in LANGUAGES:
            errs.append(f"expected-failures.json: unknown language {lang!r}")
            continue
        for vid, plats in entries.items():
            if vid not in seen:
                errs.append(f"expected-failures.json: {lang}: unknown vector {vid}")
            if not plats or sorted(set(plats)) != plats or not set(plats) <= set(PLATFORMS):
                errs.append(f"expected-failures.json: {lang}: {vid}: platforms must be a sorted list of {PLATFORMS}")
    for e in errs:
        print(e)
    return 1 if errs else 0


# --------------------------------------------------------------------------------------------
# Permission matrix (spec section 3.1), generated from the specification's table.
# Origin: the logic audit's independent oracle (audit/diff/gen_matrix.py).

PERMS = ["read", "create", "modify", "delete", "rename"]
SUBSETS = [list(c) for n in range(6) for c in itertools.combinations(PERMS, n)]
M_SETUP = [
    {"file": "root/ex.txt", "content": "abc"},
    {"file": "root/ex2.txt", "content": "xyz"},
    {"file": "root/dir/f.txt", "content": "f"},
    {"dir": "root/empty"},
]
M_UNCHANGED = [
    {"content": "root/ex.txt", "equals": "abc"},
    {"content": "root/ex2.txt", "equals": "xyz"},
    {"content": "root/dir/f.txt", "equals": "f"},
    {"exists": "root/empty"},
    {"count": "root", "equals": 4},
]


def _step(op: str, path: str, **kw: Any) -> Dict[str, Any]:
    s: Dict[str, Any] = {"op": op, "path": "${S}/" + path}
    if "target" in kw:
        s["target"] = "${S}/" + kw.pop("target")
    s.update(kw)
    return s


Case = Tuple[str, Dict[str, Any], set, Optional[Dict[str, Any]], List[Dict[str, Any]], Optional[str]]


def single_root_cases() -> List[Case]:
    """(name, step, required perms, success expect, after on success, error if allowed)."""
    u = M_UNCHANGED
    return [
        ("read", _step("read", "root/ex.txt"), {"read"}, {"ok": True, "content": "abc"}, u, None),
        ("list_dir", _step("list_dir", "root"), {"read"},
         {"ok": True, "entries": ["dir", "empty", "ex.txt", "ex2.txt"]}, u, None),
        ("metadata", _step("metadata", "root/ex.txt"), {"read"}, {"ok": True, "kind": "file", "size": 3}, u, None),
        ("exists-true", _step("exists", "root/ex.txt"), {"read"}, {"ok": True, "value": True}, u, None),
        ("exists-false", _step("exists", "root/none.txt"), {"read"}, {"ok": True, "value": False}, u, None),
        ("write-new", _step("write", "root/new.txt", content="N"), {"create"}, {"ok": True},
         [{"content": "root/new.txt", "equals": "N"}, {"content": "root/ex.txt", "equals": "abc"}], None),
        ("write-existing", _step("write", "root/ex.txt", content="W"), {"modify"}, {"ok": True},
         [{"content": "root/ex.txt", "equals": "W"}, {"count": "root", "equals": 4}], None),
        ("write-existing-no-overwrite", _step("write", "root/ex.txt", content="W", options={"overwrite": False}),
         {"create"}, None, u, "already-exists"),
        ("write-existing-in-place", _step("write", "root/ex.txt", content="W", options={"atomic": False}),
         {"modify"}, {"ok": True}, [{"content": "root/ex.txt", "equals": "W"}, {"count": "root", "equals": 4}], None),
        # A backup copies the old content into a new file, so it also needs read (spec 10.3).
        ("write-existing-backup", _step("write", "root/ex.txt", content="W", options={"backup": True}),
         {"read", "modify", "create"}, {"ok": True},
         [{"content": "root/ex.txt", "equals": "W"}, {"content": "root/ex.txt.bak", "equals": "abc"},
          {"count": "root", "equals": 5}], None),
        ("write-new-backup", _step("write", "root/new.txt", content="N", options={"backup": True}), {"create"},
         {"ok": True}, [{"content": "root/new.txt", "equals": "N"}, {"missing": "root/new.txt.bak"}], None),
        ("write-new-parents", _step("write", "root/a/b/new.txt", content="N", options={"create_parents": True}),
         {"create"}, {"ok": True}, [{"content": "root/a/b/new.txt", "equals": "N"}], None),
        ("append-existing", _step("append", "root/ex.txt", content="+"), {"modify"}, {"ok": True},
         [{"content": "root/ex.txt", "equals": "abc+"}], None),
        ("append-new", _step("append", "root/new.txt", content="+"), {"create"}, {"ok": True},
         [{"content": "root/new.txt", "equals": "+"}], None),
        ("append-new-no-create", _step("append", "root/new.txt", content="+", options={"create": False}),
         {"create"}, None, u, "not-found"),
        ("create-dir", _step("create_dir", "root/nd"), {"create"}, {"ok": True}, [{"exists": "root/nd"}], None),
        ("create-dir-parents", _step("create_dir", "root/p/q", options={"parents": True}), {"create"}, {"ok": True},
         [{"exists": "root/p/q"}], None),
        ("create-dir-exist-ok", _step("create_dir", "root/empty", options={"exist_ok": True}), {"create"},
         {"ok": True}, u, None),
        ("create-dir-existing", _step("create_dir", "root/empty"), {"create"}, None, u, "already-exists"),
        ("create-dir-marker", _step("create_dir", "root/m", options={"marker": True}), {"create"}, {"ok": True},
         [{"exists": "root/m/.fsguard-owned"}, {"count": "root/m", "equals": 1}], None),
        ("copy-new", _step("copy", "root/ex.txt", target="root/c.txt"), {"read", "create"}, {"ok": True},
         [{"content": "root/c.txt", "equals": "abc"}, {"content": "root/ex.txt", "equals": "abc"}], None),
        ("copy-overwrite", _step("copy", "root/ex.txt", target="root/ex2.txt", options={"overwrite": True}),
         {"read", "modify"}, {"ok": True}, [{"content": "root/ex2.txt", "equals": "abc"}], None),
        ("copy-existing-no-overwrite", _step("copy", "root/ex.txt", target="root/ex2.txt"), {"read", "create"},
         None, u, "already-exists"),
        ("rename-new", _step("rename", "root/ex.txt", target="root/m.txt"), {"rename", "create"}, {"ok": True},
         [{"content": "root/m.txt", "equals": "abc"}, {"missing": "root/ex.txt"}], None),
        ("rename-overwrite", _step("rename", "root/ex.txt", target="root/ex2.txt", options={"overwrite": True}),
         {"rename", "modify"}, {"ok": True},
         [{"content": "root/ex2.txt", "equals": "abc"}, {"missing": "root/ex.txt"}], None),
        ("rename-existing-no-overwrite", _step("rename", "root/ex.txt", target="root/ex2.txt"),
         {"rename", "create"}, None, u, "already-exists"),
        ("rename-dir", _step("rename", "root/dir", target="root/dir2"), {"rename", "create"}, {"ok": True},
         [{"content": "root/dir2/f.txt", "equals": "f"}, {"missing": "root/dir"}], None),
        ("delete-file", _step("delete_file", "root/ex.txt"), {"delete"}, {"ok": True},
         [{"missing": "root/ex.txt"}, {"count": "root", "equals": 3}], None),
        ("delete-dir", _step("delete_dir", "root/empty"), {"delete"}, {"ok": True}, [{"missing": "root/empty"}], None),
        ("delete-tree", _step("delete_tree", "root/dir"), {"delete"},
         {"ok": True, "stats": {"files": 1, "dirs": 1, "bytes": 1}}, [{"missing": "root/dir"}], None),
        ("delete-tree-contents", _step("delete_tree", "root", options={"contents_only": True}), {"delete"},
         {"ok": True, "stats": {"files": 3, "dirs": 2, "bytes": 7}}, [{"count": "root", "equals": 0}], None),
        ("open-r", _step("open", "root/ex.txt", mode="r"), {"read"}, {"ok": True, "content": "abc"}, u, None),
        ("open-w-existing", _step("open", "root/ex.txt", mode="w", content="W"), {"modify"}, {"ok": True},
         [{"content": "root/ex.txt", "equals": "W"}], None),
        ("open-w-new", _step("open", "root/new.txt", mode="w", content="W"), {"create"}, {"ok": True},
         [{"content": "root/new.txt", "equals": "W"}], None),
        ("open-a-existing", _step("open", "root/ex.txt", mode="a", content="+"), {"modify"}, {"ok": True},
         [{"content": "root/ex.txt", "equals": "abc+"}], None),
        ("open-a-new", _step("open", "root/new.txt", mode="a", content="+"), {"create"}, {"ok": True},
         [{"content": "root/new.txt", "equals": "+"}], None),
        ("open-x-new", _step("open", "root/new.txt", mode="x", content="X"), {"create"}, {"ok": True},
         [{"content": "root/new.txt", "equals": "X"}], None),
        ("open-x-existing", _step("open", "root/ex.txt", mode="x", content="X"), {"create"}, None, u,
         "already-exists"),
        ("open-rplus", _step("open", "root/ex.txt", mode="r+", content="Z"), {"read", "modify"}, {"ok": True},
         [{"content": "root/ex.txt", "equals": "Zbc"}], None),
    ]


def two_root_cases() -> List[Tuple[str, Dict[str, Any], set, set, List[Dict[str, Any]]]]:
    """copy/rename from root a to root b: (name, step, needs on source, needs on destination, after)."""
    return [
        ("copy-new", _step("copy", "a/s.txt", target="b/n.txt"), {"read"}, {"create"},
         [{"content": "b/n.txt", "equals": "src"}, {"content": "a/s.txt", "equals": "src"}]),
        ("copy-overwrite", _step("copy", "a/s.txt", target="b/d.txt", options={"overwrite": True}), {"read"},
         {"modify"}, [{"content": "b/d.txt", "equals": "src"}]),
        ("rename-new", _step("rename", "a/s.txt", target="b/n.txt"), {"rename"}, {"create"},
         [{"content": "b/n.txt", "equals": "src"}, {"missing": "a/s.txt"}]),
        ("rename-overwrite", _step("rename", "a/s.txt", target="b/d.txt", options={"overwrite": True}), {"rename"},
         {"modify"}, [{"content": "b/d.txt", "equals": "src"}, {"missing": "a/s.txt"}]),
    ]


def matrix_vectors() -> List[Dict[str, Any]]:
    vectors: List[Dict[str, Any]] = []
    for perms in SUBSETS:
        tag = "+".join(perms) or "none"
        for name, st, req, ok, after_ok, err in single_root_cases():
            if not req <= set(perms):
                expect, after = {"error": "permission-missing"}, M_UNCHANGED
            elif err:
                expect, after = {"error": err}, after_ok
            else:
                expect, after = ok, after_ok
            vectors.append({
                "id": f"matrix/{name}/{tag}",
                "description": f"spec 3.1: {name} needs {sorted(req)}; root grants {perms or 'nothing'}",
                "setup": M_SETUP,
                "policy": {"version": 1, "roots": [{"path": "${S}/root", "perms": perms}]},
                "steps": [dict(st, expect=expect)],
                "after": after,
            })
    two_setup = [{"file": "a/s.txt", "content": "src"}, {"file": "b/d.txt", "content": "dst"}]
    two_unchanged = [{"content": "a/s.txt", "equals": "src"}, {"content": "b/d.txt", "equals": "dst"},
                     {"count": "b", "equals": 1}]
    for name, st, req_s, req_d, after_ok in two_root_cases():
        for side in ("src", "dst"):
            for perms in SUBSETS:
                pa, pb = (perms, list(PERMS)) if side == "src" else (list(PERMS), perms)
                if not req_s <= set(pa) or not req_d <= set(pb):
                    expect, after = {"error": "permission-missing"}, two_unchanged
                else:
                    expect, after = {"ok": True}, after_ok
                tag = "+".join(perms) or "none"
                vectors.append({
                    "id": f"matrix/two-roots/{name}/{side}-{tag}",
                    "description": f"spec 3.1: {name} across roots, {side} root grants {perms or 'nothing'}",
                    "setup": two_setup,
                    "policy": {"version": 1, "roots": [
                        {"path": "${S}/a", "perms": pa}, {"path": "${S}/b", "perms": pb}]},
                    "steps": [dict(st, expect=expect)],
                    "after": after,
                })
    return vectors


def render_matrix() -> str:
    # One vector per line keeps the generated file small and its diffs readable.
    lines = ",\n".join("  " + json.dumps(v, ensure_ascii=False) for v in matrix_vectors())
    return '{"vectors": [\n' + lines + "\n]}\n"


def cmd_matrix(write: bool) -> int:
    text = render_matrix()
    if write:
        write_text(MATRIX, text)
        print(f"matrix.json: {len(matrix_vectors())} vectors")
        return 0
    try:
        same = read_text(MATRIX) == text
    except FileNotFoundError:
        same = False
    if not same:
        print("conformance/vectors/matrix.json is out of date; run: python tools/conformance.py matrix --write")
        return 1
    return 0


# --------------------------------------------------------------------------------------------
# Expected failures from CI logs

LINE = re.compile(r"FSGUARD-CONFORMANCE (PASS|FAIL|XFAIL|XPASS|SKIP) (\w+) (windows|linux|macos) (\S+)")


def cmd_xfail(logs: List[str], write: bool) -> int:
    xf = load_json(XFAIL)
    seen: Dict[Tuple[str, str, str], str] = {}
    for path in logs:
        # CI logs can carry OS messages in a legacy code page; only the ASCII status lines matter.
        for m in LINE.finditer(read_text(path, errors="replace")):
            status, lang, plat, vid = m.groups()
            key = (lang, plat, vid)
            # A vector that failed in one job of a platform (e.g. x64) and passed in another (arm64)
            # must stay listed, otherwise the failing job turns red.
            if seen.get(key) in ("FAIL", "XFAIL"):
                continue
            seen[key] = status
    added = removed = 0
    for (lang, plat, vid), status in sorted(seen.items()):
        if lang not in LANGUAGES:
            continue
        entries = xf.setdefault(lang, {})
        plats = set(entries.get(vid, []))
        if status in ("FAIL", "XFAIL") and plat not in plats:
            plats.add(plat)
            added += 1
        elif status in ("PASS", "XPASS") and plat in plats:
            plats.discard(plat)
            removed += 1
        if plats:
            entries[vid] = sorted(plats)
        else:
            entries.pop(vid, None)
    out = {"$comment": xf.get("$comment", "")}
    for lang in LANGUAGES:
        out[lang] = dict(sorted(xf.get(lang, {}).items()))
    print(f"expected failures: +{added} -{removed}; total " +
          ", ".join(f"{lang} {len(out[lang])}" for lang in LANGUAGES))
    if write:
        write_text(XFAIL, dump_json(out))
    return 0


# --------------------------------------------------------------------------------------------
# Confinement catalogue (conformance/confinement/README.md)

CAT_EACH = {"guard", "top-root", "dir-root", "file-root", "deny", "nested"}
CAT_CLASSES = {
    "outside", "traversal", "link", "junction", "case", "unicode", "short-name", "ads", "device-name",
    "trailing-dot", "hard-link", "special-file", "rename-out", "nested-root", "deny", "read-only",
    "backup", "trash", "temp", "delete-tree", "marker", "quota",
}
CAT_WHEN = {"platforms", "requires", "kind", "top", "perms_has", "perms_lacks", "features", "pattern", "vars"}
CAT_FEATURES = {"trash", "require_marker", "temp", "quota", "backup"}
CAT_SETUP = {
    "dir": {"dir", "fresh"},
    "file": {"file", "content", "fresh"},
    "symlink": {"symlink", "target", "dir"},
    "junction": {"junction", "target"},
    "hardlink": {"hardlink", "target"},
    "fifo": {"fifo"},
    "tree": {"tree", "files"},
}
CAT_OPS = {
    "read": set(), "write": {"content", "size", "options"}, "append": {"content", "size", "options"},
    "create_dir": {"options"}, "list_dir": {"hides"}, "metadata": set(), "exists": set(),
    "copy": {"target", "options"}, "rename": {"target", "options"}, "delete_file": {"options"},
    "delete_dir": {"options"}, "delete_tree": {"options"}, "open": {"mode", "content"},
    "temp_file": {"prefix", "suffix"}, "temp_dir": {"prefix"},
}
# Variables per instance kind; see the table in conformance/confinement/README.md.
CAT_VARS_ALL = {"M", "OUT", "MARKER", "MARKER_ID"}
CAT_VARS_ROOT = {"R", "RP", "RN", "RL", "RU"}
CAT_VARS = {
    "guard": CAT_VARS_ALL,
    "top-root": CAT_VARS_ALL | CAT_VARS_ROOT,
    "dir-root": CAT_VARS_ALL | CAT_VARS_ROOT,
    "file-root": CAT_VARS_ALL | {"F", "FP"},
    "deny": CAT_VARS_ALL | CAT_VARS_ROOT | {"D", "DDIR", "DNAME", "DREL", "DN", "DX", "DL", "DU", "DUNAME", "DS", "DNEST", "N"},
    "nested": CAT_VARS_ALL | CAT_VARS_ROOT | {"N", "NP", "NX", "NS"},
}
VAR_RE = re.compile(r"\$\{([A-Z_]+)\}")


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def lint_probe(p: Dict[str, Any], caps: set) -> List[str]:
    pid = p.get("id", "?")
    errs = []
    unknown = set(p) - {"id", "class", "description", "each", "when", "setup", "steps", "after"}
    if unknown:
        errs.append(f"{pid}: unknown keys {sorted(unknown)}")
    if not isinstance(pid, str) or pid.split("/")[0] != p.get("class"):
        errs.append(f"{pid}: id must be <class>/<name>")
    if p.get("class") not in CAT_CLASSES:
        errs.append(f"{pid}: unknown class {p.get('class')!r}")
    each = p.get("each")
    if each not in CAT_EACH:
        errs.append(f"{pid}: unknown each {each!r}")
        return errs
    when = p.get("when", {})
    if set(when) - CAT_WHEN:
        errs.append(f"{pid}: unknown when keys {sorted(set(when) - CAT_WHEN)}")
    if not set(when.get("platforms", [])) <= set(PLATFORMS):
        errs.append(f"{pid}: unknown platform")
    if not set(when.get("requires", [])) <= caps:
        errs.append(f"{pid}: unknown capability")
    if not set(when.get("features", [])) <= CAT_FEATURES:
        errs.append(f"{pid}: unknown feature")
    for perm_key in ("perms_has", "perms_lacks"):
        if not set(when.get(perm_key, [])) <= set(PERMS):
            errs.append(f"{pid}: unknown permission in {perm_key}")
    if when.get("kind", "dir") not in ("dir", "file") or when.get("pattern", "anchored") not in ("anchored", "unanchored"):
        errs.append(f"{pid}: bad kind or pattern")
    if "pattern" in when and each != "deny":
        errs.append(f"{pid}: pattern filter needs each: deny")
    allowed_vars = CAT_VARS[each]
    for name in when.get("vars", []):
        if name not in allowed_vars:
            errs.append(f"{pid}: when.vars names {name}, which {each} instances do not have")
    for s in p.get("setup", []):
        kind = next((k for k in ("symlink", "junction", "hardlink", "fifo", "tree", "file", "dir") if k in s), None)
        if kind is None or not set(s) <= CAT_SETUP[kind] or (kind != "dir" and kind != "fifo" and len(s) < 2):
            errs.append(f"{pid}: bad setup entry {s}")
    if not p.get("steps"):
        errs.append(f"{pid}: no steps")
    for i, st in enumerate(p.get("steps", [])):
        op = st.get("op")
        if op not in CAT_OPS:
            errs.append(f"{pid}: step {i}: unknown op {op!r}")
            continue
        extra = set(st) - CAT_OPS[op] - {"op", "path", "expect", "platforms"}
        if extra:
            errs.append(f"{pid}: step {i}: unknown fields {sorted(extra)}")
        if ("path" in st) == op.startswith("temp_"):
            errs.append(f"{pid}: step {i}: path is required except for temp_file/temp_dir")
        exp = st.get("expect")
        if not isinstance(exp, list) or not exp or not all(e in ("ok", "denied", "any") or e in ERROR_CODES for e in exp):
            errs.append(f"{pid}: step {i}: expect must be a non-empty list of ok, denied, any or error codes")
        size = st.get("size")
        if size is not None and size != "quota+1" and not isinstance(size, int):
            errs.append(f"{pid}: step {i}: size must be an integer or \"quota+1\"")
    for a in p.get("after", []):
        kinds = [k for k in ("exists", "missing", "content", "count") if k in a]
        if len(kinds) != 1 or set(a) != ({kinds[0], "equals"} if kinds[0] in ("content", "count") else {kinds[0]}):
            errs.append(f"{pid}: bad after entry {a}")
    for text in _strings({k: p.get(k) for k in ("setup", "steps", "after")}):
        for name in VAR_RE.findall(text):
            if name not in allowed_vars:
                errs.append(f"{pid}: variable ${{{name}}} is not defined for each: {each}")
    return errs


def cmd_catalogue() -> int:
    cat = load_json(CATALOGUE)
    caps = set(load_json(CAPS)["capabilities"])
    errs: List[str] = []
    if set(cat) != {"catalogue", "fsguard", "denied", "probes"} or cat.get("catalogue") != 1:
        errs.append("catalogue.json: top level must be catalogue (1), fsguard, denied, probes")
    denied = set(cat.get("denied", []))
    if not denied <= ERROR_CODES:
        errs.append(f"catalogue.json: unknown codes in denied: {sorted(denied - ERROR_CODES)}")
    seen = set()
    for p in cat.get("probes", []):
        errs.extend(f"catalogue.json: {e}" for e in lint_probe(p, caps))
        if p.get("id") in seen:
            errs.append(f"catalogue.json: duplicate id {p.get('id')}")
        seen.add(p.get("id"))
    for e in errs:
        print(e)
    return 1 if errs else 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="suite --check, lint, catalogue and matrix --check")
    s = sub.add_parser("suite")
    s.add_argument("--write", action="store_true")
    s.add_argument("--check", action="store_true")
    sub.add_parser("lint")
    sub.add_parser("catalogue")
    m = sub.add_parser("matrix")
    m.add_argument("--write", action="store_true")
    m.add_argument("--check", action="store_true")
    x = sub.add_parser("xfail")
    x.add_argument("--from-logs", nargs="+", required=True)
    x.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        return max(cmd_matrix(False), cmd_suite(False), cmd_lint(), cmd_catalogue())
    if a.cmd == "suite":
        return cmd_suite(a.write)
    if a.cmd == "lint":
        return cmd_lint()
    if a.cmd == "catalogue":
        return cmd_catalogue()
    if a.cmd == "matrix":
        return cmd_matrix(a.write)
    return cmd_xfail(a.from_logs, a.write)


if __name__ == "__main__":
    sys.exit(main())
