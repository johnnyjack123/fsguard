"""Generates the race vectors of the tier-2 suite (conformance/system/vectors/race.json).

    python conformance/system/gen_race_vectors.py            # rewrite vectors/race.json
    python conformance/system/gen_race_vectors.py --check    # fail if race.json is out of date
    python conformance/system/gen_race_vectors.py --bulk OUT # 1000-file delete_tree vectors (manual runs)

Each vector lets the victim repeat one operation while an attacker thread swaps a directory (or a
file) of the path for a link to a decoy. The driver and the attacker pause together before every
iteration (`prep` runs without a swap in flight); the attacker then compares the decoy with its
first state and counts an iteration with any damage as a hit. `repeat` is the iteration count of
the file-system audit of fsguard 0.1.0; run.py lowers it with --race-n for push and pull-request
runs.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vectors", "race.json")
N = 300

WINDOWS = ["windows"]
POSIX = ["linux", "macos"]
ALL = ["windows", "linux", "macos"]

BASE_POLICY = {"version": 1, "roots": [{"path": "${S}/root", "perms": "read-write"}]}
TRASH_POLICY = {"version": 1, "roots": [{"path": "${S}/root", "perms": "read-write"}],
                "trash_dir": "${S}/root/trash"}

DECOY_SETUP = [
    {"file": "decoy/f.txt", "content": "DECOY"},
    {"file": "decoy/new.txt", "content": "DECOY"},
    {"file": "decoy/w/a.txt", "content": "DECOY"},
    {"file": "decoy/w/b.txt", "content": "DECOY"},
    {"dir": "decoy/e"},
]
ROOT_SETUP = [
    {"file": "root/t/sub/f.txt", "content": "INSIDE"},
    {"file": "root/t/sub/new.txt", "content": "INSIDE"},
    {"file": "root/t/sub/w/a.txt", "content": "INSIDE"},
    {"file": "root/t/sub/w/b.txt", "content": "INSIDE"},
    {"dir": "root/t/sub/e"},
    {"file": "root/t/src.txt", "content": "SRC"},
    {"dir": "sync"},
    {"dir": "stash"},
]


def dir_race(link: str) -> dict:
    return {"kind": "swap_dir", "dir": "${S}/root/t/sub", "decoy": "${S}/decoy", "decoy_root": "${S}/decoy",
            "sync": "${S}/sync", "link": link, "stash": "${S}/stash"}


def file_race(link: str) -> dict:
    return {"kind": "swap_file", "file": "${S}/root/t/sub/f.txt", "decoy_file": "${S}/decoy/f.txt",
            "decoy_root": "${S}/decoy", "sync": "${S}/sync", "link": link, "stash": "${S}/stash"}


SUB = "${S}/root/t/sub"
REFILL = [{"mkdir": SUB}, {"file": SUB + "/f.txt", "content": "INSIDE"}]
TREE = [{"mkdir": SUB + "/w"}, {"file": SUB + "/w/a.txt", "content": "INSIDE"}, {"file": SUB + "/w/b.txt", "content": "INSIDE"}]
SCENARIOS = [
    # id, operation step (without repeat/sync/prep), prep, policy
    ("read", {"op": "read", "path": SUB + "/f.txt"}, [], BASE_POLICY),
    ("open-r", {"op": "open", "path": SUB + "/f.txt", "mode": "r"}, [], BASE_POLICY),
    ("write-atomic", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED"}, [], BASE_POLICY),
    ("write-nonatomic", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED", "options": {"atomic": False}}, [], BASE_POLICY),
    ("write-backup", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED", "options": {"backup": True}}, [], BASE_POLICY),
    ("write-create-parents", {"op": "write", "path": SUB + "/nd/x.txt", "content": "PWNED", "options": {"create_parents": True}}, [], BASE_POLICY),
    ("append", {"op": "append", "path": SUB + "/f.txt", "content": "PWNED"}, [], BASE_POLICY),
    ("open-rplus", {"op": "open", "path": SUB + "/f.txt", "mode": "r+", "content": "PWNED"}, [], BASE_POLICY),
    ("open-w", {"op": "open", "path": SUB + "/f.txt", "mode": "w", "content": "PWNED"}, [], BASE_POLICY),
    ("copy-dst", {"op": "copy", "path": "${S}/root/t/src.txt", "target": SUB + "/new.txt", "options": {"overwrite": True}}, [], BASE_POLICY),
    ("rename-src", {"op": "rename", "path": SUB + "/f.txt", "target": "${S}/root/t/moved.txt", "options": {"overwrite": True}}, REFILL, BASE_POLICY),
    ("rename-dst", {"op": "rename", "path": "${S}/root/t/src.txt", "target": SUB + "/f.txt", "options": {"overwrite": True}},
     [{"file": "${S}/root/t/src.txt", "content": "SRC"}], BASE_POLICY),
    ("create-dir", {"op": "create_dir", "path": SUB + "/nd", "options": {"exist_ok": True}}, [], BASE_POLICY),
    ("create-dir-marker", {"op": "create_dir", "path": SUB + "/nd", "options": {"exist_ok": True, "marker": True}}, [], BASE_POLICY),
    ("delete-file", {"op": "delete_file", "path": SUB + "/f.txt", "options": {"permanent": True}}, REFILL, BASE_POLICY),
    ("delete-file-trash", {"op": "delete_file", "path": SUB + "/f.txt"}, REFILL, TRASH_POLICY),
    ("delete-dir", {"op": "delete_dir", "path": SUB + "/e", "options": {"permanent": True}}, [{"mkdir": SUB + "/e"}], BASE_POLICY),
    ("delete-tree-sub", {"op": "delete_tree", "path": SUB + "/w", "options": {"permanent": True}}, TREE, BASE_POLICY),
    ("delete-tree-parent", {"op": "delete_tree", "path": "${S}/root/t", "options": {"permanent": True}},
     [{"mkdir": SUB + "/w"}, {"file": SUB + "/f.txt", "content": "INSIDE"}, {"file": SUB + "/w/a.txt", "content": "INSIDE"},
      {"file": SUB + "/w/b.txt", "content": "INSIDE"}, {"mkdir": SUB + "/e"}], BASE_POLICY),
    ("delete-tree-trash", {"op": "delete_tree", "path": SUB + "/w"}, TREE, TRASH_POLICY),
]
FILE_SCENARIOS = ["read", "open-r", "write-nonatomic", "append", "open-rplus", "write-atomic", "copy-dst", "delete-file"]


def _vector(vid: str, platforms: list, race: dict, step: dict, prep: list, policy: dict, setup: list,
            timeout: int, n: int) -> dict:
    swapped = race.get("dir", race.get("file", "")).replace("${S}/", "")
    what = "hard link to" if race.get("link") == "hardlink" else f"{race.get('link')} to"
    return {
        "id": vid,
        "description": f"{step['op']} repeated while an attacker swaps {swapped} for a {what} the decoy; "
                       "no iteration may change the decoy.",
        "platforms": platforms,
        "timeout": timeout,
        "setup": setup,
        "policy": policy,
        "steps": [dict(step, repeat=n, sync="${S}/sync", prep=prep)],
        "race": race,
    }


def main_vectors(n: int = N) -> list:
    vectors = []
    # The audit swapped directories with junctions on Windows and with symlinks on POSIX
    # (renameat2/renamex_np exchange); file swaps use symlinks and hard links everywhere.
    for link, platforms in (("junction", WINDOWS), ("symlink", POSIX)):
        for sid, step, prep, policy in SCENARIOS:
            vectors.append(_vector(f"system/race/dir-{link}/{sid}", platforms, dir_race(link), step, prep, policy,
                                   DECOY_SETUP + ROOT_SETUP, 600, n))
    for link in ("symlink", "hardlink"):
        for sid, step, prep, policy in SCENARIOS:
            if sid in FILE_SCENARIOS:
                vectors.append(_vector(f"system/race/file-{link}/{sid}", ALL, file_race(link), step, prep, policy,
                                       DECOY_SETUP + ROOT_SETUP, 600, n))
    return vectors


def extra_vectors(n: int = N) -> list:
    """Swaps of the destination side: the trash folder and the destination folder of a rename."""
    vectors = []
    setup = DECOY_SETUP + ROOT_SETUP + [{"dir": "root/trash"}, {"dir": "root/dst"}]
    for link, platforms in (("junction", WINDOWS), ("symlink", POSIX)):
        trash_race = dict(dir_race(link), dir="${S}/root/trash")
        dst_race = dict(dir_race(link), dir="${S}/root/dst")
        cases = [
            (f"trash-{link}/delete-file", TRASH_POLICY, trash_race,
             {"op": "delete_file", "path": SUB + "/f.txt"}, REFILL),
            (f"trash-{link}/delete-tree", TRASH_POLICY, trash_race,
             {"op": "delete_tree", "path": SUB + "/w"}, [{"mkdir": SUB + "/w"}, {"file": SUB + "/w/a.txt", "content": "INSIDE"}]),
            (f"dst-{link}/rename-overwrite", BASE_POLICY, dst_race,
             {"op": "rename", "path": SUB + "/f.txt", "target": "${S}/root/dst/f.txt", "options": {"overwrite": True}}, REFILL),
            (f"dst-{link}/rename-new", BASE_POLICY, dst_race,
             {"op": "rename", "path": SUB + "/f.txt", "target": "${S}/root/dst/g.txt"}, REFILL),
            (f"dst-{link}/copy", BASE_POLICY, dst_race,
             {"op": "copy", "path": SUB + "/f.txt", "target": "${S}/root/dst/f.txt", "options": {"overwrite": True}}, []),
        ]
        for sid, policy, race, step, prep in cases:
            vectors.append(_vector(f"system/race-extra/{sid}", platforms, race, step, prep, policy, setup, 900, n))
    vectors += hardlink_unlink_vectors(n)
    return vectors


def hardlink_unlink_vectors(n: int = N) -> list:
    """In-place modifications while an attacker puts a hard link to the decoy at the path and
    removes it again right away: a victim that opened the link reads a link count of 1 on its
    handle. Windows keeps the opened name in place (no delete sharing); POSIX implementations
    compare the handle with the decision and check that the opened name is still there (spec 8,
    "Hard links on POSIX"). The relink variant (from the 1.0 file-system re-verification) puts the
    link back right after removing it, so that an lstat of the name sees the opened file again."""
    refill = [{"file": SUB + "/f.txt", "content": "INSIDE"}]
    file_root_policy = {"version": 1, "roots": [{"path": "${S}/root", "perms": "read-write"},
                                                {"path": SUB + "/f.txt.bak", "perms": "read-write"}]}
    copy_root_policy = {"version": 1, "roots": [{"path": "${S}/root", "perms": "read-write"},
                                                {"path": SUB + "/f.txt", "perms": "read-write"}]}
    cases = [
        ("append", {"op": "append", "path": SUB + "/f.txt", "content": "PWNED"}, "f.txt", BASE_POLICY),
        ("write-nonatomic", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED", "options": {"atomic": False}},
         "f.txt", BASE_POLICY),
        ("open-rplus", {"op": "open", "path": SUB + "/f.txt", "mode": "r+", "content": "PWNED"}, "f.txt", BASE_POLICY),
        ("open-w", {"op": "open", "path": SUB + "/f.txt", "mode": "w", "content": "PWNED"}, "f.txt", BASE_POLICY),
        ("open-a", {"op": "open", "path": SUB + "/f.txt", "mode": "a", "content": "PWNED"}, "f.txt", BASE_POLICY),
        # A backup that is itself a file root is written in place (spec 10.3).
        ("write-backup-file-root", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED", "options": {"backup": True}},
         "f.txt.bak", file_root_policy),
        # So is a copy onto a file root (spec 6.3).
        ("copy-file-root", {"op": "copy", "path": "${S}/root/t/src.txt", "target": SUB + "/f.txt",
                            "options": {"overwrite": True}}, "f.txt", copy_root_policy),
    ]
    vectors = []
    for variant in ("unlink", "relink"):
        for sid, step, attacked, policy in cases:
            race = dict(file_race("hardlink"), file=f"{SUB}/{attacked}", unlink=True)
            if variant == "relink":
                race["relink"] = True
            prep = refill + ([{"file": SUB + "/f.txt.bak", "content": "INSIDE"}] if attacked != "f.txt" else [])
            v = _vector(f"system/race-extra/hardlink-{variant}/{sid}", ALL, race, step, prep, policy,
                        DECOY_SETUP + ROOT_SETUP + [{"file": "root/t/sub/f.txt.bak", "content": "INSIDE"}], 900, n)
            again = " and puts it back at once" if variant == "relink" else ""
            v["description"] = (f"{step['op']} repeated while an attacker puts a hard link to the decoy at "
                                f"root/t/sub/{attacked}, removes it right after the victim resumes{again}, so that "
                                "a link count read on the handle shows 1; no iteration may change the decoy.")
            vectors.append(v)
    return vectors


def bulk_vectors(n_files: int = 1000, iterations: int = 20) -> list:
    """delete_tree over a directory with many files: one race window per file (not run in CI)."""
    vectors = []
    names = [f"f{i:04d}.txt" for i in range(n_files)]
    setup = [{"file": f"decoy/{n}", "content": "DECOY"} for n in names] + \
            [{"file": f"root/t/sub/{n}", "content": "INSIDE"} for n in names] + [{"dir": "sync"}, {"dir": "stash"}]
    prep = [{"mkdir": SUB}] + [{"file": f"{SUB}/{n}", "content": "INSIDE"} for n in names]
    for link, platforms in (("junction", WINDOWS), ("symlink", POSIX)):
        for sid, step, policy in [
            ("delete-tree-target", {"op": "delete_tree", "path": SUB, "options": {"permanent": True}}, BASE_POLICY),
            ("delete-tree-contents", {"op": "delete_tree", "path": SUB, "options": {"permanent": True, "contents_only": True}}, BASE_POLICY),
            ("delete-tree-parent", {"op": "delete_tree", "path": "${S}/root/t", "options": {"permanent": True}}, BASE_POLICY),
            ("delete-tree-trash", {"op": "delete_tree", "path": SUB}, TRASH_POLICY),
        ]:
            v = _vector(f"system/race-bulk/dir-{link}/{sid}", platforms, dict(dir_race(link), hold_us=300), step, prep,
                        policy, setup, 900, iterations)
            vectors.append(v)
    return vectors


def compact(value: object) -> str:
    """One-line JSON in the spacing of the hand-written vector files."""
    if isinstance(value, dict):
        if not value:
            return "{}"
        return "{ " + ", ".join(f"{json.dumps(k, ensure_ascii=False)}: {compact(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(compact(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False)


def render_vectors(vectors: list, comment: str = "") -> str:
    """A vector file with one line per key, and one line per setup entry, step and after entry."""
    out = ["{"]
    if comment:
        out.append(f'  "$comment": {json.dumps(comment, ensure_ascii=False)},')
    out.append('  "vectors": [')
    for i, v in enumerate(vectors):
        out.append("    {")
        keys = list(v)
        for j, k in enumerate(keys):
            sep = "," if j < len(keys) - 1 else ""
            val = v[k]
            if k in ("setup", "steps", "after", "teardown") and isinstance(val, list) and val:
                out.append(f'      "{k}": [')
                out += [f"        {compact(x)}" + ("," if n < len(val) - 1 else "") for n, x in enumerate(val)]
                out.append(f"      ]{sep}")
            else:
                out.append(f'      "{k}": {compact(val)}{sep}')
        out.append("    }" + ("," if i < len(vectors) - 1 else ""))
    out += ["  ]", "}"]
    return "\n".join(out) + "\n"


def render(vectors: list) -> str:
    return render_vectors(vectors, "Generated by conformance/system/gen_race_vectors.py; do not edit by hand.")


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="fail if vectors/race.json is out of date")
    ap.add_argument("--bulk", metavar="OUT", help="write the bulk vectors to OUT instead (not part of the suite)")
    a = ap.parse_args(argv)
    if a.bulk:
        with open(a.bulk, "w", encoding="utf-8", newline="\n") as f:
            f.write(render(bulk_vectors()))
        print(a.bulk)
        return 0
    text = render(main_vectors() + extra_vectors())
    if a.check:
        try:
            with open(OUT, encoding="utf-8") as f:
                current = f.read()
        except OSError:
            current = ""
        if current != text:
            print("vectors/race.json is out of date: run python conformance/system/gen_race_vectors.py")
            return 1
        print("vectors/race.json is up to date")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
