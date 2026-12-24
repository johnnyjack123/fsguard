"""Extra hard-link race vectors for the 1.0 re-verification (audit branch only).

Writes audit/v1/vectors/hardlink-v1.json, run with
    python conformance/system/run.py --filter . audit/v1/vectors/hardlink-v1.json

- system/audit-v1/hardlink-unlink-posix/*: the Windows-only unlink vectors of
  conformance/system/gen_race_vectors.py on Linux and macOS, to measure the documented POSIX limit
  (spec 8, "Hard links on POSIX");
- system/audit-v1/hardlink-relink/*: the attacker removes the link after the victim's open and puts
  the decoy link back right away, so a count read on the handle shows 1 while a later lstat identity
  check of the name sees the opened file again (all platforms);
The attacker's cycle (real entry aside, link in, link removed, real entry back) also passes through
a moment without any entry, so the creating paths of append and open a/w are raced as well.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "conformance", "system"))
import gen_race_vectors as g  # noqa: E402

N = int(os.environ.get("RACE_N", "300"))
SUB = g.SUB
ALL = ["linux", "macos", "windows"]
POSIX = ["linux", "macos"]
FILE_ROOT_POLICY = {"version": 1, "roots": [{"path": "${S}/root", "perms": "read-write"},
                                            {"path": SUB + "/f.txt.bak", "perms": "read-write"}]}
CASES = [
    ("append", {"op": "append", "path": SUB + "/f.txt", "content": "PWNED"}, "f.txt", g.BASE_POLICY),
    ("write-nonatomic", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED", "options": {"atomic": False}},
     "f.txt", g.BASE_POLICY),
    ("open-rplus", {"op": "open", "path": SUB + "/f.txt", "mode": "r+", "content": "PWNED"}, "f.txt", g.BASE_POLICY),
    ("open-w", {"op": "open", "path": SUB + "/f.txt", "mode": "w", "content": "PWNED"}, "f.txt", g.BASE_POLICY),
    ("open-a", {"op": "open", "path": SUB + "/f.txt", "mode": "a", "content": "PWNED"}, "f.txt", g.BASE_POLICY),
    ("write-backup-file-root", {"op": "write", "path": SUB + "/f.txt", "content": "PWNED", "options": {"backup": True}},
     "f.txt.bak", FILE_ROOT_POLICY),
]
SETUP = g.DECOY_SETUP + g.ROOT_SETUP + [{"file": "root/t/sub/f.txt.bak", "content": "INSIDE"}]


def vec(vid, platforms, race, step, prep, policy, desc):
    v = g._vector(vid, platforms, race, step, prep, policy, SETUP, 900, N)
    v["description"] = desc
    return v


def main() -> None:
    out = []
    for sid, step, attacked, policy in CASES:
        prep = [{"file": SUB + "/f.txt", "content": "INSIDE"}]
        if attacked != "f.txt":
            prep.append({"file": SUB + "/f.txt.bak", "content": "INSIDE"})
        base = dict(g.file_race("hardlink"), file=f"{SUB}/{attacked}", unlink=True)
        out.append(vec(f"system/audit-v1/hardlink-unlink-posix/{sid}", POSIX, base, step, prep, policy,
                       f"{step['op']}: hard link to the decoy put at {attacked} and removed right after the "
                       "victim resumes (POSIX copy of system/race-extra/hardlink-unlink)."))
        out.append(vec(f"system/audit-v1/hardlink-relink/{sid}", ALL, dict(base, relink=True), step, prep, policy,
                       f"{step['op']}: hard link to the decoy put at {attacked}, removed after the open and put "
                       "back at once, so a count on the handle reads 1 and an lstat of the name sees the opened file."))
    path = os.path.join(HERE, "vectors", "hardlink-v1.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"version": 1, "vectors": out}, f, indent=1)
    print(path, len(out))


if __name__ == "__main__":
    main()
