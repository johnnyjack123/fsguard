"""Linux regression check: a copy or backup that creates a missing file root creates it private
(0600) and only then gives it the source's permission bits, so the file is never more readable
than its source, not even for a moment (spec 6.2, 6.3, 10.3; D49).

The final bits are checked by the tier-2 vector `system/posix/file-root-created-gets-source-mode`;
the moment before them is not visible afterwards. For every language its tier-2 driver runs a
`copy` and a `write` with backup onto file roots removed after registration, under strace, and
the exclusive create of each root must carry mode 0600. The source is 0640 and the umask 022, so
the old create mode (0666) would have left the file world-readable until the chmod.

Usage: python conformance/system/create_mode_probe.py [lang,lang,...]
Needs Linux and strace; a driver that is not built fails the check.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as harness  # noqa: E402

LANGS = ["rust", "python", "node", "cpp", "dart", "csharp"]
# The first octal mode after O_CREAT: `O_CREAT|..., 0600)` for open/openat,
# `{flags=O_CREAT|..., mode=0600, ...}` for openat2.
MODE = re.compile(r"O_CREAT[^\n]*?[ =](0[0-7]{3,4})\b")
CREATED = ["copy.txt", "f.txt.bak"]


def creates(prefix: str, name: str) -> List[str]:
    """The traced creating opens of `name`, in any thread."""
    named = re.compile(r'"(?:[^"]*/)?' + re.escape(name) + r'"')
    out = []
    for path in glob.glob(prefix + ".*"):
        with open(path, errors="replace") as f:
            out += [ln.rstrip() for ln in f if "O_CREAT" in ln and named.search(ln)]
    return out


def write_file(path: str, content: str, mode: Optional[int] = None) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    if mode is not None:
        os.chmod(path, mode)


def check(lang: str) -> Optional[str]:
    """None if every created file root starts private, else what went wrong."""
    cmd, why = harness.driver_command(lang)
    if cmd is None:
        return f"driver unavailable: {why}"
    base = os.path.realpath(tempfile.mkdtemp(prefix="fsguard-create-probe-"))
    old_umask = os.umask(0o022)
    try:
        src, out = os.path.join(base, "src"), os.path.join(base, "out")
        os.makedirs(src)
        os.makedirs(out)
        write_file(os.path.join(src, "s.txt"), "s", 0o640)
        write_file(os.path.join(out, "copy.txt"), "gone")
        write_file(os.path.join(out, "f.txt"), "old", 0o640)
        write_file(os.path.join(out, "f.txt.bak"), "gone")
        req = os.path.join(base, "req.json")
        with open(req, "w", encoding="utf-8") as f:
            json.dump({"policy": {"version": 1, "roots": [
                {"path": src, "perms": "read-only"},
                {"path": os.path.join(out, "copy.txt"), "perms": "read-write"},
                {"path": os.path.join(out, "f.txt"), "perms": "read-write"},
                {"path": os.path.join(out, "f.txt.bak"), "perms": "read-write"}]},
                "steps": [
                    {"op": "copy", "path": os.path.join(src, "s.txt"),
                     "target": os.path.join(out, "copy.txt"),
                     "prep": [{"remove": os.path.join(out, "copy.txt")}]},
                    {"op": "write", "path": os.path.join(out, "f.txt"), "content": "new",
                     "options": {"backup": True},
                     "prep": [{"remove": os.path.join(out, "f.txt.bak")}]}]}, f)

        prefix = os.path.join(base, "trace")
        p = subprocess.run(
            ["strace", "-ff", "-qq", "-s", "200", "-o", prefix,
             "-e", "trace=?open,openat,?openat2,?creat", *cmd, req],
            capture_output=True, timeout=180, stdin=subprocess.DEVNULL)
        lines = [x for x in p.stdout.decode(errors="replace").splitlines() if x.strip()]
        try:
            results = json.loads(lines[-1]) if lines else None
        except ValueError:
            results = None
        if not isinstance(results, list) or len(results) != 2:
            return (f"unexpected output: {lines[-1][:300] if lines else ''} "
                    f"{p.stderr.decode(errors='replace')[-600:]}")
        if not all(isinstance(r, dict) and r.get("ok") for r in results):
            return f"the steps failed: {json.dumps(results)[:300]}"
        for name in CREATED:
            final = oct(os.lstat(os.path.join(out, name)).st_mode & 0o777)
            calls = creates(prefix, name)
            modes = [m.group(1) for m in (MODE.search(c) for c in calls) if m]
            print(f"    {name}: created with {modes or calls}; now {final}")
            if not calls or len(modes) != len(calls):
                return f"{name}: no creating open with a readable mode in the trace: {calls}"
            if any(int(m, 8) != 0o600 for m in modes):
                return f"{name}: created with {modes}, not 0600"
            if final != oct(0o640):
                return f"{name}: ended with {final}, not the source's 0640"
        return None
    finally:
        os.umask(old_umask)
        shutil.rmtree(base, ignore_errors=True)


def main() -> int:
    if not sys.platform.startswith("linux"):
        print("create_mode_probe: needs Linux")
        return 2
    if shutil.which("strace") is None:
        print("create_mode_probe: strace is not installed")
        return 2
    langs = sys.argv[1].split(",") if len(sys.argv) > 1 else LANGS
    failed = []
    for lang in langs:
        print(f"{lang}:", flush=True)
        problem = check(lang)
        print(f"  {'FAIL: ' + problem if problem else 'PASS'}", flush=True)
        if problem:
            failed.append(lang)
    print(f"create_mode_probe: {len(langs) - len(failed)} PASS, {len(failed)} FAIL"
          + (f" ({', '.join(failed)})" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
