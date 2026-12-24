"""Linux: what each implementation does when readlink("/proc/self/fd/<parent>") fails although
/proc is mounted (final 1.0 review, audit branch only).

For every language one `append` to an existing file in a root runs through its tier-2 driver twice
under strace: first plainly, to find the readlink call that reads the parent's /proc path right
after the directory lock (`.fsguard-lock-…`); then with exactly that call failing with
ENAMETOOLONG, as it does when the parent's path is longer than PATH_MAX. A guard that treats the
failure like a missing /proc reports `ok` and never reads the file's own /proc path; a guard that
fails closed reports an error.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "conformance", "system"))
import run as harness  # noqa: E402

CALL = re.compile(r'^(readlinkat|readlink|unlinkat|unlink)\((.*)$')


def calls(path: str) -> list:
    out = []
    with open(path, errors="replace") as f:
        for line in f:
            m = CALL.match(line)
            if m:
                out.append((m.group(1), line.rstrip()))
    return out


def sandbox() -> tuple:
    base = os.path.realpath(tempfile.mkdtemp(prefix="fsg-skip-"))
    os.makedirs(os.path.join(base, "root", "sub"))
    target = os.path.join(base, "root", "sub", "f.txt")
    with open(target, "w") as f:
        f.write("INSIDE")
    req = os.path.join(base, "req.json")
    with open(req, "w") as f:
        json.dump({"policy": {"version": 1, "roots": [{"path": os.path.join(base, "root"), "perms": "read-write"}]},
                   "steps": [{"op": "append", "path": target, "content": "X"}]}, f)
    return base, target, req


def strace(cmd: list, req: str, prefix: str, extra: list) -> str:
    p = subprocess.run(["strace", "-ff", "-qq", "-s", "200", "-o", prefix,
                        "-e", "trace=readlink,readlinkat,unlinkat,unlink", *extra, *cmd, req],
                       capture_output=True, timeout=120)
    lines = [x for x in p.stdout.decode(errors="replace").splitlines() if x.strip()]
    return lines[-1] if lines else "no output; stderr: " + p.stderr.decode(errors="replace")[-400:]


def locked_trace(prefix: str):
    for path in sorted(glob.glob(prefix + ".*")):
        cs = calls(path)
        for i, (_, line) in enumerate(cs):
            if "fsguard-lock-" in line:
                return path, cs, i
    return None, None, None


def main() -> int:
    langs = (sys.argv[1] if len(sys.argv) > 1 else "rust,python,node,cpp,dart,csharp").split(",")
    for lang in langs:
        cmd, why = harness.driver_command(lang)
        print(f"=== {lang}", flush=True)
        if cmd is None:
            print("  unavailable:", why)
            continue
        base, target, req = sandbox()
        plain = strace(cmd, req, os.path.join(base, "p1"), [])
        path, cs, at = locked_trace(os.path.join(base, "p1"))
        print("  plain run:", plain[:200])
        if path is None:
            print("  no lock probe found in the trace")
            continue
        after = [i for i in range(at + 1, len(cs)) if "/proc/self/fd/" in cs[i][1]][:2]
        for i in [at] + after:
            print("   ", cs[i][1][:160])
        if not after:
            print("  no /proc read after the lock")
            continue
        # Only calls on the parent's literal /proc path are counted (-P), so the runtime's own
        # readlink calls in other threads (Dart's startup, for example) are never hit.
        sc = cs[after[0]][0]
        proc = re.search(r'"(/proc/self/fd/[0-9]+)"', cs[after[0]][1]).group(1)
        k = sum(1 for s, line in cs[: after[0] + 1] if s == sc and f'"{proc}"' in line)
        parent = os.path.dirname(target)
        is_parent = ('"' + parent + '"') in cs[after[0]][1]
        print(f"  first /proc read after the lock is the parent's: {is_parent}")
        # ENOENT stands for a missing /proc (the documented skip, expected ok); every other error
        # must fail closed (race-detected, file unchanged).
        for err in ("ENAMETOOLONG", "EACCES", "ENOMEM", "ELOOP", "ENOENT"):
            with open(target, "w") as f:
                f.write("INSIDE")
            prefix = os.path.join(base, f"p-{err}")
            injected = strace(cmd, req, prefix, ["-P", proc, "-e", f"inject={sc}:error={err}:when={k}"])
            hit = any("INJECTED" in line for p2 in glob.glob(prefix + ".*") for _, line in calls(p2))
            with open(target) as f:
                content = f.read()
            print(f"  {err:12} injected={hit} -> {injected[:150]} file={content!r}")
        shutil.rmtree(base, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
