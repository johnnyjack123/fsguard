"""Linux regression check: the name check of an in-place modification fails closed when reading
the parent's /proc/self/fd path fails although /proc is mounted (spec 8, D42).

Renaming a directory's ancestors can push its path beyond PATH_MAX; reading the path through /proc
then fails with ENAMETOOLONG. A guard that took that for a missing /proc skipped the check. For
every language one `append` to an existing file runs through its tier-2 driver under strace:

1. plainly, which must succeed, to find the read of the parent's /proc path right after the
   directory lock (`.fsguard-lock-...`);
2. with exactly that call failing with ENAMETOOLONG, which must report `race-detected` and leave
   the file unchanged.

Usage: python conformance/system/proc_failure_probe.py [lang,lang,...]
Needs Linux with /proc and strace; a driver that is not built fails the check.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as harness  # noqa: E402

LANGS = ["rust", "python", "node", "cpp", "dart", "csharp"]
CALL = re.compile(r"^(readlinkat|readlink|unlinkat|unlink)\(")
PROC = re.compile(r'"(/proc/self/fd/[0-9]+)"')
CONTENT = "INSIDE"

Call = Tuple[str, str]


def calls(path: str) -> List[Call]:
    out = []
    with open(path, errors="replace") as f:
        for line in f:
            m = CALL.match(line)
            if m:
                out.append((m.group(1), line.rstrip()))
    return out


def traced(cmd: List[str], req: str, prefix: str, extra: List[str]) -> Optional[dict]:
    """Runs the driver under strace; the result of its one step, or None without output."""
    p = subprocess.run(
        ["strace", "-ff", "-qq", "-s", "200", "-o", prefix,
         "-e", "trace=readlink,readlinkat,unlinkat,unlink", *extra, *cmd, req],
        capture_output=True, timeout=180, stdin=subprocess.DEVNULL)
    lines = [x for x in p.stdout.decode(errors="replace").splitlines() if x.strip()]
    if not lines:
        print("    no output; stderr:", p.stderr.decode(errors="replace")[-600:])
        return None
    try:
        out = json.loads(lines[-1])
    except ValueError:
        print("    unparsable output:", lines[-1][:300])
        return None
    if not isinstance(out, list) or len(out) != 1 or not isinstance(out[0], dict):
        print("    unexpected output:", lines[-1][:300])
        return None
    return out[0]


def locked(prefix: str) -> Tuple[Optional[List[Call]], int]:
    """The calls of the thread that took the directory lock, and the index of the lock."""
    for path in sorted(glob.glob(prefix + ".*")):
        cs = calls(path)
        for i, (_, line) in enumerate(cs):
            if "fsguard-lock-" in line:
                return cs, i
    return None, -1


def read_file(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def write_file(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def check(lang: str) -> Optional[str]:
    """None if the language fails closed, else what went wrong."""
    cmd, why = harness.driver_command(lang)
    if cmd is None:
        return f"driver unavailable: {why}"
    base = os.path.realpath(tempfile.mkdtemp(prefix="fsguard-proc-probe-"))
    try:
        os.makedirs(os.path.join(base, "root", "sub"))
        target = os.path.join(base, "root", "sub", "f.txt")
        write_file(target, CONTENT)
        req = os.path.join(base, "req.json")
        with open(req, "w", encoding="utf-8") as f:
            json.dump({"policy": {"version": 1, "roots": [
                {"path": os.path.join(base, "root"), "perms": "read-write"}]},
                "steps": [{"op": "append", "path": target, "content": "X"}]}, f)

        plain = traced(cmd, req, os.path.join(base, "plain"), [])
        if plain is None or not plain.get("ok"):
            return f"the plain append failed: {plain}"
        if read_file(target) != CONTENT + "X":
            return f"the plain append wrote {read_file(target)!r}"
        cs, at = locked(os.path.join(base, "plain"))
        if cs is None:
            return "no directory lock in the trace of the plain run"
        reads = [i for i in range(at + 1, len(cs)) if PROC.search(cs[i][1])]
        if not reads:
            return "no read of a /proc/self/fd path after the directory lock"
        syscall, line = cs[reads[0]]
        proc_path = PROC.search(line).group(1)  # type: ignore[union-attr]
        # strace counts the calls of each thread on the path given with -P; inject the one right
        # after the lock, never an earlier read of the same path or the runtime's own reads.
        nth = sum(1 for s, ln in cs[: reads[0] + 1] if s == syscall and f'"{proc_path}"' in ln)

        write_file(target, CONTENT)
        injected = traced(cmd, req, os.path.join(base, "injected"),
                          ["-P", proc_path, "-e", f"inject={syscall}:error=ENAMETOOLONG:when={nth}"])
        hit = any("ENAMETOOLONG" in ln and "INJECTED" in ln
                  for p in glob.glob(os.path.join(base, "injected") + ".*") for _, ln in calls(p))
        content = read_file(target)
        print(f"    {syscall}({proc_path}) #{nth} -> ENAMETOOLONG; injected: {hit}; "
              f"result: {json.dumps(injected)[:200]}; file: {content!r}")
        if not hit:
            return "the fault was not injected (the trace differs from the plain run)"
        if injected is None or injected.get("ok") or injected.get("error") != "race-detected":
            return f"expected race-detected, got {injected}"
        if content != CONTENT:
            return f"the file changed to {content!r}"
        return None
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main() -> int:
    if not sys.platform.startswith("linux") or not os.path.isdir("/proc/self/fd"):
        print("proc_failure_probe: needs Linux with /proc")
        return 2
    if shutil.which("strace") is None:
        print("proc_failure_probe: strace is not installed")
        return 2
    langs = sys.argv[1].split(",") if len(sys.argv) > 1 else LANGS
    failed = []
    for lang in langs:
        print(f"{lang}:", flush=True)
        problem = check(lang)
        print(f"  {'FAIL: ' + problem if problem else 'PASS (race-detected, file unchanged)'}", flush=True)
        if problem:
            failed.append(lang)
    print(f"proc_failure_probe: {len(langs) - len(failed)} PASS, {len(failed)} FAIL"
          + (f" ({', '.join(failed)})" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
