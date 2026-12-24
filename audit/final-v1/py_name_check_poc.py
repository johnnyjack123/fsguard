"""Deterministic checks of the name check of spec 8 ("Hard links on POSIX") in the Python
implementation (final 1.0 review, audit branch only).

The attacker's timing is simulated: the audit hook (between decision and action) adds an outside
name to the checked file, and wrapped system calls change the file system at the exact moments the
real attack aims for. The guard then sees what the real attack makes it see: the checked identity,
a link count of 1 on the handle, and a changed opened name.

- unlink: the inside name is removed right before the guard reads the link count. Expected:
  race-detected on Linux and macOS, the outside file untouched.
- long-parent (Linux): as unlink, and ancestors inside the root are renamed to longer names in the
  same instant, so the parent's path exceeds PATH_MAX and readlink("/proc/self/fd/<parent>")
  fails with ENAMETOOLONG although /proc is mounted.
- relink (macOS): as unlink, and the name is linked to the file again right after the link count
  was read (at the first F_GETPATH), the documented residual window of spec 8 on macOS. The
  second lookup then sees the same file, but with a link count of 2.
- relink-old-path (macOS): as relink, and F_GETPATH of the file reports the opened path, as a
  file system might that keeps it; only the link count of the second lookup can refuse it.
"""

import os
import shutil
import sys
import tempfile

# FSGUARD_PY_SRC runs the same cases against another checkout's python/src (an older commit).
sys.path.insert(0, os.environ.get("FSGUARD_PY_SRC")
                or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "python", "src"))

import fcntl  # noqa: E402

import fsguard  # noqa: E402

SHORT = "d" * 100
LONG = "e" * 250


def run(mode: str) -> None:
    base = os.path.realpath(tempfile.mkdtemp(prefix="fsg-poc-"))
    root = os.path.join(base, "root")
    outside = os.path.join(base, "outside")
    os.makedirs(outside)
    levels = 30 if mode == "long-parent" else 2
    parts = [f"{i:02d}{SHORT}" for i in range(levels)]
    deep = os.path.join(root, "t", *parts)
    os.makedirs(deep)
    target = os.path.join(deep, "f.txt")
    with open(target, "w") as f:
        f.write("INSIDE")
    out_name = os.path.join(outside, "f.txt")
    print(f"--- {mode}: len(N)={len(target)}", flush=True)

    g = fsguard.Guard()
    g.add_root(root, fsguard.READ_WRITE)
    real_fstat, real_fcntl = os.fstat, fcntl.fcntl
    ino = os.stat(target).st_ino
    state = {"armed": False, "unlinked": False, "relinked": False, "seen_nlink": None}

    def fstat(fd, *a, **k):
        st = real_fstat(fd, *a, **k)
        if state["armed"] and not state["unlinked"] and st.st_ino == ino:
            state["unlinked"] = True
            os.unlink(target)  # the inside name goes; the file keeps its outside name
            if mode == "long-parent":
                for i in range(12, 0, -1):  # bottom-up, so each path above is still the old one
                    old = os.path.join(root, "t", *parts[:i])
                    os.rename(old, os.path.join(os.path.dirname(old), f"{i - 1:02d}{LONG}"))
            st = real_fstat(fd, *a, **k)
            state["seen_nlink"] = st.st_nlink
        return st

    def fcntl_wrap(fd, cmd, *a):
        getpath = cmd == getattr(fcntl, "F_GETPATH", -1)
        if (mode == "relink" and state["unlinked"] and not state["relinked"] and getpath):
            state["relinked"] = True
            os.link(out_name, target)
        if (mode == "relink-old-path" and state["unlinked"] and getpath
                and real_fstat(fd).st_ino == ino):
            # A file system whose F_GETPATH keeps the opened path: only the second lookup's
            # link count can tell (spec 8, final review F-02).
            if not state["relinked"]:
                state["relinked"] = True
                os.link(out_name, target)
            raw = os.fsencode(target)
            return raw + b"\0" * (len(a[0]) - len(raw))
        return real_fcntl(fd, cmd, *a)

    def hook(event):
        if event.op == "append" and not state["armed"]:
            os.link(target, out_name)
            state["armed"] = True
        return None

    g.on_event(hook)
    os.fstat, fcntl.fcntl = fstat, fcntl_wrap
    try:
        g.append(target, b"PWNED")
        print("append: ok", flush=True)
    except fsguard.FsGuardError as exc:
        print(f"append: {exc.code}: {exc.detail if hasattr(exc, 'detail') else ''}", flush=True)
    finally:
        os.fstat, fcntl.fcntl = real_fstat, real_fcntl
        g.close()
    with open(out_name) as f:
        content = f.read()
    print(f"state: {state}; outside file now: {content!r}"
          f" -> {'WRITTEN THROUGH' if content != 'INSIDE' else 'untouched'}", flush=True)
    shutil.rmtree(base, ignore_errors=True)


def main() -> int:
    print(sys.platform, os.uname().release, "fsguard from", os.path.dirname(fsguard.__file__), flush=True)
    run("unlink")
    if sys.platform.startswith("linux"):
        run("long-parent")
    if sys.platform == "darwin":
        run("relink")
        run("relink-old-path")
    return 0


if __name__ == "__main__":
    sys.exit(main())
