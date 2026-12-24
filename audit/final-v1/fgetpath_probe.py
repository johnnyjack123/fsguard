"""macOS: what fcntl(F_GETPATH) reports for an open file after its opened name changed.

The 1.0 re-verification PR says F_GETPATH keeps reporting the last path after the name was
removed; the file-system re-verification saw ENOENT. Both are checked here for the cases the
name check of spec 8 meets: a second hard link outside, a single link, rename in the same
directory, rename to another directory, removal and immediate relink.
"""

import fcntl
import os
import sys
import tempfile


def getpath(fd: int) -> str:
    try:
        buf = fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024)
    except OSError as exc:
        return f"<{type(exc).__name__} errno={exc.errno}>"
    return os.fsdecode(buf.split(b"\0", 1)[0])


def case(title: str, base: str, outside_link: bool, action) -> None:
    ins = os.path.join(base, "in")
    out = os.path.join(base, "out")
    os.makedirs(ins, exist_ok=True)
    os.makedirs(out, exist_ok=True)
    name = os.path.join(ins, "x.txt")
    other = os.path.join(out, "o.txt")
    for p in (name, other, os.path.join(ins, "y.txt"), os.path.join(out, "z.txt")):
        if os.path.lexists(p):
            os.unlink(p)
    with open(name, "w") as f:
        f.write("data")
    if outside_link:
        os.link(name, other)
    fd = os.open(name, os.O_RDWR)
    try:
        before = getpath(fd)
        action(ins, out)
        st = os.fstat(fd)
        after = getpath(fd)
        try:
            n = os.stat("x.txt", dir_fd=os.open(ins, os.O_RDONLY), follow_symlinks=False)
            lookup = f"x.txt -> ino {n.st_ino} ({'same' if n.st_ino == st.st_ino else 'other'})"
        except OSError as exc:
            lookup = f"x.txt -> {type(exc).__name__}"
        print(f"{title}:\n  before={before}\n  after ={after}\n  nlink={st.st_nlink} {lookup}", flush=True)
    finally:
        os.close(fd)


def main() -> int:
    print(sys.platform, os.uname().release, flush=True)
    base = os.path.realpath(tempfile.mkdtemp(prefix="fgetpath-"))
    case("unlink, second link outside", base, True, lambda i, o: os.unlink(os.path.join(i, "x.txt")))
    case("unlink, single link", base, False, lambda i, o: os.unlink(os.path.join(i, "x.txt")))
    case("rename in the same directory", base, False,
         lambda i, o: os.rename(os.path.join(i, "x.txt"), os.path.join(i, "y.txt")))
    case("rename to another directory", base, False,
         lambda i, o: os.rename(os.path.join(i, "x.txt"), os.path.join(o, "z.txt")))

    def relink(i: str, o: str) -> None:
        os.unlink(os.path.join(i, "x.txt"))
        os.link(os.path.join(o, "o.txt"), os.path.join(i, "x.txt"))

    case("unlink and relink, second link outside", base, True, relink)

    def unlink_outside(i: str, o: str) -> None:
        os.unlink(os.path.join(o, "o.txt"))

    case("outside link removed, inside kept", base, True, unlink_outside)
    return 0


if __name__ == "__main__":
    sys.exit(main())
