"""POSIX: what a guard can learn about the names of a file it opened while another process adds and
removes a hard link to an outside file (1.0 re-verification, spec 8 "Hard links on POSIX").

1. stale lstat: an attacker process links outside/d.txt as root/n.txt and unlinks it in a loop; the
   victim lstat()s root/n.txt and counts results that carry the outside file's identity with a link
   count of 1. The lookup finds the name, the unlink lands before the attributes are read, so even a
   decision-time lstat of the name can report "one link" for the outside file.
2. name checks after the open: the victim opens root/n.txt, reads the link count on the handle and
   then asks the kernel which name the handle has (Linux: readlink of /proc/self/fd/<fd>, which ends
   in " (deleted)" once the opened name is gone; macOS: fcntl F_GETPATH). It counts how often each
   rule would have accepted the outside file:
     nlink        link count 1 on the handle (the rule of every implementation);
     nlink+lstat  and lstat(name) has the handle's identity (Node.js on macOS and Windows);
     nlink+name   and the handle's name is still root/n.txt (Linux /proc, macOS F_GETPATH);
     nlink+barrier+name  as nlink+name, but first an unlinkat of a missing name in root/, which
                  takes the directory lock and so waits for an unlink that has already lowered the
                  count but not yet removed the name.
Everything happens in a fresh fsguard-audit-* temp folder; "outside" is a decoy created here.
"""

import fcntl
import multiprocessing as mp
import os
import shutil
import sys
import tempfile
import time

F_GETPATH = 50  # macOS
SECONDS = float(os.environ.get("PROBE_SECONDS", "4"))


def attacker(outside: str, name: str, stop) -> None:
    while not stop.is_set():
        try:
            os.link(outside, name)
        except FileExistsError:
            pass
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def handle_name(fd: int):
    if sys.platform.startswith("linux"):
        return os.readlink(f"/proc/self/fd/{fd}")
    if sys.platform == "darwin":
        try:
            buf = fcntl.fcntl(fd, F_GETPATH, b"\0" * 1024)
        except FileNotFoundError:
            # macOS answers ENOENT once the name the file was opened by is gone.
            return " (deleted)"
        return buf.split(b"\0", 1)[0].decode()
    return None


def main() -> None:
    base = tempfile.mkdtemp(prefix="fsguard-audit-")
    try:
        root = os.path.join(base, "root")
        os.makedirs(root)
        os.makedirs(os.path.join(base, "outside"))
        outside = os.path.join(base, "outside", "d.txt")
        with open(outside, "w") as f:
            f.write("DECOY")
        name = os.path.join(root, "n.txt")
        real_name = os.path.realpath(root) + "/n.txt"
        ident = (os.stat(outside).st_dev, os.stat(outside).st_ino)
        stop = mp.Event()
        p = mp.Process(target=attacker, args=(outside, name, stop))
        p.start()
        counts = dict(lstat_calls=0, lstat_outside_nlink1=0, opens=0, nlink=0, nlink_lstat=0, nlink_name=0,
                      nlink_barrier_name=0)
        dfd = os.open(root, os.O_RDONLY)
        names = {}
        t = time.monotonic()
        try:
            while time.monotonic() - t < SECONDS:
                try:
                    st = os.lstat(name)
                    counts["lstat_calls"] += 1
                    if (st.st_dev, st.st_ino) == ident and st.st_nlink == 1:
                        counts["lstat_outside_nlink1"] += 1
                except FileNotFoundError:
                    pass
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW)
                except FileNotFoundError:
                    continue
                try:
                    counts["opens"] += 1
                    st = os.fstat(fd)
                    if (st.st_dev, st.st_ino) != ident or st.st_nlink != 1:
                        continue
                    counts["nlink"] += 1
                    try:
                        now = os.lstat(name)
                        if (now.st_dev, now.st_ino) == ident:
                            counts["nlink_lstat"] += 1
                    except FileNotFoundError:
                        pass
                    hn = handle_name(fd)
                    key = "deleted" if hn and hn.endswith(" (deleted)") else ("root" if hn == real_name else "other")
                    names[key] = names.get(key, 0) + 1
                    if hn == real_name:
                        counts["nlink_name"] += 1
                    try:
                        os.unlink(".fsguard-barrier-missing", dir_fd=dfd)
                    except FileNotFoundError:
                        pass
                    if handle_name(fd) == real_name:
                        counts["nlink_barrier_name"] += 1
                finally:
                    os.close(fd)
        finally:
            stop.set()
            p.join()
            os.close(dfd)
        print(f"{sys.platform} {os.uname().release}")
        print("accepted the outside file:", counts)
        print("handle name when the count read 1:", names)
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    main()
