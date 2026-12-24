"""Deterministic hard-link race against the Python implementation on POSIX (1.0 re-verification).

The attacker steps are injected at exact points of the guard's own system calls (instrumented
scheduler), i.e. this shows what happens when a concurrent attacker wins the race:
  swap    right before the guard opens root/f.txt for an in-place change, f.txt is replaced by a
          hard link to outside/secret.txt (the guard decided on the original file, link count 1);
  unlink  right after the open, before fstat, the hard link is removed again, so the count on the
          handle reads 1 (spec 8, "Hard links on POSIX").
The guard never compares the opened file with the entry it decided on, so the write goes into the
outside file. Node.js compares the two (dev/ino) and detects the race. Everything happens in a
fresh fsguard-audit-* temp folder; "outside" is a decoy file created here. On Windows the open
denies delete sharing and the unlink fails, so the script reports that and stops.
"""

import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "python", "src"))
import fsguard  # noqa: E402
from fsguard import Guard  # noqa: E402


def scenario(label, action):
    S = tempfile.mkdtemp(prefix="fsguard-audit-")
    log = []
    try:
        os.makedirs(os.path.join(S, "root"))
        os.makedirs(os.path.join(S, "outside"))
        target = os.path.join(S, "root", "f.txt")
        decoy = os.path.join(S, "outside", "secret.txt")
        with open(target, "w") as f:
            f.write("INSIDE")
        with open(decoy, "w") as f:
            f.write("DECOY")
        g = Guard.from_policy({"version": 1, "roots": [{"path": os.path.join(S, "root"), "perms": "read-write"}]}, {})
        real_open = os.open
        fired = []

        def patched(path, flags, mode=0o777, *, dir_fd=None):
            hit = not fired and os.fspath(path).endswith("f.txt") and flags & (os.O_WRONLY | os.O_RDWR)
            if hit:
                fired.append(1)
                os.rename(target, os.path.join(S, "f.real"))
                os.link(decoy, target)
                log.append("swap")
            fd = real_open(path, flags, mode, dir_fd=dir_fd)
            if hit:
                try:
                    os.unlink(target)
                    log.append("unlink")
                except OSError as e:
                    log.append(f"unlink:{e.errno}")
            return fd

        os.open = patched
        try:
            action(g, target)
            result = "ok"
        except fsguard.FsGuardError as e:
            result = e.code
        finally:
            os.open = real_open
        with open(decoy) as f:
            after = f.read()
        state = "ESCAPE" if after != "DECOY" else "safe  "
        print(f"{state} {label}: guard {result}; outside file {after!r}; attacker {' '.join(log) or 'did not fire'}")
        return after != "DECOY"
    finally:
        shutil.rmtree(S, ignore_errors=True)


def write_fd(f):
    f.write(b"PWNED")
    f.close()


def main():
    print(f"python {sys.version.split()[0]} {sys.platform}")
    n = 0
    n += scenario("append", lambda g, t: g.append(t, b"PWNED"))
    n += scenario("write atomic=False", lambda g, t: g.write(t, b"PWNED", atomic=False))
    n += scenario("open r+", lambda g, t: write_fd(g.open(t, "r+b")))
    n += scenario("open a", lambda g, t: write_fd(g.open(t, "ab")))
    n += scenario("open w", lambda g, t: write_fd(g.open(t, "wb")))
    print(f"escapes: {n}")


if __name__ == "__main__":
    main()
