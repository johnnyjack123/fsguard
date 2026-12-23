"""Landlock is irreversible for the whole process, so it is exercised in a child interpreter."""

from __future__ import annotations

import os
import sys
import textwrap

import pytest
from _support import run_python

SCRIPT = textwrap.dedent(
    """
    import os, sys
    import fsguard
    from fsguard import Guard, READ_ONLY, Perm

    base, restrict_reads = {base!r}, {restrict_reads!r}
    ro, rw, new = (os.path.join(base, n) for n in ("ro", "rw", "new"))
    guard = Guard()
    guard.add_root(ro, READ_ONLY)
    guard.add_root(rw, Perm.READ | Perm.CREATE | Perm.MODIFY)
    guard.add_root(new, Perm.READ | Perm.CREATE)
    if restrict_reads:
        # The interpreter, its libraries and the package must stay readable.
        package = os.path.dirname(os.path.dirname(os.path.realpath(fsguard.__file__)))
        for extra in ("/usr", "/lib", "/etc", "/proc", sys.prefix, package):
            try:
                guard.add_root(os.path.realpath(extra))
            except fsguard.PolicyError:
                pass
    status = guard.apply_kernel_sandbox(restrict_reads=restrict_reads)
    if not status.applied:
        print("SKIP", status.reason)
        raise SystemExit(0)

    # The guard keeps working inside the sandbox, also for create-only roots.
    guard.write(os.path.join(rw, "a.txt"), "1")
    guard.write(os.path.join(rw, "a.txt"), "2")
    guard.write(os.path.join(new, "n.txt"), "n")
    guard.write(os.path.join(new, "m.txt"), "m", atomic=False)
    guard.create_dir(os.path.join(new, "d"))
    with guard.open(os.path.join(new, "o.txt"), "wb") as f:
        f.write(b"o")
    with guard.open(os.path.join(rw, "a.txt"), "wb") as f:
        f.write(b"3")
    assert guard.read_text(os.path.join(ro, "r.txt")) == "r"

    # Code that bypasses the guard is stopped by the kernel.
    for target in (os.path.join(ro, "x.txt"), os.path.join(base, "x.txt")):
        try:
            open(target, "w").close()
        except PermissionError:
            continue
        print("ESCAPED write", target)
        raise SystemExit(1)
    try:
        os.unlink(os.path.join(ro, "r.txt"))
    except PermissionError:
        pass
    else:
        print("ESCAPED unlink")
        raise SystemExit(1)
    try:
        with open(os.path.join(base, "outside.txt")) as f:
            f.read()
        outside_read = True
    except PermissionError:
        outside_read = False
    if outside_read == restrict_reads:
        print("WRONG read restriction", outside_read)
        raise SystemExit(1)
    with open(os.devnull, "w") as f:
        f.write("still allowed")
    print("OK")
    """
)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Landlock exists only on Linux")
@pytest.mark.parametrize("restrict_reads", [False, True])
def test_landlock_enforces_the_policy(sandbox: str, restrict_reads: bool) -> None:
    for name in ("ro", "rw", "new"):
        os.mkdir(os.path.join(sandbox, name))
    for path, text in (("ro/r.txt", "r"), ("outside.txt", "o")):
        with open(os.path.join(sandbox, *path.split("/")), "w") as f:
            f.write(text)
    result = run_python(SCRIPT.format(base=sandbox, restrict_reads=restrict_reads))
    out = result.stdout.strip()
    if out.startswith("SKIP"):
        pytest.skip(f"Landlock unavailable: {out[5:]}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert out.endswith("OK"), out
    assert not os.path.exists(os.path.join(sandbox, "ro", "x.txt"))
    assert not os.path.exists(os.path.join(sandbox, "x.txt"))


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="covered by the Landlock test")
def test_kernel_sandbox_reports_unavailable(sandbox: str) -> None:
    from fsguard import Guard, Unsupported

    guard = Guard()
    guard.add_root(sandbox)
    status = guard.apply_kernel_sandbox()
    assert not status.applied
    assert status.abi == 0
    assert status.reason
    with pytest.raises(Unsupported) as info:
        guard.apply_kernel_sandbox(required=True)
    assert info.value.code == "unsupported"
    assert info.value.op == "kernel_sandbox"
