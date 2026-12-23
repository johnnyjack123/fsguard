"""Test helpers: sandboxes, link creation and a cleanup that never follows links."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
from functools import lru_cache

IS_WINDOWS = os.name == "nt"
PLATFORM = "windows" if IS_WINDOWS else ("macos" if sys.platform == "darwin" else "linux")
_SURROGATE = 0x20000000
_REPARSE = 0x400


def is_link(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _REPARSE and getattr(st, "st_reparse_tag", 0) & _SURROGATE)


def remove_tree(path: str) -> None:
    """Delete ``path`` recursively; links (also junctions) are removed, never followed."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if is_link(st):
        if IS_WINDOWS and getattr(st, "st_file_attributes", 0) & 0x10:
            os.rmdir(path)
        else:
            os.unlink(path)
        return
    if stat.S_ISDIR(st.st_mode):
        for name in os.listdir(path):
            remove_tree(os.path.join(path, name))
        os.rmdir(path)
        return
    try:
        os.unlink(path)
    except PermissionError:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        os.unlink(path)


def make_sandbox(prefix: str = "fsguard-conf-") -> str:
    return tempfile.mkdtemp(prefix=prefix)


def make_junction(link: str, target: str) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(target, link)
    else:
        raise OSError("junctions exist only on Windows")


def make_symlink(link: str, target: str, is_dir: bool) -> None:
    os.symlink(target, link, target_is_directory=is_dir)


@lru_cache(maxsize=1)
def capabilities() -> frozenset[str]:
    """Detect what the sandbox file system supports, once per session."""
    caps: set[str] = set()
    probe = make_sandbox("fsguard-probe-")
    try:
        target = os.path.join(probe, "t")
        os.mkdir(target)
        with open(os.path.join(probe, "f"), "w") as f:
            f.write("x")
        try:
            make_symlink(os.path.join(probe, "ld"), target, True)
            make_symlink(os.path.join(probe, "lf"), os.path.join(probe, "f"), False)
            caps.add("symlink")
        except (OSError, NotImplementedError):
            pass
        if IS_WINDOWS:
            try:
                make_junction(os.path.join(probe, "j"), target)
                caps.add("junction")
            except OSError:
                pass
        try:
            os.link(os.path.join(probe, "f"), os.path.join(probe, "h"))
            caps.add("hardlink")
        except OSError:
            pass
        os.mkdir(os.path.join(probe, "LongDirectoryName"))
        if IS_WINDOWS and os.path.exists(os.path.join(probe, "LONGDI~1")):
            caps.add("shortnames")
        os.mkdir(os.path.join(probe, "CaseProbe"))
        if os.path.exists(os.path.join(probe, "caseprobe")):
            caps.add("case-insensitive-fs")
        else:
            caps.add("case-sensitive-fs")
    finally:
        remove_tree(probe)
    return frozenset(caps)


def run_python(code: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    """Run ``code`` in a fresh interpreter that can import fsguard."""
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )
