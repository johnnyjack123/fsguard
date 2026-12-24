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
        if not IS_WINDOWS and st.st_mode & 0o700 != 0o700:
            # A vector's chmod setup may leave a directory that cannot be listed or emptied.
            os.chmod(path, 0o700)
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
        # Set by the CI workflows for audit-v1/env-variable-empty; Windows may drop it.
        if os.environ.get("FSGUARD_CONFORMANCE_EMPTY") == "":
            caps.add("env-empty")
        if not IS_WINDOWS:
            # On Windows os.chmod only toggles the read-only attribute.
            mode_probe = os.path.join(probe, "f")
            os.chmod(mode_probe, 0o640)
            if stat.S_IMODE(os.lstat(mode_probe).st_mode) == 0o640:
                caps.add("posix-modes")
    finally:
        remove_tree(probe)
    return frozenset(caps)


CONFORMANCE_STATUSES = ("PASS", "FAIL", "XFAIL", "XPASS", "SKIP")
_MAX_REASON = 600


def one_line(text: str) -> str:
    """Collapse ``text`` to a single ASCII line, so CI logs and their parsers stay readable."""
    flat = "".join(_escape(ch) for ch in " ".join(text.split()))
    return flat if len(flat) <= _MAX_REASON else flat[: _MAX_REASON - 3] + "..."


def _escape(ch: str) -> str:
    code = ord(ch)
    if 0x20 <= code < 0x7F:
        return ch
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


class ConformanceLog:
    """Results of the conformance runner, shared between test_conformance.py and conftest.py.

    pytest captures output while a test runs, so the runner collects its ``FSGUARD-CONFORMANCE``
    lines here and conftest.py prints them in the terminal summary, where they also appear when
    every test passed.
    """

    def __init__(self, language: str) -> None:
        self.language = language
        self.lines: list[str] = []
        self.counts: dict[str, int] = dict.fromkeys(CONFORMANCE_STATUSES, 0)
        # Number of vector tests pytest selected; 0 means the runner is not part of this session.
        self.selected = 0
        # Vector total from suite.json; the count check compares against it.
        self.total: int | None = None
        self.filter: str | None = None
        # Suite-level problems found while loading (suite.json, expected-failures.json).
        self.problems: list[str] = []
        self.summary: list[str] = []
        self.failed = False

    def record(self, status: str, vector_id: str, reason: str = "") -> str:
        line = f"FSGUARD-CONFORMANCE {status} {self.language} {PLATFORM} {vector_id}"
        if reason:
            line += " " + one_line(reason)
        self.lines.append(line)
        self.counts[status] += 1
        return line

    def finish(self) -> None:
        """Runner rule 6: count check and overall verdict; fills ``summary`` and ``failed``."""
        ran = sum(self.counts.values())
        counts = ", ".join(f"{self.counts[s]} {s}" for s in CONFORMANCE_STATUSES)
        problems = list(self.problems)
        notes = [f"{self.language} on {PLATFORM}: {ran} vectors: {counts}"]
        if self.filter is not None:
            notes.append(f"FSGUARD_CONFORMANCE_FILTER={self.filter!r} is set: count check skipped")
        elif ran != self.total:
            problems.append(
                f"count check failed: {ran} vectors run or skipped, suite.json lists "
                f"{self.total} (use FSGUARD_CONFORMANCE_FILTER to run a subset)"
            )
        if self.counts["FAIL"] or self.counts["XPASS"]:
            problems.append(f"{self.counts['FAIL']} FAIL and {self.counts['XPASS']} XPASS")
        self.failed = bool(problems)
        self.summary = notes + [f"conformance suite failed: {p}" for p in problems]
        if not problems:
            self.summary.append("conformance suite passed")


CONFORMANCE = ConformanceLog("python")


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
