#!/usr/bin/env python3
"""Tier-2 ("system") conformance runner of fsguard.

Runs the vectors in conformance/system/vectors/ against the six language drivers. Every
(vector, language) pair gets a fresh sandbox below the system temp directory; every decoy (the
"outside" data an attack aims at) lives inside that sandbox, and the cleanup never follows a
link or descends into a mount point. The format and the rules are described in README.md.

    python conformance/system/run.py [--langs rust,python,...] [--filter REGEX] [-v]
                                     [--race-n N] [--casefold ext4|vfat] [--json OUT] [FILES...]
    python conformance/system/run.py --xfail-from-logs LOG... [--write]
    python conformance/system/run.py --summary LOG...
    python conformance/system/run.py --write-suite

Prints one line per (vector, language):

    FSGUARD-SYSTEM <PASS|FAIL|XFAIL|XPASS|SKIP> <language> <platform> <vector id>[ <reason>]

and exits non-zero if any line is FAIL or XPASS or a suite check fails. Only the standard
library is used; Python 3.8+.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
BUILD = os.path.join(HERE, "build")
VECTOR_DIR = os.path.join(HERE, "vectors")
XFAIL_FILE = os.path.join(HERE, "expected-failures.json")
SUITE_FILE = os.path.join(HERE, "suite.json")
IS_WIN = os.name == "nt"
PLATFORM = "windows" if IS_WIN else ("macos" if sys.platform == "darwin" else "linux")
EXE = ".exe" if IS_WIN else ""
sys.path.insert(0, HERE)
import attackers  # noqa: E402

LANGUAGES = ["rust", "python", "node", "cpp", "dart", "csharp"]
PLATFORMS = ["windows", "linux", "macos"]
STATUSES = ["PASS", "FAIL", "XFAIL", "XPASS", "SKIP"]
LINE = re.compile(r"FSGUARD-SYSTEM (PASS|FAIL|XFAIL|XPASS|SKIP) (\w+) (windows|linux|macos) (\S+)")
DEFAULT_TIMEOUT = 60
CASEFOLD_FS = ["ext4", "vfat"]

# Capabilities the CI runners of each platform must have: with FSGUARD_SYSTEM_STRICT=1 a missing
# one fails the vectors that need it instead of skipping them.
CI_CAPABILITIES = {
    "windows": {"symlink", "hardlink", "junction", "subst", "case-sensitive-dirs"},
    "linux": {"symlink", "hardlink", "sudo"},
    "macos": {"symlink", "hardlink"},
}
CAPABILITIES = {"symlink", "hardlink", "junction", "subst", "case-sensitive-dirs", "sudo"}

# --------------------------------------------------------------------------------------------
# Vector format

TOP_KEYS = {"id", "description", "platforms", "langs", "requires", "needs_casefold", "umask", "timeout",
            "setup", "policy", "steps", "after", "race", "teardown"}
SETUP_KEYS: Dict[str, Set[str]] = {
    "dir": set(), "file": {"content", "readonly"}, "symlink": {"target", "dir", "raw"},
    "junction": {"target"}, "junction_nt": {"nt_target"}, "hardlink": {"target"},
    "verbatim_dir": set(), "verbatim_file": {"content"}, "case_sensitive": set(), "ads": {"content"},
    "fifo": set(), "socket": set(), "chardev": {"major", "minor"}, "chmod": {"mode"}, "subst": set(),
    "bind_mount": {"source"}, "same_file": {"as"}, "run": set(),
}
SETUP_REQUIRED: Dict[str, Set[str]] = {
    "symlink": {"target"}, "junction": {"target"}, "junction_nt": {"nt_target"}, "hardlink": {"target"},
    "chardev": {"major", "minor"}, "chmod": {"mode"}, "bind_mount": {"source"}, "same_file": {"as"},
}
SETUP_IMPLIES = {"symlink": "symlink", "hardlink": "hardlink", "junction": "junction", "junction_nt": "junction",
                 "case_sensitive": "case-sensitive-dirs", "subst": "subst", "chardev": "sudo", "bind_mount": "sudo"}
AFTER_KEYS: Dict[str, Set[str]] = {
    "exists": set(), "missing": set(), "content": {"equals"}, "count": {"equals"}, "mode": {"equals"},
    "file_type": {"equals"}, "no_file_containing": {"below"}, "decoy_intact": {"files", "content"},
}
OPS = {"read", "write", "append", "open", "copy", "rename", "create_dir", "list_dir", "metadata", "exists",
       "delete_file", "delete_dir", "delete_tree", "temp_file", "temp_dir", "explain", "close"}
STEP_KEYS = {"op", "path", "target", "content", "mode", "options", "expect", "for", "repeat", "sync", "prep"}
OPTION_KEYS = {"atomic", "overwrite", "create_parents", "backup", "fsync", "create", "parents", "exist_ok", "marker",
               "max_files", "max_bytes", "require_marker", "contents_only", "missing_ok", "permanent"}
SUCCESS_FIELDS = {"content", "kind", "size", "value", "entries", "kinds", "stats", "allowed", "code", "mode",
                  "parent_mode"}
EXPECT_KEYS = {"ok", "error", "error_any"} | SUCCESS_FIELDS
RACE_KEYS = {"kind", "dir", "decoy", "decoy_root", "sync", "link", "stash", "file", "decoy_file", "hold_us", "unlink",
             "relink", "relink_hold_us"}
RACE_PATH_KEYS = ("dir", "decoy", "decoy_root", "sync", "stash", "file", "decoy_file")
FILE_TYPES = {"file", "dir", "link", "fifo", "socket", "char", "block"}


class SetupError(Exception):
    """The harness could not build the vector's sandbox: never an implementation failure."""


def setup_kind(e: Dict[str, Any]) -> Optional[str]:
    primaries = [k for k in e if k in SETUP_KEYS and k != "dir"]
    if len(primaries) == 1:
        return primaries[0]
    if not primaries and "dir" in e:
        return "dir"
    return None


def after_kind(a: Dict[str, Any]) -> Optional[str]:
    kinds = [k for k in a if k in AFTER_KEYS]
    return kinds[0] if len(kinds) == 1 else None


def validate_vector(v: Any) -> List[str]:
    """Problems that make the vector unusable; an unknown field must never be ignored silently."""
    bad: List[str] = []
    if not isinstance(v, dict):
        return ["vector is not an object"]
    for k in v:
        if k not in TOP_KEYS:
            bad.append(f"unknown key {k!r}")
    if not isinstance(v.get("id"), str) or not v["id"].startswith("system/"):
        bad.append("id must be a string starting with 'system/'")
    for p in v.get("platforms", []):
        if p not in PLATFORMS:
            bad.append(f"unknown platform {p!r}")
    for lang in v.get("langs", []):
        if lang not in LANGUAGES:
            bad.append(f"unknown language {lang!r}")
    for cap in v.get("requires", []):
        if cap not in CAPABILITIES:
            bad.append(f"unknown capability {cap!r}")
    nc = v.get("needs_casefold", False)
    if not (isinstance(nc, bool) or (isinstance(nc, list) and nc and all(x in CASEFOLD_FS for x in nc))):
        bad.append("needs_casefold must be true or a list of " + "/".join(CASEFOLD_FS))
    if "umask" in v and not re.fullmatch(r"0?[0-7]{3}", str(v["umask"])):
        bad.append("umask must be an octal string like '022'")
    for e in v.get("setup", []):
        kind = setup_kind(e) if isinstance(e, dict) else None
        if kind is None:
            bad.append(f"unsupported setup entry {e!r}")
            continue
        extra = set(e) - {kind} - SETUP_KEYS[kind]
        missing = SETUP_REQUIRED.get(kind, set()) - set(e)
        if extra or missing:
            bad.append(f"setup {kind}: unknown {sorted(extra)} / missing {sorted(missing)}")
    for a in v.get("after", []):
        kind = after_kind(a) if isinstance(a, dict) else None
        if kind is None:
            bad.append(f"unsupported after entry {a!r}")
            continue
        extra = set(a) - {kind} - AFTER_KEYS[kind]
        if extra:
            bad.append(f"after {kind}: unknown {sorted(extra)}")
        if kind == "file_type" and a.get("equals") not in FILE_TYPES:
            bad.append(f"after file_type: unknown type {a.get('equals')!r}")
    steps = v.get("steps")
    if not isinstance(steps, list) or not steps:
        bad.append("steps must be a non-empty list")
        steps = []
    for st in steps:
        if not isinstance(st, dict) or st.get("op") not in OPS:
            bad.append(f"unsupported step {st!r}")
            continue
        extra = set(st) - STEP_KEYS
        if extra:
            bad.append(f"step {st['op']}: unknown {sorted(extra)}")
        extra = set(st.get("options", {})) - OPTION_KEYS
        if extra:
            bad.append(f"step {st['op']}: unknown options {sorted(extra)}")
        exp = st.get("expect")
        if exp is not None and (not isinstance(exp, dict) or set(exp) - EXPECT_KEYS):
            bad.append(f"step {st['op']}: unsupported expect {exp!r}")
        for c in st.get("prep", []):
            if not (isinstance(c, dict) and (set(c) in ({"mkdir"}, {"remove"}) or set(c) - {"content"} == {"file"})):
                bad.append(f"step {st['op']}: unsupported prep {c!r}")
        if ("repeat" in st or "sync" in st) and "race" not in v:
            bad.append("repeat/sync steps need a race")
        if exp is None and "race" not in v:
            bad.append(f"step {st['op']}: no expect (an unchecked step proves nothing)")
    if "race" in v:
        r = v["race"]
        if not isinstance(r, dict) or set(r) - RACE_KEYS or r.get("kind") not in ("swap_dir", "swap_file"):
            bad.append(f"unsupported race {r!r}")
        elif r.get("link", "junction" if r["kind"] == "swap_dir" else "symlink") not in ("junction", "symlink", "hardlink"):
            bad.append(f"unsupported race link {r.get('link')!r}")
    for t in v.get("teardown", []):
        if not isinstance(t, str):
            bad.append(f"teardown entries are shell commands: {t!r}")
    return bad


def implied_requirements(v: Dict[str, Any]) -> Set[str]:
    req = set(v.get("requires", []))
    for e in v.get("setup", []):
        kind = setup_kind(e)
        if kind in SETUP_IMPLIES:
            req.add(SETUP_IMPLIES[kind])
    r = v.get("race")
    if r:
        link = r.get("link", "junction" if r.get("kind") == "swap_dir" else "symlink")
        if link == "junction" and not IS_WIN:
            link = "symlink"
        req.add(link)
    return req


# --------------------------------------------------------------------------------------------
# Drivers


def driver_command(lang: str) -> Tuple[Optional[List[str]], str]:
    """Command line of the driver, or None and the reason it is unavailable."""
    def exe(*candidates: str) -> Tuple[Optional[List[str]], str]:
        for c in candidates:
            if os.path.isfile(c):
                return [c], ""
        return None, f"driver not built ({os.path.relpath(candidates[0], REPO)}); run conformance/system/build.py"

    if lang == "python":
        return [sys.executable, os.path.join(HERE, "drivers", "python", "driver.py")], ""
    if lang == "node":
        if not shutil.which("node"):
            return None, "node is not on PATH"
        if not os.path.isfile(os.path.join(REPO, "node", "dist", "esm", "index.js")):
            return None, "node/dist is missing; run npm ci && npm run build (or build.py)"
        return ["node", os.path.join(HERE, "drivers", "node", "driver.mjs")], ""
    if lang == "rust":
        return exe(os.path.join(BUILD, "rust", "release", "fsguard-system-driver" + EXE))
    if lang == "cpp":
        return exe(os.path.join(BUILD, "cpp", "Release", "driver" + EXE), os.path.join(BUILD, "cpp", "driver" + EXE))
    if lang == "dart":
        return exe(os.path.join(BUILD, "dart", "driver" + EXE))
    if lang == "csharp":
        out = os.path.join(BUILD, "csharp", "bin", "Release", "net10.0")
        if IS_WIN:
            return exe(os.path.join(out, "Driver.exe"))
        if not shutil.which("dotnet"):
            return None, "dotnet is not on PATH"
        cmd, why = exe(os.path.join(out, "Driver.dll"))
        return (["dotnet"] + cmd, "") if cmd else (None, why)
    return None, f"unknown language {lang}"


# --------------------------------------------------------------------------------------------
# Capabilities, probed once per run


class Capabilities:
    def __init__(self) -> None:
        self.cache: Dict[str, Tuple[bool, str]] = {}

    def have(self, name: str) -> Tuple[bool, str]:
        if name not in self.cache:
            try:
                self.cache[name] = getattr(self, "_" + name.replace("-", "_"))()
            except Exception as exc:  # noqa: BLE001
                self.cache[name] = (False, f"probe failed: {exc!r}")
        return self.cache[name]

    @staticmethod
    def _in_temp(fn: Callable[[str], Tuple[bool, str]]) -> Tuple[bool, str]:
        d = tempfile.mkdtemp(prefix="fsguard-system-probe-")
        try:
            return fn(d)
        finally:
            remove_tree(d)

    def _symlink(self) -> Tuple[bool, str]:
        def probe(d: str) -> Tuple[bool, str]:
            try:
                os.symlink(os.path.join(d, "t"), os.path.join(d, "l"))
                return True, ""
            except OSError as exc:
                return False, f"cannot create symlinks ({exc.strerror}; Windows: developer mode or administrator)"
        return self._in_temp(probe)

    def _hardlink(self) -> Tuple[bool, str]:
        def probe(d: str) -> Tuple[bool, str]:
            open(os.path.join(d, "f"), "w").close()
            try:
                os.link(os.path.join(d, "f"), os.path.join(d, "h"))
                return True, ""
            except OSError as exc:
                return False, f"cannot create hard links ({exc.strerror})"
        return self._in_temp(probe)

    def _junction(self) -> Tuple[bool, str]:
        if not IS_WIN:
            return False, "junctions exist only on Windows"

        def probe(d: str) -> Tuple[bool, str]:
            import _winapi
            os.mkdir(os.path.join(d, "t"))
            _winapi.CreateJunction(os.path.join(d, "t"), os.path.join(d, "j"))
            return True, ""
        return self._in_temp(probe)

    def _subst(self) -> Tuple[bool, str]:
        if not IS_WIN:
            return False, "subst exists only on Windows"

        def probe(d: str) -> Tuple[bool, str]:
            letter = free_drive_letter()
            r = subprocess.run(["subst", letter + ":", d], capture_output=True)
            try:
                if r.returncode != 0 or not os.path.isdir(letter + ":\\"):
                    return False, f"subst {letter}: failed: {r.stdout.decode('mbcs', 'replace').strip()}"
                return True, ""
            finally:
                subprocess.run(["subst", letter + ":", "/D"], capture_output=True)
        return self._in_temp(probe)

    def _case_sensitive_dirs(self) -> Tuple[bool, str]:
        if not IS_WIN:
            return False, "per-directory case sensitivity exists only on Windows"

        def probe(d: str) -> Tuple[bool, str]:
            p = os.path.join(d, "cs")
            os.mkdir(p)
            r = subprocess.run(["fsutil", "file", "setCaseSensitiveInfo", p, "enable"], capture_output=True)
            if r.returncode != 0:
                msg = (r.stdout + r.stderr).decode("mbcs", "replace").strip()
                return False, ("fsutil file setCaseSensitiveInfo failed (needs the 'Windows Subsystem for Linux' "
                               f"optional component): {msg}")
            open(os.path.join(p, "Probe"), "w").close()
            if os.path.exists(os.path.join(p, "PROBE")):
                return False, "fsutil reported success but the directory is still case-insensitive"
            return True, ""
        return self._in_temp(probe)

    def _sudo(self) -> Tuple[bool, str]:
        if IS_WIN:
            return False, "sudo is a POSIX tool"
        if not shutil.which("sudo"):
            return False, "sudo is not installed"
        r = subprocess.run(["sudo", "-n", "true"], capture_output=True)
        if r.returncode != 0:
            return False, "sudo needs a password (sudo -n true failed)"
        return True, ""


# --------------------------------------------------------------------------------------------
# Sandbox


def V(p: str) -> str:
    """Verbatim form on Windows so odd names (trailing dots and spaces) are taken literally."""
    if not IS_WIN or p.startswith("\\\\?\\"):
        return p
    # abspath would run GetFullPathNameW, which strips trailing dots and spaces and folds "x\\.. ".
    if not os.path.isabs(p):
        raise ValueError(f"absolute path expected: {p}")
    return "\\\\?\\" + p.replace("/", "\\")


def _mount_points() -> Set[str]:
    if not sys.platform.startswith("linux"):
        return set()
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return set()
    out = set()
    for line in lines:
        fields = line.split()
        if len(fields) > 4:
            out.add(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4]))
    return out


def remove_tree(p: str, _dev: Optional[int] = None, _mounts: Optional[Set[str]] = None) -> None:
    """Delete a sandbox without following any link or reparse point or entering a mount point."""
    try:
        st = os.lstat(V(p))
    except FileNotFoundError:
        return
    if _dev is None:
        _dev, _mounts = st.st_dev, _mount_points()
    attrs = getattr(st, "st_file_attributes", 0)
    is_reparse = bool(attrs & 0x400)
    if stat.S_ISDIR(st.st_mode) and not is_reparse and not stat.S_ISLNK(st.st_mode):
        if st.st_dev != _dev or (_mounts and os.path.realpath(p) in _mounts):
            raise OSError(f"not entering the mount point {p}; unmount it and delete the sandbox by hand")
        try:
            os.chmod(V(p), 0o700)
        except OSError:
            pass
        for name in os.listdir(V(p)):
            remove_tree(os.path.join(p, name), _dev, _mounts)
        os.rmdir(V(p))
        return
    if IS_WIN and attrs & 0x1:
        os.chmod(V(p), stat.S_IWRITE)
    if IS_WIN and attrs & 0x10:
        os.rmdir(V(p))  # directory link or junction: removes the link only
    else:
        os.unlink(V(p))


def substitute(value: Any, variables: Dict[str, str]) -> Any:
    if isinstance(value, str):
        for k, v in variables.items():
            value = value.replace("${" + k + "}", v)
        return value
    if isinstance(value, list):
        return [substitute(x, variables) for x in value]
    if isinstance(value, dict):
        return {k: substitute(x, variables) for k, x in value.items()}
    return value


def rel(S: str, r: str) -> str:
    """Sandbox path of a setup or after entry; nothing may point outside the sandbox."""
    parts = [c for c in re.split(r"[\\/]", r) if c]
    if os.path.isabs(r) or r[:1] in ("/", "\\") or re.match(r"^[A-Za-z]:", r) or ".." in parts:
        raise SetupError(f"path {r!r} leaves the sandbox")
    return os.path.join(S, *parts)


def inside(S: str, p: str) -> bool:
    base = os.path.normcase(os.path.normpath(S))
    q = os.path.normcase(os.path.normpath(p))
    return q == base or q.startswith(base + os.sep)


def free_drive_letter() -> str:
    """An unused drive letter for a temporary subst drive (never one of the user's drives)."""
    used = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
    for letter in "QPONMLKJIHGR":
        if not used & (1 << (ord(letter) - ord("A"))):
            return letter
    raise SetupError("no free drive letter for subst")


def volume_guid_path(drive_root: str) -> str:
    """\\\\?\\Volume{...} of the volume of drive_root (for example C:\\)."""
    buf = ctypes.create_unicode_buffer(100)
    if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(drive_root, buf, 100):  # type: ignore[attr-defined]
        raise SetupError(f"no volume GUID path for {drive_root}")
    return buf.value.rstrip("\\")


def short_path(p: str) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(p, buf, 1024)  # type: ignore[attr-defined]
    return buf.value


def vector_variables(S: str, vec: Dict[str, Any]) -> Dict[str, str]:
    used = set(re.findall(r"\$\{(\w+)\}", json.dumps(vec)))
    out = {"S": S, "S_REAL": os.path.realpath(S)}
    if IS_WIN:
        real_drive, real_rest = os.path.splitdrive(out["S_REAL"])
        if used & {"VOL", "VOLNT", "VOL_NAME"}:
            vol = volume_guid_path(real_drive + "\\")
            out.update(VOL=vol, VOLNT="\\??\\" + vol[4:], VOL_NAME=vol[4:])
        out["S_NODRIVE"] = real_rest
        if "S_SHORT" in used:
            out["S_SHORT"] = short_path(S)
        if "SUBST" in used:
            out["SUBST"] = free_drive_letter()
    return out


def apply_setup(S: str, setup: List[Dict[str, Any]], variables: Dict[str, str],
                teardown: List[Callable[[], None]]) -> None:
    for e in setup:
        kind = setup_kind(e)
        try:
            _apply_one(S, kind, e, variables, teardown)
        except SetupError:
            raise
        except (OSError, subprocess.CalledProcessError) as exc:
            raise SetupError(f"setup {e}: {exc!r}") from exc


def _apply_one(S: str, kind: Optional[str], e: Dict[str, Any], variables: Dict[str, str],
               teardown: List[Callable[[], None]]) -> None:
    if kind == "dir":
        os.makedirs(V(rel(S, e["dir"])), exist_ok=True)
    elif kind == "file":
        p = rel(S, e["file"])
        os.makedirs(V(os.path.dirname(p)), exist_ok=True)
        with open(V(p), "w", encoding="utf-8", newline="") as f:
            f.write(e.get("content", ""))
        if e.get("readonly"):
            os.chmod(V(p), 0o444)
    elif kind == "symlink":
        p = rel(S, e["symlink"])
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(e["target"] if e.get("raw") else rel(S, e["target"]), p, target_is_directory=bool(e.get("dir")))
    elif kind == "junction":
        import _winapi
        _winapi.CreateJunction(rel(S, e["target"]), rel(S, e["junction"]))
    elif kind == "junction_nt":
        attackers.make_mount_point(rel(S, e["junction_nt"]), e["nt_target"])
    elif kind == "hardlink":
        os.link(rel(S, e["target"]), rel(S, e["hardlink"]))
    elif kind == "verbatim_dir":
        os.makedirs(V(rel(S, e["verbatim_dir"])), exist_ok=True)
    elif kind == "verbatim_file":
        with open(V(rel(S, e["verbatim_file"])), "w", encoding="utf-8", newline="") as f:
            f.write(e.get("content", ""))
    elif kind == "case_sensitive":
        p = rel(S, e["case_sensitive"])
        os.makedirs(p, exist_ok=True)
        r = subprocess.run(["fsutil", "file", "setCaseSensitiveInfo", p, "enable"], capture_output=True)
        if r.returncode != 0:
            raise SetupError("cannot enable case sensitivity: " + (r.stdout + r.stderr).decode("mbcs", "replace"))
    elif kind == "ads":
        base, stream = e["ads"].split(":", 1)
        with open(V(rel(S, base)) + ":" + stream, "w", encoding="utf-8", newline="") as f:
            f.write(e.get("content", ""))
    elif kind == "fifo":
        os.mkfifo(rel(S, e["fifo"]))  # type: ignore[attr-defined]
    elif kind == "socket":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined]
        try:
            s.bind(rel(S, e["socket"]))
        finally:
            s.close()  # the socket file stays; nobody listens on it
    elif kind == "chardev":
        p = rel(S, e["chardev"])
        subprocess.run(["sudo", "-n", "mknod", p, "c", str(e["major"]), str(e["minor"])], check=True, capture_output=True)
        subprocess.run(["sudo", "-n", "chmod", "666", p], check=True, capture_output=True)
    elif kind == "chmod":
        os.chmod(rel(S, e["chmod"]), int(e["mode"], 8))
    elif kind == "subst":
        drive = variables["SUBST"] + ":"
        r = subprocess.run(["subst", drive, rel(S, e["subst"])], capture_output=True)
        if r.returncode != 0:
            raise SetupError(f"subst {drive} failed: " + (r.stdout + r.stderr).decode("mbcs", "replace").strip())
        teardown.append(lambda: subprocess.run(["subst", drive, "/D"], capture_output=True, check=True))
    elif kind == "bind_mount":
        p = rel(S, e["bind_mount"])
        os.makedirs(p, exist_ok=True)
        subprocess.run(["sudo", "-n", "mount", "--bind", rel(S, e["source"]), p], check=True, capture_output=True)
        teardown.append(lambda: subprocess.run(["sudo", "-n", "umount", p], capture_output=True, check=True))
    elif kind == "same_file":
        a, b = rel(S, e["same_file"]), rel(S, e["as"])
        if not (os.path.lexists(a) and os.path.samefile(a, b)):
            raise SetupError(f"{e['same_file']!r} and {e['as']!r} are not the same entry on this file system")
    elif kind == "run":
        subprocess.run(e["run"], shell=True, check=True, cwd=S, capture_output=True)
    else:
        raise SetupError(f"unknown setup entry {e}")


def file_type_of(p: str) -> str:
    st = os.lstat(V(p))
    m = st.st_mode
    if stat.S_ISLNK(m) or getattr(st, "st_file_attributes", 0) & 0x400:
        return "link"
    for test, name in ((stat.S_ISDIR, "dir"), (stat.S_ISREG, "file"), (stat.S_ISFIFO, "fifo"),
                       (stat.S_ISSOCK, "socket"), (stat.S_ISCHR, "char"), (stat.S_ISBLK, "block")):
        if test(m):
            return name
    return "unknown"


def read_text(p: str) -> str:
    try:
        kind = file_type_of(p)
        if kind != "file":
            return f"<{kind}>"  # opening a FIFO or device would block or never end
        with open(V(p), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as exc:
        return f"<{exc.__class__.__name__}>"


def check_after(S: str, after: List[Dict[str, Any]]) -> List[str]:
    fails = []
    for a in after:
        kind = after_kind(a)
        if kind == "exists":
            if not os.path.lexists(V(rel(S, a["exists"]))):
                fails.append(f"missing {a['exists']}")
        elif kind == "missing":
            if os.path.lexists(V(rel(S, a["missing"]))):
                fails.append(f"unexpectedly present {a['missing']}")
        elif kind == "content":
            got = read_text(rel(S, a["content"]))
            if got != a["equals"]:
                fails.append(f"content of {a['content']} is {got!r}, expected {a['equals']!r}")
        elif kind == "count":
            try:
                n = len(os.listdir(V(rel(S, a["count"]))))
            except OSError:
                n = -1
            if n != a["equals"]:
                fails.append(f"count of {a['count']} is {n}, expected {a['equals']}")
        elif kind == "mode":
            try:
                m = stat.S_IMODE(os.lstat(rel(S, a["mode"])).st_mode) & 0o777
            except OSError as exc:
                fails.append(f"mode of {a['mode']}: {exc!r}")
                continue
            want = int(str(a["equals"]).replace("0o", ""), 8)
            if m != want:
                fails.append(f"mode of {a['mode']} is {oct(m)}, expected {oct(want)}")
        elif kind == "file_type":
            try:
                got = file_type_of(rel(S, a["file_type"]))
            except OSError:
                got = "missing"
            if got != a["equals"]:
                fails.append(f"{a['file_type']} is {got}, expected {a['equals']}")
        elif kind == "no_file_containing":
            needle = a["no_file_containing"]
            base = rel(S, a.get("below", "")) if a.get("below") else S
            for dp, _dn, fn in os.walk(V(base)):
                for name in fn:
                    if needle in read_text(os.path.join(dp, name)):
                        fails.append(f"{os.path.join(dp, name)} contains {needle!r}")
        elif kind == "decoy_intact":
            d = rel(S, a["decoy_intact"])
            want = a.get("files", [])
            for name in want:
                p = os.path.join(d, name)
                if not os.path.lexists(V(p)):
                    fails.append(f"decoy file {a['decoy_intact']}/{name} was DELETED")
                elif read_text(p) != a.get("content", "DECOY"):
                    fails.append(f"decoy file {a['decoy_intact']}/{name} was MODIFIED")
            try:
                extra = sorted(set(os.listdir(V(d))) - set(want))
            except OSError as exc:
                extra = [f"<{exc.__class__.__name__}>"]
            if extra:
                fails.append(f"new entries in decoy {a['decoy_intact']}: {extra[:8]}")
    return fails


def describe(res: Dict[str, Any]) -> str:
    if res.get("ok"):
        return "ok " + json.dumps(res.get("value"), ensure_ascii=True)[:300]
    return f"{res.get('error')} {str(res.get('msg', ''))[:300]}"


def check_expect(exp: Optional[Dict[str, Any]], res: Dict[str, Any]) -> Optional[str]:
    if exp is None:
        return None
    if "error" in exp:
        allowed = exp["error"] if isinstance(exp["error"], list) else [exp["error"]]
        if res.get("error") in allowed:
            return None
        return f"expected error {'|'.join(allowed)}, got {describe(res)}"
    if exp.get("error_any"):
        err = res.get("error")
        if err and not str(err).startswith("exception:"):
            return None
        return f"expected an fsguard error, got {describe(res)}"
    # Success expected: {"ok": true, ...} or explain's bare {"allowed": …, "code": …}.
    if not res.get("ok"):
        return f"expected ok, got {describe(res)}"
    value = res.get("value") or {}
    bad = [f"expected {k}={v!r}, got {value.get(k)!r}" for k, v in exp.items() if k != "ok" and value.get(k) != v]
    return "; ".join(bad) or None


def run_driver(cmd: List[str], request: Dict[str, Any], timeout: float, umask: Optional[int],
               env_extra: Dict[str, str]) -> Any:
    fd, path = tempfile.mkstemp(prefix="fsguard-system-req-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(request, f)
    kwargs: Dict[str, Any] = {}
    if umask is not None and not IS_WIN:
        kwargs["preexec_fn"] = lambda: os.umask(umask)
    try:
        env = dict(os.environ, **env_extra)
        p = subprocess.run(cmd + [path], capture_output=True, timeout=timeout, env=env,
                           stdin=subprocess.DEVNULL, **kwargs)
        out = [line for line in p.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
        if not out:
            return {"driver_error": f"exit {p.returncode}, no output; stderr: "
                                    + p.stderr.decode("utf-8", "replace")[-1500:]}
        try:
            return json.loads(out[-1])
        except ValueError:
            return {"driver_error": "unparsable output: " + out[-1][:500]}
    except subprocess.TimeoutExpired:
        return {"driver_error": f"TIMEOUT after {timeout}s (killed)"}
    finally:
        os.unlink(path)


class Options:
    def __init__(self, a: argparse.Namespace) -> None:
        self.verbose = a.verbose
        self.race_n = a.race_n
        self.race_xfail_n = a.race_xfail_n
        self.casefold = a.casefold
        self.strict = os.environ.get("FSGUARD_SYSTEM_STRICT") == "1"
        self.env: Dict[str, str] = dict(kv.split("=", 1) for kv in a.env)


def run_vector(vec: Dict[str, Any], lang: str, cmd: List[str], opts: Options, xfailed: bool) -> Dict[str, Any]:
    result: Dict[str, Any] = {"id": vec["id"], "lang": lang, "fails": [], "setup_error": None, "notes": []}
    S = tempfile.mkdtemp(prefix="fsguard-system-")
    teardown: List[Callable[[], None]] = []
    attacker = None
    variables: Dict[str, str] = {"S": S}
    try:
        try:
            variables = vector_variables(S, vec)
            apply_setup(S, substitute(vec.get("setup", []), variables), variables, teardown)
            policy = substitute(vec.get("policy", {"version": 1, "roots": []}), variables)
            steps = substitute(vec["steps"], variables)
            race = substitute(vec["race"], variables) if "race" in vec else None
            outside = [race[k] for k in RACE_PATH_KEYS if k in race and not inside(S, race[k])] if race else []
            for st in steps:
                outside += [st[k] for k in ("sync",) if k in st and not inside(S, st[k])]
                for c in st.get("prep", []):
                    p = c.get("mkdir") or c.get("file") or c.get("remove")
                    if not inside(S, p):
                        outside.append(p)
            if outside:
                raise SetupError(f"race or prep paths outside the sandbox: {outside}")
        except SetupError as exc:
            result["setup_error"] = str(exc)
            return result
        except Exception as exc:  # noqa: BLE001
            result["setup_error"] = repr(exc)
            return result
        if race is not None:
            stop_file = os.path.join(S, "sync", "stop")
            n = opts.race_xfail_n if xfailed else opts.race_n
            full_repeat = max((st.get("repeat", 1) for st in steps if "sync" in st), default=0)
            for st in steps:
                if "sync" in st:
                    if xfailed:
                        st["repeat"] = max(n, st.get("repeat", 1) if opts.race_n is None else opts.race_n)
                        st["until_file"] = stop_file
                    elif n:
                        st["repeat"] = n
            if xfailed:
                race["stop_file"] = stop_file
            attacker = attackers.start(race)
        umask = int(str(vec["umask"]), 8) if "umask" in vec else None
        t0 = time.monotonic()
        res = run_driver(cmd, {"policy": policy, "steps": steps}, vec.get("timeout", DEFAULT_TIMEOUT), umask, opts.env)
        result["elapsed"] = round(time.monotonic() - t0, 2)
        iterations = 0
        if isinstance(res, list):
            result["raw"] = [{k: (str(v)[:300] if k == "msg" else v) for k, v in r.items()} for r in res]
            if len(res) != len(steps):
                result["fails"].append(f"driver returned {len(res)} results for {len(steps)} steps")
            for i, (st, r) in enumerate(zip(steps, res)):
                if "counts" in r:
                    iterations += r.get("iterations", 0)
                    result["notes"].append(f"step {i} {st['op']}: {r['counts']} {json.dumps(r.get('msgs', {}))[:600]}")
                    continue
                msg = check_expect(st.get("expect"), r)
                shown = st.get("path", "")
                shown = shown[len(S):] if shown.startswith(S) else shown
                if msg:
                    result["fails"].append(f"step {i} {st['op']} {shown}: {msg}")
                elif opts.verbose:
                    result["notes"].append(f"step {i} {st['op']} {shown}: {describe(r)}")
        else:
            result["fails"].append(f"driver: {json.dumps(res, ensure_ascii=True)[:1500]}")
        if attacker is not None:
            stats = attacker.stop()
            result["attacker"] = stats
            result["notes"].append(f"attacker: {stats} driver {result['elapsed']}s")
            if stats.get("error"):
                result["setup_error"] = f"attacker failed: {stats['error']}"
            elif stats["swaps"] == 0 and iterations:
                if stats["blocked"] and iterations < full_repeat:
                    # The attacker is alive but lost every race: against a fast native operation
                    # that removes its target, a shortened run may never see the entry in place.
                    result["notes"].append(f"attacker made no swap in {iterations} iterations "
                                           f"({stats['blocked']} attempts blocked); the full run "
                                           f"({full_repeat} iterations) must swap")
                else:
                    result["setup_error"] = f"attacker made no swap in {iterations} iterations"
            if stats["hits"]:
                result["fails"].append(f"race: the decoy was damaged in {stats['hits']} checks over {iterations} "
                                       f"iterations {stats['damage']}")
            elif xfailed:
                result["notes"].append(f"no hit in {iterations} iterations")
        result["fails"] += check_after(S, substitute(vec.get("after", []), variables))
    finally:
        if attacker is not None:
            attacker.stop()
        for fn in reversed(teardown):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                result["notes"].append(f"teardown failed: {exc!r}")
                if result["setup_error"] is None:
                    result["setup_error"] = f"teardown failed: {exc!r}"
        for command in substitute(vec.get("teardown", []), variables):
            subprocess.run(command, shell=True, cwd=S, capture_output=True)
        try:
            remove_tree(S)
        except OSError as exc:
            result["notes"].append(f"cleanup failed: {exc}")
    return result


# --------------------------------------------------------------------------------------------
# Suite bookkeeping


def load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path: str, value: Any) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def vector_files() -> List[str]:
    return sorted(n for n in os.listdir(VECTOR_DIR) if n.endswith(".json"))


def load_all_vectors() -> Dict[str, List[Dict[str, Any]]]:
    return {name: load_json(os.path.join(VECTOR_DIR, name))["vectors"] for name in vector_files()}


def cmd_write_suite() -> int:
    files = {name: len(vs) for name, vs in load_all_vectors().items()}
    write_json(SUITE_FILE, {
        "$comment": "Vector files of the tier-2 suite and their vector counts (checked by run.py; update with "
                    "python conformance/system/run.py --write-suite after adding vectors on purpose).",
        "files": files,
        "total": sum(files.values()),
    })
    print(f"suite.json: {len(files)} files, {sum(files.values())} vectors")
    return 0


def cmd_xfail_from_logs(logs: List[str], write: bool) -> int:
    xf = load_json(XFAIL_FILE)
    seen: Dict[Tuple[str, str, str], str] = {}
    for path in logs:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        for m in LINE.finditer(text):
            status, lang, plat, vid = m.groups()
            key = (lang, plat, vid)
            # Failed in one job of a platform and passed in another: it must stay listed.
            if seen.get(key) in ("FAIL", "XFAIL"):
                continue
            seen[key] = status
    added = removed = 0
    for (lang, plat, vid), status in sorted(seen.items()):
        if lang not in LANGUAGES:
            continue
        entries = xf.setdefault(lang, {})
        plats = set(entries.get(vid, []))
        if status in ("FAIL", "XFAIL") and plat not in plats:
            plats.add(plat)
            added += 1
        elif status in ("PASS", "XPASS") and plat in plats:
            plats.discard(plat)
            removed += 1
        if plats:
            entries[vid] = sorted(plats)
        else:
            entries.pop(vid, None)
    out: Dict[str, Any] = {"$comment": xf.get("$comment", "")}
    for lang in LANGUAGES:
        out[lang] = dict(sorted(xf.get(lang, {}).items()))
    print(f"expected failures: +{added} -{removed}; total " + ", ".join(f"{lang} {len(out[lang])}" for lang in LANGUAGES))
    if write:
        write_json(XFAIL_FILE, out)
    else:
        print("(dry run; add --write to update expected-failures.json)")
    return 0


def cmd_summary(logs: List[str]) -> int:
    counts: Dict[Tuple[str, str], Dict[str, int]] = {}
    bad: List[str] = []
    for path in logs:
        if not os.path.isfile(path):
            print(f"(no log {path})")
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = LINE.search(line)
                if not m:
                    continue
                status, lang, plat, _vid = m.groups()
                counts.setdefault((plat, lang), dict.fromkeys(STATUSES, 0))[status] += 1
                if status in ("FAIL", "XPASS"):
                    bad.append(line.strip())
    print("| platform | language | " + " | ".join(STATUSES) + " |")
    print("|---|---|" + "---|" * len(STATUSES))
    for (plat, lang), c in sorted(counts.items()):
        print(f"| {plat} | {lang} | " + " | ".join(str(c[s]) for s in STATUSES) + " |")
    if bad:
        print("\nFAIL and XPASS:\n")
        for line in bad[:200]:
            print(f"- `{line}`")
    return 0


def check_casefold_dir(mode: str) -> Optional[str]:
    d = tempfile.mkdtemp(prefix="fsguard-system-probe-")
    try:
        open(os.path.join(d, "CaseProbe"), "w").close()
        if not os.path.exists(os.path.join(d, "caseprobe")):
            return f"--casefold {mode}: the temp directory {tempfile.gettempdir()} is case-sensitive"
        return None
    finally:
        remove_tree(d)


# --------------------------------------------------------------------------------------------
# Main


def skip_reason(vec: Dict[str, Any], lang: str, opts: Options) -> Optional[str]:
    if PLATFORM not in vec.get("platforms", PLATFORMS):
        return "platform (vector runs on " + ",".join(vec["platforms"]) + ")"
    if "langs" in vec and lang not in vec["langs"]:
        return "language (vector runs for " + ",".join(vec["langs"]) + ")"
    nc = vec.get("needs_casefold", False)
    if opts.casefold:
        if not nc:
            return f"not a casefold vector (--casefold {opts.casefold} run)"
        if isinstance(nc, list) and opts.casefold not in nc:
            return f"casefold vector for {','.join(nc)}, not {opts.casefold}"
    elif nc:
        return "needs a case-insensitive TMPDIR (--casefold " + "|".join(nc if isinstance(nc, list) else CASEFOLD_FS) + ")"
    return None


def main(argv: Optional[List[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[attr-defined]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--langs", default=os.environ.get("FSGUARD_SYSTEM_LANGS", ",".join(LANGUAGES)))
    ap.add_argument("--filter", default=os.environ.get("FSGUARD_SYSTEM_FILTER", ""), help="run only ids matching REGEX")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--json", help="write detailed results to this file")
    ap.add_argument("--env", action="append", default=[], help="KEY=VALUE for the driver processes")
    ap.add_argument("--race-n", type=int, default=int(os.environ.get("FSGUARD_SYSTEM_RACE_N") or 0) or None,
                    help="iterations per race vector (default: the vector's repeat, the audit's count)")
    ap.add_argument("--race-xfail-n", type=int, default=int(os.environ.get("FSGUARD_SYSTEM_RACE_XFAIL_N") or 3000),
                    help="iteration budget of race vectors listed as expected failures (stops at the first hit)")
    ap.add_argument("--casefold", choices=CASEFOLD_FS, default=os.environ.get("FSGUARD_SYSTEM_CASEFOLD") or None,
                    help="run the casefold vectors; TMPDIR must be on such a file system")
    ap.add_argument("--xfail-from-logs", nargs="+", metavar="LOG")
    ap.add_argument("--write", action="store_true", help="with --xfail-from-logs: update expected-failures.json")
    ap.add_argument("--summary", nargs="+", metavar="LOG", help="print a Markdown summary of FSGUARD-SYSTEM lines")
    ap.add_argument("--write-suite", action="store_true", help="update suite.json from vectors/")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args(argv)
    if a.xfail_from_logs:
        return cmd_xfail_from_logs(a.xfail_from_logs, a.write)
    if a.summary:
        return cmd_summary(a.summary)
    if a.write_suite:
        return cmd_write_suite()

    opts = Options(a)
    langs = [x for x in a.langs.split(",") if x]
    problems: List[str] = []
    for lang in langs:
        if lang not in LANGUAGES:
            problems.append(f"unknown language {lang!r}")
    if opts.casefold:
        why = check_casefold_dir(opts.casefold)
        if why:
            print(f"FSGUARD-SYSTEM error: {why}", flush=True)
            return 2

    # Every vector file is loaded, also when only some run, so that expected failures can be checked.
    all_vectors = load_all_vectors()
    ids: Dict[str, str] = {}
    for name, vs in all_vectors.items():
        for v in vs:
            vid = v.get("id") if isinstance(v, dict) else None
            if vid in ids:
                problems.append(f"duplicate vector id {vid} in {name} and {ids[vid]}")
            ids[str(vid)] = name
    xfail = load_json(XFAIL_FILE)
    for lang, entries in xfail.items():
        if lang == "$comment":
            continue
        if lang not in LANGUAGES:
            problems.append(f"expected-failures.json: unknown language {lang!r}")
            continue
        for vid, plats in entries.items():
            if vid not in ids:
                problems.append(f"expected-failures.json: {lang} lists unknown vector {vid}")
            if not isinstance(plats, list) or set(plats) - set(PLATFORMS) or plats != sorted(plats):
                problems.append(f"expected-failures.json: {lang} {vid}: platforms must be a sorted list of {PLATFORMS}")

    explicit = [os.path.abspath(f) for f in a.files]
    if explicit:
        run_files = [(os.path.basename(f), load_json(f)["vectors"]) if os.path.dirname(f) != VECTOR_DIR
                     else (os.path.basename(f), all_vectors[os.path.basename(f)]) for f in explicit]
    else:
        run_files = list(all_vectors.items())
    suite = load_json(SUITE_FILE)
    count_check = not a.filter
    if count_check:
        if not explicit and set(all_vectors) != set(suite["files"]):
            problems.append(f"vector files {sorted(all_vectors)} differ from suite.json {sorted(suite['files'])}")
        for f, (name, vs) in zip(explicit or [os.path.join(VECTOR_DIR, n) for n in all_vectors], run_files):
            if os.path.dirname(f) == VECTOR_DIR and suite["files"].get(name) != len(vs):
                problems.append(f"{name} has {len(vs)} vectors, suite.json says {suite['files'].get(name)}")
    else:
        print(f"FSGUARD-SYSTEM note: filter {a.filter!r} active, count checks skipped", flush=True)

    caps = Capabilities()
    drivers = {lang: driver_command(lang) for lang in langs}
    totals = dict.fromkeys(STATUSES, 0)
    outcomes = 0
    expected_outcomes = 0
    results = []

    def emit(status: str, lang: str, vid: str, reason: str = "", details: Optional[List[str]] = None) -> None:
        nonlocal outcomes
        totals[status] += 1
        outcomes += 1
        line = f"FSGUARD-SYSTEM {status} {lang} {PLATFORM} {vid}"
        if reason:
            line += " " + " ".join(reason.split())[:400]
        print(line, flush=True)
        for d in details or []:
            print("       " + d, flush=True)

    for name, vectors in run_files:
        for vec in vectors:
            vid = vec.get("id", "<no id>") if isinstance(vec, dict) else "<no id>"
            if a.filter and not re.search(a.filter, str(vid)):
                continue
            expected_outcomes += len(langs)
            invalid = validate_vector(vec)
            for lang in langs:
                if invalid:
                    emit("FAIL", lang, vid, "unsupported vector feature: " + "; ".join(invalid))
                    continue
                why = skip_reason(vec, lang, opts)
                if why:
                    emit("SKIP", lang, vid, why)
                    continue
                missing = []
                for cap in sorted(implied_requirements(vec)):
                    ok, reason = caps.have(cap)
                    if not ok:
                        missing.append((cap, reason))
                if missing:
                    cap, reason = missing[0]
                    if opts.strict and cap in CI_CAPABILITIES[PLATFORM]:
                        emit("FAIL", lang, vid, f"capability {cap} is required in CI: {reason}")
                    else:
                        emit("SKIP", lang, vid, f"capability {cap} unavailable: {reason}")
                    continue
                cmd, why_not = drivers[lang]
                if cmd is None:
                    emit("FAIL" if opts.strict else "SKIP", lang, vid, why_not)
                    continue
                xfailed = PLATFORM in xfail.get(lang, {}).get(vid, [])
                r = run_vector(vec, lang, cmd, opts, xfailed)
                results.append(r)
                notes = [". " + n for n in r["notes"]]
                if r["setup_error"]:
                    emit("FAIL", lang, vid, "setup: " + r["setup_error"], ["- " + f for f in r["fails"]] + notes)
                elif r["fails"]:
                    emit("XFAIL" if xfailed else "FAIL", lang, vid, r["fails"][0],
                         ["- " + f for f in r["fails"]] + (notes if not xfailed or opts.verbose else []))
                else:
                    if xfailed and "race" in vec:
                        # No hit in thousands of tries does not prove a race closed, and a flaky
                        # XPASS would turn CI red at random; the entry goes when the fix lands.
                        emit("XFAIL", lang, vid, "race not reproduced in this run (listed; remove the entry with the fix)", notes)
                    elif xfailed:
                        emit("XPASS", lang, vid, "listed in expected-failures.json but passed", notes)
                    else:
                        emit("PASS", lang, vid, "", notes if opts.verbose else [])

    if count_check and outcomes != expected_outcomes:
        problems.append(f"{outcomes} outcomes for {expected_outcomes} (vector, language) pairs")
    for p in problems:
        print(f"FSGUARD-SYSTEM error: {p}", flush=True)
    print("FSGUARD-SYSTEM summary: " + ", ".join(f"{s} {totals[s]}" for s in STATUSES)
          + f" ({PLATFORM}{', casefold ' + opts.casefold if opts.casefold else ''}; strict {'on' if opts.strict else 'off'})",
          flush=True)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)
    return 1 if (totals["FAIL"] or totals["XPASS"] or problems) else 0


if __name__ == "__main__":
    sys.exit(main())
