"""Validation and variable expansion for policy documents (spec section 10.7)."""

from __future__ import annotations

import difflib
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ._paths import IS_WINDOWS, check_deny_syntax
from ._types import Perm, parse_perms


class PolicyInvalid(Exception):
    """Internal: the document does not match the schema."""


_TOP_KEYS = {
    "$schema",
    "version",
    "roots",
    "deny",
    "max_delete_files",
    "max_delete_bytes",
    "require_marker",
    "marker_id",
    "dry_run",
    "trash_dir",
    "temp",
}
_ROOT_KEYS = {
    "path",
    "name",
    "perms",
    "deny",
    "quota_bytes",
    "create",
    "backup",
    "allow_filesystem_root",
}
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
MARKER_ID = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
MAX_INT = (1 << 53) - 1


@dataclass
class RootSpec:
    path: str
    perms: Perm
    name: str | None = None
    deny: list[str] = field(default_factory=list)
    quota_bytes: int | None = None
    create: bool = False
    backup: bool = False
    allow_filesystem_root: bool = False


@dataclass
class PolicySpec:
    roots: list[RootSpec]
    deny: list[str] = field(default_factory=list)
    max_delete_files: int | None = None
    max_delete_bytes: int | None = None
    require_marker: bool | None = None
    marker_id: str | None = None
    dry_run: bool | None = None
    trash_dir: str | None = None
    temp: bool = False


def _temp_dir() -> str:
    if IS_WINDOWS:
        import ctypes

        buf = ctypes.create_unicode_buffer(1024)
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined,unused-ignore]
        n = kernel32.GetTempPathW(len(buf), buf)
        if n == 0 or n > len(buf):
            raise PolicyInvalid("GetTempPathW failed")
        value: str = buf.value
        return value[:-1] if value.endswith("\\") and len(value) > 3 else value
    env_value = os.environ.get("TMPDIR")
    return env_value if env_value else "/tmp"


def _builtin(name: str) -> str | None:
    env = os.environ
    if name == "HOME":
        return env.get("USERPROFILE" if IS_WINDOWS else "HOME")
    if name == "TEMP":
        return _temp_dir()
    if name == "CWD":
        try:
            return os.getcwd()
        except OSError as exc:
            raise PolicyInvalid(f"no current directory: {exc}") from None
    if IS_WINDOWS:
        if name in ("APPDATA", "LOCALAPPDATA", "PROGRAMDATA"):
            return env.get(name)
        return None
    defaults = {
        "XDG_CONFIG_HOME": (".config",),
        "XDG_DATA_HOME": (".local", "share"),
        "XDG_CACHE_HOME": (".cache",),
        "XDG_STATE_HOME": (".local", "state"),
    }
    if name not in defaults:
        return None
    value = env.get(name)
    if value and value.startswith("/"):
        return value
    home = env.get("HOME")
    if not home:
        return None
    return "/".join([home.rstrip("/"), *defaults[name]])


def _check_value(name: str, value: str) -> str:
    if value == "":
        raise PolicyInvalid(f"variable {name!r} is empty")
    if "\0" in value:
        raise PolicyInvalid(f"variable {name!r} contains NUL")
    seps = r"[\\/]" if IS_WINDOWS else "/"
    if ".." in re.split(seps, value):
        raise PolicyInvalid(f"variable {name!r} contains a '..' component")
    return value


def expand(value: str, variables: Mapping[str, str]) -> str:
    """Expand ``${NAME}`` and ``${env:NAME}`` once; every problem is :class:`PolicyInvalid`."""
    out: list[str] = []
    i = 0
    while True:
        j = value.find("${", i)
        if j < 0:
            out.append(value[i:])
            return "".join(out)
        out.append(value[i:j])
        k = value.find("}", j + 2)
        if k < 0:
            raise PolicyInvalid("'${' without a closing '}'")
        name = value[j + 2 : k]
        if name.startswith("env:"):
            env_name = name[4:]
            if not _NAME.match(env_name):
                raise PolicyInvalid(f"invalid variable name {name!r}")
            env_value = os.environ.get(env_name)
            if env_value is None:
                raise PolicyInvalid(f"environment variable {env_name!r} is not set")
            out.append(_check_value(name, env_value))
        else:
            if not _NAME.match(name):
                raise PolicyInvalid(f"invalid variable name {name!r}")
            found: object
            found = variables[name] if name in variables else _builtin(name)
            if found is None:
                raise PolicyInvalid(f"unknown or unset variable {name!r}")
            if not isinstance(found, str):
                raise PolicyInvalid(f"variable {name!r} is not a string")
            out.append(_check_value(name, found))
        i = k + 1


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _deny_list(v: object, what: str) -> list[str]:
    if not isinstance(v, list):
        raise PolicyInvalid(f"{what} must be a list of patterns")
    for item in v:
        problem = check_deny_syntax(item)
        if problem:
            raise PolicyInvalid(f"{what}: {problem}")
    return list(v)


def _non_negative(v: object, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0 or v > MAX_INT:
        raise PolicyInvalid(f"{what} must be an integer from 0 to 2^53 - 1")
    return v


def _bool(v: object, what: str) -> bool:
    if not isinstance(v, bool):
        raise PolicyInvalid(f"{what} must be true or false")
    return v


def _string(v: object, what: str) -> str:
    if not isinstance(v, str) or not v:
        raise PolicyInvalid(f"{what} must be a non-empty string")
    if "\0" in v:
        raise PolicyInvalid(f"{what} contains NUL")
    return v


def _perms(v: object) -> Perm:
    if isinstance(v, str):
        if v not in ("read-only", "read-write"):
            raise PolicyInvalid(f"perms {v!r} is neither 'read-only', 'read-write' nor a list")
        return parse_perms(v)
    if isinstance(v, list):
        if not all(isinstance(x, str) for x in v) or len(set(v)) != len(v):
            raise PolicyInvalid("perms must be a list of unique permission names")
        if any(x in ("read-only", "read-write") for x in v):
            raise PolicyInvalid("perms lists permission names, not presets")
        try:
            return parse_perms(v)
        except ValueError as exc:
            raise PolicyInvalid(str(exc)) from None
    raise PolicyInvalid("perms must be 'read-only', 'read-write' or a list of names")


def _is_absolute(path: str) -> bool:
    if IS_WINDOWS:
        return bool(re.match(r"[A-Za-z]:[\\/]", path)) or path[:1] in ("\\", "/")
    return path.startswith("/")


def _resolve(path: str, base_dir: str | None, what: str) -> str:
    if path == "":
        raise PolicyInvalid(f"{what} is empty after expansion")
    # Rooted and drive-relative Windows forms stay as they are: the guard reports them.
    if _is_absolute(path) or (IS_WINDOWS and re.match(r"[A-Za-z]:", path)):
        return path
    if base_dir is None:
        raise PolicyInvalid(
            f"{what} {path!r} is relative; without a policy file only absolute paths are allowed"
        )
    return os.path.join(base_dir, path)


def parse_root(
    raw: object, variables: Mapping[str, str], base_dir: str | None, index: int | str = ""
) -> RootSpec:
    if not isinstance(raw, dict):
        raise PolicyInvalid(f"root {index} must be an object")
    unknown = set(raw) - _ROOT_KEYS
    if unknown:
        raise PolicyInvalid(f"root {index}: unknown keys {sorted(unknown)}")
    if "path" not in raw:
        raise PolicyInvalid(f"root {index}: path is missing")
    path = _string(raw["path"], f"root {index}: path")
    spec = RootSpec(
        path=_resolve(expand(path, variables), base_dir, f"root {index}: path"), perms=Perm.READ
    )
    if "perms" in raw:
        spec.perms = _perms(raw["perms"])
    if "name" in raw:
        spec.name = _string(raw["name"], f"root {index}: name")
    if "deny" in raw:
        spec.deny = _deny_list(raw["deny"], f"root {index}: deny")
    if "quota_bytes" in raw:
        spec.quota_bytes = _non_negative(raw["quota_bytes"], f"root {index}: quota_bytes")
    if "create" in raw:
        spec.create = _bool(raw["create"], f"root {index}: create")
    if "backup" in raw:
        spec.backup = _bool(raw["backup"], f"root {index}: backup")
    if "allow_filesystem_root" in raw:
        spec.allow_filesystem_root = _bool(
            raw["allow_filesystem_root"], f"root {index}: allow_filesystem_root"
        )
    return spec


def _check_variables(variables: object) -> None:
    """Every variable must be a string, used or not (Appendix A).

    A dict of settings passed in their place, such as ``{"dry_run": True}``, would otherwise be
    ignored; settings belong in the policy document.
    """
    if not isinstance(variables, Mapping):
        raise PolicyInvalid("the variables must be a mapping of strings")
    for name, value in variables.items():
        if not isinstance(name, str) or not isinstance(value, str):
            hint = ""
            if isinstance(name, str):
                close = difflib.get_close_matches(name, sorted(_TOP_KEYS), n=1)
                hint = f" (did you mean the policy key {close[0]!r}?)" if close else ""
            raise PolicyInvalid(
                f"variable {name!r} is not a string; settings belong in the policy document{hint}"
            )


def parse_policy(doc: Any, variables: Mapping[str, str], base_dir: str | None) -> PolicySpec:
    """Validate ``doc`` against the policy schema and expand variables."""
    _check_variables(variables)
    if not isinstance(doc, dict):
        raise PolicyInvalid("the policy must be a JSON object")
    unknown = set(doc) - _TOP_KEYS
    if unknown:
        raise PolicyInvalid(f"unknown keys {sorted(unknown)}")
    if "$schema" in doc and not isinstance(doc["$schema"], str):
        raise PolicyInvalid("$schema must be a string")
    version = doc.get("version")
    if not _is_int(version) or version != 1:
        raise PolicyInvalid("version must be 1")
    if "roots" not in doc:
        raise PolicyInvalid("roots is missing")
    roots = doc["roots"]
    if not isinstance(roots, list):
        raise PolicyInvalid("roots must be a list")
    spec = PolicySpec(roots=[parse_root(r, variables, base_dir, i) for i, r in enumerate(roots)])
    names = [r.name for r in spec.roots if r.name is not None]
    if len(set(names)) != len(names):
        raise PolicyInvalid("root names must be unique")
    if "deny" in doc:
        spec.deny = _deny_list(doc["deny"], "deny")
    if "max_delete_files" in doc:
        spec.max_delete_files = _non_negative(doc["max_delete_files"], "max_delete_files")
    if "max_delete_bytes" in doc:
        spec.max_delete_bytes = _non_negative(doc["max_delete_bytes"], "max_delete_bytes")
    if "require_marker" in doc:
        spec.require_marker = _bool(doc["require_marker"], "require_marker")
    if "marker_id" in doc:
        marker_id = doc["marker_id"]
        if not isinstance(marker_id, str) or not MARKER_ID.match(marker_id):
            raise PolicyInvalid("marker_id must be 1 to 64 characters from A-Z a-z 0-9 . _ -")
        spec.marker_id = marker_id
    if "dry_run" in doc:
        spec.dry_run = _bool(doc["dry_run"], "dry_run")
    if "trash_dir" in doc:
        trash = _string(doc["trash_dir"], "trash_dir")
        spec.trash_dir = _resolve(expand(trash, variables), base_dir, "trash_dir")
    if "temp" in doc:
        spec.temp = _bool(doc["temp"], "temp")
    return spec
