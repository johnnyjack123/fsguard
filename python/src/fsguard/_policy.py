"""Validation and variable expansion for policy documents (spec section 10.7)."""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ._paths import IS_WINDOWS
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
    "dry_run",
    "trash_dir",
    "temp",
}
_ROOT_KEYS = {"path", "name", "perms", "deny", "quota_bytes", "create", "backup"}
_VAR = re.compile(r"\$\{([^}]*)\}")


@dataclass
class RootSpec:
    path: str
    perms: Perm
    name: str | None = None
    deny: list[str] = field(default_factory=list)
    quota_bytes: int | None = None
    create: bool = False
    backup: bool = False


@dataclass
class PolicySpec:
    roots: list[RootSpec]
    deny: list[str] = field(default_factory=list)
    max_delete_files: int | None = None
    max_delete_bytes: int | None = None
    require_marker: bool | None = None
    dry_run: bool | None = None
    trash_dir: str | None = None
    temp: bool = False


def _builtin_vars() -> dict[str, str]:
    home = os.path.expanduser("~")
    out = {"HOME": home, "TEMP": tempfile.gettempdir(), "CWD": os.getcwd()}
    if IS_WINDOWS:
        for name in ("APPDATA", "LOCALAPPDATA", "PROGRAMDATA"):
            value = os.environ.get(name)
            if value:
                out[name] = value
    else:
        defaults = {
            "XDG_CONFIG_HOME": os.path.join(home, ".config"),
            "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
            "XDG_CACHE_HOME": os.path.join(home, ".cache"),
            "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
        }
        for name, default in defaults.items():
            out[name] = os.environ.get(name) or default
    return out


def expand(value: str, variables: Mapping[str, str]) -> str:
    """Expand ``${NAME}`` and ``${env:NAME}``; unknown or unset variables are errors."""
    builtins: dict[str, str] | None = None

    def repl(m: re.Match[str]) -> str:
        nonlocal builtins
        name = m.group(1)
        if name.startswith("env:"):
            env_name = name[4:]
            env_value = os.environ.get(env_name)
            if env_value is None:
                raise PolicyInvalid(f"environment variable {env_name!r} is not set")
            return env_value
        if name in variables:
            return str(variables[name])
        if builtins is None:
            builtins = _builtin_vars()
        if name in builtins:
            return builtins[name]
        raise PolicyInvalid(f"unknown variable {name!r}")

    return _VAR.sub(repl, value)


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _str_list(v: object, what: str) -> list[str]:
    if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
        raise PolicyInvalid(f"{what} must be a list of non-empty strings")
    return list(v)


def _non_negative(v: object, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise PolicyInvalid(f"{what} must be a non-negative integer")
    return v


def _bool(v: object, what: str) -> bool:
    if not isinstance(v, bool):
        raise PolicyInvalid(f"{what} must be true or false")
    return v


def _perms(v: object) -> Perm:
    if isinstance(v, str):
        if v not in ("read-only", "read-write"):
            raise PolicyInvalid(f"perms {v!r} is neither 'read-only', 'read-write' nor a list")
        return parse_perms(v)
    if isinstance(v, list):
        if len(set(map(str, v))) != len(v) or not all(isinstance(x, str) for x in v):
            raise PolicyInvalid("perms must be a list of unique permission names")
        try:
            return parse_perms(v)
        except ValueError as exc:
            raise PolicyInvalid(str(exc)) from None
    raise PolicyInvalid("perms must be 'read-only', 'read-write' or a list of names")


def _resolve(path: str, base_dir: str) -> str:
    # Rooted and drive-relative forms are left for the guard to reject or accept.
    if path.startswith("/") or (
        IS_WINDOWS and (path.startswith("\\") or re.match(r"[A-Za-z]:", path))
    ):
        return path
    return os.path.join(base_dir, path)


def parse_root(
    raw: object, variables: Mapping[str, str], base_dir: str, index: int | str = ""
) -> RootSpec:
    if not isinstance(raw, dict):
        raise PolicyInvalid(f"root {index} must be an object")
    unknown = set(raw) - _ROOT_KEYS
    if unknown:
        raise PolicyInvalid(f"root {index}: unknown keys {sorted(unknown)}")
    path = raw.get("path")
    if not isinstance(path, str) or not path:
        raise PolicyInvalid(f"root {index}: path must be a non-empty string")
    spec = RootSpec(path=_resolve(expand(path, variables), base_dir), perms=Perm.READ)
    if "perms" in raw:
        spec.perms = _perms(raw["perms"])
    if "name" in raw:
        name = raw["name"]
        if not isinstance(name, str) or not name:
            raise PolicyInvalid(f"root {index}: name must be a non-empty string")
        spec.name = name
    if "deny" in raw:
        spec.deny = _str_list(raw["deny"], f"root {index}: deny")
    if "quota_bytes" in raw:
        spec.quota_bytes = _non_negative(raw["quota_bytes"], f"root {index}: quota_bytes")
    if "create" in raw:
        spec.create = _bool(raw["create"], f"root {index}: create")
    if "backup" in raw:
        spec.backup = _bool(raw["backup"], f"root {index}: backup")
    return spec


def parse_policy(doc: Any, variables: Mapping[str, str], base_dir: str) -> PolicySpec:
    """Validate ``doc`` against the policy schema and expand variables."""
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
    roots = doc.get("roots")
    if not isinstance(roots, list):
        raise PolicyInvalid("roots must be a list")
    spec = PolicySpec(roots=[parse_root(r, variables, base_dir, i) for i, r in enumerate(roots)])
    if "deny" in doc:
        spec.deny = _str_list(doc["deny"], "deny")
    if "max_delete_files" in doc:
        spec.max_delete_files = _non_negative(doc["max_delete_files"], "max_delete_files")
    if "max_delete_bytes" in doc:
        spec.max_delete_bytes = _non_negative(doc["max_delete_bytes"], "max_delete_bytes")
    if "require_marker" in doc:
        spec.require_marker = _bool(doc["require_marker"], "require_marker")
    if "dry_run" in doc:
        spec.dry_run = _bool(doc["dry_run"], "dry_run")
    if "trash_dir" in doc:
        trash = doc["trash_dir"]
        if not isinstance(trash, str) or not trash:
            raise PolicyInvalid("trash_dir must be a non-empty string")
        spec.trash_dir = _resolve(expand(trash, variables), base_dir)
    if "temp" in doc:
        spec.temp = _bool(doc["temp"], "temp")
    return spec
