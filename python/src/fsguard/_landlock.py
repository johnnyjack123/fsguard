"""Linux Landlock: a coarse kernel-enforced copy of the policy (spec section 11)."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from collections.abc import Iterable

from ._types import Perm, SandboxStatus

assert sys.platform == "linux"

_SYS_CREATE_RULESET = 444
_SYS_ADD_RULE = 445
_SYS_RESTRICT_SELF = 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
REFER = 1 << 13
TRUNCATE = 1 << 14
_FILE_RIGHTS = WRITE_FILE | READ_FILE | TRUNCATE


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _rights(perms: Perm) -> int:
    rights = 0
    if perms & Perm.READ:
        rights |= READ_FILE | READ_DIR
    if perms & Perm.CREATE:
        # Landlock checks writing into a new file as WRITE_FILE, and the atomic write renames its
        # temp file away, which counts as REMOVE_FILE. Without both, create-only roots are unusable.
        rights |= MAKE_REG | MAKE_DIR | WRITE_FILE | REMOVE_FILE
    if perms & Perm.MODIFY:
        # An atomic replace creates a temp file (MAKE_REG) and removes the old entry, which
        # Landlock checks as REMOVE_FILE.
        rights |= WRITE_FILE | TRUNCATE | REMOVE_FILE | MAKE_REG
    if perms & Perm.DELETE:
        rights |= REMOVE_FILE | REMOVE_DIR
    if perms & Perm.RENAME:
        rights |= REFER | REMOVE_FILE | REMOVE_DIR
    return rights


def apply(rules: Iterable[tuple[str, bool, Perm]], restrict_reads: bool) -> SandboxStatus:
    """Restrict the calling thread and its future children to ``rules`` (path, is_file, perms)."""
    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    abi = syscall(
        ctypes.c_long(_SYS_CREATE_RULESET),
        None,
        ctypes.c_size_t(0),
        ctypes.c_uint32(_CREATE_RULESET_VERSION),
    )
    if abi < 0:
        err = ctypes.get_errno()
        reason = "Landlock is not supported by this kernel"
        if err == errno.EOPNOTSUPP:
            reason = "Landlock is disabled in this kernel"
        return SandboxStatus(False, 0, reason)
    handled = WRITE_FILE | MAKE_REG | MAKE_DIR | REMOVE_FILE | REMOVE_DIR
    if abi >= 2:
        handled |= REFER
    if abi >= 3:
        handled |= TRUNCATE
    if restrict_reads:
        handled |= READ_FILE | READ_DIR
    attr = _RulesetAttr(handled)
    ruleset = syscall(
        ctypes.c_long(_SYS_CREATE_RULESET),
        ctypes.byref(attr),
        ctypes.c_size_t(ctypes.sizeof(attr)),
        ctypes.c_uint32(0),
    )
    if ruleset < 0:
        err = ctypes.get_errno()
        return SandboxStatus(False, int(abi), f"landlock_create_ruleset failed: {os.strerror(err)}")
    try:
        all_rules = [*rules, (os.devnull, True, Perm.READ | Perm.MODIFY)]
        for path, is_file, perms in all_rules:
            allowed = _rights(perms) & handled
            if is_file:
                allowed &= _FILE_RIGHTS
            if not allowed:
                continue
            try:
                fd = os.open(path, getattr(os, "O_PATH", 0) | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                beneath = _PathBeneath(allowed, fd)
                res = syscall(
                    ctypes.c_long(_SYS_ADD_RULE),
                    ctypes.c_int(ruleset),
                    ctypes.c_int(_RULE_PATH_BENEATH),
                    ctypes.byref(beneath),
                    ctypes.c_uint32(0),
                )
                if res < 0:
                    err = ctypes.get_errno()
                    return SandboxStatus(
                        False, int(abi), f"landlock_add_rule({path!r}) failed: {os.strerror(err)}"
                    )
            finally:
                os.close(fd)
        prctl = libc.prctl
        if prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            return SandboxStatus(False, int(abi), f"PR_SET_NO_NEW_PRIVS failed: {os.strerror(err)}")
        restricted = syscall(
            ctypes.c_long(_SYS_RESTRICT_SELF), ctypes.c_int(ruleset), ctypes.c_uint32(0)
        )
        if restricted < 0:
            err = ctypes.get_errno()
            return SandboxStatus(
                False, int(abi), f"landlock_restrict_self failed: {os.strerror(err)}"
            )
    finally:
        os.close(ruleset)
    return SandboxStatus(True, int(abi), "")
