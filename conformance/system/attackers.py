"""Concurrent attackers for the race vectors, and a helper for unusual reparse points.

Ported from the file-system audit of fsguard 0.1.0. Every attacker only renames entries and
creates or removes links inside the vector's sandbox; it never deletes or writes regular files
outside the decoy it restores, so damage found in a decoy afterwards was done by the guard.
"""

from __future__ import annotations

import ctypes
import os
import random
import struct
import sys
import threading
import time

IS_WIN = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"


# --------------------------------------------------------------------------------------------
# Windows: mount-point reparse points with arbitrary NT targets (junctions to \??\Volume{GUID}\…)


def make_mount_point(link: str, nt_target: str) -> None:
    """Create a directory with an IO_REPARSE_TAG_MOUNT_POINT whose substitute name is nt_target.

    `mklink /J` only accepts DOS paths, and a volume mount point (mountvol) needs administrator
    rights, but the same reparse data with a \\??\\Volume{GUID}\\… target can be set by any user
    who owns the directory.
    """
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                    wintypes.LPVOID]
    os.mkdir(link)
    # GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    h = k32.CreateFileW(link, 0x40000000, 0, None, 3, 0x02000000 | 0x00200000, None)
    if h == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        sub = nt_target.encode("utf-16-le")
        prn = b""
        path_buffer = sub + b"\0\0" + prn + b"\0\0"
        data = struct.pack("<HHHH", 0, len(sub), len(sub) + 2, len(prn)) + path_buffer
        buf = struct.pack("<IHH", 0xA0000003, len(data), 0) + data
        out = wintypes.DWORD()
        # FSCTL_SET_REPARSE_POINT
        if not k32.DeviceIoControl(h, 0x000900A4, buf, len(buf), None, 0, ctypes.byref(out), None):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        k32.CloseHandle(h)


def _junction(target: str, link: str) -> None:
    import _winapi

    _winapi.CreateJunction(target, link)


# --------------------------------------------------------------------------------------------
# Atomic exchange on Linux and macOS


def _exchange_fn():
    libc = ctypes.CDLL(None, use_errno=True)
    if IS_LINUX:
        nr = {"x86_64": 316, "aarch64": 276}.get(os.uname().machine, 316)

        def ex(a: bytes, b: bytes) -> int:
            return libc.syscall(nr, -100, a, -100, b, 2)  # renameat2(AT_FDCWD, …, RENAME_EXCHANGE)

        return ex
    if IS_MAC:
        f = libc.renamex_np
        f.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]

        def ex(a: bytes, b: bytes) -> int:
            return f(a, b, 0x2)  # RENAME_SWAP

        return ex
    return None


def _snapshot(d: str) -> dict:
    snap = {}
    for dp, dn, fn in os.walk(d):
        for n in dn:
            snap[os.path.relpath(os.path.join(dp, n), d)] = None
        for n in fn:
            p = os.path.join(dp, n)
            if os.path.islink(p):
                snap[os.path.relpath(p, d)] = b"<link>"
                continue
            with open(p, "rb") as f:
                snap[os.path.relpath(p, d)] = f.read()
    return snap


def _remove_nofollow(p: str) -> None:
    st = os.lstat(p)
    attrs = getattr(st, "st_file_attributes", 0)
    if os.path.isdir(p) and not os.path.islink(p) and not attrs & 0x400:
        for n in os.listdir(p):
            _remove_nofollow(os.path.join(p, n))
        os.rmdir(p)
    elif IS_WIN and attrs & 0x10:
        os.rmdir(p)  # directory link or junction: removes the link only
    else:
        if IS_WIN and attrs & 0x1:
            os.chmod(p, 0o666)
        os.unlink(p)


class Attacker:
    def __init__(self, spec: dict) -> None:
        self.spec = spec
        self.stop_flag = threading.Event()
        self.stats: dict = {"swaps": 0, "blocked": 0, "iterations_checked": 0, "hits": 0, "damage": {}}
        self.decoy = spec.get("decoy_root")
        self.pristine = _snapshot(self.decoy) if self.decoy else None
        self.sync = spec.get("sync")
        self.stop_file = spec.get("stop_file")
        self.ex = None
        self.acked = None  # the pause flag acknowledged last, until the driver removes it
        self.threads = [threading.Thread(target=self.loop, daemon=True)]
        self.stopped = False

    def start(self) -> "Attacker":
        for t in self.threads:
            t.start()
        return self

    def stop(self) -> dict:
        if not self.stopped:
            self.stopped = True
            self.stop_flag.set()
            for t in self.threads:
                t.join(timeout=30)
            if any(t.is_alive() for t in self.threads):
                self.stats["error"] = "attacker thread did not stop"
            try:
                self.restore()
            except OSError as exc:
                self.stats.setdefault("error", f"restore failed: {exc!r}")
            self.check_decoy(final=True)
        return self.stats

    # Compares the decoy with its first state, counts damage and puts it back.
    def check_decoy(self, final: bool = False) -> None:
        if not self.decoy:
            return
        self.stats["iterations_checked"] += 1
        now = {}
        try:
            now = _snapshot(self.decoy)
        except OSError:
            pass
        kinds = set()
        for k, v in self.pristine.items():
            if k not in now:
                kinds.add("deleted")
            elif now[k] != v:
                kinds.add("modified")
        for k in now:
            if k not in self.pristine:
                kinds.add("created")
        if not kinds:
            return
        self.stats["hits"] += 1
        samples = self.stats.setdefault("samples", [])
        if len(samples) < 5:
            # Audit branch: what the decoy holds now, to tell a write of the victim from the prep.
            changed = {k: repr(now.get(k))[:60] for k in self.pristine if now.get(k) != self.pristine[k]}
            samples.append({"at": self.acked, "final": final, "changed": changed})
        for kd in kinds:
            self.stats["damage"][kd] = self.stats["damage"].get(kd, 0) + 1
        if self.stop_file and not os.path.exists(self.stop_file):
            # Expected-failure runs stop at the first hit: one hit is the proof.
            open(self.stop_file, "w").close()
        if final:
            return
        for k in sorted(now, key=len, reverse=True):
            if k not in self.pristine:
                try:
                    _remove_nofollow(os.path.join(self.decoy, k))
                except OSError:
                    pass
        for k, v in sorted(self.pristine.items(), key=lambda kv: len(kv[0])):
            p = os.path.join(self.decoy, k)
            if v is None:
                os.makedirs(p, exist_ok=True)
            elif now.get(k) != v:
                if os.path.lexists(p):
                    _remove_nofollow(p)
                with open(p, "wb") as f:
                    f.write(v)

    def _first_pause_seen(self) -> bool:
        try:
            return any(n.startswith("pause.") for n in os.listdir(self.sync))
        except OSError:
            return False

    # The driver creates pause.<i> before iteration i and waits for paused.<i>.
    def paused(self) -> bool:
        if not self.sync:
            return False
        try:
            names = os.listdir(self.sync)
        except OSError:
            return False
        flags = [n for n in names if n.startswith("pause.")]
        if self.acked is not None and self.acked not in flags:
            self.acked = None
        if not flags:
            return False
        name = max(flags, key=lambda n: int(n.split(".")[1]))
        if name == self.acked:
            return False  # resumed; the driver removes pause.<i> right after paused.<i>
        flag = os.path.join(self.sync, name)
        ack = flag.replace("pause.", "paused.")
        t0 = time.perf_counter()
        self.restore()
        self.check_decoy()
        # Created under another name and renamed: a driver that sees paused.<i> while it is still
        # open could not delete it.
        open(ack + ".tmp", "w").close()
        os.replace(ack + ".tmp", ack)
        self.acked = name
        self.stats["ack_ms_max"] = max(self.stats.get("ack_ms_max", 0), round((time.perf_counter() - t0) * 1000, 1))
        # Every driver resumes by removing paused.<i>, then pause.<i>, and runs its operation
        # right after. Wait for the first removal (or the second, should the first fail) and spin
        # instead of sleeping: a fast native operation that removes the attacked entry
        # (delete_file, delete_tree of the parent) finishes within a timer tick on Windows, and a
        # full run would then never swap. Poll the directory, not the files: opening a file while
        # the driver deletes it can make the delete fail on Windows.
        ack_name = os.path.basename(ack)
        while not self.stop_flag.is_set():
            try:
                now = os.listdir(self.sync)
            except OSError:
                break
            if ack_name not in now or name not in now:
                break
        return True

    def loop(self) -> None:
        try:
            kind = self.spec["kind"]
            if kind == "swap_dir":
                self.run_swaps(self.spec["dir"])
            elif kind == "swap_file":
                self.run_swaps(self.spec["file"])
            else:
                raise ValueError(f"unknown attacker kind {kind!r}")
        except Exception as exc:  # noqa: BLE001
            # A dead attacker would let the vector pass without a single swap.
            self.stats["error"] = repr(exc)

    # The link is created once; a swap is two renames there and two back, which is far faster
    # than creating a junction each time.
    def _make_links(self) -> None:
        k = self.spec["kind"]
        if k == "swap_dir":
            lnk, target = self._aside(self.spec["dir"])[1], self.spec["decoy"]
            if not os.path.lexists(lnk):
                if IS_WIN and self.spec.get("link", "junction") == "junction":
                    _junction(target, lnk)
                else:
                    os.symlink(target, lnk, target_is_directory=True)
        else:
            lnk, target = self._aside(self.spec["file"])[1], self.spec["decoy_file"]
            if not os.path.lexists(lnk):
                if self.spec.get("link") == "hardlink":
                    os.link(target, lnk)
                else:
                    os.symlink(target, lnk)

    # Where the real entry and the link wait while not in place: a stash folder outside the
    # victim's tree (same volume), so a delete_tree of the parent never sees them.
    def _aside(self, d: str) -> tuple:
        stash = self.spec.get("stash")
        if stash:
            n = os.path.basename(d)
            return os.path.join(stash, n + ".real"), os.path.join(stash, n + ".lnk")
        return d + ".real", d + ".lnk"

    def _cycle(self, d: str, fresh: bool = False) -> None:
        real, lnk = self._aside(d)
        # fresh: paused() has just restored the entry and made the link; checking again would
        # cost the time the swap right after a resume has.
        if not fresh and not os.path.lexists(lnk) and not os.path.lexists(real):
            try:
                self._make_links()  # the victim may have deleted it (delete_tree of the parent)
            except OSError:
                pass
        hold = self.spec.get("hold_us", 0) / 1e6
        if self.ex is not None:
            if not fresh and os.path.lexists(lnk) and not self._is_link(lnk):
                self.restore()
            a, b = os.fsencode(d), os.fsencode(lnk)
            if self.ex(a, b) != 0:
                self.stats["blocked"] += 1
                return
            self.stats["swaps"] += 1
            if hold:
                time.sleep(hold * random.random())
            for _ in range(10000):
                if self.ex(a, b) == 0:
                    break
            else:
                self.stats["stuck"] = self.stats.get("stuck", 0) + 1
                self.restore()
            return
        try:
            if fresh:
                # Right after a resume a scanner (or the prep) may still hold a file below d, which
                # makes Windows refuse to rename d; keep trying while the operation runs.
                self._retry(lambda: os.rename(d, real), limit=0.005, swallow=False)
            else:
                os.rename(d, real)
        except OSError:
            self.stats["blocked"] += 1
            return
        try:
            os.rename(lnk, d)
        except OSError:
            # The victim created a new entry at d meanwhile; keep it and drop the old one.
            if os.path.lexists(d):
                self._drop(real)
            else:
                self._retry(lambda: os.rename(real, d))
            return
        self.stats["swaps"] += 1
        if hold:
            time.sleep(hold * random.random())
        if self.spec.get("unlink"):
            # Remove the hard link instead of moving it back: a victim that opened it in the
            # meantime now reads a link count of 1 on its handle although the decoy still names
            # the file. While the victim holds it without delete sharing the removal waits.
            self._retry(self._unlink_link(d))
            if self.spec.get("relink") and not os.path.lexists(d):
                # Put the decoy link back at once: a victim that read the count of 1 and then
                # compares the name with its handle (lstat identity) sees the same file again.
                try:
                    os.link(self.spec["decoy_file"], d)
                    self.stats["relinked"] = self.stats.get("relinked", 0) + 1
                    if self.spec.get("relink_hold_us"):
                        time.sleep(self.spec["relink_hold_us"] / 1e6 * random.random())
                    self._retry(lambda: os.rename(d, lnk))
                except OSError:
                    pass
        elif self._is_link(d):
            self._retry(lambda: os.rename(d, lnk))
        if os.path.lexists(d):
            self._drop(real)  # the victim replaced the link (atomic write, rename): keep its entry
        else:
            self._retry(lambda: os.rename(real, d))

    # Retries only while something holds the entry open (sharing violation, access denied).
    def _retry(self, fn, limit: float = 5, swallow: bool = True) -> None:
        t = time.monotonic()
        while True:
            try:
                fn()
                return
            except PermissionError:
                if time.monotonic() - t > limit:
                    if not swallow:
                        raise
                    self.stats["stuck"] = self.stats.get("stuck", 0) + 1
                    return
                if swallow:
                    time.sleep(0.0001)
            except OSError:
                if not swallow:
                    raise
                return

    def run_swaps(self, d: str) -> None:
        self._make_links()
        # The unlink attack removes the link instead of swapping it back: plain renames.
        self.ex = _exchange_fn() if not IS_WIN and not self.spec.get("unlink") else None
        if self.sync:
            # The driver loads the policy before its first pause. A swap during load_policy
            # tests the policy check (a trash_dir that is a link), not the operation under test.
            while not self.stop_flag.is_set() and not self._first_pause_seen():
                time.sleep(0.0005)
        while not self.stop_flag.is_set():
            if self.paused():
                # Swap at once after the driver resumes: its operation runs now, and a fast driver
                # posts its next pause before this loop would come round again. A swap that lands
                # after the operation is harmless: the driver waits for the next acknowledgement,
                # and paused() restores the entry first.
                if not self.stop_flag.is_set():
                    self._cycle(d, fresh=True)
                continue
            self._cycle(d)

    def _unlink_link(self, d: str):
        def go() -> None:
            if self._is_link(d):
                os.unlink(d)
                self.stats["unlinked"] = self.stats.get("unlinked", 0) + 1
        return go

    def _is_link(self, p: str) -> bool:
        try:
            st = os.lstat(p)
        except OSError:
            return False
        if os.path.islink(p) or getattr(st, "st_file_attributes", 0) & 0x400:
            return True
        if self.spec["kind"] == "swap_file" and self.spec.get("link") == "hardlink":
            try:
                return os.path.samefile(p, self.spec["decoy_file"])
            except OSError:
                return False
        return False

    def _drop(self, p: str) -> None:
        try:
            if self._is_link(p):
                os.rmdir(p) if (IS_WIN and os.path.isdir(p)) else os.unlink(p)
            else:
                _remove_nofollow(p)
        except OSError:
            pass

    # Puts the real entry back at its place and the link aside; repairs what the victim's own
    # deletes and prep may have left (a stray link at the target, a stale real entry in the stash).
    def restore(self) -> None:
        d = self.spec["dir"] if self.spec["kind"] == "swap_dir" else self.spec["file"]
        real, lnk = self._aside(d)
        if self.ex is not None:
            if os.path.lexists(d) and self._is_link(d):
                if os.path.lexists(lnk) and not self._is_link(lnk):
                    self.ex(os.fsencode(d), os.fsencode(lnk))
                else:
                    self._drop(d)
            if os.path.lexists(lnk) and not self._is_link(lnk):
                if os.path.lexists(d):
                    self._drop(lnk)
                else:
                    self._retry(lambda: os.rename(lnk, d))
        else:
            if os.path.lexists(d) and self._is_link(d):
                if not os.path.lexists(lnk):
                    self._retry(lambda: os.rename(d, lnk))
                else:
                    self._drop(d)
            if os.path.lexists(real):
                if not os.path.lexists(d):
                    self._retry(lambda: os.rename(real, d))
                if os.path.lexists(real):
                    # d is back, or its parent is gone (a delete_tree of the parent); a stale entry
                    # here would block every later swap.
                    self._drop(real)
            if os.path.lexists(lnk) and not self._is_link(lnk):
                self._drop(lnk)
        try:
            self._make_links()
        except OSError:
            pass


def start(spec: dict) -> Attacker:
    return Attacker(spec).start()
