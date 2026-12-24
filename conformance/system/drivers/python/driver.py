"""Tier-2 driver for fsguard (Python): runs a JSON request of operations, prints JSON results.

The request protocol is described in conformance/system/README.md ("Drivers"). The driver uses
the package from python/src of this checkout. `prep` and the sync files deliberately use plain
file APIs: they belong to the test harness, not to the code under test.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "python", "src"))
from fsguard import FsGuardError, Guard  # noqa: E402


def mode_of(p):
    if os.name == "nt":
        return None
    return oct(os.lstat(p).st_mode & 0o7777)


def prep(cmds):
    for c in cmds or []:
        try:
            if "mkdir" in c:
                os.makedirs(c["mkdir"], exist_ok=True)
            elif "file" in c:
                with open(c["file"], "w", encoding="utf-8") as f:
                    f.write(c.get("content", ""))
            elif "remove" in c:
                os.remove(c["remove"])
        except OSError:
            pass


# Pause protocol with the attacker: no swap is in flight while `prep` runs.
def sync_pause(d, i):
    if d:
        open(os.path.join(d, f"pause.{i}"), "w").close()
        t = time.monotonic()
        while not os.path.exists(os.path.join(d, f"paused.{i}")) and time.monotonic() - t < 10:
            time.sleep(0.0002)


def sync_resume(d, i):
    if d:
        for n in (f"paused.{i}", f"pause.{i}"):
            try:
                os.unlink(os.path.join(d, n))
            except OSError:
                pass


def perform(g, st):
    op, path, target = st["op"], st.get("path"), st.get("target")
    content = st.get("content", "")
    o = st.get("options", {})
    if op == "read":
        return {"content": g.read_bytes(path).decode("utf-8", "replace")}
    if op == "write":
        g.write(path, content, atomic=o.get("atomic", True), overwrite=o.get("overwrite", True),
                create_parents=o.get("create_parents", False), backup=o.get("backup"), fsync=o.get("fsync", False))
        return {}
    if op == "append":
        g.append(path, content, create=o.get("create", True))
        return {}
    if op == "create_dir":
        g.create_dir(path, parents=o.get("parents", False), exist_ok=o.get("exist_ok", False),
                     marker=o.get("marker", False))
        return {}
    if op == "list_dir":
        entries = g.list_dir(path)
        return {"entries": [e.name for e in entries], "kinds": {e.name: e.kind for e in entries}}
    if op == "metadata":
        m = g.metadata(path)
        return {"kind": m.kind, "size": m.size}
    if op == "exists":
        return {"value": g.exists(path)}
    if op == "copy":
        g.copy(path, target, overwrite=o.get("overwrite", False))
        return {}
    if op == "rename":
        g.rename(path, target, overwrite=o.get("overwrite", False))
        return {}
    if op == "delete_file":
        g.delete_file(path, permanent=o.get("permanent", False))
        return {}
    if op == "delete_dir":
        g.delete_dir(path, permanent=o.get("permanent", False))
        return {}
    if op == "delete_tree":
        kw = {k: o[k] for k in ("max_files", "max_bytes", "require_marker", "contents_only", "missing_ok", "permanent") if k in o}
        s = g.delete_tree(path, **kw)
        return {"stats": {"files": s.files, "dirs": s.dirs, "bytes": s.bytes}}
    if op == "open":
        mode = st["mode"]
        with g.open(path, mode + ("" if "b" in mode else "b")) as f:
            if "content" in st:
                f.write(content.encode())
                return {}
            return {"content": f.read().decode("utf-8", "replace")}
    if op == "temp_file":
        g.enable_temp()
        p = g.temp_file("t", ".tmp")
        return {"path": p, "mode": mode_of(p), "parent_mode": mode_of(os.path.dirname(p))}
    if op == "temp_dir":
        g.enable_temp()
        p = g.temp_dir("d")
        return {"path": p, "mode": mode_of(p), "parent_mode": mode_of(os.path.dirname(p))}
    if op == "close":
        g.close()
        return {}
    if op == "explain":
        d = g.explain(st["for"], path, target)
        return {"allowed": d.allowed, "code": d.code, "path": d.path}
    raise ValueError(op)


def run(g, st):
    try:
        return {"ok": True, "value": perform(g, st)}
    except FsGuardError as e:
        return {"error": e.code, "msg": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"error": "exception:" + type(e).__name__, "msg": str(e)}


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        req = json.load(f)
    try:
        g = Guard.from_policy(req["policy"], {})
    except FsGuardError as e:
        print(json.dumps({"policy_error": e.code, "msg": str(e)}))
        return
    out = []
    for st in req["steps"]:
        repeat = st.get("repeat", 1)
        until = st.get("until_file")
        if repeat == 1 and until is None:
            prep(st.get("prep"))
            out.append(run(g, st))
            continue
        counts, msgs, i = {}, {}, 0
        while (not os.path.exists(until) if until else True) and i < repeat:
            sync_pause(st.get("sync"), i)
            prep(st.get("prep"))
            sync_resume(st.get("sync"), i)
            r = run(g, st)
            k = r["error"] if not r.get("ok") else (
                "ok:" + r["value"]["content"][:16] if isinstance(r.get("value"), dict) and "content" in r["value"] else "ok")
            if not r.get("ok"):
                msgs.setdefault(k, r.get("msg"))
            counts[k] = counts.get(k, 0) + 1
            i += 1
        out.append({"counts": counts, "msgs": msgs, "iterations": i})
    try:
        g.close()  # removes the temp root of temp_file/temp_dir steps
    except Exception:  # noqa: BLE001
        pass
    print(json.dumps(out))


main()
