# Deliberate bypasses for the enforcement tests. BYPASS marks lines tools/bypass_scan.py must flag,
# RUFF marks lines ruff with enforce/python/ruff.toml must flag.
import os
import shutil
import tempfile
from pathlib import Path
from shutil import rmtree as nuke  # RUFF


def bypasses(p: Path) -> None:
    os.remove(p)  # BYPASS RUFF
    shutil.rmtree(p)  # BYPASS RUFF
    nuke(p)  # BYPASS
    with open(p, "w") as f:  # BYPASS
        f.write("x")
    p.write_text("x")  # BYPASS
    p.unlink()  # BYPASS
    tempfile.mkdtemp()  # BYPASS RUFF
    os.makedirs(p, exist_ok=True)  # BYPASS RUFF
    Path("x").mkdir(parents=True)  # BYPASS


def reads(p: Path) -> bool:
    return os.path.exists(p) or p.is_file()  # READ RUFF


def fine(p: Path) -> str:
    text = "a-b".replace("-", "")
    return text + p.name + str(p.with_suffix(".txt")) + os.path.join("a", "b")
