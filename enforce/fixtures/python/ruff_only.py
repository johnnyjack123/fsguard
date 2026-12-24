# Bypasses only ruff (with enforce/python/ruff.toml) is tested against; tools/bypass_scan.py reads
# bypass.py. RUFF marks lines ruff must flag.
import builtins
import codecs
import dbm
import fileinput
import glob
import io
import logging
import logging.handlers
import os
import shelve
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import zipfile
from os.path import getmtime as mtime  # RUFF


def bypasses(p: str, q: str) -> None:
    builtins.open(p, "w")  # RUFF
    codecs.open(p, "w", "utf-8")  # RUFF
    io.FileIO(p, "w")  # RUFF
    os.lchown(p, 0, 0)  # RUFF
    os.mkfifo(p)  # RUFF
    os.mknod(p)  # RUFF
    os.chdir(p)  # RUFF
    os.fchdir(3)  # RUFF
    shutil.copymode(p, q)  # RUFF
    shutil.copystat(p, q)  # RUFF
    shutil.chown(p, "root")  # RUFF
    glob.glob(p)  # RUFF
    sqlite3.connect(p)  # RUFF
    zipfile.ZipFile(p).extractall(q)  # RUFF
    tarfile.open(p).extractall(q)  # RUFF
    logging.FileHandler(p)  # RUFF
    logging.handlers.RotatingFileHandler(p)  # RUFF
    fileinput.input(p, inplace=True)  # RUFF
    shelve.open(p)  # RUFF
    dbm.open(p, "c")  # RUFF
    tempfile.gettempdir()  # RUFF


def reads(p: str, q: str) -> bool:
    found = os.access(p, os.W_OK) or os.path.islink(p)  # RUFF
    found = found or os.path.samefile(p, q) or bool(os.readlink(p))  # RUFF
    return found or mtime(p) > os.path.getctime(q)  # RUFF


def fine(p: str) -> str:
    # Reading the working directory is allowed; changing it is not.
    os.getcwd()
    # Starting programs is an optional ban (commented out in ruff.toml).
    subprocess.run(["git", "status"], check=True)
    os.system("git status")
    return glob.escape(p) + os.path.join(p, "x") + os.path.basename(p)
