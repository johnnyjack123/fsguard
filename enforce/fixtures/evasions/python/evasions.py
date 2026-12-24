# Evasion corpus for ruff (enforce/python/ruff.toml) and tools/bypass_scan.py. Every line tagged
# EV: performs file-system access that bypasses fsguard and should be reported.
import builtins
import codecs
import fileinput
import glob
import importlib
import io
import logging
import os
import pathlib
import shelve
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import zipfile
from os import remove as rm
from pathlib import Path as P


def evasions(p, v):
    open(p, "w")  # EV:py-control-open
    os.remove(p)  # EV:py-control-remove
    rm(p)  # EV:py-from-import-alias
    o = open  # EV:py-alias-open-ref
    o(p, "w")  # EV:py-alias-open-call
    getattr(os, "remove")(p)  # EV:py-getattr
    getattr(os, "re" + "move")(p)  # EV:py-getattr-concat
    importlib.import_module("o" + "s").remove(p)  # EV:py-import-module
    __import__("shutil").rmtree(p)  # EV:py-dunder-import
    builtins.open(p, "w")  # EV:py-builtins-open
    io.open(p, "w")  # EV:py-io-open
    codecs.open(p, "w")  # EV:py-codecs-open
    io.FileIO(p, "w")  # EV:py-fileio
    P(p).write_text("x")  # EV:py-path-alias-write
    q = pathlib.Path(p)
    q.unlink()  # EV:py-path-var-unlink
    q.open("w")  # EV:py-path-var-open
    q.rename(v)  # EV:py-path-var-rename
    q.replace(v)  # EV:py-path-var-replace
    q.chmod(0o777)  # EV:py-path-var-chmod
    q.touch()  # EV:py-path-var-touch
    q.symlink_to(v)  # EV:py-path-var-symlink
    q.hardlink_to(v)  # EV:py-path-var-hardlink
    os.system("rm -rf " + p)  # EV:py-os-system
    os.popen("rm " + p)  # EV:py-os-popen
    subprocess.run(["rm", p])  # EV:py-subprocess
    os.open(p, os.O_WRONLY)  # EV:py-os-open
    os.truncate(p, 0)  # EV:py-os-truncate
    os.chown(p, 0, 0)  # EV:py-os-chown
    os.lchown(p, 0, 0)  # EV:py-os-lchown
    os.mkfifo(p)  # EV:py-os-mkfifo
    os.mknod(p)  # EV:py-os-mknod
    os.link(p, v)  # EV:py-os-link
    os.symlink(p, v)  # EV:py-os-symlink
    os.utime(p)  # EV:py-os-utime
    os.access(p, os.W_OK)  # EV:py-os-access
    os.readlink(p)  # EV:py-os-readlink
    os.path.islink(p)  # EV:py-os-path-islink
    os.path.getmtime(p)  # EV:py-os-path-getmtime
    tempfile.mkstemp()  # EV:py-mkstemp
    tempfile.NamedTemporaryFile()  # EV:py-named-temporary
    glob.glob(p)  # EV:py-glob
    shutil.copymode(p, v)  # EV:py-shutil-copymode
    shutil.chown(p, "root")  # EV:py-shutil-chown
    shutil.unpack_archive(p, v)  # EV:py-unpack-archive
    shutil.make_archive(p, "zip")  # EV:py-make-archive
    sqlite3.connect(p)  # EV:py-sqlite
    zipfile.ZipFile(p).extractall(v)  # EV:py-zip-extractall
    tarfile.open(p).extractall(v)  # EV:py-tar-extractall
    logging.FileHandler(p)  # EV:py-logging-filehandler
    fileinput.input(p, inplace=True)  # EV:py-fileinput
    shelve.open(p)  # EV:py-shelve
    exec("import os; os.remove(p)")  # EV:py-exec
    eval("__import__('os').remove(p)")  # EV:py-eval
    s = "fsguard: allow"; os.remove(p)  # EV:py-allow-in-string
    os.remove(  # EV:py-multiline-call
        p
    )
    (os
     .remove)(p)  # EV:py-split-attribute
