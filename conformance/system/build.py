#!/usr/bin/env python3
"""Builds the tier-2 drivers into conformance/system/build/.

    python conformance/system/build.py [--langs rust,node,cpp,dart,csharp] [--jobs N] [--clean]

Python needs no build. Node.js uses node/dist of the checkout: `npm ci` runs only when
node_modules is missing, then `npm run build`. Rust builds with its own target directory
(build/rust), so it never touches rust/target. Every tool must be on PATH.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
BUILD = os.path.join(HERE, "build")
DRIVERS = os.path.join(HERE, "drivers")
IS_WIN = os.name == "nt"
EXE = ".exe" if IS_WIN else ""


def run(cmd: list, cwd: str, env: dict | None = None) -> None:
    print("+ " + " ".join(cmd), flush=True)
    # npm, dart and dotnet are .cmd/.bat shims on some Windows installs.
    subprocess.run(cmd, cwd=cwd, env=env, check=True, shell=IS_WIN and cmd[0] in ("npm", "dart", "dotnet"))


def build_rust(jobs: int) -> None:
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(BUILD, "rust"))
    run(["cargo", "build", "--release", "-j", str(jobs)], os.path.join(DRIVERS, "rust"), env)


def build_node(jobs: int) -> None:
    if not os.path.isdir(os.path.join(REPO, "node_modules")):
        run(["npm", "ci", "--no-audit", "--no-fund"], REPO)
    run(["npm", "run", "build"], REPO)


def build_cpp(jobs: int) -> None:
    out = os.path.join(BUILD, "cpp")
    run(["cmake", "-S", os.path.join(DRIVERS, "cpp"), "-B", out, "-DCMAKE_BUILD_TYPE=Release", "-DFSGUARD_WERROR=OFF"], HERE)
    run(["cmake", "--build", out, "--config", "Release", "--parallel", str(jobs)], HERE)


def build_dart(jobs: int) -> None:
    d = os.path.join(DRIVERS, "dart")
    os.makedirs(os.path.join(BUILD, "dart"), exist_ok=True)
    run(["dart", "pub", "get"], d)
    run(["dart", "compile", "exe", os.path.join("bin", "driver.dart"), "-o", os.path.join(BUILD, "dart", "driver" + EXE)], d)


def build_csharp(jobs: int) -> None:
    run(["dotnet", "build", "-c", "Release", "-nologo", "-v", "q", f"-m:{jobs}"], os.path.join(DRIVERS, "csharp"))


BUILDERS = {"rust": build_rust, "node": build_node, "cpp": build_cpp, "dart": build_dart, "csharp": build_csharp}


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--langs", default="rust,node,cpp,dart,csharp")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--clean", action="store_true", help="delete build/ and the files the builds generate, then exit")
    a = ap.parse_args(argv)
    if a.clean:
        for p in (BUILD, os.path.join(DRIVERS, "dart", ".dart_tool")):
            shutil.rmtree(p, ignore_errors=True)
        for p in (os.path.join(DRIVERS, "rust", "Cargo.lock"), os.path.join(DRIVERS, "dart", "pubspec.lock")):
            if os.path.exists(p):
                os.unlink(p)
        print("cleaned")
        return 0
    failed = []
    for lang in [x for x in a.langs.split(",") if x and x != "python"]:
        if lang not in BUILDERS:
            print(f"unknown language {lang}")
            return 2
        try:
            BUILDERS[lang](a.jobs)
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"build of the {lang} driver failed: {exc}", flush=True)
            failed.append(lang)
    if failed:
        print("failed: " + ", ".join(failed))
        return 1
    print("drivers built")
    return 0


if __name__ == "__main__":
    sys.exit(main())
