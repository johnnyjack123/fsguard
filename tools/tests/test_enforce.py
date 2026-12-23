"""Check that the linter configs in enforce/ flag exactly the marked lines of the fixtures.

Each test runs the real linter and is skipped when it is not installed:
clippy (cargo), ruff (`python -m ruff` or ruff on PATH), ESLint (ESLINT_BIN, path to the eslint
executable), clang-tidy >= 19 (on PATH, or CLANG_TIDY_BIN) and the .NET SDK for the banned-API
analyzer (dotnet on PATH, or DOTNET_BIN).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import List, Optional, Set

from _support import ENFORCE, FIXTURES, marked


def run(cmd: List[str], cwd: str, env: Optional[dict] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=900)


class EnforceTests(unittest.TestCase):
    def test_clippy(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            self.skipTest("cargo not installed")
        crate = os.path.join(ENFORCE, "fixtures", "rust")
        with tempfile.TemporaryDirectory() as target:
            env = dict(os.environ, CLIPPY_CONF_DIR=os.path.join(ENFORCE, "rust"), CARGO_TARGET_DIR=target)
            res = run([cargo, "clippy", "--quiet", "--message-format", "short", "--",
                       "-D", "clippy::disallowed_methods", "-D", "clippy::disallowed_types"], crate, env)
            lock = os.path.join(crate, "Cargo.lock")
            if os.path.exists(lock):
                os.remove(lock)
        if "clippy" in res.stderr and "not installed" in res.stderr:
            self.skipTest("clippy component not installed")
        found = {int(m.group(1)) for m in re.finditer(r"lib\.rs:(\d+):\d+: error: use of a disallowed", res.stderr)}
        self.assertEqual(found, marked(FIXTURES["rust"], "BYPASS"), res.stderr[-2000:])

    def test_ruff(self) -> None:
        ruff = shutil.which("ruff")
        cmd = [ruff] if ruff else [sys.executable, "-m", "ruff"]
        probe = run(cmd + ["--version"], ENFORCE)
        if probe.returncode != 0:
            self.skipTest("ruff not installed")
        res = run(cmd + ["check", "--no-cache", "--config", os.path.join(ENFORCE, "python", "ruff.toml"),
                         "--output-format", "json", FIXTURES["python"]], ENFORCE)
        found = {d["location"]["row"] for d in json.loads(res.stdout) if d["code"] == "TID251"}
        self.assertEqual(found, marked(FIXTURES["python"], "RUFF"), res.stdout[-2000:])

    def test_eslint(self) -> None:
        eslint = os.environ.get("ESLINT_BIN")
        if not eslint:
            self.skipTest("set ESLINT_BIN to an eslint executable (ESLint >= 9)")
        rel = os.path.relpath(FIXTURES["node"], ENFORCE)
        res = run([eslint, "--no-config-lookup", "-c", os.path.join("node", "eslint.config.mjs"),
                   "-f", "json", rel], ENFORCE)
        messages = [m for f in json.loads(res.stdout) for m in f["messages"]]
        self.assertTrue(all("line" in m for m in messages), messages)
        found = {m["line"] for m in messages}
        self.assertEqual(found, marked(FIXTURES["node"], "BYPASS"))

    def test_clang_tidy(self) -> None:
        tidy = os.environ.get("CLANG_TIDY_BIN") or shutil.which("clang-tidy")
        if not tidy:
            self.skipTest("clang-tidy not installed")
        version = re.search(r"version (\d+)", run([tidy, "--version"], ENFORCE).stdout)
        if not version or int(version.group(1)) < 19:
            self.skipTest("clang-tidy >= 19 needed for CustomFunctions")
        fixture = os.path.join(ENFORCE, "fixtures", "cpp", "tidy_fixture.cpp")
        res = run([tidy, "--config-file", os.path.join(ENFORCE, "cpp", ".clang-tidy"), fixture,
                   "--", "-std=c++17"], ENFORCE)
        found: Set[int] = {int(m.group(1)) for m in re.finditer(r"tidy_fixture\.cpp:(\d+):\d+: (?:warning|error)", res.stdout)}
        self.assertEqual(found, marked(fixture, "TIDY"), res.stdout[-3000:] + res.stderr[-1000:])

    def test_banned_api_analyzer(self) -> None:
        dotnet = os.environ.get("DOTNET_BIN") or shutil.which("dotnet")
        if not dotnet:
            self.skipTest("dotnet not installed")
        if not run([dotnet, "--list-sdks"], ENFORCE).stdout.strip():
            self.skipTest("no .NET SDK installed (runtime only)")
        project =os.path.join(ENFORCE, "fixtures", "csharp", "Fixture.csproj")
        env = dict(os.environ, DOTNET_CLI_UI_LANGUAGE="en", DOTNET_CLI_TELEMETRY_OPTOUT="1",
                   DOTNET_NOLOGO="1", MSBUILDDISABLENODEREUSE="1")
        # Build outputs go to a temporary artifacts folder so the fixture directory stays clean.
        with tempfile.TemporaryDirectory() as artifacts:
            res = run([dotnet, "build", project, "--artifacts-path", artifacts, "--disable-build-servers",
                       "-nologo", "-clp:NoSummary"], ENFORCE, env)
        self.assertEqual(res.returncode, 0, res.stdout[-3000:] + res.stderr[-1000:])
        found = {int(m.group(1)) for m in re.finditer(r"Bypass\.cs\((\d+),\d+\): warning RS0030", res.stdout)}
        self.assertEqual(found, marked(FIXTURES["csharp"], "BANNED"), res.stdout[-3000:])


if __name__ == "__main__":
    unittest.main()
