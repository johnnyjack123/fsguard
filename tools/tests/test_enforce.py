"""Check that the linter configs in enforce/ flag exactly the marked lines of the fixtures.

Each test runs the real linter and is skipped when it is not installed:
clippy (cargo), ruff (`python -m ruff` or ruff on PATH), ESLint (ESLINT_BIN, path to the eslint
executable; typescript-eslint and typescript installed next to it for the TypeScript fixture),
clang-tidy >= 21 (on PATH, or CLANG_TIDY_BIN) and the .NET SDK for the banned-API
analyzer (dotnet on PATH, or DOTNET_BIN).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import List, Optional, Set, Tuple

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
        # A misspelt path in clippy.toml bans nothing; clippy only warns about it.
        self.assertNotIn("clippy.toml:", res.stderr, res.stderr[-2000:])
        found = {(m.group(1), int(m.group(2))) for m in
                 re.finditer(r"(lib|clippy_only)\.rs:(\d+):\d+: error: use of a disallowed", res.stderr)}
        platform = "WINDOWS" if os.name == "nt" else "UNIX"
        only = os.path.join(crate, "src", "clippy_only.rs")
        expected = {("lib", n) for n in marked(FIXTURES["rust"], "BYPASS")}
        expected |= {("clippy_only", n) for n in marked(only, "CLIPPY", platform)}
        self.assertEqual(found, expected, res.stderr[-2000:])

    def test_ruff(self) -> None:
        ruff = shutil.which("ruff")
        cmd = [ruff] if ruff else [sys.executable, "-m", "ruff"]
        probe = run(cmd + ["--version"], ENFORCE)
        if probe.returncode != 0:
            self.skipTest("ruff not installed")
        files = [FIXTURES["python"], os.path.join(ENFORCE, "fixtures", "python", "ruff_only.py")]
        res = run(cmd + ["check", "--no-cache", "--config", os.path.join(ENFORCE, "python", "ruff.toml"),
                         "--output-format", "json"] + files, ENFORCE)
        found = {(os.path.basename(d["filename"]), d["location"]["row"])
                 for d in json.loads(res.stdout) if d["code"] == "TID251"}
        expected = {(os.path.basename(f), n) for f in files for n in marked(f, "RUFF")}
        self.assertEqual(found, expected, res.stdout[-2000:])

    def eslint_bin(self) -> str:
        eslint = os.environ.get("ESLINT_BIN")
        if not eslint:
            self.skipTest("set ESLINT_BIN to an eslint executable (ESLint >= 9.37)")
        return eslint

    def lint_js(self, eslint: str, config: str, files: List[str]) -> Set[Tuple[str, int]]:
        res = run([eslint, "--no-config-lookup", "-c", config, "-f", "json"]
                  + [os.path.relpath(f, ENFORCE) for f in files], ENFORCE)
        try:
            results = json.loads(res.stdout)
        except ValueError:
            self.fail(res.stdout[-2000:] + res.stderr[-2000:])
        messages = [(os.path.basename(f["filePath"]), m) for f in results for m in f["messages"]]
        # Parse errors and ignored files come without a rule; they must not pass as findings.
        self.assertTrue(all(m.get("ruleId") and "line" in m for _, m in messages), messages)
        return {(name, m["line"]) for name, m in messages}

    def test_eslint(self) -> None:
        eslint = self.eslint_bin()
        only = os.path.join(ENFORCE, "fixtures", "node", "eslint_only.cjs")
        found = self.lint_js(eslint, os.path.join(ENFORCE, "node", "eslint.config.mjs"), [FIXTURES["node"], only])
        expected = {("bypass.mjs", n) for n in marked(FIXTURES["node"], "BYPASS")}
        expected |= {("eslint_only.cjs", n) for n in marked(only, "ESLINT")}
        self.assertEqual(found, expected)

    def test_eslint_typescript(self) -> None:
        eslint = self.eslint_bin()
        # ESLINT_BIN is node_modules/.bin/eslint; typescript-eslint is installed next to it.
        modules = os.path.dirname(os.path.dirname(os.path.abspath(eslint)))
        if not os.path.isdir(os.path.join(modules, "typescript-eslint")):
            self.skipTest("install typescript-eslint and typescript next to ESLint")
        fixture = os.path.join(ENFORCE, "fixtures", "node", "bypass.ts")
        # The setup the header of enforce/node/eslint.config.mjs documents, with absolute imports.
        source = "\n".join([
            "import { createRequire } from 'node:module';",
            "import { pathToFileURL } from 'node:url';",
            f"import fsguard from {json.dumps(pathlib.Path(ENFORCE, 'node', 'eslint.config.mjs').as_uri())};",
            f"const entry = createRequire({json.dumps(pathlib.Path(modules, 'anchor.js').as_uri())})"
            ".resolve('typescript-eslint');",
            "const tseslint = (await import(pathToFileURL(entry).href)).default;",
            "export default [...fsguard, { files: ['**/*.{ts,mts,cts,tsx}'], "
            "languageOptions: { parser: tseslint.parser } }];",
            "",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "eslint.config.mjs")
            with open(config, "w", encoding="utf-8") as fh:
                fh.write(source)
            found = self.lint_js(eslint, config, [fixture])
        self.assertEqual(found, {("bypass.ts", n) for n in marked(fixture, "ESLINT")})

    def test_clang_tidy(self) -> None:
        tidy = os.environ.get("CLANG_TIDY_BIN") or shutil.which("clang-tidy")
        if not tidy:
            self.skipTest("clang-tidy not installed")
        version = re.search(r"version (\d+)", run([tidy, "--version"], ENFORCE).stdout)
        if not version or int(version.group(1)) < 21:
            self.skipTest("clang-tidy >= 21 needed for CustomFunctions with member functions")
        fixture = os.path.join(ENFORCE, "fixtures", "cpp", "tidy_fixture.cpp")
        res = run([tidy, "--config-file", os.path.join(ENFORCE, "cpp", ".clang-tidy"), fixture,
                   "--", "-std=c++17"], ENFORCE)
        found: Set[int] = {int(m.group(1)) for m in re.finditer(r"tidy_fixture\.cpp:(\d+):\d+: (?:warning|error)", res.stdout)}
        # The fixture includes <windows.h> or the POSIX headers, so its expectations depend on the host.
        expected = marked(fixture, "TIDY", "WINDOWS" if os.name == "nt" else "UNIX")
        self.assertEqual(found, expected, res.stdout[-3000:] + res.stderr[-1000:])

    def test_banned_api_analyzer(self) -> None:
        dotnet = os.environ.get("DOTNET_BIN") or shutil.which("dotnet")
        if not dotnet:
            self.skipTest("dotnet not installed")
        if not run([dotnet, "--list-sdks"], ENFORCE).stdout.strip():
            self.skipTest("no .NET SDK installed (runtime only)")
        project = os.path.join(ENFORCE, "fixtures", "csharp", "Fixture.csproj")
        env = dict(os.environ, DOTNET_CLI_UI_LANGUAGE="en", DOTNET_CLI_TELEMETRY_OPTOUT="1",
                   DOTNET_NOLOGO="1", MSBUILDDISABLENODEREUSE="1")
        # Build outputs go to a temporary artifacts folder so the fixture directory stays clean.
        with tempfile.TemporaryDirectory() as artifacts:
            res = run([dotnet, "build", project, "--artifacts-path", artifacts, "--disable-build-servers",
                       "-nologo", "-clp:NoSummary"], ENFORCE, env)
        self.assertEqual(res.returncode, 0, res.stdout[-3000:] + res.stderr[-1000:])
        found = {(m.group(1), int(m.group(2))) for m in
                 re.finditer(r"(Bypass|BannedOnly)\.cs\((\d+),\d+\): warning RS0030", res.stdout)}
        only = os.path.join(ENFORCE, "fixtures", "csharp", "BannedOnly.cs")
        expected = {("Bypass", n) for n in marked(FIXTURES["csharp"], "BANNED")}
        expected |= {("BannedOnly", n) for n in marked(only, "BANNED")}
        self.assertEqual(found, expected, res.stdout[-3000:])


if __name__ == "__main__":
    unittest.main()
