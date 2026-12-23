"""Tests for tools/check_update.py, offline: releases come from fixtures."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional

import _support  # noqa: F401  (puts tools/ on sys.path)
import check_update


def release(tag: str, body: str = "", name: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    item: Dict[str, Any] = {"tag_name": tag, "name": name or tag, "body": body,
                            "html_url": f"https://example.invalid/{tag}", "draft": False,
                            "prerelease": False}
    item.update(extra)
    return item


RELEASES: List[Dict[str, Any]] = [
    release("v0.1.0", "### Added\n- first"),
    release("v0.1.1", "### Fixed\n- a bug"),
    release("v0.2.0", "### Security\n- recursive delete followed junctions"),
    release("v0.3.0-rc.1", "### Security\n- x", prerelease=True),
    release("v9.9.9", "draft", draft=True),
    release("not-a-version"),
]


class Run:
    def __init__(self, releases: List[Dict[str, Any]]) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.releases = os.path.join(self.dir.name, "releases.json")
        with open(self.releases, "w", encoding="utf-8") as fh:
            json.dump(releases, fh)

    def __call__(self, *args: str) -> "tuple[int, str]":
        out = io.StringIO()
        with redirect_stdout(out):
            status = check_update.main(["--releases-json", self.releases, "--format", "text", *args])
        return status, out.getvalue()

    def close(self) -> None:
        self.dir.cleanup()


class EvaluateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.run = Run(RELEASES)

    def tearDown(self) -> None:
        self.run.close()

    def test_security_release_fails(self) -> None:
        status, out = self.run("--current", "0.1.0")
        self.assertEqual(status, 1)
        self.assertIn("security fix in v0.2.0", out)

    def test_security_release_can_only_warn(self) -> None:
        status, out = self.run("--current", "0.1.1", "--no-fail-on-security")
        self.assertEqual(status, 0)
        self.assertIn("warning", out)

    def test_up_to_date(self) -> None:
        status, out = self.run("--current", "0.2.0")
        self.assertEqual(status, 0)
        self.assertIn("latest release", out)

    def test_plain_update_warns_or_fails_on_request(self) -> None:
        run = Run(RELEASES[:2])
        try:
            self.assertEqual(run("--current", "0.1.0")[0], 0)
            self.assertEqual(run("--current", "0.1.0", "--fail-on-any")[0], 1)
        finally:
            run.close()

    def test_security_in_title(self) -> None:
        run = Run([release("v0.1.0"), release("v0.1.1", name="v0.1.1 [security]")])
        try:
            self.assertEqual(run("--current", "0.1.0")[0], 1)
        finally:
            run.close()

    def test_drafts_prereleases_and_bad_tags_are_ignored(self) -> None:
        parsed = check_update.parse_releases(RELEASES)
        self.assertEqual([r.tag for r in parsed], ["v0.1.0", "v0.1.1", "v0.2.0"])
        self.assertEqual([r.security for r in parsed], [False, False, True])

    def test_unreachable_releases_only_warn_unless_strict(self) -> None:
        missing = os.path.join(self.run.dir.name, "missing.json")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(check_update.main(["--releases-json", missing, "--current", "0.1.0", "--format", "text"]), 0)
            self.assertEqual(check_update.main(["--releases-json", missing, "--current", "0.1.0", "--strict", "--format", "text"]), 3)

    def test_github_annotations(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            check_update.main(["--releases-json", self.run.releases, "--current", "0.1.0", "--format", "github"])
        self.assertIn("::error title=fsguard update::", out.getvalue())


class PinTests(unittest.TestCase):
    FILES = {
        "Cargo.toml": '[dependencies]\nfsguard = { git = "https://github.com/johnnyjack123/fsguard", tag = "v0.1.0" }\n',
        "Cargo.lock": '[[package]]\nname = "fsguard"\nversion = "0.1.0"\nsource = "git+https://github.com/johnnyjack123/fsguard?tag=v0.1.0#abc"\n',
        "web/package.json": '{"dependencies": {"fsguard": "github:johnnyjack123/fsguard#v0.1.1"}}\n',
        "web/package-lock.json": '{"packages": {"node_modules/fsguard": {"version": "0.1.1", "resolved": "git+ssh://x"}}}\n',
        "py/requirements.txt": "requests==2.0\nfsguard @ git+https://github.com/johnnyjack123/fsguard@v0.1.0#subdirectory=python\n",
        "py/pyproject.toml": '[project]\ndependencies = ["fsguard @ git+https://github.com/johnnyjack123/fsguard@v0.2.0#subdirectory=python"]\n',
        "cpp/CMakeLists.txt": "FetchContent_Declare(fsguard\n  GIT_REPOSITORY https://github.com/johnnyjack123/fsguard.git\n  GIT_TAG v0.1.0\n  SOURCE_SUBDIR cpp)\n",
        "node_modules/fsguard/package.json": '{"name": "fsguard", "version": "0.0.1"}\n',
        "other/Cargo.toml": '[dependencies]\nserde = "1"\n',
        "app/pubspec.yaml": (
            "name: app\ndependencies:\n  collection: ^1.18.0\n  fsguard:\n    git:\n"
            "      url: https://github.com/johnnyjack123/fsguard\n      ref: v0.1.0\n      path: dart\n"
            "  path: ^1.9.0\n  fsguard_extras: ^2.0.0\n"),
        "app/pubspec.lock": (
            'packages:\n  fsguard:\n    dependency: "direct main"\n    description:\n      path: dart\n'
            '      ref: "v0.1.0"\n      resolved-ref: abc\n      url: "https://github.com/johnnyjack123/fsguard"\n'
            '    source: git\n    version: "0.1.0"\n  path:\n    version: "1.9.0"\n'),
        "hosted/pubspec.yaml": "dependencies:\n  fsguard: ^0.3.0\n",
        "net/App.csproj": (
            '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
            '    <PackageReference Include="Serilog" Version="4.0.0" />\n'
            '    <PackageReference Include="Fsguard" Version="0.1.0" />\n  </ItemGroup>\n</Project>\n'),
        "net/Directory.Packages.props": '<Project><ItemGroup><PackageVersion Version="0.2.1" Include="Fsguard" /></ItemGroup></Project>\n',
        "net/obj/project.assets.json": '{"libraries": {"Fsguard/0.0.1": {}}}\n',
    }

    def test_find_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in self.FILES.items():
                path = os.path.join(tmp, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            pins = [(p.file.replace(os.sep, "/"), p.version) for p in check_update.find_pins(tmp)]
        self.assertEqual(pins, [
            ("Cargo.lock", "0.1.0"),
            ("Cargo.toml", "0.1.0"),
            ("app/pubspec.lock", "0.1.0"),
            ("app/pubspec.yaml", "0.1.0"),
            ("cpp/CMakeLists.txt", "0.1.0"),
            ("hosted/pubspec.yaml", "0.3.0"),
            ("net/App.csproj", "0.1.0"),
            ("net/Directory.Packages.props", "0.2.1"),
            ("py/pyproject.toml", "0.2.0"),
            ("py/requirements.txt", "0.1.0"),
            ("web/package-lock.json", "0.1.1"),
            ("web/package.json", "0.1.1"),
        ])

    def test_no_pins_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(check_update.main(["--path", tmp, "--format", "text"]), 0)
            self.assertIn("no pinned fsguard version", out.getvalue())


if __name__ == "__main__":
    unittest.main()
