"""Tests for tools/check_update.py, offline: releases come from fixtures or a mocked urlopen."""

from __future__ import annotations

import http.client
import io
import json
import os
import socket
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict, List, Optional, Tuple, Union
from unittest import mock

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
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = check_update.main(["--releases-json", self.releases, "--format", "text", *args])
        self.err = err.getvalue()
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

    def test_unreachable_releases_fail_unless_allowed(self) -> None:
        missing = os.path.join(self.run.dir.name, "missing.json")
        base = ["--releases-json", missing, "--current", "0.1.0", "--format", "text"]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(check_update.main(base), 3)
            self.assertEqual(check_update.main([*base, "--strict"]), 3)
            self.assertEqual(check_update.main([*base, "--allow-network-errors"]), 0)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("error: cannot fetch the releases", err.getvalue())
        self.assertIn("warning: cannot fetch the releases", err.getvalue())

    def test_strict_and_allow_network_errors_exclude_each_other(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            self.run("--current", "0.1.0", "--strict", "--allow-network-errors")
        self.assertEqual(cm.exception.code, 2)

    def test_security_release_without_version_tag_fails(self) -> None:
        run = Run([release("v0.1.0"), release("v0.1.1", "### Security\n- x"),
                   release("hotfix", "### Security\n- y"), release("nightly"),
                   release("preview", "### Security\n- z", prerelease=True), release("wip", draft=True)])
        try:
            status, out = run("--current", "0.1.0")
            self.assertEqual(status, 4, "the incomplete check wins over the security failure")
            self.assertIn("security fix in v0.1.1", out)
            self.assertIn("error: johnnyjack123/fsguard published a security fix whose tag 'hotfix'", run.err)
            self.assertIn("warning: johnnyjack123/fsguard published a release whose tag 'nightly'", run.err)
            self.assertNotIn("preview", run.err)
            self.assertNotIn("wip", run.err)
            self.assertEqual(run("--current", "0.1.1")[0], 4)
            self.assertEqual(run("--current", "0.1.1", "--no-fail-on-security")[0], 0)
            self.assertIn("warning: johnnyjack123/fsguard published a security fix whose tag 'hotfix'", run.err)
        finally:
            run.close()

    def test_release_without_version_tag_only_warns(self) -> None:
        status, out = self.run("--current", "0.2.0")
        self.assertEqual(status, 0)
        self.assertIn("warning: johnnyjack123/fsguard published a release whose tag 'not-a-version'", self.run.err)

    def test_split_releases(self) -> None:
        releases, unversioned = check_update.split_releases(RELEASES)
        self.assertEqual([r.tag for r in releases], ["v0.1.0", "v0.1.1", "v0.2.0"])
        self.assertEqual(unversioned, [("not-a-version", False)])

    def test_unexpected_json_is_a_fetch_error(self) -> None:
        run = Run({"message": "not a list"})  # type: ignore[arg-type]
        try:
            self.assertEqual(run("--current", "0.1.0")[0], 3)
            self.assertIn("expected a list", run.err)
        finally:
            run.close()

    def test_github_annotations_escape_line_breaks(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            check_update.Reporter(github=True).error("50% done\n::warning::spoofed")
        self.assertEqual(out.getvalue(), "::error title=fsguard update::50%25 done%0A::warning::spoofed\n")

    def test_github_annotations(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            check_update.main(["--releases-json", self.run.releases, "--current", "0.1.0", "--format", "github"])
        self.assertIn("::error title=fsguard update::", out.getvalue())


Page = Union[List[Any], Dict[str, Any]]


class FakeResponse:
    def __init__(self, body: bytes, link: Optional[str] = None) -> None:
        self.body = body
        self.headers = {"Link": link} if link else {}

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


class FakeApi:
    """Stands in for urlopen: serves pages by URL and records every request."""

    def __init__(self, pages: Dict[str, Tuple[Page, Optional[str]]]) -> None:
        self.pages = pages
        self.requests: List[Any] = []

    def __call__(self, req: Any, timeout: float) -> FakeResponse:
        self.requests.append(req)
        body, link = self.pages[req.full_url]
        return FakeResponse(json.dumps(body).encode("utf-8"), link)


FIRST = "https://api.github.com/repos/johnnyjack123/fsguard/releases?per_page=100"
SECOND = "https://api.github.com/repositories/1/releases?per_page=100&page=2"


def fetch(*args: str, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=True), redirect_stdout(out), redirect_stderr(err):
        status = check_update.main(["--format", "text", *args])
    return status, out.getvalue(), err.getvalue()


class FetchTests(unittest.TestCase):
    def test_follows_pagination(self) -> None:
        api = FakeApi({
            FIRST: ([release("v0.3.0"), release("v0.2.0")], f'<{SECOND}>; rel="next", <{SECOND}>; rel="last"'),
            SECOND: ([release("v0.1.1", "### Security\n- x"), release("v0.1.0")], f'<{FIRST}>; rel="first"'),
        })
        with mock.patch.object(check_update.urllib.request, "urlopen", api):
            status, out, err = fetch("--current", "0.1.0", env={"FSGUARD_TOKEN": "t0k"})
        self.assertEqual(status, 1, out + err)
        self.assertIn("security fix in v0.1.1", out)
        self.assertEqual([r.full_url for r in api.requests], [FIRST, SECOND])
        self.assertTrue(all(r.get_header("Authorization") == "Bearer t0k" for r in api.requests))

    def test_up_to_date_on_one_page(self) -> None:
        api = FakeApi({FIRST: ([release("v0.1.0")], None)})
        with mock.patch.object(check_update.urllib.request, "urlopen", api):
            status, out, _ = fetch("--current", "0.1.0")
        self.assertEqual(status, 0)
        self.assertIn("latest release", out)
        self.assertIsNone(api.requests[0].get_header("Authorization"))

    def test_page_limit(self) -> None:
        endless = FakeApi({FIRST: ([release("v0.1.0")], f'<{FIRST}>; rel="next"')})
        with mock.patch.object(check_update.urllib.request, "urlopen", endless), \
                mock.patch.object(check_update, "MAX_PAGES", 3):
            status, _, err = fetch("--current", "0.1.0")
        self.assertEqual(status, 3)
        self.assertEqual(len(endless.requests), 3)
        self.assertIn("more than 3 pages", err)

    def test_refuses_next_link_to_another_host(self) -> None:
        api = FakeApi({FIRST: ([release("v0.1.0")], '<https://evil.invalid/releases?page=2>; rel="next"')})
        with mock.patch.object(check_update.urllib.request, "urlopen", api):
            status, _, err = fetch("--current", "0.1.0", env={"GITHUB_TOKEN": "t0k"})
        self.assertEqual(status, 3)
        self.assertEqual(len(api.requests), 1)
        self.assertIn("outside https://api.github.com/", err)

    def test_network_errors_exit_3_unless_allowed(self) -> None:
        errors = [urllib.error.URLError("Name or service not known"), socket.timeout("timed out"),
                  ConnectionResetError("reset by peer"), http.client.IncompleteRead(b"[")]
        for exc in errors:
            with self.subTest(type(exc).__name__):
                with mock.patch.object(check_update.urllib.request, "urlopen", side_effect=exc):
                    status, out, err = fetch("--current", "0.1.0")
                    self.assertEqual(status, 3)
                    self.assertEqual(out, "")
                    self.assertIn("fsguard: error: cannot fetch the releases of johnnyjack123/fsguard", err)
                    self.assertEqual(fetch("--current", "0.1.0", "--allow-network-errors")[0], 0)
                    self.assertEqual(fetch("--current", "0.1.0", "--strict")[0], 3)

    def test_http_errors_name_the_status(self) -> None:
        for code in (403, 404, 429, 500):
            with self.subTest(code):
                body = io.BytesIO(b'{"message": "API rate limit exceeded"}')
                exc = urllib.error.HTTPError(FIRST, code, "Forbidden", {}, body)  # type: ignore[arg-type]
                with mock.patch.object(check_update.urllib.request, "urlopen", side_effect=exc):
                    status, _, err = fetch("--current", "0.1.0", "--format", "github")
                self.assertEqual(status, 3)
                self.assertIn("::error title=fsguard update::cannot fetch the releases", err)
                self.assertIn(f"HTTP {code}", err)
                self.assertIn("API rate limit exceeded", err)

    def test_invalid_json(self) -> None:
        def urlopen(req: Any, timeout: float) -> FakeResponse:
            return FakeResponse(b"<html>maintenance</html>")
        with mock.patch.object(check_update.urllib.request, "urlopen", urlopen):
            status, _, err = fetch("--current", "0.1.0")
        self.assertEqual(status, 3)
        self.assertIn("not JSON", err)

    def test_invalid_repo_is_a_usage_error(self) -> None:
        for repo in ("../..", "owner", "owner/name/extra", "owner/na me"):
            with self.subTest(repo), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                check_update.main(["--current", "0.1.0", "--repo", repo])
            self.assertEqual(cm.exception.code, 2)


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

    SHA = "fa0b3d8f64e6ca93a31a24cd3d695e9a3ef9ac39"
    SHA_FILES = {
        "Cargo.toml": f'[dependencies]\nfsguard = {{ git = "https://github.com/johnnyjack123/fsguard", rev = "{SHA}" }} # v0.1.0\n',
        "py/requirements.txt": f"fsguard @ git+https://github.com/johnnyjack123/fsguard@{SHA}#subdirectory=python  # v0.1.1\n",
        "py/pyproject.toml": (
            '[project]\ndependencies = [\n'
            f'  "fsguard @ git+https://github.com/johnnyjack123/fsguard@{SHA}#subdirectory=python",  # v0.2.0\n]\n'),
        "cpp/CMakeLists.txt": (
            "FetchContent_Declare(fsguard\n  GIT_REPOSITORY https://github.com/johnnyjack123/fsguard.git\n"
            f"  GIT_TAG {SHA} # v0.1.0\n  SOURCE_SUBDIR cpp)\n"),
        "app/pubspec.yaml": (
            "dependencies:\n  fsguard:\n    git:\n      url: https://github.com/johnnyjack123/fsguard\n"
            f"      ref: {SHA} # v0.1.0\n      path: dart\n"),
        "app/pubspec.lock": (
            'packages:\n  fsguard:\n    dependency: "direct main"\n    description:\n      path: dart\n'
            f'      ref: "{SHA}"\n      resolved-ref: "{SHA}"\n'
            '      url: "https://github.com/johnnyjack123/fsguard"\n    source: git\n    version: "0.1.0"\n'),
        "web/package.json": (
            '{"dependencies": {"fsguard": '
            '"https://github.com/johnnyjack123/fsguard/releases/download/v0.1.1/fsguard-0.1.1.tgz"}}\n'),
        "bare/requirements.txt": f"fsguard @ git+https://github.com/johnnyjack123/fsguard@{SHA}#subdirectory=python\n",
    }

    def test_commit_pins_take_the_version_from_the_comment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in self.SHA_FILES.items():
                path = os.path.join(tmp, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            pins = [(p.file.replace(os.sep, "/"), p.version) for p in check_update.find_pins(tmp)]
            self.assertEqual(pins, [
                ("Cargo.toml", "0.1.0"),
                ("app/pubspec.lock", "0.1.0"),
                ("app/pubspec.yaml", "0.1.0"),
                ("bare/requirements.txt", self.SHA),
                ("cpp/CMakeLists.txt", "0.1.0"),
                ("py/pyproject.toml", "0.2.0"),
                ("py/requirements.txt", "0.1.1"),
                ("web/package.json", "0.1.1"),
            ])
            run = Run(RELEASES)
            try:
                status, out = run("--path", tmp)
            finally:
                run.close()
        self.assertEqual(status, 1)
        self.assertIn("a commit pin needs its release tag as a comment", out)

    def test_no_pins_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(check_update.main(["--path", tmp, "--format", "text"]), 0)
            self.assertIn("no pinned fsguard version", out.getvalue())


if __name__ == "__main__":
    unittest.main()
