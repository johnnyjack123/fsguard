#!/usr/bin/env python3
"""Check whether a newer fsguard release exists for the versions a project pins.

A single, dependency-free file (Python 3.8+). Run it in CI or before a build:

    python check_update.py [--path .] [--current 0.1.0] [--fail-on-any] [--no-fail-on-security]

It finds the pinned fsguard versions in Cargo.toml/Cargo.lock, package.json/package-lock.json,
requirements*.txt/pyproject.toml/setup.cfg, CMake files, pubspec.yaml/pubspec.lock and .NET
project files (*.csproj, Directory.Packages.props), asks the GitHub API for the releases of
`johnnyjack123/fsguard` (or `--repo`), and then

- prints a warning for every newer release (exit 0),
- fails (exit 1) if a newer release is marked as a security fix: its release notes contain a
  `Security` heading (the Keep a Changelog section) or its title contains `[security]`,
- fails on any newer release with `--fail-on-any`.

A token (FSGUARD_TOKEN, GH_TOKEN or GITHUB_TOKEN) raises the API rate limit and is required for a
private fork. Network problems only warn (exit 0), so offline builds keep working; `--strict` turns
them into failures (exit 3).
Inside GitHub Actions the messages become annotations.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence, Tuple

VERSION = "0.1.0"
DEFAULT_REPO = "johnnyjack123/fsguard"
SKIP_DIRS = {".git", "node_modules", "target", ".venv", "venv", "__pycache__", "build", "dist",
             "out", ".worktrees", ".tox", ".dart_tool", "obj", ".tools"}
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
SECURITY_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s*security\b", re.IGNORECASE | re.MULTILINE)


@dataclass(frozen=True)
class Pin:
    file: str
    version: str


@dataclass(frozen=True)
class Release:
    version: Tuple[int, int, int]
    tag: str
    title: str
    url: str
    security: bool


def parse_version(text: str) -> Optional[Tuple[int, int, int]]:
    m = SEMVER_RE.match(text.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


# Each pattern captures the version of an fsguard pin in one kind of file.
_PATTERNS = {
    "Cargo.toml": [re.compile(r"^\s*fsguard\s*=\s*\{[^}\n]*\btag\s*=\s*\"(v?\d+\.\d+\.\d+)\"", re.M),
                   re.compile(r"^\s*fsguard\s*=\s*\{[^}\n]*\bversion\s*=\s*\"[=^~]?(\d+\.\d+\.\d+)\"", re.M),
                   re.compile(r"^\s*fsguard\s*=\s*\"[=^~]?(\d+\.\d+\.\d+)\"", re.M)],
    "Cargo.lock": [re.compile(r'name = "fsguard"\nversion = "(\d+\.\d+\.\d+)"')],
    "package.json": [re.compile(r"\"fsguard\"\s*:\s*\"[^\"]*fsguard(?:\.git)?#(v?\d+\.\d+\.\d+)\""),
                     re.compile(r"\"fsguard\"\s*:\s*\"[=^~]?(\d+\.\d+\.\d+)\"")],
    "package-lock.json": [re.compile(r"\"node_modules/fsguard\"\s*:\s*\{\s*\"version\"\s*:\s*\"(\d+\.\d+\.\d+)\"")],
    "requirements": [re.compile(r"fsguard[^\n#]*?@\s*git\+[^\s@#]+@(v?\d+\.\d+\.\d+)"),
                     re.compile(r"^\s*fsguard\s*==\s*(\d+\.\d+\.\d+)", re.M)],
    "cmake": [re.compile(r"GIT_REPOSITORY\s+\S*fsguard\S*\s+GIT_TAG\s+(v?\d+\.\d+\.\d+)", re.I),
              re.compile(r"fsguard[^\n]*?/archive/(?:refs/tags/)?(v?\d+\.\d+\.\d+)\.(?:zip|tar\.gz)", re.I)],
    "dotnet": [re.compile(r"<Package(?:Reference|Version)\b[^>]*?\bInclude\s*=\s*\"fsguard\"[^>]*?"
                          r"\bVersion\s*=\s*\"\[?(\d+\.\d+\.\d+)", re.I),
               re.compile(r"<Package(?:Reference|Version)\b[^>]*?\bVersion\s*=\s*\"\[?(\d+\.\d+\.\d+)[^\"]*\""
                          r"[^>]*?\bInclude\s*=\s*\"fsguard\"", re.I)],
}

_PUB_BLOCK_RE = re.compile(r"^( *)fsguard:[ \t]*(\S[^\n#]*)?(?:#.*)?$", re.M)
_PUB_KEY_RE = re.compile(r"^\s*(ref|version):\s*[\"']?[=^~>]*\s*(v?\d+\.\d+\.\d+)", re.M)


def _pub_pins(text: str) -> Iterator[str]:
    """Versions of an fsguard entry in pubspec.yaml or pubspec.lock.

    A git dependency pins `ref: vX.Y.Z` (or a `version` constraint with `tag_pattern`); the lock
    file records `version: "X.Y.Z"`. Only the lines indented below `fsguard:` belong to it.
    """
    for m in _PUB_BLOCK_RE.finditer(text):
        inline = (m.group(2) or "").strip().strip("\"'")
        if inline:
            v = re.match(r"[=^~>]*\s*(\d+\.\d+\.\d+)", inline)
            if v:
                yield v.group(1)
            continue
        indent = len(m.group(1))
        block = []
        for line in text[m.end():].splitlines()[1:]:
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            block.append(line)
        for k in _PUB_KEY_RE.finditer("\n".join(block)):
            yield k.group(2)


def _kind(filename: str) -> Optional[str]:
    if filename in ("Cargo.toml", "Cargo.lock", "package.json", "package-lock.json"):
        return filename
    if (filename.startswith("requirements") and filename.endswith(".txt")) or filename in (
            "pyproject.toml", "setup.cfg", "setup.py", "Pipfile"):
        return "requirements"
    if filename == "CMakeLists.txt" or filename.endswith(".cmake"):
        return "cmake"
    if filename in ("pubspec.yaml", "pubspec.lock"):
        return "pub"
    if filename.endswith((".csproj", ".fsproj", ".vbproj")) or filename in (
            "Directory.Packages.props", "Directory.Build.props"):
        return "dotnet"
    return None


def find_pins(root: str) -> List[Pin]:
    pins: List[Pin] = []
    for dirpath, dirnames, filenames in os.walk(root):  # fsguard: allow(read-only scan of the project)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            kind = _kind(fn)
            if kind is None:
                continue
            path = os.path.join(dirpath, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:  # fsguard: allow(read-only)
                    text = fh.read()
            except OSError:
                continue
            if "fsguard" not in text.lower():
                continue
            rel = os.path.relpath(path, root)
            if kind == "pub":
                pins.extend(Pin(rel, v.lstrip("v")) for v in _pub_pins(text))
                continue
            for pattern in _PATTERNS[kind]:
                for m in pattern.finditer(text):
                    pins.append(Pin(rel, m.group(1).lstrip("v")))
    unique = {(p.file, p.version): p for p in pins}
    return sorted(unique.values(), key=lambda p: (p.file, p.version))


def parse_releases(data: object) -> List[Release]:
    releases: List[Release] = []
    if not isinstance(data, list):
        raise ValueError("unexpected response from the releases API")
    for item in data:
        if not isinstance(item, dict) or item.get("draft") or item.get("prerelease"):
            continue
        tag = str(item.get("tag_name") or "")
        version = parse_version(tag)
        if version is None:
            continue
        title = str(item.get("name") or tag)
        body = str(item.get("body") or "")
        security = bool(SECURITY_HEADING_RE.search(body)) or "[security]" in title.lower()
        releases.append(Release(version, tag, title, str(item.get("html_url") or ""), security))
    return sorted(releases, key=lambda r: r.version)


def fetch_releases(repo: str, timeout: float) -> List[Release]:
    url = f"https://api.github.com/repos/{repo}/releases?per_page=100"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": f"fsguard-check-update/{VERSION}",
               "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("FSGUARD_TOKEN") or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
        return parse_releases(json.load(resp))


class Reporter:
    def __init__(self, github: bool) -> None:
        self.github = github

    def _emit(self, level: str, message: str) -> None:
        if self.github:
            print(f"::{level} title=fsguard update::{message}")
        else:
            print(f"fsguard: {level}: {message}")

    def notice(self, message: str) -> None:
        if self.github:
            print(f"::notice title=fsguard update::{message}")
        else:
            print(f"fsguard: {message}")

    def warning(self, message: str) -> None:
        self._emit("warning", message)

    def error(self, message: str) -> None:
        self._emit("error", message)


def evaluate(pins: Sequence[Pin], releases: Sequence[Release], reporter: Reporter,
             fail_on_any: bool, fail_on_security: bool) -> int:
    status = 0
    if not releases:
        reporter.notice("no releases found")
        return 0
    latest = releases[-1]
    for pin in pins:
        current = parse_version(pin.version)
        if current is None:
            reporter.warning(f"{pin.file}: cannot read the version '{pin.version}'")
            continue
        newer = [r for r in releases if r.version > current]
        if not newer:
            reporter.notice(f"{pin.file}: {pin.version} is the latest release")
            continue
        security = [r for r in newer if r.security]
        where = f"{pin.file}: fsguard {pin.version} -> {latest.tag}"
        if security:
            tags = ", ".join(r.tag for r in security)
            msg = f"{where}; security fix in {tags}: {security[-1].url or latest.url}"
            if fail_on_security:
                reporter.error(msg)
                status = 1
            else:
                reporter.warning(msg)
        elif fail_on_any:
            reporter.error(f"{where} is available: {latest.url}")
            status = 1
        else:
            reporter.warning(f"{where} is available: {latest.url}")
    return status


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="check_update", description=__doc__.split("\n\n")[0])
    ap.add_argument("--path", default=".", help="project to scan for pinned versions (default: .)")
    ap.add_argument("--current", action="append", default=[], metavar="VERSION",
                    help="check this version instead of scanning (repeatable)")
    ap.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub repository (default: {DEFAULT_REPO})")
    ap.add_argument("--fail-on-any", action="store_true", help="fail on any newer release")
    ap.add_argument("--no-fail-on-security", action="store_true",
                    help="only warn about newer security releases")
    ap.add_argument("--strict", action="store_true", help="fail (exit 3) if the releases cannot be fetched")
    ap.add_argument("--releases-json", metavar="FILE", help="read releases from a file (testing, mirrors)")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--format", choices=("auto", "text", "github"), default="auto")
    ap.add_argument("--version", action="version", version=f"check_update {VERSION}")
    args = ap.parse_args(argv)

    github = args.format == "github" or (args.format == "auto" and os.environ.get("GITHUB_ACTIONS") == "true")
    reporter = Reporter(github)
    pins = [Pin("--current", v) for v in args.current] if args.current else find_pins(args.path)
    if not pins:
        reporter.warning(f"no pinned fsguard version found below {os.path.abspath(args.path)}")
        return 0
    try:
        if args.releases_json:
            with open(args.releases_json, encoding="utf-8") as fh:  # fsguard: allow(test input)
                releases = parse_releases(json.load(fh))
        else:
            releases = fetch_releases(args.repo, args.timeout)
    except (OSError, ValueError, urllib.error.URLError) as e:
        msg = f"cannot fetch the releases of {args.repo}: {e}"
        if args.strict:
            reporter.error(msg)
            return 3
        reporter.warning(msg)
        return 0
    return evaluate(pins, releases, reporter, args.fail_on_any, not args.no_fail_on_security)


if __name__ == "__main__":
    sys.exit(main())
