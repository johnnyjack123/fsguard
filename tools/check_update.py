#!/usr/bin/env python3
"""Check whether a newer fsguard release exists for the versions a project pins.

A single, dependency-free file (Python 3.8+). Run it in CI or before a build:

    python check_update.py [--path .] [--current 1.0.0] [--fail-on-any] [--no-fail-on-security]
                           [--allow-network-errors]

It finds the pinned fsguard versions in Cargo.toml/Cargo.lock, package.json/package-lock.json,
requirements*.txt/pyproject.toml/setup.cfg, CMake files, pubspec.yaml/pubspec.lock and .NET
project files (*.csproj, Directory.Packages.props). A pin by commit SHA needs its release tag as a
comment on the same line (`rev = "<sha>" # v1.2.3`); without one it is reported as unreadable.
It then reads every release of `johnnyjack123/fsguard` (or `--repo`) from the GitHub API,
following its pagination up to 50 pages of 100, and

- prints a warning for every newer release,
- fails if a newer release is marked as a security fix,
- fails on any newer release with `--fail-on-any`.

Exit codes:

  0  nothing to do: every pin is current or newer releases only warned; also when no pin was
     found, and with --allow-network-errors when the releases could not be fetched
  1  action needed: a newer release is a security fix (unless --no-fail-on-security), or any
     newer release exists and --fail-on-any is set
  2  usage error
  3  the releases could not be fetched or read: network error, timeout, HTTP error (rate limit,
     missing token for a private fork, unknown repository), invalid JSON, or more pages than the
     limit. --allow-network-errors turns this into a warning (exit 0) for offline builds;
     --strict, which used to opt in to this exit code, is the default now and still accepted
  4  the check is incomplete: a published release marked as a security fix has a tag that is not
     a version (vX.Y.Z), so nobody can tell whether it is newer than the pins (with
     --no-fail-on-security only a warning). Takes precedence over 1. Other published releases
     without a version tag only warn; drafts and pre-releases are skipped. The maintainer fixes
     either by deleting the release or marking it as a pre-release

Problems with the release list (exit codes 3 and 4 and the matching warnings) go to stderr.
Inside GitHub Actions every message becomes an annotation. A token (FSGUARD_TOKEN, GH_TOKEN or
GITHUB_TOKEN) raises the API rate limit and is required for a private fork; pagination links are
only followed below https://api.github.com/, so the token goes nowhere else.

Limits of the security detection: a release counts as a security fix when its notes contain a
`Security` heading (the Keep a Changelog section) or its title contains `[security]`. That is a
text convention, not a signature. Notes and titles stay editable after publication, even for
immutable releases, so anyone with write access to the fsguard repository can add or remove the
marker, and a fix released without it is reported like any other update. The script trusts the
release list the API returns; it neither verifies tags nor assets. Pin commits and verify
release assets for that (docs/consumer/README.md).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Sequence, TextIO, Tuple

VERSION = "1.0.0"
DEFAULT_REPO = "johnnyjack123/fsguard"
SKIP_DIRS = {".git", "node_modules", "target", ".venv", "venv", "__pycache__", "build", "dist",
             "out", ".worktrees", ".tox", ".dart_tool", "obj", ".tools"}
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
SECURITY_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s*security\b", re.IGNORECASE | re.MULTILINE)
SHA_RE = re.compile(r"[0-9a-fA-F]{7,40}")
API_ROOT = "https://api.github.com/"
PER_PAGE = 100
# fsguard has a handful of releases; hitting this limit means the API misbehaves, not success.
MAX_PAGES = 50

EXIT_OK = 0
EXIT_ACTION = 1
EXIT_FETCH = 3
EXIT_INCOMPLETE = 4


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


# A commit pin carries its release as a trailing `# vX.Y.Z` comment. The empty alternative keeps a
# pin without that comment visible: its SHA becomes the version, which `evaluate` reports.
_SHA = r"([0-9a-fA-F]{7,40})(?![0-9A-Za-z])"
_TAG_COMMENT = r"(?:[^\n]*?[ \t]#[ \t]*(v?\d+\.\d+\.\d+)|)"

# Each pattern captures the version of an fsguard pin in one kind of file; where a pattern has
# two groups (commit, then version), the version wins when present.
_PATTERNS = {
    "Cargo.toml": [re.compile(r"^\s*fsguard\s*=\s*\{[^}\n]*\btag\s*=\s*\"(v?\d+\.\d+\.\d+)\"", re.M),
                   re.compile(r"^\s*fsguard\s*=\s*\{[^}\n]*\brev\s*=\s*\"" + _SHA + r"\"[^}\n]*\}" + _TAG_COMMENT,
                              re.M),
                   re.compile(r"^\s*fsguard\s*=\s*\{[^}\n]*\bversion\s*=\s*\"[=^~]?(\d+\.\d+\.\d+)\"", re.M),
                   re.compile(r"^\s*fsguard\s*=\s*\"[=^~]?(\d+\.\d+\.\d+)\"", re.M)],
    "Cargo.lock": [re.compile(r'name = "fsguard"\nversion = "(\d+\.\d+\.\d+)"')],
    "package.json": [re.compile(r"\"fsguard\"\s*:\s*\"[^\"]*fsguard(?:\.git)?#(v?\d+\.\d+\.\d+)\""),
                     re.compile(r"\"fsguard\"\s*:\s*\"https://github\.com/[^\"]*/releases/download/"
                                r"(v?\d+\.\d+\.\d+)/"),
                     re.compile(r"\"fsguard\"\s*:\s*\"[=^~]?(\d+\.\d+\.\d+)\"")],
    "package-lock.json": [re.compile(r"\"node_modules/fsguard\"\s*:\s*\{\s*\"version\"\s*:\s*\"(\d+\.\d+\.\d+)\"")],
    "requirements": [re.compile(r"fsguard[^\n#]*?@\s*git\+[^\s@#]+@(v?\d+\.\d+\.\d+)"),
                     re.compile(r"fsguard[^\n#]*?@\s*git\+[^\s@#]+@" + _SHA + _TAG_COMMENT),
                     re.compile(r"^\s*fsguard\s*==\s*(\d+\.\d+\.\d+)", re.M)],
    "cmake": [re.compile(r"GIT_REPOSITORY\s+\S*fsguard\S*\s+GIT_TAG\s+(v?\d+\.\d+\.\d+)", re.I),
              re.compile(r"GIT_REPOSITORY\s+\S*fsguard\S*\s+GIT_TAG\s+" + _SHA + _TAG_COMMENT, re.I),
              re.compile(r"fsguard[^\n]*?/archive/(?:refs/tags/)?(v?\d+\.\d+\.\d+)\.(?:zip|tar\.gz)", re.I)],
    "dotnet": [re.compile(r"<Package(?:Reference|Version)\b[^>]*?\bInclude\s*=\s*\"fsguard\"[^>]*?"
                          r"\bVersion\s*=\s*\"\[?(\d+\.\d+\.\d+)", re.I),
               re.compile(r"<Package(?:Reference|Version)\b[^>]*?\bVersion\s*=\s*\"\[?(\d+\.\d+\.\d+)[^\"]*\""
                          r"[^>]*?\bInclude\s*=\s*\"fsguard\"", re.I)],
}

_PUB_BLOCK_RE = re.compile(r"^( *)fsguard:[ \t]*(\S[^\n#]*)?(?:#.*)?$", re.M)
_PUB_KEY_RE = re.compile(r"^\s*(ref|version):\s*[\"']?[=^~>]*\s*(v?\d+\.\d+\.\d+)", re.M)
_PUB_REF_SHA_RE = re.compile(r"^\s*ref:\s*[\"']?" + _SHA + r"[\"']?" + _TAG_COMMENT, re.M)


def _pub_pins(text: str, lock: bool = False) -> Iterator[str]:
    """Versions of an fsguard entry in pubspec.yaml or pubspec.lock.

    A git dependency pins `ref: vX.Y.Z` or `ref: <sha> # vX.Y.Z` (or a `version` constraint with
    `tag_pattern`); the lock file records `version: "X.Y.Z"`. Only the lines indented below
    `fsguard:` belong to it.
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
        body = "\n".join(block)
        for k in _PUB_KEY_RE.finditer(body):
            yield k.group(2)
        for k in _PUB_REF_SHA_RE.finditer(body):
            # The lock file repeats the commit without the comment and has `version` for it.
            if k.group(2) or not lock:
                yield k.group(2) or k.group(1)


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
                pins.extend(Pin(rel, v.lstrip("v")) for v in _pub_pins(text, lock=fn == "pubspec.lock"))
                continue
            for pattern in _PATTERNS[kind]:
                for m in pattern.finditer(text):
                    value = [g for g in m.groups() if g][-1]
                    pins.append(Pin(rel, value.lstrip("v")))
    unique = {(p.file, p.version): p for p in pins}
    return sorted(unique.values(), key=lambda p: (p.file, p.version))


def split_releases(data: object) -> Tuple[List[Release], List[Tuple[str, bool]]]:
    """Published releases with a version tag, and (tag, security fix) of those without one."""
    if not isinstance(data, list):
        raise ValueError("unexpected response from the releases API (expected a list)")
    releases: List[Release] = []
    unversioned: List[Tuple[str, bool]] = []
    for item in data:
        if not isinstance(item, dict) or item.get("draft") or item.get("prerelease"):
            continue
        tag = str(item.get("tag_name") or "")
        title = str(item.get("name") or tag)
        body = str(item.get("body") or "")
        security = bool(SECURITY_HEADING_RE.search(body)) or "[security]" in title.lower()
        version = parse_version(tag)
        if version is None:
            unversioned.append((tag or str(item.get("html_url") or "(no tag)"), security))
            continue
        releases.append(Release(version, tag, title, str(item.get("html_url") or ""), security))
    return sorted(releases, key=lambda r: r.version), unversioned


def parse_releases(data: object) -> List[Release]:
    """Published releases with a version tag; `split_releases` also returns the others."""
    return split_releases(data)[0]


class FetchError(Exception):
    """The releases could not be fetched (exit code 3)."""


def _next_link(header: Optional[str]) -> Optional[str]:
    for m in re.finditer(r'<([^>]*)>\s*;\s*rel="([^"]*)"', header or ""):
        if "next" in m.group(2).split():
            return m.group(1)
    return None


def _describe_http_error(url: str, e: urllib.error.HTTPError) -> str:
    detail = ""
    try:
        detail = str(json.loads(e.read().decode("utf-8")).get("message") or "")
    except Exception:  # noqa: BLE001 - the body is only a hint, the status code is the error
        pass
    msg = f"{url}: HTTP {e.code} {e.reason}" + (f" ({detail})" if detail and detail != e.reason else "")
    if e.code in (401, 403, 404, 429):
        msg += ("; a token (FSGUARD_TOKEN, GH_TOKEN or GITHUB_TOKEN) raises the rate limit and is"
                " required for a private repository")
    return msg


def _get_json(url: str, headers: Dict[str, str], timeout: float) -> Tuple[object, Optional[str]]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - https below API_ROOT
            body = resp.read()
            link = resp.headers.get("Link")
    except urllib.error.HTTPError as e:
        raise FetchError(_describe_http_error(url, e)) from e
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
        raise FetchError(f"{url}: {getattr(e, 'reason', None) or e}") from e
    try:
        return json.loads(body.decode("utf-8")), link
    except ValueError as e:
        raise FetchError(f"{url}: the response is not JSON ({e})") from e


def fetch_release_data(repo: str, timeout: float) -> List[object]:
    """Every release object of `repo`, following the API's `Link: rel="next"` pagination."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": f"fsguard-check-update/{VERSION}",
               "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("FSGUARD_TOKEN") or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"{API_ROOT}repos/{repo}/releases?per_page={PER_PAGE}"
    items: List[object] = []
    for _ in range(MAX_PAGES):
        page, link = _get_json(url, headers, timeout)
        if not isinstance(page, list):
            raise FetchError(f"{url}: unexpected response (expected a list of releases)")
        items.extend(page)
        next_url = _next_link(link)
        if next_url is None or not page:
            return items
        if not next_url.startswith(API_ROOT):
            # Every request carries the token.
            raise FetchError(f"refusing to follow a pagination link outside {API_ROOT}: {next_url}")
        url = next_url
    raise FetchError(f"the releases API returned more than {MAX_PAGES} pages of {PER_PAGE} releases")


def _escape(message: str) -> str:
    # Workflow commands end at a line break; text from the API must not start a new command.
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


class Reporter:
    def __init__(self, github: bool) -> None:
        self.github = github

    def _emit(self, level: str, message: str, stream: Optional[TextIO] = None) -> None:
        if self.github:
            line = f"::{level} title=fsguard update::{_escape(message)}"
        elif level == "notice":
            line = f"fsguard: {message}"
        else:
            line = f"fsguard: {level}: {message}"
        print(line, file=stream or sys.stdout, flush=True)

    def notice(self, message: str) -> None:
        self._emit("notice", message)

    def warning(self, message: str, stream: Optional[TextIO] = None) -> None:
        self._emit("warning", message, stream)

    def error(self, message: str, stream: Optional[TextIO] = None) -> None:
        self._emit("error", message, stream)


def evaluate(pins: Sequence[Pin], releases: Sequence[Release], reporter: Reporter,
             fail_on_any: bool, fail_on_security: bool) -> int:
    status = EXIT_OK
    if not releases:
        reporter.notice("no releases found")
        return EXIT_OK
    latest = releases[-1]
    for pin in pins:
        current = parse_version(pin.version)
        if current is None:
            hint = (" (a commit pin needs its release tag as a comment on the same line: # vX.Y.Z)"
                    if SHA_RE.fullmatch(pin.version) else "")
            reporter.warning(f"{pin.file}: cannot read the version '{pin.version}'{hint}")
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
                status = EXIT_ACTION
            else:
                reporter.warning(msg)
        elif fail_on_any:
            reporter.error(f"{where} is available: {latest.url}")
            status = EXIT_ACTION
        else:
            reporter.warning(f"{where} is available: {latest.url}")
    return status


def _valid_repo(repo: str) -> bool:
    parts = repo.split("/")
    return len(parts) == 2 and all(
        re.fullmatch(r"[A-Za-z0-9_.-]+", p) and p not in (".", "..") for p in parts)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="check_update", description=__doc__.split("\n\n")[0])
    ap.add_argument("--path", default=".", help="project to scan for pinned versions (default: .)")
    ap.add_argument("--current", action="append", default=[], metavar="VERSION",
                    help="check this version instead of scanning (repeatable)")
    ap.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub repository (default: {DEFAULT_REPO})")
    ap.add_argument("--fail-on-any", action="store_true", help="fail on any newer release")
    ap.add_argument("--no-fail-on-security", action="store_true",
                    help="only warn about newer security releases")
    lenient = ap.add_mutually_exclusive_group()
    lenient.add_argument("--allow-network-errors", action="store_true",
                         help="only warn (exit 0) if the releases cannot be fetched, for offline builds")
    lenient.add_argument("--strict", action="store_true",
                         help="fail (exit 3) if the releases cannot be fetched; the default, kept for"
                              " old callers")
    ap.add_argument("--releases-json", metavar="FILE", help="read releases from a file (testing, mirrors)")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--format", choices=("auto", "text", "github"), default="auto")
    ap.add_argument("--version", action="version", version=f"check_update {VERSION}")
    args = ap.parse_args(argv)
    if not _valid_repo(args.repo):
        ap.error(f"--repo must be OWNER/NAME, not {args.repo!r}")

    github = args.format == "github" or (args.format == "auto" and os.environ.get("GITHUB_ACTIONS") == "true")
    reporter = Reporter(github)
    pins = [Pin("--current", v) for v in args.current] if args.current else find_pins(args.path)
    if not pins:
        reporter.warning(f"no pinned fsguard version found below {os.path.abspath(args.path)}")
        return EXIT_OK
    try:
        if args.releases_json:
            with open(args.releases_json, encoding="utf-8") as fh:  # fsguard: allow(test input)
                data = json.load(fh)
        else:
            data = fetch_release_data(args.repo, args.timeout)
        releases, unversioned = split_releases(data)
    except (OSError, ValueError, FetchError) as e:
        msg = f"cannot fetch the releases of {args.repo}: {e}"
        if args.allow_network_errors:
            reporter.warning(f"{msg} (ignored: --allow-network-errors)", sys.stderr)
            return EXIT_OK
        reporter.error(msg, sys.stderr)
        return EXIT_FETCH
    status = evaluate(pins, releases, reporter, args.fail_on_any, not args.no_fail_on_security)
    incomplete = False
    for tag, security in unversioned:
        what = "a security fix" if security else "a release"
        msg = (f"{args.repo} published {what} whose tag '{tag}' is not a version vX.Y.Z, so the check"
               " cannot tell whether it is newer")
        if security and not args.no_fail_on_security:
            reporter.error(msg, sys.stderr)
            incomplete = True
        else:
            reporter.warning(msg, sys.stderr)
    return EXIT_INCOMPLETE if incomplete else status


if __name__ == "__main__":
    sys.exit(main())
