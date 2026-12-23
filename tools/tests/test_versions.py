"""Every manifest carries the version of the newest CHANGELOG release, so a tag is consistent."""

from __future__ import annotations

import json
import os
import re
import unittest
from typing import Dict, Optional

from _support import REPO

SOURCES = {
    "rust/Cargo.toml": r'(?m)^version\s*=\s*"([^"]+)"',
    "python/pyproject.toml": r'(?m)^version\s*=\s*"([^"]+)"',
    "python/src/fsguard/__init__.py": r'(?m)^__version__ = "([^"]+)"',
    "cpp/CMakeLists.txt": r"project\(\s*fsguard\s+VERSION\s+([0-9.]+)",
    "dart/pubspec.yaml": r"(?m)^version:\s*([0-9][^\s#]*)",
    "csharp/src/Fsguard/Fsguard.csproj": r"<Version>([^<]+)</Version>",
    "tools/bypass_scan.py": r'(?m)^VERSION = "([^"]+)"',
    "tools/check_update.py": r'(?m)^VERSION = "([^"]+)"',
}


def read(rel: str) -> Optional[str]:
    path = os.path.join(REPO, *rel.split("/"))
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class VersionTests(unittest.TestCase):
    def test_manifests_match_changelog(self) -> None:
        changelog = read("CHANGELOG.md") or ""
        m = re.search(r"(?m)^## \[(\d+\.\d+\.\d+)\]", changelog)
        self.assertIsNotNone(m, "CHANGELOG.md has no released version")
        expected = m.group(1) if m else ""
        found: Dict[str, str] = {}
        for rel, pattern in SOURCES.items():
            text = read(rel)
            if text is not None:
                v = re.search(pattern, text)
                self.assertIsNotNone(v, f"no version in {rel}")
                found[rel] = v.group(1) if v else ""
        package = read("package.json")
        if package is not None:
            found["package.json"] = json.loads(package)["version"]
        for rel, version in found.items():
            self.assertEqual(version, expected, f"{rel} has {version}, CHANGELOG.md has {expected}")


if __name__ == "__main__":
    unittest.main()
