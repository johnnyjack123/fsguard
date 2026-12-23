"""Shared helpers for the tools tests."""

from __future__ import annotations

import os
import re
import sys
from typing import Set

TESTS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(REPO, "tools")
ENFORCE = os.path.join(REPO, "enforce")
FIXTURES = {
    "rust": os.path.join(ENFORCE, "fixtures", "rust", "src", "lib.rs"),
    "python": os.path.join(ENFORCE, "fixtures", "python", "bypass.py"),
    "node": os.path.join(ENFORCE, "fixtures", "node", "bypass.mjs"),
    "cpp": os.path.join(ENFORCE, "fixtures", "cpp", "bypass.cpp"),
    "csharp": os.path.join(ENFORCE, "fixtures", "csharp", "Bypass.cs"),
    "dart": os.path.join(ENFORCE, "fixtures", "dart", "bypass.dart"),
}

if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)


def marked(path: str, *tags: str) -> Set[int]:
    """Lines whose trailing comment consists only of marker words, one of which is in `tags`."""
    pattern = re.compile(r"(?://|#)\s*([A-Z]+(?:\s+[A-Z]+)*)\s*$")
    found: Set[int] = set()
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh, start=1):
            m = pattern.search(line)
            if m and set(m.group(1).split()) & set(tags):
                found.add(i)
    return found
