from __future__ import annotations

import os
import sys
from collections.abc import Iterator

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _support import CONFORMANCE, make_sandbox, remove_tree


@pytest.fixture
def sandbox() -> Iterator[str]:
    """A fresh, canonically spelled directory in the system temp dir.

    It is removed without following links: pytest's own tmp_path cleanup uses shutil.rmtree,
    which follows junctions before Python 3.12.
    """
    path = os.path.realpath(make_sandbox("fsguard-test-"))
    try:
        yield path
    finally:
        remove_tree(path)


def _is_vector(item: pytest.Item) -> bool:
    return (
        isinstance(item, pytest.Function)
        and item.originalname == "test_vector"
        and item.path.name == "test_conformance.py"
    )


def pytest_collection_finish(session: pytest.Session) -> None:
    CONFORMANCE.selected = sum(1 for item in session.items if _is_vector(item))


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    # Runs inside the terminal reporter's wrapper, so before pytest_terminal_summary.
    if not CONFORMANCE.selected:
        return
    CONFORMANCE.finish()
    if CONFORMANCE.failed and session.exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    # Printed even when every test passed and with -q, so the CI log always has the lines.
    if not CONFORMANCE.selected:
        return
    terminalreporter.section("fsguard conformance")
    for line in CONFORMANCE.lines + CONFORMANCE.summary:
        terminalreporter.write_line(line)
