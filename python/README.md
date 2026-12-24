# fsguard for Python

Deny-by-default file-system guard. A program registers the locations it needs, each with the
smallest permission set, and performs every file operation through the guard. Paths are resolved
before every decision, links never lead out of the registered roots, recursive deletes never
follow links and stop at a circuit breaker.

Python 3.10 or newer, no dependencies. Full documentation, the permission model and the
per-platform guarantees: <https://github.com/johnnyjack123/fsguard>.

## Install

```sh
pip install "fsguard @ git+https://github.com/johnnyjack123/fsguard@v0.1.0#subdirectory=python"
```

## Quick start

```python
from fsguard import Guard, Perm, READ_ONLY

with Guard() as guard:
    # Least privilege: read-only input, an output folder that may only gain new files.
    guard.add_root("/home/me/Documents/in", READ_ONLY, name="in", deny=[".git"])
    guard.add_root("/home/me/.local/share/myapp", Perm.READ | Perm.CREATE, name="data")

    text = guard.read_text("/home/me/Documents/in/notes.txt")
    out = guard.join("data", "reports", "notes.md")  # rejects "..", absolute paths, CON …
    guard.write(out, text.upper(), create_parents=True)  # atomic: temp file + rename

    guard.delete_file("/home/me/Documents/in/notes.txt")  # AccessDenied: no delete permission
```

Errors are `fsguard.FsGuardError` subclasses with a stable `code` (`outside-roots`,
`permission-missing`, `denied-by-pattern`, …); `AccessDenied` is also a `PermissionError`,
`NotFound` a `FileNotFoundError`.

On Windows, in-place writes (`append`, `open` in a writing mode, `write` with `atomic=False` or on
a file root, backups and copies into a file root) open the file without `FILE_SHARE_DELETE`, so
nobody can remove the opened hard link before its link count is read; a stream from `open` in a
writing mode keeps its file from being deleted or renamed until it is closed. Linux and macOS
cannot keep the name in place: a process that hard-links a file into a root and unlinks it right
after the open can still redirect an in-place write (specification section 8, "Hard links on
POSIX").

## Test your configuration

`fsguard.testing` attacks a mirror of a guard's configuration (sibling and parent paths, links,
case and Unicode variants, nested read-only roots, deny patterns, …) and fails if anything
escapes. It never touches the guard's own roots.

```python
from fsguard.testing import assert_confined

def test_file_access_is_confined():
    assert_confined(build_guard())  # raises ConfinementError (an AssertionError) with a report
```
