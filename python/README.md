# fsguard for Python

Deny-by-default file-system guard. A program registers the locations it needs, each with the
smallest permission set, and performs every file operation through the guard. Paths are resolved
before every decision, links never lead out of the registered roots, recursive deletes never
follow links and stop at a circuit breaker.

Python 3.10 or newer, no dependencies. Full documentation, the permission model and the
per-platform guarantees: <https://github.com/johnnyjack123/fsguard>.

## Install

```sh
pip install "fsguard @ git+https://github.com/johnnyjack123/fsguard@v1.0.0#subdirectory=python"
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

On Windows, in-place writes (`append`, `open` in a writing mode, `write` with `atomic=False` or on a
file root, backups and copies into a file root) open the file without `FILE_SHARE_DELETE`, so nobody
can remove the opened hard link before its link count is read; a stream from `open` in a writing
mode keeps its file from being deleted or renamed until it is closed. Linux and macOS cannot keep
the name in place, so there the opened handle must be the entry the decision saw, and after the link
count the opened name is checked again: on Linux under the directory's lock through `/proc/self/fd`,
on macOS with `fcntl(F_GETPATH)` and a second lookup of the name, which must find the file with a
single link. On Linux this closes the window on local file systems. On macOS, which has no such
lock, it narrows the window to a race inside the kernel, and network file systems keep a narrow
documented window (specification section 8, "Hard links on POSIX").

On Windows, directory handles allow delete sharing: another process can move a directory away
after it was verified. The operation still acts through the verified handles, and entries it
created are verified and removed again on a mismatch, but the move is not prevented (spec 8; Rust
and C++ hold the parent directory of creations and renames without delete sharing).

## Test your configuration

`fsguard.testing` attacks a mirror of a guard's configuration (sibling and parent paths, links,
case and Unicode variants, nested read-only roots, deny patterns, …) and fails if anything
escapes. It never touches the guard's own roots.

```python
from fsguard.testing import assert_confined

def test_file_access_is_confined():
    assert_confined(build_guard())  # raises ConfinementError (an AssertionError) with a report
```
