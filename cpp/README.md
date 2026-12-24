# fsguard for C++

C++17 implementation of fsguard, the deny-by-default file guard. Behaviour, error codes and policy
files are shared with the other languages; see the [main README](../README.md) and
[spec/SPEC.md](../spec/SPEC.md). No dependencies beyond the standard library and the OS.

## Quick start

```cmake
include(FetchContent)
FetchContent_Declare(fsguard
  GIT_REPOSITORY https://github.com/johnnyjack123/fsguard.git
  GIT_TAG        v1.0.0          # or a commit hash
  SOURCE_SUBDIR  cpp)
FetchContent_MakeAvailable(fsguard)

target_link_libraries(my_app PRIVATE fsguard::fsguard)
```

After `cmake --install`, `find_package(fsguard 1.0 REQUIRED)` provides the same target.

```cpp
#include <fsguard/fsguard.hpp>

fsguard::Guard guard;
fsguard::RootOptions data;
data.name = "data";
data.create = true;
data.deny = {".git", "*.key"};
guard.add_root(app_data_dir, fsguard::Perms::read() | fsguard::Perms::create() | fsguard::Perms::modify(), data);
guard.add_root(config_dir); // read-only

guard.write(app_data_dir / "state.json", json_text);           // atomic, fsync'd
std::string config = guard.read_text(config_dir / "app.toml");
auto upload = guard.join("data", {"uploads", untrusted_name});  // rejects ../, C:\, CON, a:b …

try {
    guard.delete_tree(app_data_dir / "cache");                  // needs delete: denied here
} catch (const fsguard::Error& e) {
    // e.code() == fsguard::Code::permission_missing, e.code_name() == "permission-missing"
}
```

Or from a policy file (spec section 10.7):

```cpp
auto guard = fsguard::Guard::from_policy_file("policy.json", {{"APP", "MyApp"}});
```

Paths are `std::filesystem::path`; text and names in `DirEntry`, events and errors are UTF-8
(`fsguard::u8path` and `fsguard::to_utf8` convert). Every `Guard` method is safe to call from
several threads. `fsguard::File` is a RAII handle for `open`, `fsguard::Grant` revokes its root
when it goes out of scope, and the temp root is deleted by `close()` or the destructor.

## Guarantees

| platform | level (spec section 8) |
|---|---|
| Linux | race-free: `openat2` with `RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS` from the root's descriptor (per-component `O_NOFOLLOW` walk on kernels before 5.6), then `openat`/`unlinkat`/`mkdirat`/`renameat2` relative to the verified parent |
| macOS | race-free: the same walk with `openat(O_NOFOLLOW)` per component, `renameatx_np(RENAME_EXCL)` |
| Windows | verified, parent pinned: no-follow handles on `\\?\` paths checked with `GetFinalPathNameByHandleW`; deletes and renames act through the handle (POSIX semantics); new files and directories are verified and removed again on a mismatch. Creations and renames hold the verified parent directory open without delete sharing until they are done, so NTFS refuses to rename or delete it or any directory above it meanwhile |

In-place writes on Windows (`append`, `open` in a writing mode, `write` with `atomic = false` or on
a file root, backups and copies into a file root) open the file without `FILE_SHARE_DELETE`, so
nobody can remove the opened hard link before its link count is read; an `fsguard::File` from `open`
in a writing mode keeps its file from being deleted or renamed until it is closed. Linux and macOS
cannot keep the name in place, so there the opened handle must be the entry the decision saw, and
after the link count the opened name is checked again: on Linux under the directory's lock through
`/proc/self/fd`, on macOS with `fcntl(F_GETPATH)` and a second lookup of the name, which must find
the file with a single link. On Linux this closes the window on local file systems. On macOS, which
has no such lock, it narrows the window to a race inside the kernel, and network file systems keep a
narrow documented window (specification section 8, "Hard links on POSIX").

`exists` answers from the resolution itself and has nothing to act on. `apply_kernel_sandbox()`
uses Landlock on Linux and returns `applied: false` elsewhere.

Roots are matched by file identity (device and inode, volume serial and file id), so another
spelling of a root (case, Unicode normalization, 8.3 names, links) never reaches it. FIFOs,
sockets and devices are refused with `special-file`; `delete_tree` never crosses a mount point
(`cross-device`).

`describe()` returns the configuration, `canonical(path)` the resolved spelling of a path.
`<fsguard/testing.hpp>` offers `fsguard::testing::assert_confined(guard)` and
`check_confinement(guard, options)`: they attack a mirror of the guard's roots in a scratch
directory with the probe catalogue of spec section 13 (shipped inside the library) and never touch
the guard's own roots.

## Building and testing

```sh
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build
ctest --test-dir cpp/build --output-on-failure
```

Tests are built when fsguard is the top-level project (`FSGUARD_BUILD_TESTS`). They run the
shared conformance vectors, unit tests and two consumer projects (installed package and
`add_subdirectory`). Warnings are errors in the top-level build (`FSGUARD_WERROR`).

Licence: MIT OR Apache-2.0.
