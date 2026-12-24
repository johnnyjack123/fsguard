// POSIX platform layer (Linux, macOS): walk from a trusted directory one component at a time
// without following links (Linux: openat2 with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS), then act
// relative to the verified parent descriptor with the *at calls (spec 8).
// SPDX-License-Identifier: MIT OR Apache-2.0
#ifndef _WIN32

#include "internal.hpp"

#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#endif
#ifdef __APPLE__
#include <stdio.h>
#include <sys/attr.h>
#include <sys/param.h>
#endif

#if defined(__linux__) && !defined(SYS_openat2)
#define SYS_openat2 437
#endif
#if defined(__linux__) && defined(__GLIBC__) && defined(STATX_BASIC_STATS)
#define FSGUARD_HAVE_STATX 1
#ifndef STATX_ATTR_MOUNT_ROOT
#define STATX_ATTR_MOUNT_ROOT 0x00002000
#endif
#endif

namespace fsguard::detail::plat {

namespace {

constexpr int kDirFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
// openat's result when the entry turned out to be a FIFO, socket or device.
constexpr int kSpecial = INT_MIN;

std::error_code posix_ec(int e) { return {e, std::generic_category()}; }

Code map_errno(int e) {
    switch (e) {
    case ENOENT: return Code::not_found;
    case EEXIST: return Code::already_exists;
    case EISDIR: return Code::is_a_directory;
    case ENOTDIR: return Code::not_a_directory;
    case ENOTEMPTY: return Code::directory_not_empty;
    case EXDEV: return Code::cross_device;
    // A link where the check saw none: the file system changed after the check.
    case ELOOP: return Code::race_detected;
    default: return Code::io_error;
    }
}

[[noreturn]] void fail_errno(int e) { sys_fail(map_errno(e), posix_ec(e)); }
[[noreturn]] void race(const char* what) { sys_fail(Code::race_detected, {}, what); }
[[noreturn]] void special() { sys_fail(Code::special_file, {}, "a FIFO, socket or device file"); }

bool is_errno(const SysError& e, int no) { return e.ec.category() == std::generic_category() && e.ec.value() == no; }

// A stat result with the inode kept separately (Info has no room for it).
struct Stat {
    Info info;
    std::uint64_t ino = 0;
};

Kind kind_of_mode(unsigned mode) {
    switch (mode & S_IFMT) {
    case S_IFREG: return Kind::file;
    case S_IFDIR: return Kind::dir;
    case S_IFLNK: return Kind::link;
    default: return Kind::other;
    }
}

Stat stat_from(const struct stat& st) {
    Stat s;
    unsigned mode = static_cast<unsigned>(st.st_mode);
    s.info.kind = kind_of_mode(mode);
    s.info.size = s.info.kind == Kind::file ? static_cast<std::uint64_t>(st.st_size) : 0;
    s.info.nlink = static_cast<std::uint64_t>(st.st_nlink);
#ifdef __APPLE__
    const struct timespec& mt = st.st_mtimespec;
#else
    const struct timespec& mt = st.st_mtim;
#endif
    s.info.has_mtime = mt.tv_sec >= 0;
    s.info.mtime_ns = static_cast<std::int64_t>(mt.tv_sec) * 1000000000LL + static_cast<std::int64_t>(mt.tv_nsec);
    s.info.readonly = (mode & 0222) == 0;
    s.info.mode = mode & 07777;
    s.info.dev = static_cast<std::uint64_t>(st.st_dev);
    s.ino = static_cast<std::uint64_t>(st.st_ino);
    s.info.id = Id{s.info.dev, 0, s.ino};
    return s;
}

bool fstatat_plain(int dir, const char* name, Stat& out, int& err) {
    struct stat st;
    if (::fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        err = errno;
        return false;
    }
    out = stat_from(st);
    return true;
}

// fstatat without following a link; on Linux through statx, which also reports mount roots (a
// bind mount of the same file system has the same st_dev).
bool fstatat_try(int dir, const std::string& name, Stat& out, int& err) {
#ifdef FSGUARD_HAVE_STATX
    struct statx sx;
    std::memset(&sx, 0, sizeof sx);
    if (::statx(dir, name.c_str(), AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &sx) != 0) {
        err = errno;
        if (err != ENOSYS) {
            return false;
        }
        return fstatat_plain(dir, name.c_str(), out, err);
    }
    unsigned mode = sx.stx_mode;
    out.info.kind = kind_of_mode(mode);
    out.info.size = out.info.kind == Kind::file ? static_cast<std::uint64_t>(sx.stx_size) : 0;
    out.info.nlink = sx.stx_nlink;
    out.info.has_mtime = sx.stx_mtime.tv_sec >= 0;
    out.info.mtime_ns = static_cast<std::int64_t>(sx.stx_mtime.tv_sec) * 1000000000LL +
                        static_cast<std::int64_t>(sx.stx_mtime.tv_nsec);
    out.info.readonly = (mode & 0222) == 0;
    out.info.mode = mode & 07777;
    out.info.dev = static_cast<std::uint64_t>(makedev(sx.stx_dev_major, sx.stx_dev_minor));
    const std::uint64_t mount_attr = STATX_ATTR_MOUNT_ROOT;
    out.info.mount_root = (sx.stx_attributes_mask & mount_attr) != 0 && (sx.stx_attributes & mount_attr) != 0;
    out.ino = sx.stx_ino;
    out.info.id = Id{out.info.dev, 0, out.ino};
    return true;
#else
    return fstatat_plain(dir, name.c_str(), out, err);
#endif
}

Stat fstatat_or_fail(int dir, const std::string& name) {
    Stat s;
    int err = 0;
    if (!fstatat_try(dir, name, s, err)) {
        fail_errno(err);
    }
    return s;
}

Stat fstat_full(int fd) {
    struct stat st;
    if (::fstat(fd, &st) != 0) {
        fail_errno(errno);
    }
    return stat_from(st);
}

Owned open_base(const NPath& base, const std::optional<Id>& id) {
    int fd = ::open(base.str().c_str(), kDirFlags);
    if (fd < 0) {
        fail_errno(errno);
    }
    Owned h(fd);
    if (id) {
        Stat s = fstat_full(fd);
        if (s.info.dev != id->vol || s.ino != id->lo) {
            race("a root was replaced after registration");
        }
    }
    return h;
}

// Links and escapes during the walk mean the file system changed after the check.
[[noreturn]] void walk_fail(int e) {
    if (e == ELOOP || e == EXDEV) {
        race("a link appeared below the root");
    }
    fail_errno(e);
}

Owned openat_dir(int dir, const NString& name) {
    int fd = ::openat(dir, name.c_str(), kDirFlags | O_NOFOLLOW);
    if (fd >= 0) {
        return Owned(fd);
    }
    int e = errno;
    // Linux reports a link opened with O_NOFOLLOW | O_DIRECTORY as "not a directory".
    if (e == ENOTDIR) {
        Stat s;
        int err = 0;
        if (fstatat_try(dir, name, s, err) && s.info.kind == Kind::link) {
            race("a link appeared below the root");
        }
    }
    walk_fail(e);
}

#ifdef __linux__
// Returns a descriptor or -errno.
int openat2_beneath(int dir, const std::vector<NString>& comps, std::size_t n) {
    struct OpenHow {
        std::uint64_t flags;
        std::uint64_t mode;
        std::uint64_t resolve;
    };
    constexpr std::uint64_t kResolveNoMagiclinks = 0x02;
    constexpr std::uint64_t kResolveNoSymlinks = 0x04;
    constexpr std::uint64_t kResolveBeneath = 0x08;
    std::string joined;
    for (std::size_t i = 0; i < n; ++i) {
        if (i != 0) {
            joined.push_back('/');
        }
        joined += comps[i];
    }
    // Without O_NOFOLLOW, RESOLVE_NO_SYMLINKS also rejects a link in the last component (ELOOP).
    OpenHow how{static_cast<std::uint64_t>(kDirFlags), 0, kResolveBeneath | kResolveNoSymlinks | kResolveNoMagiclinks};
    for (int attempt = 0; attempt < 8; ++attempt) {
        long r = ::syscall(SYS_openat2, dir, joined.c_str(), &how, sizeof how);
        if (r >= 0) {
            return static_cast<int>(r);
        }
        if (errno != EAGAIN) {
            return -errno;
        }
    }
    return -EAGAIN;
}
#endif

// Opens the directory base/comps[0..n) without following any link below base.
Owned walk(const NPath& base, const std::optional<Id>& id, const std::vector<NString>& comps, std::size_t n) {
    Owned fd = open_base(base, id);
    if (n == 0) {
        return fd;
    }
#ifdef __linux__
    int r = openat2_beneath(fd.get(), comps, n);
    if (r >= 0) {
        return Owned(r);
    }
    int e = -r;
    if (e != ENOSYS && e != EPERM && e != EINVAL && e != E2BIG && e != EAGAIN) {
        walk_fail(e);
    }
#endif
    for (std::size_t i = 0; i < n; ++i) {
        fd = openat_dir(fd.get(), comps[i]);
    }
    return fd;
}

Owned open_parent(const Loc& loc) {
    std::size_t n = loc.rel.empty() ? 0 : loc.rel.size() - 1;
    return walk(loc.base, loc.base_id, loc.rel, n);
}

// Names and inode numbers of a directory's entries without . and ..
std::vector<std::pair<NString, std::uint64_t>> read_names(int fd) {
    int dup = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dup < 0) {
        fail_errno(errno);
    }
    // fdopendir takes ownership of the duplicate; closedir releases it.
    DIR* dirp = ::fdopendir(dup);
    if (dirp == nullptr) {
        int e = errno;
        ::close(dup);
        fail_errno(e);
    }
    // The duplicate shares the read position with fd: start from the beginning.
    ::rewinddir(dirp);
    std::vector<std::pair<NString, std::uint64_t>> names;
    for (;;) {
        struct dirent* ent = ::readdir(dirp);
        if (ent == nullptr) {
            break;
        }
        std::string name(ent->d_name);
        if (name == "." || name == "..") {
            continue;
        }
        names.emplace_back(std::move(name), static_cast<std::uint64_t>(ent->d_ino));
    }
    ::closedir(dirp);
    return names;
}

void unlink_at(int dir, const NString& name, bool is_dir) {
    if (::unlinkat(dir, name.c_str(), is_dir ? AT_REMOVEDIR : 0) != 0) {
        fail_errno(errno);
    }
}

void clear_nonblock(int fd) {
    int fl = ::fcntl(fd, F_GETFL);
    if (fl >= 0) {
        ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
}

#ifdef __linux__
// The target of /proc/self/fd/<fd> as raw bytes; nullopt if it cannot be read.
std::optional<std::string> proc_fd_path(int fd) {
    const std::string link = "/proc/self/fd/" + std::to_string(fd);
    std::vector<char> buf(4096);
    for (;;) {
        ssize_t n = ::readlink(link.c_str(), buf.data(), buf.size());
        if (n < 0) {
            return std::nullopt;
        }
        if (static_cast<std::size_t>(n) < buf.size()) {
            return std::string(buf.data(), static_cast<std::size_t>(n));
        }
        if (buf.size() >= 65536) {
            errno = ENAMETOOLONG;
            return std::nullopt;
        }
        buf.resize(buf.size() * 2);
    }
}
#endif

// A process may hard-link an outside file to the name, let the guard open it and remove the link
// before the count is read, which then reads 1. So an existing file modified in place must still
// be reachable through the opened name before the first byte changes (spec 8, "Hard links on
// POSIX").
void check_name_in_place(int dir, int fd, const NString& name) {
#if defined(__linux__)
    // Removing a name that does not exist takes the directory's lock, which an unlink in progress
    // holds until its name is gone from the cache; the kernel lowers the count before that.
    const std::string lock = ".fsguard-lock-" + random_hex(32);
    if (::unlinkat(dir, lock.c_str(), 0) == 0 || errno != ENOENT) {
        race("cannot lock the directory of the opened file");
    }
    std::optional<std::string> parent = proc_fd_path(dir);
    if (!parent) {
        // Only a missing /proc skips the check (a documented limit): the read fails with ENOENT and
        // /proc/self/fd itself does not exist. Any other failure fails closed: renaming the
        // directory's ancestors can push its path past PATH_MAX.
        struct stat st {};
        if (errno == ENOENT && ::lstat("/proc/self/fd", &st) != 0 && errno == ENOENT) {
            return;
        }
        race("cannot read the path of the opened file's directory");
    }
    // One component below the parent; on a case-insensitive directory the kernel may report
    // another spelling of the name, so only a removed name (" (deleted)") is told apart.
    const std::string prefix = *parent == "/" ? std::string("/") : *parent + "/";
    std::optional<std::string> actual = proc_fd_path(fd);
    if (!actual || actual->size() <= prefix.size() || actual->compare(0, prefix.size(), prefix) != 0) {
        race("the opened name was moved");
    }
    const std::string component = actual->substr(prefix.size());
    const std::string deleted = " (deleted)";
    bool removed = component.size() >= deleted.size() &&
                   component.compare(component.size() - deleted.size(), deleted.size(), deleted) == 0;
    if (component.find('/') != std::string::npos || (removed && component != name)) {
        race("the opened name was removed or moved");
    }
#elif defined(__APPLE__)
    char file[MAXPATHLEN];
    char parent[MAXPATHLEN];
    // Which name F_GETPATH reports once the opened name was removed is not documented (APFS:
    // ENOENT while another name exists, another of the file's names, or the old path once it has
    // none), so the name is also looked up again and must be the file's only name. The last
    // component of F_GETPATH is not compared: APFS may report another case or normalization.
    if (::fcntl(fd, F_GETPATH, file) == -1 || ::fcntl(dir, F_GETPATH, parent) == -1) {
        race("the opened name was removed");
    }
    const std::string path(file);
    const std::size_t slash = path.rfind('/');
    if (slash == std::string::npos || (slash == 0 ? std::string("/") : path.substr(0, slash)) != parent) {
        race("the opened name was moved");
    }
    struct stat named;
    struct stat opened;
    if (::fstatat(dir, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 || ::fstat(fd, &opened) != 0 ||
        named.st_dev != opened.st_dev || named.st_ino != opened.st_ino || named.st_nlink != 1) {
        race("the opened name was removed or replaced");
    }
#else
    (void)dir;
    (void)fd;
    (void)name;
#endif
}

// Opens name in dir without following a link and without blocking (a FIFO must never hang the
// program), then checks the type on the descriptor (spec 8).
Opened open_in(int dir, const NString& name, const OpenSpec& spec) {
    int flags = O_CLOEXEC | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK;
    bool writes = spec.write || spec.append;
    if (spec.read && writes) {
        flags |= O_RDWR;
    } else if (writes) {
        flags |= O_WRONLY;
    } else {
        flags |= O_RDONLY;
    }
    if (spec.append) {
        flags |= O_APPEND;
    }
    auto open = [&](int extra) -> int {
        int fd = ::openat(dir, name.c_str(), flags | extra, static_cast<unsigned>(spec.mode));
        if (fd >= 0) {
            return fd;
        }
        int e = errno;
        // A FIFO without a reader (ENXIO) or a socket cannot be opened.
        if ((extra & O_EXCL) == 0 && e != ENOENT) {
            Stat s;
            int err = 0;
            if (fstatat_try(dir, name, s, err) && s.info.kind == Kind::other) {
                return kSpecial;
            }
        }
        return -e;
    };
    auto fail_open = [](int r) {
        if (r == kSpecial) {
            special();
        }
        fail_errno(-r);
    };
    int fd = -1;
    bool created = false;
    if (spec.in_place && spec.seen) {
        // A file that is gone by now is not-found; nothing is created in its place.
        fd = open(0);
        if (fd < 0) {
            fail_open(fd);
        }
    } else if (spec.in_place) {
        fd = open(O_CREAT | O_EXCL);
        if (fd == -EEXIST) {
            race("an entry appeared at the checked path");
        }
        if (fd < 0) {
            fail_open(fd);
        }
        created = true;
    } else if (spec.create == Create::no) {
        fd = open(0);
        if (fd < 0) {
            fail_open(fd);
        }
    } else {
        fd = open(O_CREAT | O_EXCL);
        if (fd < 0) {
            fail_open(fd);
        }
        created = true;
    }
    Owned h(fd);
    Info inf = fstat_full(fd).info;
    if (inf.kind == Kind::other) {
        special();
    }
    if (spec.in_place && spec.seen) {
        // Order of spec 8: type, link count and identity on the handle, then the name.
        if (inf.kind == Kind::file && inf.nlink > 1) {
            sys_fail(Code::hard_link, {}, "the file has another hard link");
        }
        if (inf.id != *spec.seen) {
            race("the opened file is not the checked one");
        }
        check_name_in_place(dir, fd, name);
    }
    clear_nonblock(fd);
    return Opened{std::move(h), inf, created};
}

void rename_at(int sdir, const NString& sname, int ddir, const NString& dname, bool replace) {
    if (!replace) {
#if defined(__linux__) && defined(SYS_renameat2)
        constexpr unsigned kRenameNoreplace = 1;
        if (::syscall(SYS_renameat2, sdir, sname.c_str(), ddir, dname.c_str(), kRenameNoreplace) == 0) {
            return;
        }
        if (errno != ENOSYS && errno != EINVAL) {
            fail_errno(errno);
        }
#endif
#ifdef __APPLE__
        if (::renameatx_np(sdir, sname.c_str(), ddir, dname.c_str(), RENAME_EXCL) == 0) {
            return;
        }
        if (errno != ENOTSUP && errno != EINVAL) {
            fail_errno(errno);
        }
#endif
        // File systems without an atomic no-replace rename: check, then rename.
        Stat s;
        int err = 0;
        if (fstatat_try(ddir, dname, s, err)) {
            fail_errno(EEXIST);
        }
    }
    if (::renameat(sdir, sname.c_str(), ddir, dname.c_str()) != 0) {
        fail_errno(errno);
    }
}

#ifdef __linux__
// Whether a directory can reach an entry through another spelling: the casefold attribute of
// ext4 and f2fs, or a case-insensitive file system (spec 4.3 step 5).
bool case_insensitive_dir(const NPath& dir) {
    constexpr int kCasefoldFl = 0x40000000;
    static const std::int64_t insensitive[] = {
        0x4d44,      // vfat, msdos
        0x2011bab0,  // exfat
        0xff534d42,  // cifs
        0xfe534d42,  // smb3
        0x517b,      // smbfs
        0x7366746e,  // ntfs3
        0x5346544e,  // ntfs
        0x9660,      // iso9660
        0x4244,      // hfs
        0x482b,      // hfsplus
    };
    int fd = ::open(dir.str().c_str(), kDirFlags | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    Owned h(fd);
    struct statfs sf;
    if (::fstatfs(fd, &sf) == 0) {
        std::int64_t type = static_cast<std::int64_t>(sf.f_type) & 0xffffffffLL;
        for (std::int64_t t : insensitive) {
            if (t == type) {
                return true;
            }
        }
    }
    // FS_IOC_GETFLAGS writes an int-sized flag word (despite the long in its definition).
    int flags = 0;
    return ::ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0 && (flags & kCasefoldFl) != 0;
}

// The stored name of `name` in `dir`: the name itself if an entry has exactly that name, else
// the entry with the same inode (and a name equal under the folding).
std::optional<NString> lookup_stored(const NPath& dir, const NString& name) {
    try {
        Owned fd = open_base(dir, std::nullopt);
        Stat target;
        int err = 0;
        if (!fstatat_try(fd.get(), name, target, err)) {
            return std::nullopt;
        }
        Units want = fold_native(name);
        std::optional<NString> by_inode;
        auto names = read_names(fd.get());
        for (const auto& entry : names) {
            if (entry.first == name) {
                return entry.first;
            }
            if (entry.second == target.ino && !by_inode && fold_native(entry.first) == want) {
                by_inode = entry.first;
            }
        }
        if (by_inode) {
            return by_inode;
        }
        // Short-name aliases (vfat) fold differently from the long name; fall back to the inode.
        for (const auto& entry : names) {
            if (entry.second == target.ino) {
                return entry.first;
            }
        }
    } catch (const SysError&) {
    }
    return std::nullopt;
}
#endif

NPath realpath_of(const NPath& p) {
    char* resolved = ::realpath(p.str().c_str(), nullptr);
    if (resolved == nullptr) {
        fail_errno(errno);
    }
    std::string s(resolved);
    std::free(resolved);
    return parse_trusted(s);
}

} // namespace

Handle invalid_handle() noexcept { return -1; }

void check_opened_name(int dir, int fd, const NString& name) { check_name_in_place(dir, fd, name); }

void close_handle(Handle h) noexcept {
    if (h >= 0) {
        ::close(h);
    }
}

std::optional<Id> identity(const NPath& p) {
    struct stat st;
    if (::lstat(p.str().c_str(), &st) != 0) {
        int e = errno;
        if (e == ENOENT || e == ENOTDIR) {
            return std::nullopt;
        }
        fail_errno(e);
    }
    Id id;
    id.vol = static_cast<std::uint64_t>(st.st_dev);
    id.lo = static_cast<std::uint64_t>(st.st_ino);
    return id;
}

bool exists_follow(const NPath& p) {
    struct stat st;
    return ::stat(p.str().c_str(), &st) == 0;
}

Kind kind_follow(const NPath& p) {
    struct stat st;
    if (::stat(p.str().c_str(), &st) != 0) {
        fail_errno(errno);
    }
    return kind_of_mode(static_cast<unsigned>(st.st_mode));
}

NPath canonicalize(const NPath& p) {
#ifdef __APPLE__
    // realpath does not always report the stored letter case; F_GETPATH does. O_NONBLOCK: the path
    // may name a FIFO, which must not block. O_EVTONLY needs no read permission.
    for (int flags : {O_RDONLY, O_EVTONLY}) {
        int fd = ::open(p.str().c_str(), flags | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        Owned h(fd);
        std::vector<char> buf(MAXPATHLEN + 1, '\0');
        if (::fcntl(fd, F_GETPATH, buf.data()) < 0) {
            break;
        }
        return parse_trusted(std::string(buf.data()));
    }
    return realpath_of(p);
#elif defined(__linux__)
    NPath c = realpath_of(p);
    for (std::size_t i = 0; i < c.comps.size(); ++i) {
        NPath dir = c.first(i);
        if (case_insensitive_dir(dir)) {
            if (auto s = lookup_stored(dir, c.comps[i])) {
                c.comps[i] = *s;
            }
        }
    }
    return c;
#else
    return realpath_of(p);
#endif
}

std::optional<NString> stored_name(const NPath& dir, const NString& name) {
#ifdef __APPLE__
    NPath full = dir.child(name);
    struct attrlist al;
    std::memset(&al, 0, sizeof al);
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_NAME;
    std::vector<char> buf(4 + 8 + 1024 * 3 + 8, '\0');
    if (::getattrlist(full.str().c_str(), &al, buf.data(), buf.size(), FSOPT_NOFOLLOW) != 0) {
        return std::nullopt;
    }
    // Layout: u32 total length, then attrreference_t {i32 offset, u32 length} for the name; the
    // offset is relative to the attrreference_t.
    std::int32_t off = 0;
    std::uint32_t len = 0;
    std::memcpy(&off, buf.data() + 4, 4);
    std::memcpy(&len, buf.data() + 8, 4);
    long start = 4L + off;
    if (start < 0 || static_cast<std::size_t>(start) + len > buf.size()) {
        return std::nullopt;
    }
    std::string s(buf.data() + start, len);
    if (!s.empty() && s.back() == '\0') {
        s.pop_back();
    }
    return s;
#elif defined(__linux__)
    if (case_insensitive_dir(dir)) {
        return lookup_stored(dir, name);
    }
    return std::nullopt;
#else
    (void)dir;
    (void)name;
    return std::nullopt;
#endif
}

std::optional<Info> lstat(const Loc& loc) {
    if (loc.rel.empty()) {
        Owned fd = open_base(loc.base, loc.base_id);
        return fstat_full(fd.get()).info;
    }
    Owned dir;
    try {
        dir = open_parent(loc);
    } catch (const SysError& e) {
        if (is_errno(e, ENOENT) || is_errno(e, ENOTDIR)) {
            return std::nullopt;
        }
        throw;
    }
    Stat s;
    int err = 0;
    if (!fstatat_try(dir.get(), loc.name(), s, err)) {
        if (err == ENOENT || err == ENOTDIR) {
            return std::nullopt;
        }
        fail_errno(err);
    }
    return s.info;
}

Opened open_file(const Loc& loc, const OpenSpec& spec) {
    Owned dir = open_parent(loc);
    return open_in(dir.get(), loc.name(), spec);
}

void mkdir(const Loc& loc, unsigned mode) {
    Owned dir = open_parent(loc);
    if (::mkdirat(dir.get(), loc.name().c_str(), static_cast<mode_t>(mode)) != 0) {
        fail_errno(errno);
    }
}

void remove(const Loc& loc, bool dir) {
    Owned parent = open_parent(loc);
    Kind k = fstatat_or_fail(parent.get(), loc.name()).info.kind;
    if (dir && k != Kind::dir) {
        sys_fail(Code::not_a_directory);
    }
    if (!dir && k == Kind::dir) {
        sys_fail(Code::is_a_directory);
    }
    unlink_at(parent.get(), loc.name(), dir);
}

void rename(const Loc& src, const Loc& dst, bool replace) {
    Owned sdir = open_parent(src);
    Owned ddir = open_parent(dst);
    rename_at(sdir.get(), src.name(), ddir.get(), dst.name(), replace);
}

Entries Dir::entries() const {
    auto names = read_names(h_.get());
    Entries out;
    out.reserve(names.size());
    for (auto& entry : names) {
        Stat s;
        int err = 0;
        if (fstatat_try(h_.get(), entry.first, s, err)) {
            out.emplace_back(std::move(entry.first), s.info);
        } else if (err != ENOENT) {
            fail_errno(err);
        }
    }
    return out;
}

Dir Dir::child(const NString& name) const { return Dir(openat_dir(h_.get(), name), path_.child(name)); }

void Dir::remove(const NString& name, bool dir) const { unlink_at(h_.get(), name, dir); }

Opened Dir::open_read(const NString& name) const {
    OpenSpec spec;
    spec.read = true;
    return open_in(h_.get(), name, spec);
}

std::uint64_t Dir::dev() const { return fstat_full(h_.get()).info.dev; }

Dir open_dir(const Loc& loc) { return Dir(walk(loc.base, loc.base_id, loc.rel, loc.rel.size()), loc.full()); }

Entries list(const Loc& loc) { return open_dir(loc).entries(); }

std::uint64_t write_atomic(const Loc& loc, const Reader& src, bool replace, bool fsync, Mode mode) {
    Owned dir = open_parent(loc);
    const NString name = loc.name();
    std::optional<Info> existing;
    {
        Stat s;
        int err = 0;
        if (fstatat_try(dir.get(), name, s, err)) {
            existing = s.info;
        }
    }
    if (existing && existing->kind == Kind::other) {
        special();
    }
    // A private file never becomes readable by others, not even for a moment: the temporary file
    // starts as 0600 and gets its final bits with fchmod before the rename (spec 6.2).
    std::optional<unsigned> bits;
    if (mode.exact) {
        bits = mode.bits & 0777;
    } else if (existing && existing->kind == Kind::file) {
        bits = existing->mode & 0777;
    }
    for (int attempt = 0; attempt < 16; ++attempt) {
        NString tmp = temp_name(name, "tmp");
        unsigned create_mode = bits ? 0600 : 0666;
        int fd = ::openat(dir.get(), tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, create_mode);
        if (fd < 0) {
            if (errno == EEXIST) {
                continue;
            }
            fail_errno(errno);
        }
        Owned f(fd);
        try {
            if (bits && ::fchmod(fd, static_cast<mode_t>(*bits)) != 0) {
                fail_errno(errno);
            }
            std::uint64_t total = 0;
            std::vector<char> buf(65536);
            for (;;) {
                std::size_t n = src(buf.data(), buf.size());
                if (n == 0) {
                    break;
                }
                write_handle(fd, buf.data(), n);
                total += n;
            }
            if (fsync) {
                sync_handle(fd);
            }
            f.reset();
            // A FIFO that appeared at the target meanwhile is never replaced.
            Stat s;
            int err = 0;
            if (fstatat_try(dir.get(), name, s, err) && s.info.kind == Kind::other) {
                special();
            }
            rename_at(dir.get(), tmp, dir.get(), name, replace);
            if (fsync) {
                ::fsync(dir.get());
            }
            return total;
        } catch (...) {
            ::unlinkat(dir.get(), tmp.c_str(), 0);
            throw;
        }
    }
    fail_errno(EEXIST);
}

std::size_t read_handle(Handle h, void* buf, std::size_t n) {
    for (;;) {
        ssize_t r = ::read(h, buf, n);
        if (r >= 0) {
            return static_cast<std::size_t>(r);
        }
        if (errno != EINTR) {
            fail_errno(errno);
        }
    }
}

void write_handle(Handle h, const void* data, std::size_t n) {
    const auto* p = static_cast<const unsigned char*>(data);
    while (n > 0) {
        ssize_t r = ::write(h, p, n);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail_errno(errno);
        }
        p += r;
        n -= static_cast<std::size_t>(r);
    }
}

void sync_handle(Handle h) {
    if (::fsync(h) != 0 && errno != EINVAL && errno != EROFS) {
        fail_errno(errno);
    }
}

void truncate_handle(Handle h) {
    if (::ftruncate(h, 0) != 0) {
        fail_errno(errno);
    }
}

void chmod_handle(Handle h, std::uint32_t mode) {
    if (::fchmod(h, static_cast<mode_t>(mode & 0777)) != 0) {
        fail_errno(errno);
    }
}

Handle null_device() {
    int fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fail_errno(errno);
    }
    return fd;
}

NString current_dir() {
    std::vector<char> buf(4096);
    for (;;) {
        if (::getcwd(buf.data(), buf.size()) != nullptr) {
            return std::string(buf.data());
        }
        if (errno != ERANGE) {
            return std::string();
        }
        buf.resize(buf.size() * 2);
    }
}

NString temp_dir() {
    const char* t = std::getenv("TMPDIR");
    std::string s = t != nullptr && *t != '\0' ? t : "/tmp";
    while (s.size() > 1 && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

void create_dir_plain(const NPath& p) {
    if (::mkdir(p.str().c_str(), 0777) != 0) {
        fail_errno(errno);
    }
}

void create_private_dir(const NPath& p) {
    if (::mkdir(p.str().c_str(), 0700) != 0) {
        fail_errno(errno);
    }
}

void remove_dir_plain(const NPath& p) noexcept { ::rmdir(p.str().c_str()); }

std::optional<std::string> get_env(const std::string& name) {
    const char* v = std::getenv(name.c_str());
    if (v == nullptr) {
        return std::nullopt;
    }
    return std::string(v);
}

} // namespace fsguard::detail::plat

#endif
