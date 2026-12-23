// POSIX platform layer (Linux, macOS): every operation walks from the root's directory descriptor
// one component at a time without following links and acts relative to the verified parent.
// SPDX-License-Identifier: MIT OR Apache-2.0
#ifndef _WIN32

#include "internal.hpp"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/syscall.h>
#endif
#ifdef __APPLE__
#include <stdio.h>
#include <sys/attr.h>
#include <sys/param.h>
#endif

namespace fsguard::detail::plat {

namespace {

std::error_code posix_ec(int e) { return {e, std::generic_category()}; }

Code map_errno(int e) {
    switch (e) {
    case ENOENT: return Code::not_found;
    case EEXIST: return Code::already_exists;
    case EISDIR: return Code::is_a_directory;
    case ENOTDIR: return Code::not_a_directory;
    case ENOTEMPTY: return Code::directory_not_empty;
    case EXDEV: return Code::cross_device;
    case ELOOP: return Code::link_in_path;
    default: return Code::io_error;
    }
}

[[noreturn]] void fail_errno(int e) { fail(map_errno(e), posix_ec(e)); }

class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    ~Fd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    Fd(Fd&& o) noexcept : fd_(o.release()) {}
    Fd& operator=(Fd&& o) noexcept {
        if (this != &o) {
            if (fd_ >= 0) {
                ::close(fd_);
            }
            fd_ = o.release();
        }
        return *this;
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const noexcept { return fd_; }
    int release() noexcept {
        int f = fd_;
        fd_ = -1;
        return f;
    }

private:
    int fd_;
};

EntryInfo info_from_stat(const struct stat& st) {
    EntryInfo e;
    e.exists = true;
    if (S_ISLNK(st.st_mode)) {
        e.kind = Kind::link;
    } else if (S_ISDIR(st.st_mode)) {
        e.kind = Kind::dir;
    } else if (S_ISREG(st.st_mode)) {
        e.kind = Kind::file;
    } else {
        e.kind = Kind::other;
    }
    e.size = e.kind == Kind::file ? static_cast<std::uint64_t>(st.st_size) : 0;
    e.nlink = static_cast<std::uint64_t>(st.st_nlink);
#ifdef __APPLE__
    e.mtime_ns = static_cast<std::int64_t>(st.st_mtimespec.tv_sec) * 1000000000LL + st.st_mtimespec.tv_nsec;
#else
    e.mtime_ns = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
#endif
    e.readonly = (st.st_mode & S_IWUSR) == 0;
    e.has_id = true;
    e.dev = static_cast<std::uint64_t>(st.st_dev);
    e.ino = static_cast<std::uint64_t>(st.st_ino);
    return e;
}

int base_flags() {
#ifdef O_PATH
    return O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
    return O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#endif
}

Fd open_base(const NPath& base) {
    int fd = ::open(base.str().c_str(), base_flags());
    if (fd < 0) {
        fail_errno(errno);
    }
    return Fd(fd);
}

Fd dup_fd(const Fd& fd) {
    int d = ::fcntl(fd.get(), F_DUPFD_CLOEXEC, 0);
    if (d < 0) {
        fail_errno(errno);
    }
    return Fd(d);
}

#ifdef __linux__
struct OpenHow {
    std::uint64_t flags;
    std::uint64_t mode;
    std::uint64_t resolve;
};
constexpr std::uint64_t kResolveNoMagiclinks = 0x02;
constexpr std::uint64_t kResolveNoSymlinks = 0x04;
constexpr std::uint64_t kResolveBeneath = 0x08;
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
std::atomic<bool> g_openat2{true};
#endif

// A link found while walking means the tree changed after the path was resolved.
[[noreturn]] void walk_failure(int dirfd, const std::string& comp, int e) {
    if (e == ELOOP || e == ENOTDIR) {
        struct stat st;
        if (::fstatat(dirfd, comp.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
            fail(Code::race_detected, posix_ec(e), "a link appeared in the path");
        }
    }
    fail_errno(e);
}

// Opens base + comps[0..n) as a directory without following any link.
Fd walk(const Fd& base, const std::vector<std::string>& comps, std::size_t n) {
    if (n == 0) {
        return dup_fd(base);
    }
#ifdef __linux__
    if (g_openat2.load(std::memory_order_relaxed)) {
        std::string joined;
        for (std::size_t i = 0; i < n; ++i) {
            if (i != 0) {
                joined.push_back('/');
            }
            joined += comps[i];
        }
        OpenHow how{};
        how.flags = static_cast<std::uint64_t>(O_PATH | O_DIRECTORY | O_CLOEXEC);
        how.resolve = kResolveBeneath | kResolveNoSymlinks | kResolveNoMagiclinks;
        for (int attempt = 0; attempt < 4; ++attempt) {
            long r = ::syscall(SYS_openat2, base.get(), joined.c_str(), &how, sizeof how);
            if (r >= 0) {
                return Fd(static_cast<int>(r));
            }
            int e = errno;
            if (e == EAGAIN || e == EINTR) {
                continue;
            }
            if (e == ENOSYS || e == EPERM || e == E2BIG || e == EINVAL) {
                // Old kernel or a seccomp filter: use the portable walk from now on.
                g_openat2.store(false, std::memory_order_relaxed);
                break;
            }
            if (e == ELOOP || e == EXDEV) {
                fail(Code::race_detected, posix_ec(e), "a link appeared in the path");
            }
            fail_errno(e);
        }
    }
#endif
#if defined(__APPLE__) && defined(O_NOFOLLOW_ANY)
    {
        std::string joined;
        for (std::size_t i = 0; i < n; ++i) {
            if (i != 0) {
                joined.push_back('/');
            }
            joined += comps[i];
        }
        int fd = ::openat(base.get(), joined.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
        if (fd >= 0) {
            return Fd(fd);
        }
        int e = errno;
        if (e == ELOOP) {
            fail(Code::race_detected, posix_ec(e), "a link appeared in the path");
        }
        if (e != EINVAL && e != ENOTSUP) {
            fail_errno(e);
        }
    }
#endif
    Fd cur = dup_fd(base);
    for (std::size_t i = 0; i < n; ++i) {
        int fd = ::openat(cur.get(), comps[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            walk_failure(cur.get(), comps[i], errno);
        }
        cur = Fd(fd);
    }
    return cur;
}

// Descriptor of the directory that holds loc's last component.
Fd walk_parent(const Loc& loc) {
    Fd base = open_base(loc.base);
    return walk(base, loc.rel, loc.rel.size() - 1);
}

// Descriptor of loc itself as a readable directory (for listing and fsync).
Fd open_dir(const Loc& loc) {
    if (loc.rel.empty()) {
        int fd = ::open(loc.base.str().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            fail_errno(errno);
        }
        return Fd(fd);
    }
    Fd parent = walk_parent(loc);
    int fd = ::openat(parent.get(), loc.rel.back().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        struct stat st;
        if ((e == ELOOP || e == ENOTDIR) &&
            ::fstatat(parent.get(), loc.rel.back().c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
            fail(S_ISLNK(st.st_mode) ? Code::link_in_path : Code::not_a_directory, posix_ec(e));
        }
        fail_errno(e);
    }
    return Fd(fd);
}

} // namespace

bool exists_follow(const NPath& path) {
    struct stat st;
    if (::stat(path.str().c_str(), &st) == 0) {
        return true;
    }
    int e = errno;
    return e != ENOENT && e != ENOTDIR && e != ELOOP && e != ENAMETOOLONG;
}

NPath canonicalize(const NPath& existing) {
#ifdef __APPLE__
    // realpath does not always report the stored letter case; F_GETPATH does.
    int fd = ::open(existing.str().c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        char buf[MAXPATHLEN];
        int r = ::fcntl(fd, F_GETPATH, buf);
        ::close(fd);
        if (r != -1) {
            return parse_trusted(std::string(buf));
        }
    }
#endif
    char* resolved = ::realpath(existing.str().c_str(), nullptr);
    if (resolved == nullptr) {
        fail_errno(errno);
    }
    std::string s(resolved);
    std::free(resolved);
    return parse_trusted(s);
}

EntryInfo lstat_path(const NPath& path) {
    struct stat st;
    if (::lstat(path.str().c_str(), &st) == 0) {
        return info_from_stat(st);
    }
    int e = errno;
    if (e == ENOENT || e == ENOTDIR || e == ENAMETOOLONG || e == ELOOP) {
        return {};
    }
    fail_errno(e);
}

std::optional<NString> on_disk_name(const NPath& path) {
#ifdef __APPLE__
    if (path.comps.empty()) {
        return std::nullopt;
    }
    struct attrlist al;
    std::memset(&al, 0, sizeof al);
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_NAME;
    struct alignas(4) {
        std::uint32_t length;
        attrreference_t name;
        char text[NAME_MAX * 3 + 1];
    } buf;
    if (::getattrlist(path.str().c_str(), &al, &buf, sizeof buf, FSOPT_NOFOLLOW) != 0) {
        return std::nullopt;
    }
    const char* text = reinterpret_cast<const char*>(&buf.name) + buf.name.attr_dataoffset;
    std::size_t len = buf.name.attr_length > 0 ? buf.name.attr_length - 1 : 0;
    return std::string(text, len);
#else
    (void)path;
    return std::nullopt;
#endif
}

NString current_dir() {
    std::error_code ec;
    auto p = std::filesystem::current_path(ec);
    if (ec) {
        fail(Code::io_error, ec);
    }
    return p.native();
}

NString temp_dir() {
    std::error_code ec;
    std::string s = std::filesystem::temp_directory_path(ec).native();
    if (ec || s.empty()) {
        s = "/tmp";
    }
    while (s.size() > 1 && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

void create_directories_trusted(const NPath& path) {
    std::error_code ec;
    std::filesystem::create_directories(path.fs(), ec);
    if (ec) {
        fail(Code::io_error, ec);
    }
}

void create_directory_trusted(const NPath& path) {
    if (::mkdir(path.str().c_str(), 0700) != 0) {
        fail_errno(errno);
    }
}

Handle open_file(const Loc& loc, const OpenReq& req, const EntryInfo* expect) {
    Fd parent = walk_parent(loc);
    int flags = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    if (req.read && (req.write || req.append)) {
        flags |= O_RDWR;
    } else if (req.write || req.append) {
        flags |= O_WRONLY;
    } else {
        flags |= O_RDONLY;
    }
    if (req.append) {
        flags |= O_APPEND;
    }
    // A missing file is created exclusively: the decision allowed creating, not replacing
    // something that appeared since, and Landlock would check O_TRUNC as TRUNCATE.
    const bool fresh = req.excl || (req.create && (expect == nullptr || !expect->exists));
    if (fresh) {
        flags |= O_CREAT | O_EXCL;
    }
    int fd = ::openat(parent.get(), loc.rel.back().c_str(), flags, 0666);
    if (fd < 0) {
        int e = errno;
        if (e == ELOOP) {
            fail(Code::link_in_path, posix_ec(e));
        }
        if (e == EEXIST && fresh && !req.excl) {
            fail(Code::race_detected, posix_ec(e), "the file appeared between check and open");
        }
        fail_errno(e);
    }
    Fd file(fd);
    struct stat st;
    if (::fstat(file.get(), &st) != 0) {
        fail_errno(errno);
    }
    if (S_ISDIR(st.st_mode)) {
        fail(Code::is_a_directory);
    }
    if (!S_ISREG(st.st_mode)) {
        fail(Code::io_error, {}, "not a regular file");
    }
    if (!fresh && expect != nullptr && expect->exists && expect->has_id &&
        (static_cast<std::uint64_t>(st.st_dev) != expect->dev || static_cast<std::uint64_t>(st.st_ino) != expect->ino)) {
        fail(Code::race_detected, {}, "the file changed between check and open");
    }
    // Blocking mode for the caller; O_NONBLOCK only protected the open itself against FIFOs.
    int fl = ::fcntl(file.get(), F_GETFL);
    if (fl >= 0) {
        ::fcntl(file.get(), F_SETFL, fl & ~O_NONBLOCK);
    }
    if (req.trunc && !fresh && ::ftruncate(file.get(), 0) != 0) {
        fail_errno(errno);
    }
    return file.release();
}

Handle open_null_device() {
    int fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fail_errno(errno);
    }
    return fd;
}

void close_handle(Handle handle) noexcept {
    if (handle >= 0) {
        ::close(handle);
    }
}

std::size_t read_handle(Handle handle, void* buffer, std::size_t size) {
    for (;;) {
        ssize_t n = ::read(handle, buffer, size);
        if (n >= 0) {
            return static_cast<std::size_t>(n);
        }
        if (errno != EINTR) {
            fail_errno(errno);
        }
    }
}

void write_handle(Handle handle, const void* data, std::size_t size) {
    const auto* p = static_cast<const unsigned char*>(data);
    while (size > 0) {
        ssize_t n = ::write(handle, p, size);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail_errno(errno);
        }
        p += n;
        size -= static_cast<std::size_t>(n);
    }
}

void sync_handle(Handle handle) {
    if (::fsync(handle) != 0 && errno != EINVAL && errno != EROFS) {
        fail_errno(errno);
    }
}

void unlink_entry(const Loc& loc) {
    Fd parent = walk_parent(loc);
    const char* name = loc.rel.back().c_str();
    struct stat st;
    if (::fstatat(parent.get(), name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        fail_errno(errno);
    }
    if (S_ISDIR(st.st_mode)) {
        fail(Code::is_a_directory);
    }
    if (::unlinkat(parent.get(), name, 0) != 0) {
        fail_errno(errno);
    }
}

void remove_dir(const Loc& loc) {
    Fd parent = walk_parent(loc);
    if (::unlinkat(parent.get(), loc.rel.back().c_str(), AT_REMOVEDIR) != 0) {
        int e = errno;
        fail(e == EEXIST ? Code::directory_not_empty : map_errno(e), posix_ec(e));
    }
}

void make_dir(const Loc& loc) {
    Fd parent = walk_parent(loc);
    if (::mkdirat(parent.get(), loc.rel.back().c_str(), 0777) != 0) {
        fail_errno(errno);
    }
}

void rename_entry(const Loc& from, const Loc& to, bool replace) {
    Fd sp = walk_parent(from);
    Fd dp = walk_parent(to);
    const char* sn = from.rel.back().c_str();
    const char* dn = to.rel.back().c_str();
    if (!replace) {
#if defined(__linux__) && defined(SYS_renameat2)
        if (::syscall(SYS_renameat2, sp.get(), sn, dp.get(), dn, 1 /* RENAME_NOREPLACE */) == 0) {
            return;
        }
        if (errno != ENOSYS && errno != EINVAL) {
            fail_errno(errno);
        }
#elif defined(__APPLE__) && defined(RENAME_EXCL)
        if (::renameatx_np(sp.get(), sn, dp.get(), dn, RENAME_EXCL) == 0) {
            return;
        }
        if (errno != ENOTSUP && errno != EINVAL) {
            fail_errno(errno);
        }
#endif
        struct stat st;
        if (::fstatat(dp.get(), dn, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            fail(Code::already_exists);
        }
    }
    if (::renameat(sp.get(), sn, dp.get(), dn) != 0) {
        fail_errno(errno);
    }
}

EntryInfo stat_entry(const Loc& loc) {
    struct stat st;
    if (loc.rel.empty()) {
        Fd base = open_base(loc.base);
        if (::fstat(base.get(), &st) != 0) {
            fail_errno(errno);
        }
        return info_from_stat(st);
    }
    Fd parent = walk_parent(loc);
    if (::fstatat(parent.get(), loc.rel.back().c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int e = errno;
        if (e == ENOENT) {
            return {};
        }
        fail_errno(e);
    }
    return info_from_stat(st);
}

std::vector<DirItem> list_entries(const Loc& loc) {
    Fd dir = open_dir(loc);
    DIR* d = ::fdopendir(dir.get());
    if (d == nullptr) {
        fail_errno(errno);
    }
    dir.release();
    std::vector<DirItem> items;
    for (;;) {
        errno = 0;
        struct dirent* ent = ::readdir(d);
        if (ent == nullptr) {
            int e = errno;
            if (e != 0) {
                ::closedir(d);
                fail_errno(e);
            }
            break;
        }
        std::string name(ent->d_name);
        if (name == "." || name == "..") {
            continue;
        }
        struct stat st;
        if (::fstatat(::dirfd(d), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue; // removed while listing
        }
        items.push_back(DirItem{name, info_from_stat(st)});
    }
    ::closedir(d);
    return items;
}

void sync_dir(const Loc& dir) noexcept {
    try {
        Fd fd = open_dir(dir);
        ::fsync(fd.get());
    } catch (...) {
    }
}

} // namespace fsguard::detail::plat

#endif // !_WIN32
