// Kernel sandbox (spec section 11): Landlock on Linux, nothing elsewhere.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

#ifdef __linux__
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace fsguard::detail {

#ifdef __linux__

namespace {

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif

constexpr std::uint64_t kWriteFile = 1ull << 1;
constexpr std::uint64_t kReadFile = 1ull << 2;
constexpr std::uint64_t kReadDir = 1ull << 3;
constexpr std::uint64_t kRemoveDir = 1ull << 4;
constexpr std::uint64_t kRemoveFile = 1ull << 5;
constexpr std::uint64_t kMakeDir = 1ull << 7;
constexpr std::uint64_t kMakeReg = 1ull << 8;
constexpr std::uint64_t kRefer = 1ull << 13;
constexpr std::uint64_t kTruncate = 1ull << 14;
constexpr std::uint64_t kFileRights = kReadFile | kWriteFile | kTruncate;

struct RulesetAttr {
    std::uint64_t handled_access_fs;
};

struct __attribute__((packed)) PathBeneathAttr {
    std::uint64_t allowed_access;
    std::int32_t parent_fd;
};

std::uint64_t rights_for(Perms perms, int abi) {
    std::uint64_t r = 0;
    if (perms.contains(Perms::read())) {
        r |= kReadFile | kReadDir;
    }
    if (perms.contains(Perms::create())) {
        // Opening the new file for writing is checked as WRITE_FILE, and the rename that
        // completes an atomic write removes the temporary name.
        r |= kMakeReg | kMakeDir | kWriteFile | kRemoveFile;
    }
    if (perms.contains(Perms::modify())) {
        // An atomic replace creates a temporary sibling and removes the old entry.
        r |= kWriteFile | kMakeReg | kRemoveFile | (abi >= 3 ? kTruncate : 0);
    }
    if (perms.contains(Perms::del())) {
        r |= kRemoveFile | kRemoveDir;
    }
    if (perms.contains(Perms::rename())) {
        r |= kRemoveFile | kRemoveDir | (abi >= 2 ? kRefer : 0);
    }
    return r;
}

} // namespace

SandboxStatus apply_landlock(const std::vector<SandboxRule>& rules, bool restrict_reads) {
    SandboxStatus status;
    long abi = ::syscall(SYS_landlock_create_ruleset, static_cast<void*>(nullptr), std::size_t{0},
                         1u /* LANDLOCK_CREATE_RULESET_VERSION */);
    if (abi < 0) {
        int e = errno;
        status.reason = e == EOPNOTSUPP ? "Landlock is disabled in this kernel"
                                        : "Landlock is not supported by this kernel";
        return status;
    }
    status.abi = static_cast<int>(abi);
    std::uint64_t handled = kWriteFile | kMakeReg | kMakeDir | kRemoveFile | kRemoveDir;
    if (abi >= 2) {
        handled |= kRefer;
    }
    if (abi >= 3) {
        handled |= kTruncate;
    }
    if (restrict_reads) {
        handled |= kReadFile | kReadDir;
    }
    RulesetAttr attr{handled};
    long ruleset = ::syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0u);
    if (ruleset < 0) {
        throw Error(Code::io_error, "kernel_sandbox", {}, std::nullopt, "landlock_create_ruleset failed",
                    {errno, std::generic_category()});
    }
    int rfd = static_cast<int>(ruleset);
    auto add = [&](const std::string& path, std::uint64_t access, bool is_dir) {
        access &= handled;
        if (!is_dir) {
            access &= kFileRights;
        }
        if (access == 0) {
            return;
        }
        int fd = ::open(path.c_str(), O_PATH | O_CLOEXEC);
        if (fd < 0) {
            return; // a root that vanished cannot be written to anyway
        }
        PathBeneathAttr pb{access, fd};
        long r = ::syscall(SYS_landlock_add_rule, rfd, 1 /* LANDLOCK_RULE_PATH_BENEATH */, &pb, 0u);
        int e = errno;
        ::close(fd);
        if (r != 0) {
            ::close(rfd);
            throw Error(Code::io_error, "kernel_sandbox", u8path(path), std::nullopt, "landlock_add_rule failed",
                        {e, std::generic_category()});
        }
    };
    for (const auto& rule : rules) {
        add(rule.path.str(), rights_for(rule.perms, static_cast<int>(abi)), rule.is_dir);
    }
    add("/dev/null", kWriteFile | kTruncate | kReadFile, false);
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || ::syscall(SYS_landlock_restrict_self, rfd, 0u) != 0) {
        int e = errno;
        ::close(rfd);
        throw Error(Code::io_error, "kernel_sandbox", {}, std::nullopt, "landlock_restrict_self failed",
                    {e, std::generic_category()});
    }
    ::close(rfd);
    status.applied = true;
    return status;
}

#else

SandboxStatus apply_landlock(const std::vector<SandboxRule>&, bool) {
    SandboxStatus status;
#ifdef _WIN32
    status.reason = "Windows offers no file-system sandbox a running process can apply to itself";
#elif defined(__APPLE__)
    status.reason = "sandbox_init is deprecated on macOS";
#else
    status.reason = "no kernel sandbox on this platform";
#endif
    return status;
}

#endif

} // namespace fsguard::detail
