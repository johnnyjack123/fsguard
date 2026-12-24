// Internal declarations shared by the fsguard sources. Not part of the public API.
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include "fsguard/fsguard.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace fsguard::detail {

#ifdef _WIN32
using NString = std::wstring;
using NChar = wchar_t;
inline constexpr NChar kSep = L'\\';
#else
using NString = std::string;
using NChar = char;
inline constexpr NChar kSep = '/';
#endif

inline constexpr const char* kMarkerName = ".fsguard-owned";

// A name as a sequence of units for the folding of spec Appendix B: Unicode scalar values,
// unpaired UTF-16 surrogates (Windows names) and invalid UTF-8 bytes (POSIX names, 0x110000 + b).
using Units = std::vector<std::uint32_t>;

// ---------------------------------------------------------------------------------------------
// Text (text.cpp)

NString from_utf8(std::string_view utf8);
std::string to_utf8(const NString& native);
std::u32string decode_utf8(std::string_view utf8);
void append_utf8(std::string& out, char32_t cp);
NString native_literal(const char* ascii);
bool valid_utf8(std::string_view s);

Units units_of_utf8(std::string_view s);
Units units_of_native(const NString& s);
Units fold_units(const Units& units);
inline Units fold_native(const NString& s) { return fold_units(units_of_native(s)); }
inline Units fold_utf8(std::string_view s) { return fold_units(units_of_utf8(s)); }
// UTF-8 of units; units that are no scalar value become U+FFFD.
std::string utf8_of_units(const Units& units);
// Canonical decomposition, for the name variants of the test helper.
std::string nfd(std::string_view utf8);

std::string random_hex(std::size_t digits);

// ---------------------------------------------------------------------------------------------
// Paths (paths.cpp)

// An absolute path split into a prefix and components. Windows: prefix "C:", "\\server\share"
// or a verbatim prefix the system returned ("\\?\Volume{...}"); POSIX: empty prefix for "/".
struct NPath {
    NString prefix;
    std::vector<NString> comps;

    NString str() const;
    std::filesystem::path fs() const { return std::filesystem::path(str()); }
    NPath parent() const;
    NPath child(const NString& name) const;
    // The prefix and the first k components.
    NPath first(std::size_t k) const;
};

// Splits a trusted absolute path (results of the system, the current directory) without
// validation; verbatim prefixes of drive and UNC paths are removed.
NPath parse_trusted(const NString& raw);
// Spec 4.1 and 4.2: shape validation, joining to the current directory and lexical normalization.
Code normalize(const NString& raw, NPath& out);
// Spec 4.1 rule 2.6 on UTF-16 code units; unpaired surrogates are ordinary characters.
Code check_component_u16(const std::u16string& c);
// The component rules of safe_join (6.6): at most 255 UTF-8 bytes and 255 UTF-16 code units.
Code check_component_portable(std::string_view utf8);

// The lenient comparison of 4.4: equal, or equal after the folding.
bool lenient_eq(const NString& a, const NString& b);
bool same_path(const NPath& a, const NPath& b);
// The components of `path` below `root` under the lenient comparison.
std::optional<std::vector<NString>> rel_under(const NPath& root, const NPath& path);
// Linux /proc paths (4.2).
bool is_proc(const NPath& p);
// Whether the raw path names a Windows UNC, rooted or drive path (not joined to a policy file).
bool looks_absolute(std::string_view utf8);

// ---------------------------------------------------------------------------------------------
// Deny patterns (pattern.cpp)

class Pattern {
public:
    // Throws std::invalid_argument with the reason (invalid-policy).
    static Pattern parse(std::string_view src);
    const std::string& source() const noexcept { return source_; }
    bool anchored() const noexcept { return anchored_; }
    // `rel` are the folded components below the root.
    bool matches(const std::vector<Units>& rel) const;

    struct Tok {
        enum Kind { lit, star, one } kind;
        std::uint32_t cp;
    };
    struct Seg {
        bool globstar = false;
        std::vector<Tok> toks;
    };

private:
    std::string source_;
    bool anchored_ = false;
    std::vector<Seg> segs_;
};

// ---------------------------------------------------------------------------------------------
// Operations and internal errors (error.cpp)

enum class OpKind {
    read,
    write,
    append,
    create_dir,
    list_dir,
    metadata,
    exists,
    copy,
    rename,
    delete_file,
    delete_dir,
    delete_tree,
    open,
    temp_file,
    temp_dir,
    safe_join,
    canonical,
    add_root,
    remove_root,
    grant,
    load_policy,
    kernel_sandbox,
    check_confinement,
};

struct Op {
    OpKind kind = OpKind::read;
    OpenMode mode = OpenMode::read;

    Op() = default;
    Op(OpKind k) : kind(k) {} // implicit on purpose: most operations have no mode
    Op(OpKind k, OpenMode m) : kind(k), mode(m) {}
    bool operator==(OpKind k) const { return kind == k; }
    bool operator!=(OpKind k) const { return kind != k; }
};

const char* op_name(Op op);
std::string decision_name(Op op);
const char* mode_name(OpenMode mode);
std::optional<OpenMode> parse_mode(std::string_view s);
// Spec names, including read_text and open:<mode>.
std::optional<Op> parse_op(std::string_view s);
bool mode_writes(OpenMode m);
std::string reason_of(Code code);

// Raised by the platform layer.
struct SysError {
    Code code = Code::io_error;
    std::error_code ec;
    std::string what;
};
[[noreturn]] void sys_fail(Code code, std::error_code ec = {}, std::string what = {});

// The internal error: like fsguard::Error, plus the resolved paths for events and explain
// (errors show the normalized paths, spec 7).
struct Fail {
    Code code = Code::io_error;
    Op op;
    std::filesystem::path path;
    std::optional<std::filesystem::path> target;
    std::string detail;
    std::error_code ec;
    std::string cause;
    std::optional<std::filesystem::path> rpath;
    std::optional<std::filesystem::path> rtarget;
    bool dest_side = false;

    Fail(Code c, Op o, std::filesystem::path p) : code(c), op(o), path(std::move(p)) {}

    Fail& resolved(const std::filesystem::path& c) {
        rpath = c;
        return *this;
    }
    Fail& with_target(std::optional<std::filesystem::path> t) {
        target = std::move(t);
        return *this;
    }
    Fail& with_detail(std::string d) {
        detail = std::move(d);
        return *this;
    }
    // The paths an event or explain shows (resolved, but N for denied-by-pattern).
    std::pair<std::filesystem::path, std::optional<std::filesystem::path>> shown() const;
    // Turns an error about the destination of copy or rename into one about the call.
    Fail& into_target_of(const std::filesystem::path& src_n, const std::filesystem::path& src_c);
    Error error() const;
};

Fail io_fail(Op op, const std::filesystem::path& path, const std::optional<std::filesystem::path>& target,
             const SysError& e);
Fail policy_fail(Op op, const std::filesystem::path& path, std::string detail);

// ---------------------------------------------------------------------------------------------
// Platform layer (platform_win.cpp, platform_posix.cpp)

// Identity of a file-system object (4.4): device and inode on POSIX, volume serial number and
// file id on Windows.
struct Id {
    std::uint64_t vol = 0;
    std::uint64_t hi = 0;
    std::uint64_t lo = 0;
    friend bool operator==(const Id& a, const Id& b) { return a.vol == b.vol && a.hi == b.hi && a.lo == b.lo; }
    friend bool operator!=(const Id& a, const Id& b) { return !(a == b); }
};

struct Info {
    Kind kind = Kind::other;
    std::uint64_t size = 0;
    std::uint64_t nlink = 1;
    bool has_mtime = false;
    std::int64_t mtime_ns = 0;
    bool readonly = false;
    // POSIX permission bits; 0 on Windows.
    unsigned mode = 0;
    // POSIX st_dev; 0 on Windows.
    std::uint64_t dev = 0;
    // Linux STATX_ATTR_MOUNT_ROOT.
    bool mount_root = false;
    // POSIX st_dev and st_ino; on Windows only where the entry was read for a decision or an
    // in-place modification (volume serial and file id). In-place modifications compare it (spec 8).
    Id id;
};

// A location: `base` is trusted (a root or a root's parent), `rel` is walked without links.
// `base_id`, where known, is the identity the base must still have (spec 8).
struct Loc {
    NPath base;
    std::vector<NString> rel;
    std::optional<Id> base_id;

    NPath full() const;
    NString name() const { return rel.empty() ? NString() : rel.back(); }
    Loc child(const NString& n) const {
        Loc l = *this;
        l.rel.push_back(n);
        return l;
    }
};

namespace plat {

using Handle = File::native_handle_type;
Handle invalid_handle() noexcept;
void close_handle(Handle h) noexcept;

class Owned {
public:
    Owned() noexcept : h_(invalid_handle()) {}
    explicit Owned(Handle h) noexcept : h_(h) {}
    ~Owned() { reset(); }
    Owned(Owned&& o) noexcept : h_(o.release()) {}
    Owned& operator=(Owned&& o) noexcept {
        if (this != &o) {
            reset();
            h_ = o.release();
        }
        return *this;
    }
    Owned(const Owned&) = delete;
    Owned& operator=(const Owned&) = delete;
    Handle get() const noexcept { return h_; }
    bool valid() const noexcept { return h_ != invalid_handle(); }
    Handle release() noexcept {
        Handle h = h_;
        h_ = invalid_handle();
        return h;
    }
    void reset() noexcept {
        if (valid()) {
            close_handle(h_);
        }
        h_ = invalid_handle();
    }

private:
    Handle h_;
};

enum class Create { no, create_new };

struct OpenSpec {
    bool read = false;
    bool write = false;
    bool append = false;
    Create create = Create::no;
    // Mode of a created file on POSIX (reduced by the umask).
    unsigned mode = 0666;
    // An in-place modification opens the entry the decision saw (spec 8): with `seen` that file
    // only, by name without creating it, with one link and, on POSIX, still under that name; without
    // `seen` a new file, created exclusively. A file that is gone is not-found, anything else
    // race-detected (`create` is then ignored).
    bool in_place = false;
    std::optional<Id> seen;
};

// Permission bits of a file written atomically (6.2, 6.3, 10.3): `keep` takes the replaced
// file's bits (or 0666 reduced by the umask), `exact` the given bits.
struct Mode {
    bool exact = false;
    unsigned bits = 0;
};

struct Opened {
    Owned h;
    Info info;
    bool created = false;
};

using Entries = std::vector<std::pair<NString, Info>>;

// The identity of the entry at p, not following a final link; nullopt if it does not exist.
std::optional<Id> identity(const NPath& p);
// Whether p exists, following links.
bool exists_follow(const NPath& p);
// The kind of p, following links (registration).
Kind kind_follow(const NPath& p);
// The platform canonicalization of 4.3 step 3 with stored names (step 5).
NPath canonicalize(const NPath& p);
// The stored spelling of an existing entry's name, not following it.
std::optional<NString> stored_name(const NPath& dir, const NString& name);

std::optional<Info> lstat(const Loc& loc);
Opened open_file(const Loc& loc, const OpenSpec& spec);
void mkdir(const Loc& loc, unsigned mode);
void remove(const Loc& loc, bool dir);
void rename(const Loc& src, const Loc& dst, bool replace);

// An open, verified directory.
class Dir {
public:
    Dir(Owned h, NPath path) noexcept : h_(std::move(h)), path_(std::move(path)) {}
    Entries entries() const;
    Dir child(const NString& name) const;
    void remove(const NString& name, bool dir) const;
    // Opens a regular file in this directory for reading (no link, no special file).
    Opened open_read(const NString& name) const;
    // The device of the directory (0 on Windows).
    std::uint64_t dev() const;

private:
    Owned h_;
    NPath path_;
};

Dir open_dir(const Loc& loc);
Entries list(const Loc& loc);

// Reads up to n bytes into buf; 0 at the end.
using Reader = std::function<std::size_t(void*, std::size_t)>;
std::uint64_t write_atomic(const Loc& loc, const Reader& src, bool replace, bool fsync, Mode mode);

std::size_t read_handle(Handle h, void* buf, std::size_t n);
void write_handle(Handle h, const void* data, std::size_t n);
void sync_handle(Handle h);
void truncate_handle(Handle h);
// Sets the permission bits (mode & 0777) of an open file; nothing on Windows.
void chmod_handle(Handle h, std::uint32_t mode);
Handle null_device();

NString current_dir();
NString temp_dir();
// Plain directory operations on trusted paths (registration and the temp root).
void create_dir_plain(const NPath& p);
void create_private_dir(const NPath& p);
void remove_dir_plain(const NPath& p) noexcept;
std::optional<std::string> get_env(const std::string& name);
#ifndef _WIN32
// The check of spec 8 that an in-place modification's file, opened as `name` in `dir`, still has
// that name (race-detected otherwise); open_file runs it, the unit tests call it directly.
void check_opened_name(int dir, int fd, const NString& name);
#endif

} // namespace plat

NString temp_name(const NString& name, const char* tag);
// The trash name `<prefix><name>` (spec 10.5), with a long name shortened to fit 255 units.
NString trash_name(const NString& prefix, const NString& name);

struct SandboxRule {
    NPath path;
    bool is_dir = true;
    Perms perms;
};
SandboxStatus apply_landlock(const std::vector<SandboxRule>& rules, bool restrict_reads);

} // namespace fsguard::detail
