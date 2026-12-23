// Internal declarations shared by the fsguard sources. Not part of the public API.
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include "fsguard/fsguard.hpp"

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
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

NString from_utf8(std::string_view utf8);
std::string to_utf8(const NString& native);
std::u32string decode(const NString& native);
std::u32string decode_utf8(std::string_view utf8);
void append_utf8(std::string& out, char32_t cp);
NString native_literal(const char* ascii);

// An absolute, normalized path: a prefix plus components.
// Windows: prefix "C:" or "\\server\share"; POSIX: empty prefix for "/".
struct NPath {
    NString prefix;
    std::vector<NString> comps;

    NString str() const;
    std::filesystem::path fs() const { return std::filesystem::path(str()); }
    NPath parent() const;
    NPath child(const NString& name) const;
};

// Component and prefix comparison: case-insensitive on Windows (OS ordinal rules), exact elsewhere.
bool name_equal(const NString& a, const NString& b);
bool same_path(const NPath& a, const NPath& b);
// True if `outer` is `inner` or one of its ancestors.
bool is_within(const NPath& outer, const NPath& inner);

// Raised by the platform layer; the guard adds the operation and the paths.
struct OsFailure {
    Code code;
    std::error_code ec;
    std::string detail;
};
[[noreturn]] void fail(Code code, std::error_code ec = {}, std::string detail = {});

struct Normalized {
    Code code = Code::allowed;
    NPath path;
};
// Spec 4.1 and 4.2: shape validation, joining to the current directory and lexical normalization.
Normalized normalize_input(const NString& raw);
// Splits a trusted absolute path (canonical results, the current directory) without validation.
NPath parse_trusted(const NString& raw);

// Spec 4.1 rule 2.6, applied to one component given as code points.
Code check_component(const std::u32string& comp);

// Deny patterns (spec section 5), compiled to case-folded segments.
struct Pattern {
    std::string source;
    bool anchored = false;
    std::vector<std::u32string> segs;
};
Pattern compile_pattern(std::string_view utf8);
std::u32string fold(std::u32string s);
bool pattern_matches(const Pattern& pattern, const std::vector<std::u32string>& folded_rel);

std::string random_hex(std::size_t digits);

struct EntryInfo {
    bool exists = false;
    Kind kind = Kind::other;
    std::uint64_t size = 0;
    std::uint64_t nlink = 1;
    std::int64_t mtime_ns = 0;
    bool readonly = false;
    bool has_id = false;
    std::uint64_t dev = 0;
    std::uint64_t ino = 0;
};

// Where an operation acts: a trusted base directory (a root, or the parent of a root) and the
// components below it. The platform layer never follows links below `base`.
struct Loc {
    NPath base;
    std::vector<NString> rel;

    NPath full() const;
    Loc child(const NString& name) const;
    Loc sibling(const NString& name) const;
    Loc parent() const;
};

namespace plat {

using Handle = File::native_handle_type;

// Path-based queries used during resolution.
bool exists_follow(const NPath& path);
NPath canonicalize(const NPath& existing);
EntryInfo lstat_path(const NPath& path);
// On-disk spelling of an existing last component (8.3 names expanded, stored case), not following it.
std::optional<NString> on_disk_name(const NPath& path);
NString current_dir();
NString temp_dir();
void create_directories_trusted(const NPath& path);
void create_directory_trusted(const NPath& path);

struct OpenReq {
    bool read = false;
    bool write = false;
    bool append = false;
    bool create = false;
    bool excl = false;
    bool trunc = false;
};

// Acting through verified handles (see spec section 8 and the README guarantee table).
Handle open_file(const Loc& loc, const OpenReq& req, const EntryInfo* expect);
Handle open_null_device();
void close_handle(Handle handle) noexcept;
std::size_t read_handle(Handle handle, void* buffer, std::size_t size);
void write_handle(Handle handle, const void* data, std::size_t size);
void sync_handle(Handle handle);
void unlink_entry(const Loc& loc);
void remove_dir(const Loc& loc);
void make_dir(const Loc& loc);
void rename_entry(const Loc& from, const Loc& to, bool replace);
EntryInfo stat_entry(const Loc& loc);

struct DirItem {
    NString name;
    EntryInfo info;
};
std::vector<DirItem> list_entries(const Loc& loc);
void sync_dir(const Loc& dir) noexcept;

} // namespace plat

struct SandboxRule {
    NPath path;
    bool is_dir = true;
    Perms perms;
};
SandboxStatus apply_landlock(const std::vector<SandboxRule>& rules, bool restrict_reads);

} // namespace fsguard::detail
