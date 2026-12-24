// fsguard: a deny-by-default file-system guard.
//
// Every file operation of a program goes through a Guard, which only allows what the program
// registered. The behaviour is specified in spec/SPEC.md of https://github.com/johnnyjack123/fsguard
// and shared with the Rust, Python, Node.js, Dart and C# implementations.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace fsguard {

inline constexpr const char* version = "1.0.0";

// Name of the ownership marker file and the marker id of a guard that sets none (spec 10.2).
inline constexpr const char* marker_name = ".fsguard-owned";
inline constexpr const char* default_marker_id = "fsguard";

// Error and decision codes (spec section 7). code_name() gives the kebab-case spelling.
enum class Code {
    allowed,
    outside_roots,
    permission_missing,
    denied_by_pattern,
    link_in_path,
    special_file,
    hard_link,
    proc_path,
    root_protected,
    invalid_path,
    ambiguous_path,
    device_namespace,
    alternate_data_stream,
    trailing_dot_or_space,
    device_name,
    absolute_path,
    parent_reference,
    quota_exceeded,
    delete_limit_exceeded,
    marker_missing,
    not_found,
    already_exists,
    is_a_directory,
    not_a_directory,
    directory_not_empty,
    cross_device,
    io_error,
    race_detected,
    invalid_policy,
    unsupported,
    // Listed for parity with the spec: C++ hooks veto by throwing, and their exception
    // propagates unchanged, so the library itself never reports this code.
    vetoed,
};

const char* code_name(Code code) noexcept;
std::optional<Code> code_from_name(std::string_view name) noexcept;

// Permission set (spec section 3).
class Perms {
public:
    constexpr Perms() noexcept = default;

    static constexpr Perms none() noexcept { return Perms(0); }
    static constexpr Perms read() noexcept { return Perms(1); }
    static constexpr Perms create() noexcept { return Perms(2); }
    static constexpr Perms modify() noexcept { return Perms(4); }
    // "delete" is a keyword, hence the short name.
    static constexpr Perms del() noexcept { return Perms(8); }
    static constexpr Perms rename() noexcept { return Perms(16); }
    static constexpr Perms read_only() noexcept { return read(); }
    static constexpr Perms read_write() noexcept { return Perms(31); }

    constexpr bool contains(Perms other) const noexcept { return (bits_ & other.bits_) == other.bits_; }
    constexpr bool empty() const noexcept { return bits_ == 0; }
    constexpr std::uint8_t bits() const noexcept { return bits_; }

    friend constexpr Perms operator|(Perms a, Perms b) noexcept { return Perms(a.bits_ | b.bits_); }
    friend constexpr Perms operator&(Perms a, Perms b) noexcept { return Perms(a.bits_ & b.bits_); }
    friend constexpr Perms operator-(Perms a, Perms b) noexcept { return Perms(a.bits_ & ~b.bits_); }
    friend constexpr bool operator==(Perms a, Perms b) noexcept { return a.bits_ == b.bits_; }
    friend constexpr bool operator!=(Perms a, Perms b) noexcept { return a.bits_ != b.bits_; }
    constexpr Perms& operator|=(Perms o) noexcept { bits_ = static_cast<std::uint8_t>(bits_ | o.bits_); return *this; }

    // Names in the order read, create, modify, delete, rename.
    std::vector<std::string> names() const;
    // Accepts "read-only", "read-write" or a single permission name; throws Error(invalid_policy).
    static Perms parse(std::string_view text);
    // A single permission name (read, create, modify, delete, rename).
    static std::optional<Perms> from_name(std::string_view name) noexcept;

private:
    constexpr explicit Perms(unsigned bits) noexcept : bits_(static_cast<std::uint8_t>(bits & 31u)) {}
    std::uint8_t bits_ = 0;
};

// Kind of an entry; a link is never followed to determine it. `link` covers symbolic links,
// junctions and other name-surrogate reparse points, `other` FIFOs, sockets and devices.
enum class Kind { file, dir, link, other };
const char* kind_name(Kind kind) noexcept;

// The single error type. what() is "fsguard: <op> <path>[ -> <target>]: <reason>[ (<detail>)]".
// path() is the normalized path of the call (spec 4.2), never the resolved one, so a message never
// reveals a link's target or a denied entry's stored spelling.
class Error : public std::runtime_error {
public:
    Error(Code code, std::string op, std::filesystem::path path,
          std::optional<std::filesystem::path> target = std::nullopt, std::string detail = {},
          std::error_code os_error = {}, std::string cause = {});

    Code code() const noexcept { return code_; }
    const char* code_name() const noexcept { return fsguard::code_name(code_); }
    const std::string& op() const noexcept { return op_; }
    const std::filesystem::path& path() const noexcept { return path_; }
    const std::optional<std::filesystem::path>& target() const noexcept { return target_; }
    // Extra detail, for example which permission is missing.
    const std::string& detail() const noexcept { return detail_; }
    std::error_code os_error() const noexcept { return os_error_; }

private:
    Code code_;
    std::string op_;
    std::filesystem::path path_;
    std::optional<std::filesystem::path> target_;
    std::string detail_;
    std::error_code os_error_;
};

struct RootOptions {
    std::string name;                         // empty: the canonical path
    std::vector<std::string> deny;            // glob patterns relative to the root (spec section 5)
    std::optional<std::uint64_t> quota_bytes; // total size of regular files below the root
    bool create = false;                      // create the directory if it is missing
    bool backup = false;                      // keep <file>.bak before write overwrites a file
    bool allow_filesystem_root = false;       // allow "/" or a drive root as the root's path
};

struct GuardOptions {
    bool dry_run = false;
    bool require_marker = false;
    std::uint64_t max_delete_files = 10000;
    std::uint64_t max_delete_bytes = 1ull << 30;
    std::optional<std::filesystem::path> trash_dir;
    std::vector<std::string> deny; // added to every root
    std::string marker_id = default_marker_id;
};

struct WriteOptions {
    bool atomic = true;
    bool overwrite = true;
    bool create_parents = false;
    std::optional<bool> backup; // default: the root's setting
    bool fsync = true;
};

struct AppendOptions {
    bool create = true;
};

struct DirOptions {
    bool parents = false;
    bool exist_ok = false;
    bool marker = false;
};

struct CopyOptions {
    bool overwrite = false;
};

struct RenameOptions {
    bool overwrite = false;
};

struct DeleteOptions {
    bool permanent = false;
};

struct TreeOptions {
    std::optional<std::uint64_t> max_files;
    std::optional<std::uint64_t> max_bytes;
    std::optional<bool> require_marker;
    bool contents_only = false;
    bool missing_ok = false;
    bool permanent = false;
};

struct DeleteStats {
    std::uint64_t files = 0;
    std::uint64_t dirs = 0;
    std::uint64_t bytes = 0;
};

struct DirEntry {
    std::string name;           // the stored name, UTF-8
    std::filesystem::path path; // the list_dir argument exactly as passed, joined with the name
    Kind kind = Kind::other;
};

struct Metadata {
    Kind kind = Kind::other;
    std::uint64_t size = 0; // 0 for anything that is not a regular file
    std::chrono::system_clock::time_point modified;
    bool readonly = false;
};

struct Decision {
    bool allowed = false;
    Code code = Code::allowed;
    std::string op;
    std::filesystem::path path;
    std::optional<std::filesystem::path> target;
    std::string root;
    std::vector<std::string> required;
    std::vector<std::string> granted;
    std::string message;
};

struct Event {
    std::string op;
    std::filesystem::path path;
    std::optional<std::filesystem::path> target;
    bool allowed = false;
    Code code = Code::allowed;
    std::string root;
    // The guard's dry_run option, on every event (reads and denied operations included).
    bool dry_run = false;
};

// A hook that throws vetoes the operation; the exception propagates to the caller.
using EventHook = std::function<void(const Event&)>;

// One root of Description.
struct RootDescription {
    std::string name;
    std::filesystem::path path; // canonical
    Kind kind = Kind::dir;      // Kind::dir or Kind::file
    Perms perms;
    std::vector<std::string> deny; // the root's own patterns, without the global ones
    std::optional<std::uint64_t> quota_bytes;
    bool backup = false;
    bool grant = false; // registered through Guard::grant
};

// The configuration of a guard (spec section 2, Guard::describe).
struct Description {
    std::vector<RootDescription> roots; // in registration order
    bool dry_run = false;
    std::string marker_id;
    bool require_marker = false;
    std::uint64_t max_delete_files = 0;
    std::uint64_t max_delete_bytes = 0;
    std::optional<std::filesystem::path> trash_dir; // canonical
    std::optional<std::filesystem::path> temp;      // the temp root, if enable_temp created one
    std::vector<std::string> deny;                  // patterns that apply to every root
};

struct SandboxStatus {
    bool applied = false;
    int abi = 0;
    std::string reason;
};

enum class OpenMode {
    read,       // "r"
    write,      // "w": truncate or create
    append,     // "a": append, create if missing
    create_new, // "x": create, must not exist
    read_write, // "r+": must exist
};

// Accepts r, w, a, x, r+ and their binary spellings (rb, wb, ab, xb, rb+, r+b).
OpenMode parse_open_mode(std::string_view mode);

// A file opened through a Guard. Reads and writes act on the verified handle.
class File {
public:
#ifdef _WIN32
    using native_handle_type = void*;
#else
    using native_handle_type = int;
#endif

    File() noexcept;
    ~File();
    File(File&& other) noexcept;
    File& operator=(File&& other) noexcept;
    File(const File&) = delete;
    File& operator=(const File&) = delete;

    bool is_open() const noexcept;
    // Returns the number of bytes read; 0 at the end of the file.
    std::size_t read(void* buffer, std::size_t size);
    void write(const void* data, std::size_t size);
    void write(std::string_view data) { write(data.data(), data.size()); }
    std::vector<std::uint8_t> read_all();
    void sync();
    void close();
    native_handle_type native_handle() const noexcept { return handle_; }
    const std::filesystem::path& path() const noexcept { return path_; }

    // For the implementation: takes ownership of an open native handle.
    File(native_handle_type handle, std::filesystem::path path) noexcept;

private:
    native_handle_type handle_;
    std::filesystem::path path_;
};

class Guard;
namespace detail {
struct GuardImpl;
}

// Revokes its root when destroyed (spec section 10.1).
class Grant {
public:
    Grant() noexcept = default;
    ~Grant();
    Grant(Grant&& other) noexcept;
    Grant& operator=(Grant&& other) noexcept;
    Grant(const Grant&) = delete;
    Grant& operator=(const Grant&) = delete;

    void revoke() noexcept;
    const std::string& name() const noexcept { return name_; }

private:
    friend class Guard;
    Grant(std::weak_ptr<detail::GuardImpl> impl, std::string name) noexcept;
    std::weak_ptr<detail::GuardImpl> impl_;
    std::string name_;
};

class Guard {
public:
    explicit Guard(GuardOptions options = {});
    ~Guard();
    Guard(Guard&&) noexcept;
    Guard& operator=(Guard&&) noexcept;
    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;

    // Policy documents (spec section 10.7). vars expand ${NAME}; strings are UTF-8.
    static Guard from_policy_json(std::string_view json, const std::map<std::string, std::string>& vars = {});
    static Guard from_policy_file(const std::filesystem::path& file,
                                  const std::map<std::string, std::string>& vars = {});

    // Registration. add_root returns the root's name. A failed registration leaves the file
    // system unchanged: directories created for `create` are removed again.
    std::string add_root(const std::filesystem::path& path, Perms perms = Perms::read_only(),
                         const RootOptions& options = {});
    void remove_root(std::string_view name);
    Grant grant(const std::filesystem::path& path, Perms perms = Perms::read_only());
    std::vector<std::string> root_names() const;
    // The current configuration; touches nothing and reports no event.
    Description describe() const;

    // Options.
    void set_dry_run(bool on);
    void set_require_marker(bool on);
    void set_delete_limits(std::uint64_t max_files, std::uint64_t max_bytes);
    void set_trash_dir(std::optional<std::filesystem::path> dir);
    void set_global_deny(std::vector<std::string> patterns);
    // 1 to 64 characters from A-Z a-z 0-9 . _ - (spec 10.2).
    void set_marker_id(std::string_view id);
    GuardOptions options() const;
    // Installs the audit hook (spec 9.1); an empty function removes it.
    void on_event(EventHook hook);

    // Reading.
    std::vector<std::uint8_t> read(const std::filesystem::path& path) const;
    std::string read_text(const std::filesystem::path& path) const;
    std::vector<DirEntry> list_dir(const std::filesystem::path& path) const;
    Metadata metadata(const std::filesystem::path& path) const;
    bool exists(const std::filesystem::path& path) const;

    // Writing.
    void write(const std::filesystem::path& path, std::string_view data, const WriteOptions& options = {});
    void write(const std::filesystem::path& path, const std::vector<std::uint8_t>& data,
               const WriteOptions& options = {});
    void append(const std::filesystem::path& path, std::string_view data, const AppendOptions& options = {});
    void append(const std::filesystem::path& path, const std::vector<std::uint8_t>& data,
                const AppendOptions& options = {});
    void create_dir(const std::filesystem::path& path, const DirOptions& options = {});

    // Copy and rename.
    void copy(const std::filesystem::path& source, const std::filesystem::path& destination,
              const CopyOptions& options = {});
    void rename(const std::filesystem::path& source, const std::filesystem::path& destination,
                const RenameOptions& options = {});

    // Deleting.
    void delete_file(const std::filesystem::path& path, const DeleteOptions& options = {});
    void delete_dir(const std::filesystem::path& path, const DeleteOptions& options = {});
    DeleteStats delete_tree(const std::filesystem::path& path, const TreeOptions& options = {});

    // Streams. On Windows a file opened in a writing mode cannot be deleted or renamed, by this
    // guard or any other program, until the returned File is closed (spec 8).
    File open(const std::filesystem::path& path, OpenMode mode) const;
    File open(const std::filesystem::path& path, std::string_view mode) const { return open(path, parse_open_mode(mode)); }

    // Untrusted names below a registered root.
    std::filesystem::path join(std::string_view root_name, const std::vector<std::string>& parts) const;

    // Decisions without side effects. op is a spec operation name, "open:r" … "open:r+" for open.
    Decision explain(std::string_view op, const std::filesystem::path& path,
                     const std::optional<std::filesystem::path>& target = std::nullopt) const;
    // Throws the error explain describes; returns the resolved path. For paths that must be handed
    // to code outside the guard; the gap between check and use is then the caller's responsibility.
    std::filesystem::path check(std::string_view op, const std::filesystem::path& path,
                                const std::optional<std::filesystem::path>& target = std::nullopt) const;
    // The resolved path of spec 4.3 (links in intermediate components followed, 8.3 names
    // expanded, stored spellings, the last component not followed). Needs no permission and
    // reports no event; fails like the decision pipeline up to denied-by-pattern.
    std::filesystem::path canonical(const std::filesystem::path& path) const;

    // Temp root (spec section 10.6).
    std::filesystem::path enable_temp();
    std::filesystem::path temp_file(std::string_view prefix = "", std::string_view suffix = "");
    std::filesystem::path temp_dir(std::string_view prefix = "");
    void close();

    // Quotas: rescan a root's usage and return it.
    std::uint64_t refresh_usage(std::string_view root_name);

    // Kernel sandbox (spec section 11). Irreversible.
    SandboxStatus apply_kernel_sandbox(bool restrict_reads = false);

private:
    friend struct detail::GuardImpl;
    explicit Guard(std::shared_ptr<detail::GuardImpl> impl) noexcept;
    std::shared_ptr<detail::GuardImpl> impl_;
};

// The folding of spec Appendix B: NFC(simple_case_fold(NFC(s))) with Unicode 15.1.0. Deny patterns
// and the lenient root comparison compare names folded this way.
std::string fold(std::string_view utf8);
// fold on code points that may include unpaired surrogates (they pass through unchanged).
std::vector<std::uint32_t> fold_code_points(const std::vector<std::uint32_t>& cps);

// Joins untrusted relative names (UTF-8) below base without touching the file system.
std::filesystem::path safe_join(const std::filesystem::path& base, const std::vector<std::string>& parts);
inline std::filesystem::path safe_join(const std::filesystem::path& base, std::string_view part) {
    return safe_join(base, std::vector<std::string>{std::string(part)});
}

// UTF-8 conversions that keep embedded NUL characters (std::filesystem::u8path is deprecated in C++20).
std::filesystem::path u8path(std::string_view utf8);
std::string to_utf8(const std::filesystem::path& path);

} // namespace fsguard
