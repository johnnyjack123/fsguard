// Codes, permissions, operation names and errors (spec section 7).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

namespace fsguard {

namespace {

struct CodeName {
    Code code;
    const char* name;
    const char* reason;
};

constexpr CodeName kCodes[] = {
    {Code::allowed, "allowed", "allowed"},
    {Code::outside_roots, "outside-roots", "outside the registered roots"},
    {Code::permission_missing, "permission-missing", "permission missing"},
    {Code::denied_by_pattern, "denied-by-pattern", "matches a deny pattern"},
    {Code::link_in_path, "link-in-path", "the last component is a link"},
    {Code::special_file, "special-file", "a FIFO, socket or device file"},
    {Code::hard_link, "hard-link", "file has several hard links; in-place modification refused"},
    {Code::proc_path, "proc-path", "paths through /proc are not allowed"},
    {Code::root_protected, "root-protected", "a registered root cannot be deleted or moved"},
    {Code::invalid_path, "invalid-path", "invalid path"},
    {Code::ambiguous_path, "ambiguous-path", "drive-relative or rooted path without drive"},
    {Code::device_namespace, "device-namespace", "device namespace paths are not allowed"},
    {Code::alternate_data_stream, "alternate-data-stream", "NTFS alternate data streams are not allowed"},
    {Code::trailing_dot_or_space, "trailing-dot-or-space", "a component ends with a dot or a space"},
    {Code::device_name, "device-name", "reserved device name"},
    {Code::absolute_path, "absolute-path", "absolute path where a relative name was expected"},
    {Code::parent_reference, "parent-reference", "parent reference '..' in an untrusted name"},
    {Code::quota_exceeded, "quota-exceeded", "quota exceeded"},
    {Code::delete_limit_exceeded, "delete-limit-exceeded", "delete limit exceeded"},
    {Code::marker_missing, "marker-missing", "ownership marker missing"},
    {Code::not_found, "not-found", "not found"},
    {Code::already_exists, "already-exists", "already exists"},
    {Code::is_a_directory, "is-a-directory", "is a directory"},
    {Code::not_a_directory, "not-a-directory", "not a directory"},
    {Code::directory_not_empty, "directory-not-empty", "directory not empty"},
    {Code::cross_device, "cross-device", "source and destination are on different volumes"},
    {Code::io_error, "io-error", "I/O error"},
    {Code::race_detected, "race-detected", "the file system changed between check and use"},
    {Code::invalid_policy, "invalid-policy", "invalid policy"},
    {Code::unsupported, "unsupported", "unsupported on this platform"},
    {Code::vetoed, "vetoed", "vetoed by the audit hook"},
};

std::string build_message(const std::string& op, const std::filesystem::path& path,
                          const std::optional<std::filesystem::path>& target, Code code, const std::string& detail,
                          const std::string& cause) {
    std::string out = "fsguard: " + op;
    std::string p = to_utf8(path);
    if (!p.empty()) {
        out += " " + p;
    }
    if (target) {
        out += " -> " + to_utf8(*target);
    }
    out += ": " + detail::reason_of(code);
    if (!detail.empty()) {
        out += " (" + detail + ")";
    }
    if (!cause.empty()) {
        out += ": " + cause;
    }
    return out;
}

} // namespace

const char* code_name(Code code) noexcept {
    for (const auto& c : kCodes) {
        if (c.code == code) {
            return c.name;
        }
    }
    return "unknown";
}

std::optional<Code> code_from_name(std::string_view name) noexcept {
    for (const auto& c : kCodes) {
        if (name == c.name) {
            return c.code;
        }
    }
    return std::nullopt;
}

const char* kind_name(Kind kind) noexcept {
    switch (kind) {
    case Kind::file: return "file";
    case Kind::dir: return "dir";
    case Kind::link: return "link";
    case Kind::other: return "other";
    }
    return "other";
}

std::vector<std::string> Perms::names() const {
    std::vector<std::string> out;
    if (contains(read())) {
        out.emplace_back("read");
    }
    if (contains(create())) {
        out.emplace_back("create");
    }
    if (contains(modify())) {
        out.emplace_back("modify");
    }
    if (contains(del())) {
        out.emplace_back("delete");
    }
    if (contains(rename())) {
        out.emplace_back("rename");
    }
    return out;
}

std::optional<Perms> Perms::from_name(std::string_view name) noexcept {
    if (name == "read") {
        return read();
    }
    if (name == "create") {
        return create();
    }
    if (name == "modify") {
        return modify();
    }
    if (name == "delete") {
        return del();
    }
    if (name == "rename") {
        return rename();
    }
    return std::nullopt;
}

Perms Perms::parse(std::string_view text) {
    if (text == "read-only") {
        return read_only();
    }
    if (text == "read-write") {
        return read_write();
    }
    if (auto p = from_name(text)) {
        return *p;
    }
    throw Error(Code::invalid_policy, "load_policy", {}, std::nullopt, "unknown permission '" + std::string(text) + "'");
}

Error::Error(Code code, std::string op, std::filesystem::path path, std::optional<std::filesystem::path> target,
             std::string detail, std::error_code os_error, std::string cause)
    : std::runtime_error(build_message(op, path, target, code, detail,
                                       cause.empty() && os_error ? os_error.message() : cause)),
      code_(code),
      op_(std::move(op)),
      path_(std::move(path)),
      target_(std::move(target)),
      detail_(std::move(detail)),
      os_error_(os_error) {}

OpenMode parse_open_mode(std::string_view mode) {
    if (auto m = detail::parse_mode(mode)) {
        return *m;
    }
    throw Error(Code::unsupported, "open", {}, std::nullopt, "unknown open mode '" + std::string(mode) + "'");
}

} // namespace fsguard

namespace fsguard::detail {

std::string reason_of(Code code) {
    for (const auto& c : kCodes) {
        if (c.code == code) {
            return c.reason;
        }
    }
    return "unknown";
}

const char* mode_name(OpenMode mode) {
    switch (mode) {
    case OpenMode::read: return "r";
    case OpenMode::write: return "w";
    case OpenMode::append: return "a";
    case OpenMode::create_new: return "x";
    case OpenMode::read_write: return "r+";
    }
    return "r";
}

bool mode_writes(OpenMode m) { return m != OpenMode::read; }

std::optional<OpenMode> parse_mode(std::string_view s) {
    std::string t;
    for (char c : s) {
        if (c != 'b') {
            t.push_back(c);
        }
    }
    // At most one 'b' (rb, wb, r+b, rb+).
    if (s.size() - t.size() > 1) {
        return std::nullopt;
    }
    if (t == "r") {
        return OpenMode::read;
    }
    if (t == "w") {
        return OpenMode::write;
    }
    if (t == "a") {
        return OpenMode::append;
    }
    if (t == "x") {
        return OpenMode::create_new;
    }
    if (t == "r+") {
        return OpenMode::read_write;
    }
    return std::nullopt;
}

const char* op_name(Op op) {
    switch (op.kind) {
    case OpKind::read: return "read";
    case OpKind::write: return "write";
    case OpKind::append: return "append";
    case OpKind::create_dir: return "create_dir";
    case OpKind::list_dir: return "list_dir";
    case OpKind::metadata: return "metadata";
    case OpKind::exists: return "exists";
    case OpKind::copy: return "copy";
    case OpKind::rename: return "rename";
    case OpKind::delete_file: return "delete_file";
    case OpKind::delete_dir: return "delete_dir";
    case OpKind::delete_tree: return "delete_tree";
    case OpKind::open: return "open";
    case OpKind::temp_file: return "temp_file";
    case OpKind::temp_dir: return "temp_dir";
    case OpKind::safe_join: return "safe_join";
    case OpKind::canonical: return "canonical";
    case OpKind::add_root: return "add_root";
    case OpKind::remove_root: return "remove_root";
    case OpKind::grant: return "grant";
    case OpKind::load_policy: return "load_policy";
    case OpKind::kernel_sandbox: return "kernel_sandbox";
    case OpKind::check_confinement: return "check_confinement";
    }
    return "unknown";
}

std::string decision_name(Op op) {
    if (op.kind == OpKind::open) {
        return std::string("open:") + mode_name(op.mode);
    }
    return op_name(op);
}

std::optional<Op> parse_op(std::string_view s) {
    if (s.substr(0, 5) == "open:") {
        if (auto m = parse_mode(s.substr(5))) {
            return Op(OpKind::open, *m);
        }
        return std::nullopt;
    }
    struct Entry {
        const char* name;
        OpKind kind;
    };
    static const Entry table[] = {
        {"read", OpKind::read},
        {"read_text", OpKind::read},
        {"write", OpKind::write},
        {"append", OpKind::append},
        {"create_dir", OpKind::create_dir},
        {"list_dir", OpKind::list_dir},
        {"metadata", OpKind::metadata},
        {"exists", OpKind::exists},
        {"copy", OpKind::copy},
        {"rename", OpKind::rename},
        {"delete_file", OpKind::delete_file},
        {"delete_dir", OpKind::delete_dir},
        {"delete_tree", OpKind::delete_tree},
        {"open", OpKind::open},
        {"temp_file", OpKind::temp_file},
        {"temp_dir", OpKind::temp_dir},
        {"safe_join", OpKind::safe_join},
        {"canonical", OpKind::canonical},
        {"add_root", OpKind::add_root},
        {"remove_root", OpKind::remove_root},
        {"grant", OpKind::grant},
        {"load_policy", OpKind::load_policy},
        {"kernel_sandbox", OpKind::kernel_sandbox},
        {"check_confinement", OpKind::check_confinement},
    };
    for (const auto& e : table) {
        if (s == e.name) {
            return Op(e.kind);
        }
    }
    return std::nullopt;
}

[[noreturn]] void sys_fail(Code code, std::error_code ec, std::string what) {
    throw SysError{code, ec, std::move(what)};
}

std::pair<std::filesystem::path, std::optional<std::filesystem::path>> Fail::shown() const {
    const bool denied = code == Code::denied_by_pattern;
    if (dest_side) {
        std::optional<std::filesystem::path> t = denied ? target : (rtarget ? rtarget : target);
        return {rpath ? *rpath : path, t};
    }
    return {denied ? path : (rpath ? *rpath : path), target};
}

Fail& Fail::into_target_of(const std::filesystem::path& src_n, const std::filesystem::path& src_c) {
    target = path;
    path = src_n;
    rtarget = rpath;
    rpath = src_c;
    dest_side = true;
    return *this;
}

Error Fail::error() const { return Error(code, op_name(op), path, target, detail, ec, cause); }

Fail io_fail(Op op, const std::filesystem::path& path, const std::optional<std::filesystem::path>& target,
             const SysError& e) {
    Fail f(e.code, op, path);
    f.target = target;
    f.ec = e.ec;
    f.cause = e.what;
    return f;
}

Fail policy_fail(Op op, const std::filesystem::path& path, std::string detail) {
    Fail f(Code::invalid_policy, op, path);
    f.detail = std::move(detail);
    return f;
}

} // namespace fsguard::detail
