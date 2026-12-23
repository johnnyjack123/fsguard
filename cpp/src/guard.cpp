// The Guard: resolution, decisions (spec section 4.5) and the operations of section 6.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <mutex>
#include <utility>

namespace fsguard {

// ---------------------------------------------------------------------------------------------
// Codes, permissions, errors

namespace {

struct CodeName {
    Code code;
    const char* name;
};

constexpr CodeName kCodeNames[] = {
    {Code::allowed, "allowed"},
    {Code::outside_roots, "outside-roots"},
    {Code::permission_missing, "permission-missing"},
    {Code::denied_by_pattern, "denied-by-pattern"},
    {Code::link_in_path, "link-in-path"},
    {Code::hard_link, "hard-link"},
    {Code::proc_path, "proc-path"},
    {Code::root_protected, "root-protected"},
    {Code::invalid_path, "invalid-path"},
    {Code::ambiguous_path, "ambiguous-path"},
    {Code::device_namespace, "device-namespace"},
    {Code::alternate_data_stream, "alternate-data-stream"},
    {Code::trailing_dot_or_space, "trailing-dot-or-space"},
    {Code::device_name, "device-name"},
    {Code::absolute_path, "absolute-path"},
    {Code::parent_reference, "parent-reference"},
    {Code::quota_exceeded, "quota-exceeded"},
    {Code::delete_limit_exceeded, "delete-limit-exceeded"},
    {Code::marker_missing, "marker-missing"},
    {Code::not_found, "not-found"},
    {Code::already_exists, "already-exists"},
    {Code::is_a_directory, "is-a-directory"},
    {Code::not_a_directory, "not-a-directory"},
    {Code::directory_not_empty, "directory-not-empty"},
    {Code::cross_device, "cross-device"},
    {Code::io_error, "io-error"},
    {Code::race_detected, "race-detected"},
    {Code::invalid_policy, "invalid-policy"},
    {Code::unsupported, "unsupported"},
    {Code::vetoed, "vetoed"},
};

std::string format_message(const std::string& op, const std::filesystem::path& path, const std::string& reason) {
    std::string p = to_utf8(path);
    return "fsguard: " + op + (p.empty() ? std::string() : " " + p) + ": " + reason;
}

} // namespace

const char* code_name(Code code) noexcept {
    for (const auto& entry : kCodeNames) {
        if (entry.code == code) {
            return entry.name;
        }
    }
    return "unknown";
}

std::optional<Code> code_from_name(std::string_view name) noexcept {
    for (const auto& entry : kCodeNames) {
        if (name == entry.name) {
            return entry.code;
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

Perms Perms::parse(std::string_view text) {
    if (text == "read-only") {
        return read_only();
    }
    if (text == "read-write") {
        return read_write();
    }
    if (text == "read") {
        return read();
    }
    if (text == "create") {
        return create();
    }
    if (text == "modify") {
        return modify();
    }
    if (text == "delete") {
        return del();
    }
    if (text == "rename") {
        return rename();
    }
    throw Error(Code::invalid_policy, "load_policy", {}, std::nullopt,
                "unknown permission '" + std::string(text) + "'");
}

Error::Error(Code code, std::string op, std::filesystem::path path, std::optional<std::filesystem::path> target,
             const std::string& reason, std::error_code os_error)
    : std::runtime_error(format_message(op, path, reason)),
      code_(code),
      op_(std::move(op)),
      path_(std::move(path)),
      target_(std::move(target)),
      os_error_(os_error) {}

OpenMode parse_open_mode(std::string_view mode) {
    if (mode == "r" || mode == "rb") {
        return OpenMode::read;
    }
    if (mode == "w" || mode == "wb") {
        return OpenMode::write;
    }
    if (mode == "a" || mode == "ab") {
        return OpenMode::append;
    }
    if (mode == "x" || mode == "xb") {
        return OpenMode::create_new;
    }
    if (mode == "r+" || mode == "rb+" || mode == "r+b") {
        return OpenMode::read_write;
    }
    throw Error(Code::unsupported, "open", {}, std::nullopt, "unknown open mode '" + std::string(mode) + "'");
}

// ---------------------------------------------------------------------------------------------
// File

namespace {
#ifdef _WIN32
const File::native_handle_type kNoHandle = nullptr;
#else
const File::native_handle_type kNoHandle = -1;
#endif
} // namespace

File::File() noexcept : handle_(kNoHandle) {}
File::File(native_handle_type handle, std::filesystem::path path) noexcept : handle_(handle), path_(std::move(path)) {}
File::~File() {
    if (is_open()) {
        detail::plat::close_handle(handle_);
    }
}
File::File(File&& other) noexcept : handle_(other.handle_), path_(std::move(other.path_)) { other.handle_ = kNoHandle; }
File& File::operator=(File&& other) noexcept {
    if (this != &other) {
        if (is_open()) {
            detail::plat::close_handle(handle_);
        }
        handle_ = other.handle_;
        path_ = std::move(other.path_);
        other.handle_ = kNoHandle;
    }
    return *this;
}

bool File::is_open() const noexcept { return handle_ != kNoHandle; }

namespace {
[[noreturn]] void file_failure(const detail::OsFailure& f, const std::filesystem::path& path) {
    throw Error(f.code, "open", path, std::nullopt, f.detail.empty() ? "I/O error on an open file" : f.detail, f.ec);
}
} // namespace

std::size_t File::read(void* buffer, std::size_t size) {
    if (!is_open()) {
        throw Error(Code::io_error, "open", path_, std::nullopt, "the file is closed");
    }
    try {
        return detail::plat::read_handle(handle_, buffer, size);
    } catch (const detail::OsFailure& f) {
        file_failure(f, path_);
    }
}

void File::write(const void* data, std::size_t size) {
    if (!is_open()) {
        throw Error(Code::io_error, "open", path_, std::nullopt, "the file is closed");
    }
    try {
        detail::plat::write_handle(handle_, data, size);
    } catch (const detail::OsFailure& f) {
        file_failure(f, path_);
    }
}

std::vector<std::uint8_t> File::read_all() {
    std::vector<std::uint8_t> out;
    std::uint8_t buf[65536];
    for (;;) {
        std::size_t n = read(buf, sizeof buf);
        if (n == 0) {
            break;
        }
        out.insert(out.end(), buf, buf + n);
    }
    return out;
}

void File::sync() {
    if (!is_open()) {
        return;
    }
    try {
        detail::plat::sync_handle(handle_);
    } catch (const detail::OsFailure& f) {
        file_failure(f, path_);
    }
}

void File::close() {
    if (is_open()) {
        detail::plat::close_handle(handle_);
        handle_ = kNoHandle;
    }
}

// ---------------------------------------------------------------------------------------------
// Guard internals

namespace detail {

namespace {

enum class Op {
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
};

const char* op_name(Op op) {
    switch (op) {
    case Op::read: return "read";
    case Op::write: return "write";
    case Op::append: return "append";
    case Op::create_dir: return "create_dir";
    case Op::list_dir: return "list_dir";
    case Op::metadata: return "metadata";
    case Op::exists: return "exists";
    case Op::copy: return "copy";
    case Op::rename: return "rename";
    case Op::delete_file: return "delete_file";
    case Op::delete_dir: return "delete_dir";
    case Op::delete_tree: return "delete_tree";
    case Op::open: return "open";
    case Op::temp_file: return "temp_file";
    case Op::temp_dir: return "temp_dir";
    }
    return "unknown";
}

enum class Role { single, source, dest };

} // namespace

struct Root {
    std::string name;
    NPath canonical;
    bool is_dir = true;
    Perms perms;
    std::vector<Pattern> deny;
    std::optional<std::uint64_t> quota;
    bool backup = false;
    // Guarded by GuardImpl::mu.
    std::optional<std::uint64_t> usage;
};

namespace {

struct Snapshot {
    std::vector<std::shared_ptr<Root>> roots;
    std::vector<Pattern> global_deny;
    bool dry_run = false;
    bool require_marker = false;
    std::uint64_t max_files = 0;
    std::uint64_t max_bytes = 0;
    std::optional<std::filesystem::path> trash;
    std::shared_ptr<const EventHook> hook;
    bool root_under_proc = false;
};

struct Target {
    std::filesystem::path given;
    NPath path;
    bool resolved = false;
    bool parent_exists = true;
    std::shared_ptr<Root> root;
    std::vector<NString> rel;
    EntryInfo info;
    std::string detail;
};

struct Check {
    Op op = Op::read;
    Role role = Role::single;
    OpenMode mode = OpenMode::read;
    bool overwrite = true;
    bool atomic = true;
    bool contents_only = false;
    bool create_parents = false;
    bool permanent = false;
    std::uint64_t add_bytes = 0;
    bool explain = false;
};

struct Outcome {
    Code code = Code::allowed;
    Perms required;
    std::string detail;
};

std::string describe(Code code, const std::string& detail) {
    std::string base;
    switch (code) {
    case Code::allowed: base = "allowed"; break;
    case Code::outside_roots: base = "outside the registered roots"; break;
    case Code::permission_missing: base = "permission missing"; break;
    case Code::denied_by_pattern: base = "denied by a deny pattern"; break;
    case Code::link_in_path: base = "the last component is a link"; break;
    case Code::hard_link: base = "the file has several hard links; in-place modification is refused"; break;
    case Code::proc_path: base = "paths below /proc are refused"; break;
    case Code::root_protected: base = "a registered root cannot be deleted or renamed"; break;
    case Code::invalid_path: base = "invalid path"; break;
    case Code::ambiguous_path: base = "drive-relative path or rooted path without a drive"; break;
    case Code::device_namespace: base = "device namespace path"; break;
    case Code::alternate_data_stream: base = "NTFS alternate data stream"; break;
    case Code::trailing_dot_or_space: base = "a name ends with a dot or a space"; break;
    case Code::device_name: base = "reserved device name"; break;
    case Code::absolute_path: base = "absolute path where a relative name was expected"; break;
    case Code::parent_reference: base = "parent reference '..'"; break;
    case Code::quota_exceeded: base = "the root's quota would be exceeded"; break;
    case Code::delete_limit_exceeded: base = "delete limit exceeded"; break;
    case Code::marker_missing: base = "the directory has no .fsguard-owned marker"; break;
    case Code::not_found: base = "not found"; break;
    case Code::already_exists: base = "already exists"; break;
    case Code::is_a_directory: base = "is a directory"; break;
    case Code::not_a_directory: base = "not a directory"; break;
    case Code::directory_not_empty: base = "directory not empty"; break;
    case Code::cross_device: base = "source and destination are on different volumes"; break;
    case Code::io_error: base = "I/O error"; break;
    case Code::race_detected: base = "the file system changed between check and use"; break;
    case Code::invalid_policy: base = "invalid policy"; break;
    case Code::unsupported: base = "unsupported"; break;
    case Code::vetoed: base = "vetoed by the audit hook"; break;
    }
    if (!detail.empty()) {
        base += " (" + detail + ")";
    }
    return base;
}

std::string join_names(const std::vector<std::string>& names) {
    std::string out;
    for (const auto& n : names) {
        if (!out.empty()) {
            out += ", ";
        }
        out += n;
    }
    return out.empty() ? "nothing" : out;
}

bool is_proc(const NPath& p) {
#ifdef __linux__
    return !p.comps.empty() && p.comps[0] == "proc";
#else
    (void)p;
    return false;
#endif
}

std::shared_ptr<Root> match_root(const Snapshot& s, const NPath& c) {
    std::shared_ptr<Root> best;
    for (const auto& r : s.roots) {
        bool hit = r->is_dir ? is_within(r->canonical, c) : same_path(r->canonical, c);
        if (hit && (!best || r->canonical.comps.size() > best->canonical.comps.size())) {
            best = r;
        }
    }
    return best;
}

const Pattern* deny_match(const Snapshot& s, const Root& r, const std::vector<NString>& rel) {
    if (rel.empty()) {
        return nullptr;
    }
    std::vector<std::u32string> folded;
    folded.reserve(rel.size());
    for (const auto& comp : rel) {
        folded.push_back(fold(decode(comp)));
    }
    for (const auto& pat : r.deny) {
        if (pattern_matches(pat, folded)) {
            return &pat;
        }
    }
    for (const auto& pat : s.global_deny) {
        if (pattern_matches(pat, folded)) {
            return &pat;
        }
    }
    return nullptr;
}

std::vector<NString> rel_of(const Root& r, const NPath& c) {
    return std::vector<NString>(c.comps.begin() + static_cast<std::ptrdiff_t>(r.canonical.comps.size()), c.comps.end());
}

// Spec 4.1 to 4.4 and the deny check.
Code resolve(const Snapshot& s, const std::filesystem::path& p, Target& t) {
    t.given = p;
    Normalized n = normalize_input(p.native());
    if (n.code != Code::allowed) {
        return n.code;
    }
    t.path = n.path;
    if (is_proc(n.path) && !s.root_under_proc) {
        return Code::proc_path;
    }
    NPath c;
    if (n.path.comps.empty()) {
        try {
            c = plat::canonicalize(n.path);
        } catch (const OsFailure&) {
            c = n.path;
        }
    } else {
        NPath a = n.path.parent();
        std::vector<NString> missing;
        while (!plat::exists_follow(a)) {
            if (a.comps.empty()) {
                break;
            }
            missing.insert(missing.begin(), a.comps.back());
            a = a.parent();
        }
        t.parent_exists = missing.empty();
        try {
            c = plat::canonicalize(a);
        } catch (const OsFailure&) {
            c = a;
        }
        c.comps.insert(c.comps.end(), missing.begin(), missing.end());
        c.comps.push_back(n.path.comps.back());
    }
    t.info = plat::lstat_path(c);
    if (t.info.exists && !c.comps.empty()) {
        if (auto real = plat::on_disk_name(c)) {
            c.comps.back() = *real;
        }
    }
    t.path = c;
    t.resolved = true;
    if (is_proc(c) && !s.root_under_proc) {
        return Code::proc_path;
    }
    t.root = match_root(s, c);
    if (!t.root) {
        return Code::outside_roots;
    }
    t.rel = rel_of(*t.root, c);
    if (const Pattern* pat = deny_match(s, *t.root, t.rel)) {
        t.detail = "pattern '" + pat->source + "' of root '" + t.root->name + "'";
        return Code::denied_by_pattern;
    }
    return Code::allowed;
}

Perms required_perms(const Check& c, bool exists) {
    switch (c.op) {
    case Op::read:
    case Op::list_dir:
    case Op::metadata:
    case Op::exists:
        return Perms::read();
    case Op::write:
        return exists && c.overwrite ? Perms::modify() : Perms::create();
    case Op::append:
        return exists ? Perms::modify() : Perms::create();
    case Op::create_dir:
    case Op::temp_file:
    case Op::temp_dir:
        return Perms::create();
    case Op::copy:
        if (c.role == Role::source) {
            return Perms::read();
        }
        return exists && c.overwrite ? Perms::modify() : Perms::create();
    case Op::rename:
        if (c.role == Role::source) {
            return Perms::rename();
        }
        return exists && c.overwrite ? Perms::modify() : Perms::create();
    case Op::delete_file:
    case Op::delete_dir:
    case Op::delete_tree:
        return Perms::del();
    case Op::open:
        switch (c.mode) {
        case OpenMode::read: return Perms::read();
        case OpenMode::write:
        case OpenMode::append: return exists ? Perms::modify() : Perms::create();
        case OpenMode::create_new: return Perms::create();
        case OpenMode::read_write: return Perms::read() | Perms::modify();
        }
    }
    return Perms::read_write();
}

bool writes_data(const Check& c) {
    switch (c.op) {
    case Op::write:
    case Op::append:
        return true;
    case Op::copy:
    case Op::rename:
        return c.role == Role::dest;
    case Op::open:
        return c.mode != OpenMode::read;
    default:
        return false;
    }
}

bool mutating(Op op, OpenMode mode) {
    switch (op) {
    case Op::write:
    case Op::append:
    case Op::create_dir:
    case Op::copy:
    case Op::rename:
    case Op::delete_file:
    case Op::delete_dir:
    case Op::delete_tree:
        return true;
    case Op::open:
        return mode != OpenMode::read;
    default:
        return false;
    }
}

Loc loc_of(const Root& r, const NPath& c, const std::vector<NString>& rel) {
    if (r.is_dir && !rel.empty()) {
        return Loc{r.canonical, rel};
    }
    if (c.comps.empty()) {
        return Loc{c, {}};
    }
    return Loc{c.parent(), {c.comps.back()}};
}

Loc loc_of(const Target& t) { return loc_of(*t.root, t.path, t.rel); }

std::string utc_stamp() {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

void copy_stream(plat::Handle from, plat::Handle to, std::uint64_t* copied = nullptr) {
    std::vector<unsigned char> buf(65536);
    for (;;) {
        std::size_t n = plat::read_handle(from, buf.data(), buf.size());
        if (n == 0) {
            break;
        }
        plat::write_handle(to, buf.data(), n);
        if (copied != nullptr) {
            *copied += n;
        }
    }
}

class HandleGuard {
public:
    explicit HandleGuard(plat::Handle h) noexcept : h_(h) {}
    ~HandleGuard() { plat::close_handle(h_); }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    plat::Handle get() const noexcept { return h_; }

private:
    plat::Handle h_;
};

// Writes through a temporary sibling and renames it over the target.
template <typename Fill>
void atomic_replace(const Loc& target, Fill&& fill, bool fsync) {
    NString name = target.rel.back();
    if (name.size() > 180) {
        name.resize(180);
    }
    NString tmp_name = native_literal(".") + name + native_literal(".fsguard-") + from_utf8(random_hex(12)) +
                       native_literal(".tmp");
    Loc tmp = target.sibling(tmp_name);
    plat::OpenReq req;
    req.write = true;
    req.create = true;
    req.excl = true;
    plat::Handle h = plat::open_file(tmp, req, nullptr);
    bool open = true;
    try {
        fill(h);
        if (fsync) {
            plat::sync_handle(h);
        }
        plat::close_handle(h);
        open = false;
        plat::rename_entry(tmp, target, true);
    } catch (...) {
        if (open) {
            plat::close_handle(h);
        }
        try {
            plat::unlink_entry(tmp);
        } catch (...) {
        }
        throw;
    }
    if (fsync) {
        plat::sync_dir(target.parent());
    }
}

// Creates the missing directories above loc's last component.
void make_parents(const Loc& loc) {
    for (std::size_t i = 1; i < loc.rel.size(); ++i) {
        Loc l{loc.base, std::vector<NString>(loc.rel.begin(), loc.rel.begin() + static_cast<std::ptrdiff_t>(i))};
        EntryInfo e = plat::stat_entry(l);
        if (e.exists) {
            if (e.kind != Kind::dir) {
                fail(Code::not_a_directory);
            }
            continue;
        }
        try {
            plat::make_dir(l);
        } catch (const OsFailure& f) {
            if (f.code != Code::already_exists) {
                throw;
            }
        }
    }
}

void make_dirs_below(const Loc& loc) {
    for (std::size_t i = 1; i <= loc.rel.size(); ++i) {
        Loc l{loc.base, std::vector<NString>(loc.rel.begin(), loc.rel.begin() + static_cast<std::ptrdiff_t>(i))};
        EntryInfo e = plat::stat_entry(l);
        if (e.exists) {
            if (e.kind != Kind::dir) {
                fail(Code::not_a_directory);
            }
            continue;
        }
        try {
            plat::make_dir(l);
        } catch (const OsFailure& f) {
            if (f.code != Code::already_exists) {
                throw;
            }
        }
    }
}

std::chrono::system_clock::time_point to_time(std::int64_t ns) {
    return std::chrono::system_clock::time_point(
        std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::nanoseconds(ns)));
}

} // namespace

struct GuardImpl {
    mutable std::mutex mu;
    std::vector<std::shared_ptr<Root>> roots;
    GuardOptions opts;
    std::vector<Pattern> global_deny;
    std::shared_ptr<const EventHook> hook;

    std::mutex temp_mu;
    std::optional<NPath> temp_path;
    std::string temp_root_name;

    explicit GuardImpl(GuardOptions o) : opts(std::move(o)) {
        for (const auto& p : opts.deny) {
            global_deny.push_back(compile_pattern(p));
        }
    }

    ~GuardImpl() {
        try {
            close_temp();
        } catch (...) {
        }
    }

    GuardImpl(const GuardImpl&) = delete;
    GuardImpl& operator=(const GuardImpl&) = delete;

    Snapshot snap() const {
        std::lock_guard<std::mutex> lock(mu);
        Snapshot s;
        s.roots = roots;
        s.global_deny = global_deny;
        s.dry_run = opts.dry_run;
        s.require_marker = opts.require_marker;
        s.max_files = opts.max_delete_files;
        s.max_bytes = opts.max_delete_bytes;
        s.trash = opts.trash_dir;
        s.hook = hook;
        for (const auto& r : roots) {
            if (!r->canonical.comps.empty() && r->canonical.comps[0] == native_literal("proc")) {
#ifdef __linux__
                s.root_under_proc = true;
#endif
            }
        }
        return s;
    }

    // ---- quota bookkeeping

    std::uint64_t scan_size(const Loc& dir) {
        std::uint64_t total = 0;
        std::vector<plat::DirItem> items;
        try {
            items = plat::list_entries(dir);
        } catch (const OsFailure&) {
            return 0;
        }
        for (const auto& item : items) {
            if (item.info.kind == Kind::dir) {
                total += scan_size(dir.child(item.name));
            } else if (item.info.kind == Kind::file) {
                total += item.info.size;
            }
        }
        return total;
    }

    std::uint64_t usage_of(const std::shared_ptr<Root>& r) {
        {
            std::lock_guard<std::mutex> lock(mu);
            if (r->usage) {
                return *r->usage;
            }
        }
        std::uint64_t total = r->is_dir ? scan_size(Loc{r->canonical, {}}) : 0;
        std::lock_guard<std::mutex> lock(mu);
        if (!r->usage) {
            r->usage = total;
        }
        return *r->usage;
    }

    void adjust_usage(const std::shared_ptr<Root>& r, std::int64_t delta) {
        if (!r || !r->quota) {
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        if (r->usage) {
            std::int64_t v = static_cast<std::int64_t>(*r->usage) + delta;
            r->usage = static_cast<std::uint64_t>(v < 0 ? 0 : v);
        }
    }

    void forget_usage(const std::shared_ptr<Root>& r) {
        if (!r) {
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        r->usage.reset();
    }

    // ---- decisions

    Outcome decide(const Snapshot& s, Target& t, const std::filesystem::path& p, const Check& c) {
        Outcome o;
        o.code = resolve(s, p, t);
        if (o.code != Code::allowed) {
            o.detail = t.detail;
            return o;
        }
        const Root& r = *t.root;
        const bool exists = t.info.exists;
        const Kind kind = t.info.kind;

        const bool root_itself = r.is_dir && t.rel.empty();
        bool takes_root_below = false;
        if (c.op == Op::delete_tree || (c.op == Op::rename && c.role == Role::source)) {
            for (const auto& other : s.roots) {
                if (other->is_dir && other->canonical.comps.size() > t.path.comps.size() &&
                    is_within(t.path, other->canonical)) {
                    takes_root_below = true;
                    o.detail = "root '" + other->name + "' lies below";
                }
            }
        }
        if ((c.op == Op::delete_dir && root_itself) || (c.op == Op::delete_tree && root_itself && !c.contents_only) ||
            (c.op == Op::rename && root_itself) || takes_root_below) {
            if (root_itself) {
                o.detail = "root '" + r.name + "'";
            }
            o.code = Code::root_protected;
            return o;
        }
        // Moving a tree into a trash inside itself would recurse or lose the trash.
        if ((c.op == Op::delete_tree || c.op == Op::delete_dir) && !c.permanent && s.trash && exists &&
            kind == Kind::dir) {
            Target tt;
            resolve(s, *s.trash, tt);
            if (tt.resolved && is_within(t.path, tt.path)) {
                o.code = Code::root_protected;
                o.detail = "the trash directory lies inside";
                return o;
            }
        }

        if (exists && kind == Kind::link) {
            bool content = c.op == Op::read || c.op == Op::list_dir || c.op == Op::open || c.op == Op::append ||
                           (c.op == Op::copy && c.role == Role::source);
            bool replaces = (c.op == Op::write && c.overwrite) ||
                            (c.op == Op::copy && c.role == Role::dest && c.overwrite);
            if (content || replaces) {
                o.code = Code::link_in_path;
                return o;
            }
        }

        Perms need = required_perms(c, exists);
        if (c.create_parents && !t.parent_exists) {
            need |= Perms::create();
        }
        o.required = need;
        if (!r.perms.contains(need)) {
            o.code = Code::permission_missing;
            o.detail = "needs " + join_names(need.names()) + "; root '" + r.name + "' grants " +
                       join_names(r.perms.names());
            return o;
        }

        bool writes_in_place =
            (c.op == Op::append && exists) ||
            (c.op == Op::write && exists && c.overwrite && !c.atomic) ||
            (c.op == Op::open && exists &&
             (c.mode == OpenMode::write || c.mode == OpenMode::append || c.mode == OpenMode::read_write));
        if (writes_in_place && kind == Kind::file && t.info.nlink > 1) {
            o.code = Code::hard_link;
            return o;
        }

        if (r.quota && writes_data(c)) {
            std::int64_t usage = static_cast<std::int64_t>(usage_of(t.root));
            std::int64_t delta = 0;
            if (!c.explain) {
                std::int64_t replaced = 0;
                bool replaces = exists && kind == Kind::file &&
                                ((c.op == Op::write && c.overwrite) ||
                                 ((c.op == Op::copy || c.op == Op::rename) && c.role == Role::dest && c.overwrite));
                if (replaces) {
                    replaced = static_cast<std::int64_t>(t.info.size);
                }
                delta = static_cast<std::int64_t>(c.add_bytes) - replaced;
            }
            if (usage + delta > static_cast<std::int64_t>(*r.quota)) {
                o.code = Code::quota_exceeded;
                o.detail = "root '" + r.name + "' allows " + std::to_string(*r.quota) + " bytes";
                return o;
            }
        }
        return o;
    }

    void emit(const Snapshot& s, Op op, OpenMode mode, const Target& a, const Target* b, Code code) {
        if (!s.hook || !*s.hook) {
            return;
        }
        Event e;
        e.op = op_name(op);
        e.path = a.resolved ? a.path.fs() : a.given;
        if (b != nullptr) {
            e.target = b->resolved ? b->path.fs() : b->given;
        }
        e.allowed = code == Code::allowed;
        e.code = code;
        e.root = a.root ? a.root->name : std::string();
        e.dry_run = s.dry_run && mutating(op, mode);
        (*s.hook)(e);
    }

    [[noreturn]] static void deny(const Outcome& o, Op op, const Target& a, const Target* b) {
        throw Error(o.code, op_name(op), a.given, b ? std::optional<std::filesystem::path>(b->given) : std::nullopt,
                    describe(o.code, o.detail));
    }

    [[noreturn]] static void raise(Code code, Op op, const Target& a, const Target* b = nullptr,
                                   const std::string& detail = {}) {
        throw Error(code, op_name(op), a.given, b ? std::optional<std::filesystem::path>(b->given) : std::nullopt,
                    describe(code, detail));
    }

    // Decision, audit event, and the error for a denied single-path operation.
    Target gate(const Snapshot& s, const std::filesystem::path& p, const Check& c) {
        Target t;
        Outcome o;
        try {
            o = decide(s, t, p, c);
        } catch (const OsFailure& f) {
            // The hook still sees exactly one event for the call.
            emit(s, c.op, c.mode, t, nullptr, f.code);
            throw Error(f.code, op_name(c.op), p, std::nullopt, describe(f.code, f.detail), f.ec);
        }
        emit(s, c.op, c.mode, t, nullptr, o.code);
        if (o.code != Code::allowed) {
            deny(o, c.op, t, nullptr);
        }
        return t;
    }

    template <typename F>
    auto run(Op op, const Target& a, const Target* b, F&& body) -> decltype(body()) {
        try {
            return body();
        } catch (const OsFailure& f) {
            throw Error(f.code, op_name(op), a.given,
                        b ? std::optional<std::filesystem::path>(b->given) : std::nullopt, describe(f.code, f.detail),
                        f.ec);
        }
    }

    // ---- trash

    Loc trash_loc(const Snapshot& s, Op op, const Target& t) {
        Target tt;
        Code code = resolve(s, *s.trash, tt);
        if (code != Code::allowed || !tt.root->is_dir || !tt.root->perms.contains(Perms::create())) {
            raise(Code::invalid_policy, op, t, nullptr, "trash_dir must lie inside a root that grants create");
        }
        Loc l{tt.root->canonical, tt.rel};
        make_dirs_below(l);
        return l;
    }

    void move_to_trash(const Snapshot& s, Op op, const Target& t, const Loc& src, const NString& name) {
        Loc trash = trash_loc(s, op, t);
        NString entry = from_utf8(utc_stamp() + "-" + random_hex(6) + "-") + name;
        plat::rename_entry(src, trash.child(entry), false);
    }

    // ---- delete_tree helpers

    struct Tree {
        const Snapshot& s;
        std::uint64_t max_files;
        std::uint64_t max_bytes;
        DeleteStats stats;
        const Target& top;
    };

    void check_entry(Tree& tree, const NPath& p) {
        auto r = match_root(tree.s, p);
        auto entry_error = [&](Code code, const std::string& detail) {
            throw Error(code, "delete_tree", p.fs(), std::nullopt, describe(code, detail));
        };
        if (!r) {
            entry_error(Code::outside_roots, {});
        }
        std::vector<NString> rel = rel_of(*r, p);
        if (const Pattern* pat = deny_match(tree.s, *r, rel)) {
            entry_error(Code::denied_by_pattern, "pattern '" + pat->source + "' of root '" + r->name + "'");
        }
        if (r->is_dir && rel.empty()) {
            entry_error(Code::root_protected, "root '" + r->name + "'");
        }
        if (!r->perms.contains(Perms::del())) {
            entry_error(Code::permission_missing,
                        "needs delete; root '" + r->name + "' grants " + join_names(r->perms.names()));
        }
    }

    void count(Tree& tree, const plat::DirItem& item) {
        if (item.info.kind == Kind::dir) {
            ++tree.stats.dirs;
        } else {
            ++tree.stats.files;
            if (item.info.kind == Kind::file) {
                tree.stats.bytes += item.info.size;
            }
        }
        if (tree.stats.files > tree.max_files || tree.stats.bytes > tree.max_bytes) {
            throw Error(Code::delete_limit_exceeded, "delete_tree", tree.top.given, std::nullopt,
                        describe(Code::delete_limit_exceeded,
                                 "limits are " + std::to_string(tree.max_files) + " files and " +
                                     std::to_string(tree.max_bytes) + " bytes"));
        }
    }

    void scan_tree(Tree& tree, const Loc& dir, const NPath& dir_path) {
        for (const auto& item : plat::list_entries(dir)) {
            NPath p = dir_path.child(item.name);
            check_entry(tree, p);
            count(tree, item);
            if (item.info.kind == Kind::dir) {
                scan_tree(tree, dir.child(item.name), p);
            }
        }
    }

    // Phase 2: bottom-up, never following links, entries that appeared meanwhile checked as well.
    void purge_tree(Tree* tree, const Loc& dir, const NPath& dir_path) {
        for (const auto& item : plat::list_entries(dir)) {
            NPath p = dir_path.child(item.name);
            Loc l = dir.child(item.name);
            if (tree != nullptr) {
                check_entry(*tree, p);
                count(*tree, item);
            }
            if (item.info.kind == Kind::dir) {
                purge_tree(tree, l, p);
                plat::remove_dir(l);
            } else {
                plat::unlink_entry(l);
            }
        }
    }

    // ---- temp

    void close_temp() {
        std::lock_guard<std::mutex> tl(temp_mu);
        if (!temp_path) {
            return;
        }
        NPath tp = *temp_path;
        {
            std::lock_guard<std::mutex> lock(mu);
            roots.erase(std::remove_if(roots.begin(), roots.end(),
                                       [&](const std::shared_ptr<Root>& r) { return r->name == temp_root_name; }),
                        roots.end());
        }
        temp_path.reset();
        Loc l{tp.parent(), {tp.comps.back()}};
        try {
            purge_tree(nullptr, l, tp);
            plat::remove_dir(l);
        } catch (const OsFailure& f) {
            if (f.code != Code::not_found) {
                throw Error(f.code, "temp_dir", tp.fs(), std::nullopt, describe(f.code, f.detail), f.ec);
            }
        }
    }
};

} // namespace detail

// ---------------------------------------------------------------------------------------------
// Grant

Grant::Grant(std::weak_ptr<detail::GuardImpl> impl, std::string name) noexcept
    : impl_(std::move(impl)), name_(std::move(name)) {}

Grant::~Grant() { revoke(); }

Grant::Grant(Grant&& other) noexcept : impl_(std::move(other.impl_)), name_(std::move(other.name_)) {
    other.impl_.reset();
}

Grant& Grant::operator=(Grant&& other) noexcept {
    if (this != &other) {
        revoke();
        impl_ = std::move(other.impl_);
        name_ = std::move(other.name_);
        other.impl_.reset();
    }
    return *this;
}

void Grant::revoke() noexcept {
    if (auto impl = impl_.lock()) {
        std::lock_guard<std::mutex> lock(impl->mu);
        auto& roots = impl->roots;
        roots.erase(std::remove_if(roots.begin(), roots.end(),
                                   [&](const std::shared_ptr<detail::Root>& r) { return r->name == name_; }),
                    roots.end());
    }
    impl_.reset();
}

// ---------------------------------------------------------------------------------------------
// Guard: registration and options

using detail::Check;
using detail::EntryInfo;
using detail::from_utf8;
using detail::GuardImpl;
using detail::Loc;
using detail::NPath;
using detail::NString;
using detail::Op;
using detail::OsFailure;
using detail::Outcome;
using detail::Role;
using detail::Snapshot;
using detail::Target;
namespace plat = detail::plat;

Guard::Guard(GuardOptions options) : impl_(std::make_shared<GuardImpl>(std::move(options))) {}
Guard::Guard(std::shared_ptr<detail::GuardImpl> impl) noexcept : impl_(std::move(impl)) {}
Guard::~Guard() = default;
Guard::Guard(Guard&&) noexcept = default;
Guard& Guard::operator=(Guard&&) noexcept = default;

std::string Guard::add_root(const std::filesystem::path& path, Perms perms, const RootOptions& options) {
    detail::Normalized n = detail::normalize_input(path.native());
    if (n.code != Code::allowed) {
        throw Error(Code::invalid_policy, "add_root", path, std::nullopt,
                    std::string("invalid root path (") + code_name(n.code) + ")");
    }
    auto root = std::make_shared<detail::Root>();
    try {
        if (!plat::exists_follow(n.path)) {
            if (!options.create) {
                throw Error(Code::invalid_policy, "add_root", path, std::nullopt, "the root does not exist");
            }
            plat::create_directories_trusted(n.path);
        }
        root->canonical = plat::canonicalize(n.path);
        EntryInfo info = plat::lstat_path(root->canonical);
        if (info.kind != Kind::dir && info.kind != Kind::file) {
            throw Error(Code::invalid_policy, "add_root", path, std::nullopt,
                        "a root must be a directory or a regular file");
        }
        root->is_dir = info.kind == Kind::dir;
    } catch (const OsFailure& f) {
        throw Error(Code::invalid_policy, "add_root", path, std::nullopt,
                    std::string("cannot resolve the root (") + code_name(f.code) + ")", f.ec);
    }
    for (const auto& pattern : options.deny) {
        if (pattern.empty()) {
            throw Error(Code::invalid_policy, "add_root", path, std::nullopt, "empty deny pattern");
        }
        root->deny.push_back(detail::compile_pattern(pattern));
    }
    root->perms = perms;
    root->quota = options.quota_bytes;
    root->backup = options.backup;
    root->name = options.name.empty() ? detail::to_utf8(root->canonical.str()) : options.name;
    std::lock_guard<std::mutex> lock(impl_->mu);
    for (const auto& other : impl_->roots) {
        if (other->name == root->name) {
            throw Error(Code::invalid_policy, "add_root", path, std::nullopt,
                        "a root named '" + root->name + "' is already registered");
        }
        if (detail::same_path(other->canonical, root->canonical)) {
            throw Error(Code::invalid_policy, "add_root", path, std::nullopt,
                        "this location is already registered as root '" + other->name + "'");
        }
    }
    impl_->roots.push_back(root);
    return root->name;
}

void Guard::remove_root(std::string_view name) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    auto& roots = impl_->roots;
    auto it = std::find_if(roots.begin(), roots.end(), [&](const auto& r) { return r->name == name; });
    if (it == roots.end()) {
        throw Error(Code::invalid_policy, "remove_root", u8path(name), std::nullopt,
                    "no root named '" + std::string(name) + "'");
    }
    roots.erase(it);
}

Grant Guard::grant(const std::filesystem::path& path, Perms perms) {
    RootOptions options;
    options.name = "grant-" + detail::random_hex(16);
    std::string name = add_root(path, perms, options);
    return Grant(impl_, name);
}

std::vector<std::string> Guard::root_names() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    std::vector<std::string> out;
    for (const auto& r : impl_->roots) {
        out.push_back(r->name);
    }
    return out;
}

void Guard::set_dry_run(bool on) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->opts.dry_run = on;
}

void Guard::set_require_marker(bool on) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->opts.require_marker = on;
}

void Guard::set_delete_limits(std::uint64_t max_files, std::uint64_t max_bytes) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->opts.max_delete_files = max_files;
    impl_->opts.max_delete_bytes = max_bytes;
}

void Guard::set_trash_dir(std::optional<std::filesystem::path> dir) {
    if (dir) {
        Snapshot s = impl_->snap();
        Target t;
        Code code;
        try {
            code = detail::resolve(s, *dir, t);
        } catch (const OsFailure& f) {
            code = f.code;
        }
        if (code != Code::allowed || !t.root->is_dir || !t.root->perms.contains(Perms::create())) {
            throw Error(Code::invalid_policy, "load_policy", *dir, std::nullopt,
                        "trash_dir must lie inside a directory root that grants create");
        }
    }
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->opts.trash_dir = std::move(dir);
}

void Guard::set_global_deny(std::vector<std::string> patterns) {
    std::vector<detail::Pattern> compiled;
    for (const auto& p : patterns) {
        if (p.empty()) {
            throw Error(Code::invalid_policy, "load_policy", {}, std::nullopt, "empty deny pattern");
        }
        compiled.push_back(detail::compile_pattern(p));
    }
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->opts.deny = std::move(patterns);
    impl_->global_deny = std::move(compiled);
}

GuardOptions Guard::options() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->opts;
}

void Guard::on_event(EventHook hook) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->hook = hook ? std::make_shared<const EventHook>(std::move(hook)) : nullptr;
}

// ---------------------------------------------------------------------------------------------
// Reading

std::vector<std::uint8_t> Guard::read(const std::filesystem::path& path) const {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::read;
    Target t = g.gate(s, path, c);
    return g.run(Op::read, t, nullptr, [&] {
        if (!t.info.exists) {
            GuardImpl::raise(Code::not_found, Op::read, t);
        }
        if (t.info.kind == Kind::dir) {
            GuardImpl::raise(Code::is_a_directory, Op::read, t);
        }
        plat::OpenReq req;
        req.read = true;
        detail::HandleGuard h(plat::open_file(detail::loc_of(t), req, &t.info));
        std::vector<std::uint8_t> out;
        std::uint8_t buf[65536];
        for (;;) {
            std::size_t n = plat::read_handle(h.get(), buf, sizeof buf);
            if (n == 0) {
                break;
            }
            out.insert(out.end(), buf, buf + n);
        }
        return out;
    });
}

std::string Guard::read_text(const std::filesystem::path& path) const {
    std::vector<std::uint8_t> bytes = read(path);
    return std::string(bytes.begin(), bytes.end());
}

std::vector<DirEntry> Guard::list_dir(const std::filesystem::path& path) const {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::list_dir;
    Target t = g.gate(s, path, c);
    return g.run(Op::list_dir, t, nullptr, [&] {
        if (!t.info.exists) {
            GuardImpl::raise(Code::not_found, Op::list_dir, t);
        }
        if (t.info.kind != Kind::dir) {
            GuardImpl::raise(Code::not_a_directory, Op::list_dir, t);
        }
        std::vector<plat::DirItem> items = plat::list_entries(detail::loc_of(t));
        std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
        std::vector<DirEntry> out;
        const NString marker = detail::native_literal(detail::kMarkerName);
        for (const auto& item : items) {
            if (item.name == marker) {
                continue;
            }
            NPath p = t.path.child(item.name);
            auto r = detail::match_root(s, p);
            if (r && detail::deny_match(s, *r, detail::rel_of(*r, p)) != nullptr) {
                continue;
            }
            DirEntry e;
            e.name = detail::to_utf8(item.name);
            e.path = p.fs();
            e.kind = item.info.kind;
            out.push_back(std::move(e));
        }
        return out;
    });
}

Metadata Guard::metadata(const std::filesystem::path& path) const {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::metadata;
    Target t = g.gate(s, path, c);
    return g.run(Op::metadata, t, nullptr, [&] {
        if (!t.info.exists) {
            GuardImpl::raise(Code::not_found, Op::metadata, t);
        }
        EntryInfo info = plat::stat_entry(detail::loc_of(t));
        if (!info.exists) {
            GuardImpl::raise(Code::not_found, Op::metadata, t);
        }
        Metadata m;
        m.kind = info.kind;
        m.size = info.kind == Kind::file ? info.size : 0;
        m.modified = detail::to_time(info.mtime_ns);
        m.readonly = info.readonly;
        return m;
    });
}

bool Guard::exists(const std::filesystem::path& path) const {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::exists;
    Target t = g.gate(s, path, c);
    return t.info.exists;
}

// ---------------------------------------------------------------------------------------------
// Writing

namespace {

void write_impl(GuardImpl& g, const std::filesystem::path& path, const void* data, std::size_t size,
                const WriteOptions& opts) {
    Snapshot s = g.snap();
    Check c;
    c.op = Op::write;
    c.overwrite = opts.overwrite;
    c.atomic = opts.atomic;
    c.create_parents = opts.create_parents;
    c.add_bytes = size;
    Target t = g.gate(s, path, c);
    g.run(Op::write, t, nullptr, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (t.info.exists) {
            if (!opts.overwrite) {
                GuardImpl::raise(Code::already_exists, Op::write, t);
            }
            if (t.info.kind == Kind::dir) {
                GuardImpl::raise(Code::is_a_directory, Op::write, t);
            }
            if (t.info.kind != Kind::file) {
                GuardImpl::raise(Code::io_error, Op::write, t, nullptr, "not a regular file");
            }
        }
        if (!t.parent_exists && !opts.create_parents) {
            GuardImpl::raise(Code::not_found, Op::write, t, nullptr, "the parent directory does not exist");
        }
        const detail::Root& r = *t.root;
        Loc loc = detail::loc_of(t);
        if (!t.parent_exists) {
            detail::make_parents(loc);
        }
        bool in_place = !opts.atomic || !r.is_dir;
        if (t.info.exists && r.is_dir && opts.backup.value_or(r.backup)) {
            plat::OpenReq rq;
            rq.read = true;
            detail::HandleGuard src(plat::open_file(loc, rq, &t.info));
            detail::atomic_replace(
                loc.sibling(loc.rel.back() + detail::native_literal(".bak")),
                [&](plat::Handle dst) { detail::copy_stream(src.get(), dst); }, opts.fsync);
            g.forget_usage(t.root);
        }
        if (in_place) {
            plat::OpenReq req;
            req.write = true;
            req.create = true;
            req.trunc = true;
            detail::HandleGuard h(plat::open_file(loc, req, t.info.exists ? &t.info : nullptr));
            plat::write_handle(h.get(), data, size);
            if (opts.fsync) {
                plat::sync_handle(h.get());
            }
        } else {
            detail::atomic_replace(
                loc, [&](plat::Handle h) { plat::write_handle(h, data, size); }, opts.fsync);
        }
        std::int64_t old = t.info.exists ? static_cast<std::int64_t>(t.info.size) : 0;
        g.adjust_usage(t.root, static_cast<std::int64_t>(size) - old);
    });
}

void append_impl(GuardImpl& g, const std::filesystem::path& path, const void* data, std::size_t size,
                 const AppendOptions& opts) {
    Snapshot s = g.snap();
    Check c;
    c.op = Op::append;
    c.add_bytes = size;
    Target t = g.gate(s, path, c);
    g.run(Op::append, t, nullptr, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (!t.info.exists && !opts.create) {
            GuardImpl::raise(Code::not_found, Op::append, t);
        }
        if (t.info.exists && t.info.kind == Kind::dir) {
            GuardImpl::raise(Code::is_a_directory, Op::append, t);
        }
        if (!t.parent_exists) {
            GuardImpl::raise(Code::not_found, Op::append, t, nullptr, "the parent directory does not exist");
        }
        plat::OpenReq req;
        req.write = true;
        req.append = true;
        req.create = opts.create;
        detail::HandleGuard h(plat::open_file(detail::loc_of(t), req, t.info.exists ? &t.info : nullptr));
        plat::write_handle(h.get(), data, size);
        g.adjust_usage(t.root, static_cast<std::int64_t>(size));
    });
}

} // namespace

void Guard::write(const std::filesystem::path& path, std::string_view data, const WriteOptions& options) {
    write_impl(*impl_, path, data.data(), data.size(), options);
}

void Guard::write(const std::filesystem::path& path, const std::vector<std::uint8_t>& data,
                  const WriteOptions& options) {
    write_impl(*impl_, path, data.data(), data.size(), options);
}

void Guard::append(const std::filesystem::path& path, std::string_view data, const AppendOptions& options) {
    append_impl(*impl_, path, data.data(), data.size(), options);
}

void Guard::append(const std::filesystem::path& path, const std::vector<std::uint8_t>& data,
                   const AppendOptions& options) {
    append_impl(*impl_, path, data.data(), data.size(), options);
}

void Guard::create_dir(const std::filesystem::path& path, const DirOptions& options) {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::create_dir;
    Target t = g.gate(s, path, c);
    g.run(Op::create_dir, t, nullptr, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (t.info.exists) {
            if (t.info.kind == Kind::dir && options.exist_ok) {
                return;
            }
            GuardImpl::raise(Code::already_exists, Op::create_dir, t);
        }
        if (!t.parent_exists && !options.parents) {
            GuardImpl::raise(Code::not_found, Op::create_dir, t, nullptr, "the parent directory does not exist");
        }
        Loc loc = detail::loc_of(t);
        if (!t.parent_exists) {
            detail::make_parents(loc);
        }
        plat::make_dir(loc);
        if (options.marker) {
            plat::OpenReq req;
            req.write = true;
            req.create = true;
            req.excl = true;
            plat::close_handle(plat::open_file(loc.child(detail::native_literal(detail::kMarkerName)), req, nullptr));
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Copy and rename

void Guard::copy(const std::filesystem::path& source, const std::filesystem::path& destination,
                 const CopyOptions& options) {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check cs;
    cs.op = Op::copy;
    cs.role = Role::source;
    Target a;
    Target b;
    b.given = destination;
    Outcome o;
    try {
        o = g.decide(s, a, source, cs);
        if (o.code == Code::allowed) {
            Check cd;
            cd.op = Op::copy;
            cd.role = Role::dest;
            cd.overwrite = options.overwrite;
            cd.add_bytes = a.info.kind == Kind::file ? a.info.size : 0;
            o = g.decide(s, b, destination, cd);
        }
    } catch (const OsFailure& f) {
        g.emit(s, Op::copy, OpenMode::read, a, &b, f.code);
        throw Error(f.code, "copy", source, destination, detail::describe(f.code, f.detail), f.ec);
    }
    g.emit(s, Op::copy, OpenMode::read, a, &b, o.code);
    if (o.code != Code::allowed) {
        GuardImpl::deny(o, Op::copy, a, &b);
    }
    g.run(Op::copy, a, &b, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (!a.info.exists) {
            GuardImpl::raise(Code::not_found, Op::copy, a, &b);
        }
        if (a.info.kind == Kind::dir) {
            GuardImpl::raise(Code::is_a_directory, Op::copy, a, &b);
        }
        if (a.info.kind != Kind::file) {
            GuardImpl::raise(Code::io_error, Op::copy, a, &b, "the source is not a regular file");
        }
        if (b.info.exists) {
            if (!options.overwrite) {
                GuardImpl::raise(Code::already_exists, Op::copy, a, &b);
            }
            if (b.info.kind == Kind::dir) {
                GuardImpl::raise(Code::is_a_directory, Op::copy, a, &b);
            }
        }
        if (!b.parent_exists) {
            GuardImpl::raise(Code::not_found, Op::copy, a, &b, "the destination directory does not exist");
        }
        plat::OpenReq rq;
        rq.read = true;
        detail::HandleGuard src(plat::open_file(detail::loc_of(a), rq, &a.info));
        Loc dst = detail::loc_of(b);
        if (b.root->is_dir) {
            detail::atomic_replace(
                dst, [&](plat::Handle h) { detail::copy_stream(src.get(), h); }, true);
        } else {
            plat::OpenReq wq;
            wq.write = true;
            wq.create = true;
            wq.trunc = true;
            detail::HandleGuard h(plat::open_file(dst, wq, b.info.exists ? &b.info : nullptr));
            detail::copy_stream(src.get(), h.get());
            plat::sync_handle(h.get());
        }
        std::int64_t old = b.info.exists ? static_cast<std::int64_t>(b.info.size) : 0;
        g.adjust_usage(b.root, static_cast<std::int64_t>(a.info.size) - old);
    });
}

void Guard::rename(const std::filesystem::path& source, const std::filesystem::path& destination,
                   const RenameOptions& options) {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check cs;
    cs.op = Op::rename;
    cs.role = Role::source;
    Target a;
    Target b;
    b.given = destination;
    Outcome o;
    try {
        o = g.decide(s, a, source, cs);
        if (o.code == Code::allowed) {
            Check cd;
            cd.op = Op::rename;
            cd.role = Role::dest;
            cd.overwrite = options.overwrite;
            // Resolve first to learn the destination root; only data entering a root counts.
            Target probe;
            detail::resolve(s, destination, probe);
            if (probe.root != a.root && probe.root && probe.root->quota) {
                if (a.info.kind == Kind::file) {
                    cd.add_bytes = a.info.size;
                } else if (a.info.kind == Kind::dir) {
                    cd.add_bytes = g.scan_size(detail::loc_of(a));
                }
            }
            o = g.decide(s, b, destination, cd);
        }
    } catch (const OsFailure& f) {
        g.emit(s, Op::rename, OpenMode::read, a, &b, f.code);
        throw Error(f.code, "rename", source, destination, detail::describe(f.code, f.detail), f.ec);
    }
    g.emit(s, Op::rename, OpenMode::read, a, &b, o.code);
    if (o.code != Code::allowed) {
        GuardImpl::deny(o, Op::rename, a, &b);
    }
    g.run(Op::rename, a, &b, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (!a.info.exists) {
            GuardImpl::raise(Code::not_found, Op::rename, a, &b);
        }
        if (b.info.exists) {
            if (!options.overwrite) {
                GuardImpl::raise(Code::already_exists, Op::rename, a, &b);
            }
            if (b.info.kind == Kind::dir) {
                GuardImpl::raise(Code::is_a_directory, Op::rename, a, &b);
            }
            if (a.info.kind == Kind::dir) {
                GuardImpl::raise(Code::already_exists, Op::rename, a, &b, "a directory cannot replace a file");
            }
        }
        if (!b.parent_exists) {
            GuardImpl::raise(Code::not_found, Op::rename, a, &b, "the destination directory does not exist");
        }
        plat::rename_entry(detail::loc_of(a), detail::loc_of(b), b.info.exists);
        if (a.root == b.root) {
            if (b.info.exists) {
                g.adjust_usage(b.root, -static_cast<std::int64_t>(b.info.size));
            }
        } else if (a.info.kind == Kind::file) {
            g.adjust_usage(a.root, -static_cast<std::int64_t>(a.info.size));
            std::int64_t old = b.info.exists ? static_cast<std::int64_t>(b.info.size) : 0;
            g.adjust_usage(b.root, static_cast<std::int64_t>(a.info.size) - old);
        } else {
            g.forget_usage(a.root);
            g.forget_usage(b.root);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Deleting

void Guard::delete_file(const std::filesystem::path& path, const DeleteOptions& options) {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::delete_file;
    Target t = g.gate(s, path, c);
    g.run(Op::delete_file, t, nullptr, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (!t.info.exists) {
            GuardImpl::raise(Code::not_found, Op::delete_file, t);
        }
        if (t.info.kind == Kind::dir) {
            GuardImpl::raise(Code::is_a_directory, Op::delete_file, t);
        }
        Loc loc = detail::loc_of(t);
        if (s.trash && !options.permanent) {
            g.move_to_trash(s, Op::delete_file, t, loc, t.path.comps.back());
            g.forget_usage(t.root);
            return;
        }
        plat::unlink_entry(loc);
        g.adjust_usage(t.root, -static_cast<std::int64_t>(t.info.size));
    });
}

void Guard::delete_dir(const std::filesystem::path& path, const DeleteOptions& options) {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::delete_dir;
    c.permanent = options.permanent;
    Target t = g.gate(s, path, c);
    g.run(Op::delete_dir, t, nullptr, [&] {
        if (s.dry_run) {
            return; // spec 9.2: success as soon as the decision allows it
        }
        if (!t.info.exists) {
            GuardImpl::raise(Code::not_found, Op::delete_dir, t);
        }
        if (t.info.kind != Kind::dir) {
            GuardImpl::raise(Code::not_a_directory, Op::delete_dir, t);
        }
        Loc loc = detail::loc_of(t);
        const NString marker = detail::native_literal(detail::kMarkerName);
        bool has_marker = false;
        for (const auto& item : plat::list_entries(loc)) {
            if (item.name == marker && item.info.kind == Kind::file) {
                has_marker = true;
            } else {
                GuardImpl::raise(Code::directory_not_empty, Op::delete_dir, t);
            }
        }
        if (s.trash && !options.permanent) {
            g.move_to_trash(s, Op::delete_dir, t, loc, t.path.comps.back());
            return;
        }
        if (has_marker) {
            plat::unlink_entry(loc.child(marker));
        }
        plat::remove_dir(loc);
    });
}

DeleteStats Guard::delete_tree(const std::filesystem::path& path, const TreeOptions& options) {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::delete_tree;
    c.contents_only = options.contents_only;
    c.permanent = options.permanent;
    Target t = g.gate(s, path, c);
    return g.run(Op::delete_tree, t, nullptr, [&]() -> DeleteStats {
        if (!t.info.exists) {
            // A dry run reports only the decision, not what deleting would reveal.
            if (options.missing_ok || s.dry_run) {
                return {};
            }
            GuardImpl::raise(Code::not_found, Op::delete_tree, t);
        }
        GuardImpl::Tree tree{s, options.max_files.value_or(s.max_files), options.max_bytes.value_or(s.max_bytes), {},
                             t};
        Loc loc = detail::loc_of(t);
        const bool to_trash = s.trash.has_value() && !options.permanent;
        if (t.info.kind != Kind::dir) {
            plat::DirItem self{t.path.comps.back(), t.info};
            g.count(tree, self);
            if (s.dry_run) {
                return tree.stats;
            }
            if (to_trash) {
                g.move_to_trash(s, Op::delete_tree, t, loc, t.path.comps.back());
                g.forget_usage(t.root);
            } else {
                plat::unlink_entry(loc);
                g.adjust_usage(t.root, -static_cast<std::int64_t>(tree.stats.bytes));
            }
            return tree.stats;
        }
        if (options.require_marker.value_or(s.require_marker)) {
            EntryInfo m = plat::stat_entry(loc.child(detail::native_literal(detail::kMarkerName)));
            if (!m.exists || m.kind != Kind::file) {
                GuardImpl::raise(Code::marker_missing, Op::delete_tree, t);
            }
        }
        if (!options.contents_only) {
            tree.stats.dirs = 1;
        }
        g.scan_tree(tree, loc, t.path);
        DeleteStats planned = tree.stats;
        if (s.dry_run) {
            return planned;
        }
        if (to_trash) {
            if (options.contents_only) {
                for (const auto& item : plat::list_entries(loc)) {
                    g.move_to_trash(s, Op::delete_tree, t, loc.child(item.name), item.name);
                }
            } else {
                g.move_to_trash(s, Op::delete_tree, t, loc, t.path.comps.back());
            }
            g.forget_usage(t.root);
            return planned;
        }
        tree.stats = DeleteStats{};
        if (!options.contents_only) {
            tree.stats.dirs = 1;
        }
        g.purge_tree(&tree, loc, t.path);
        if (!options.contents_only) {
            plat::remove_dir(loc);
        }
        g.forget_usage(t.root);
        return tree.stats;
    });
}

// ---------------------------------------------------------------------------------------------
// Streams

File Guard::open(const std::filesystem::path& path, OpenMode mode) const {
    GuardImpl& g = *impl_;
    Snapshot s = g.snap();
    Check c;
    c.op = Op::open;
    c.mode = mode;
    Target t = g.gate(s, path, c);
    return g.run(Op::open, t, nullptr, [&]() -> File {
        if (s.dry_run && mode != OpenMode::read) {
            return File(plat::open_null_device(), t.path.fs());
        }
        bool must_exist = mode == OpenMode::read || mode == OpenMode::read_write;
        if (!t.info.exists && must_exist) {
            GuardImpl::raise(Code::not_found, Op::open, t);
        }
        if (t.info.exists && t.info.kind == Kind::dir) {
            GuardImpl::raise(Code::is_a_directory, Op::open, t);
        }
        if (t.info.exists && mode == OpenMode::create_new) {
            GuardImpl::raise(Code::already_exists, Op::open, t);
        }
        if (!t.parent_exists) {
            GuardImpl::raise(Code::not_found, Op::open, t, nullptr, "the parent directory does not exist");
        }
        plat::OpenReq req;
        switch (mode) {
        case OpenMode::read: req.read = true; break;
        case OpenMode::write:
            req.write = true;
            req.create = true;
            req.trunc = true;
            break;
        case OpenMode::append:
            req.write = true;
            req.append = true;
            req.create = true;
            break;
        case OpenMode::create_new:
            req.write = true;
            req.create = true;
            req.excl = true;
            break;
        case OpenMode::read_write:
            req.read = true;
            req.write = true;
            break;
        }
        File f(plat::open_file(detail::loc_of(t), req, t.info.exists ? &t.info : nullptr), t.path.fs());
        if (mode != OpenMode::read) {
            g.forget_usage(t.root);
        }
        return f;
    });
}

std::filesystem::path Guard::join(std::string_view root_name, const std::vector<std::string>& parts) const {
    NPath base;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        auto it = std::find_if(impl_->roots.begin(), impl_->roots.end(),
                               [&](const auto& r) { return r->name == root_name; });
        if (it == impl_->roots.end()) {
            throw Error(Code::invalid_policy, "safe_join", u8path(root_name), std::nullopt,
                        "no root named '" + std::string(root_name) + "'");
        }
        base = (*it)->canonical;
    }
    return safe_join(base.fs(), parts);
}

// ---------------------------------------------------------------------------------------------
// Explain and check

namespace {

bool parse_op(std::string_view name, Check& c) {
    struct Entry {
        const char* name;
        Op op;
    };
    static const Entry table[] = {
        {"read", Op::read},
        {"read_text", Op::read},
        {"write", Op::write},
        {"append", Op::append},
        {"create_dir", Op::create_dir},
        {"list_dir", Op::list_dir},
        {"metadata", Op::metadata},
        {"exists", Op::exists},
        {"copy", Op::copy},
        {"rename", Op::rename},
        {"delete_file", Op::delete_file},
        {"delete_dir", Op::delete_dir},
        {"delete_tree", Op::delete_tree},
        {"temp_file", Op::temp_file},
        {"temp_dir", Op::temp_dir},
    };
    for (const auto& e : table) {
        if (name == e.name) {
            c.op = e.op;
            return true;
        }
    }
    if (name.size() > 5 && name.substr(0, 5) == "open:") {
        try {
            c.mode = parse_open_mode(name.substr(5));
        } catch (const Error&) {
            return false;
        }
        c.op = Op::open;
        return true;
    }
    return false;
}

} // namespace

Decision Guard::explain(std::string_view op, const std::filesystem::path& path,
                        const std::optional<std::filesystem::path>& target) const {
    GuardImpl& g = *impl_;
    Check c;
    if (!parse_op(op, c)) {
        throw Error(Code::unsupported, std::string(op), path, target, "unknown operation");
    }
    c.explain = true;
    const bool two = c.op == Op::copy || c.op == Op::rename;
    if (two) {
        c.role = Role::source;
        c.overwrite = false;
    }
    Snapshot s = g.snap();
    Decision d;
    d.op = std::string(op);
    Target t;
    Outcome o;
    try {
        o = g.decide(s, t, path, c);
    } catch (const OsFailure& f) {
        o.code = f.code;
        o.detail = f.detail;
    }
    d.path = t.resolved ? t.path.fs() : path;
    d.root = t.root ? t.root->name : std::string();
    d.required = o.required.names();
    d.granted = t.root ? t.root->perms.names() : std::vector<std::string>{};
    if (target) {
        d.target = *target;
    }
    if (o.code == Code::allowed && two && target) {
        Check cd = c;
        cd.role = Role::dest;
        Target t2;
        Outcome o2;
        try {
            o2 = g.decide(s, t2, *target, cd);
        } catch (const OsFailure& f) {
            o2.code = f.code;
            o2.detail = f.detail;
        }
        d.target = t2.resolved ? t2.path.fs() : *target;
        if (o2.code != Code::allowed) {
            o = o2;
            d.root = t2.root ? t2.root->name : std::string();
            d.required = o2.required.names();
            d.granted = t2.root ? t2.root->perms.names() : std::vector<std::string>{};
        }
    }
    d.allowed = o.code == Code::allowed;
    d.code = o.code;
    d.message = detail::describe(o.code, o.detail);
    return d;
}

void Guard::check(std::string_view op, const std::filesystem::path& path,
                  const std::optional<std::filesystem::path>& target) const {
    Decision d = explain(op, path, target);
    if (!d.allowed) {
        throw Error(d.code, std::string(op), path, target, d.message);
    }
}

// ---------------------------------------------------------------------------------------------
// Temp root

std::filesystem::path Guard::enable_temp() {
    GuardImpl& g = *impl_;
    std::lock_guard<std::mutex> tl(g.temp_mu);
    if (g.temp_path) {
        return g.temp_path->fs();
    }
    NPath base = detail::parse_trusted(plat::temp_dir());
    NPath dir = base.child(from_utf8("fsguard-" + detail::random_hex(16)));
    try {
        plat::create_directory_trusted(dir);
    } catch (const OsFailure& f) {
        throw Error(f.code, "temp_dir", dir.fs(), std::nullopt, detail::describe(f.code, f.detail), f.ec);
    }
    RootOptions options;
    options.name = "temp";
    try {
        add_root(dir.fs(), Perms::read_write(), options);
    } catch (...) {
        std::error_code ec;
        std::filesystem::remove(dir.fs(), ec);
        throw;
    }
    {
        std::lock_guard<std::mutex> lock(g.mu);
        for (const auto& r : g.roots) {
            if (r->name == "temp") {
                g.temp_path = r->canonical;
            }
        }
    }
    g.temp_root_name = "temp";
    return g.temp_path->fs();
}

namespace {

std::filesystem::path temp_entry(Guard& guard, GuardImpl& g, Op op, std::string_view prefix, std::string_view suffix) {
    std::filesystem::path base = guard.enable_temp();
    std::string name = std::string(prefix) + detail::random_hex(12) + std::string(suffix);
    if (detail::check_component(detail::decode_utf8(name)) != Code::allowed ||
        name.find('/') != std::string::npos || name.find('\\') != std::string::npos) {
        throw Error(Code::invalid_path, detail::op_name(op), u8path(name), std::nullopt, "unsafe prefix or suffix");
    }
    NPath p = detail::parse_trusted(base.native()).child(from_utf8(name));
    Snapshot s = g.snap();
    Check c;
    c.op = op;
    Target t = g.gate(s, p.fs(), c);
    g.run(op, t, nullptr, [&] {
        Loc loc = detail::loc_of(t);
        if (op == Op::temp_dir) {
            plat::make_dir(loc);
        } else {
            plat::OpenReq req;
            req.write = true;
            req.create = true;
            req.excl = true;
            plat::close_handle(plat::open_file(loc, req, nullptr));
        }
    });
    return t.path.fs();
}

} // namespace

std::filesystem::path Guard::temp_file(std::string_view prefix, std::string_view suffix) {
    return temp_entry(*this, *impl_, Op::temp_file, prefix, suffix);
}

std::filesystem::path Guard::temp_dir(std::string_view prefix) {
    return temp_entry(*this, *impl_, Op::temp_dir, prefix, "");
}

void Guard::close() { impl_->close_temp(); }

void Guard::refresh_usage(std::string_view root_name) {
    std::shared_ptr<detail::Root> root;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        for (const auto& r : impl_->roots) {
            if (r->name == root_name) {
                root = r;
            }
        }
    }
    if (!root) {
        throw Error(Code::invalid_policy, "refresh_usage", u8path(root_name), std::nullopt,
                    "no root named '" + std::string(root_name) + "'");
    }
    impl_->forget_usage(root);
    impl_->usage_of(root);
}

SandboxStatus Guard::apply_kernel_sandbox(bool restrict_reads) {
    std::vector<detail::SandboxRule> rules;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        for (const auto& r : impl_->roots) {
            rules.push_back(detail::SandboxRule{r->canonical, r->is_dir, r->perms});
        }
    }
    return detail::apply_landlock(rules, restrict_reads);
}

} // namespace fsguard
