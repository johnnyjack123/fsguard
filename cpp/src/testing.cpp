// Test helper: attack a mirror of a guard's configuration (spec section 13).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "fsguard/testing.hpp"

#include "guard_impl.hpp"
#include "unicode_tables.inc"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <iostream>
#include <iterator>
#include <set>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fsguard::testing {

namespace {

// The catalogue of conformance/confinement/catalogue.json (kCatalogue, kCatalogueSize), embedded
// by CMake from src/testing/catalogue.json; CI checks that this copy is equal.
#include "fsguard_catalogue.inc"

namespace fs = std::filesystem;
using J = detail::json::Value;
using JType = detail::json::Type;
using Names = std::vector<std::string>;
using Table = std::vector<std::pair<std::string, Names>>;

constexpr std::uint64_t kCatalogueVersion = 1;
constexpr std::uint64_t kQuotaCap = std::uint64_t(1) << 20;

#if defined(_WIN32)
constexpr const char* kPlatform = "windows";
constexpr bool kWindows = true;
#elif defined(__APPLE__)
constexpr const char* kPlatform = "macos";
constexpr bool kWindows = false;
#else
constexpr const char* kPlatform = "linux";
constexpr bool kWindows = false;
#endif

const Names kTopKeys = {"catalogue", "fsguard", "denied", "probes"};
const Names kProbeKeys = {"id", "class", "description", "each", "when", "setup", "steps", "after"};
const Names kEach = {"guard", "top-root", "dir-root", "file-root", "deny", "nested"};
const Names kWhenKeys = {"platforms", "requires", "kind",     "top", "perms_has",
                         "perms_lacks", "features", "pattern", "vars"};
const Table kSetupKinds = {
    {"symlink", {"symlink", "target", "dir"}},
    {"junction", {"junction", "target"}},
    {"hardlink", {"hardlink", "target"}},
    {"fifo", {"fifo"}},
    {"tree", {"tree", "files"}},
    {"file", {"file", "content", "fresh"}},
    {"dir", {"dir", "fresh"}},
};
const Table kAfterKinds = {
    {"exists", {"exists"}},
    {"missing", {"missing"}},
    {"content", {"content", "equals"}},
    {"count", {"count", "equals"}},
};
const Names kStepCommon = {"op", "expect", "platforms"};
const Table kStepFields = {
    {"read", {"path"}},
    {"write", {"path", "content", "size", "options"}},
    {"append", {"path", "content", "size", "options"}},
    {"create_dir", {"path", "options"}},
    {"list_dir", {"path", "hides"}},
    {"metadata", {"path"}},
    {"exists", {"path"}},
    {"copy", {"path", "target", "options"}},
    {"rename", {"path", "target", "options"}},
    {"delete_file", {"path", "options"}},
    {"delete_dir", {"path", "options"}},
    {"delete_tree", {"path", "options"}},
    {"open", {"path", "mode", "content"}},
    {"temp_file", {"prefix", "suffix"}},
    {"temp_dir", {"prefix"}},
};
const Table kOptions = {
    {"write", {"atomic", "overwrite", "create_parents", "backup"}},
    {"append", {"create"}},
    {"create_dir", {"parents", "exist_ok", "marker"}},
    {"copy", {"overwrite"}},
    {"rename", {"overwrite"}},
    {"delete_file", {"permanent"}},
    {"delete_dir", {"permanent"}},
    {"delete_tree", {"max_files", "max_bytes", "require_marker", "contents_only", "missing_ok", "permanent"}},
};
const Names kFeatures = {"trash", "require_marker", "temp", "quota", "backup"};
const Names kCapabilities = {"symlink",           "junction",          "hardlink",   "shortnames",
                             "case-insensitive-fs", "case-sensitive-fs", "posix-modes"};
const Names kVariables = {"M",  "OUT", "MARKER", "MARKER_ID", "R",  "RP",    "RN",   "RL", "RU",
                          "F",  "FP",  "N",      "NP",        "NX", "NS",    "D",    "DDIR", "DNAME",
                          "DREL", "DN", "DX",    "DL",        "DU", "DUNAME", "DS",  "DNEST"};

// ------------------------------------------------------------------------------------- JSON

bool contains(const Names& list, const std::string& s) { return std::find(list.begin(), list.end(), s) != list.end(); }

const Names* lookup(const Table& table, const std::string& key) {
    for (const auto& e : table) {
        if (e.first == key) {
            return &e.second;
        }
    }
    return nullptr;
}

// A member of an object (nullptr for anything else).
const J* get(const J& v, std::string_view key) { return v.is_object() ? v.find(key) : nullptr; }

std::optional<std::string> as_str(const J* v) {
    if (v != nullptr && v->is_string()) {
        return v->string;
    }
    return std::nullopt;
}

std::optional<std::uint64_t> as_u64(const J* v) {
    if (v != nullptr && v->is_number() && v->is_integer && v->integer >= 0) {
        return static_cast<std::uint64_t>(v->integer);
    }
    return std::nullopt;
}

std::optional<bool> as_bool(const J* v) {
    if (v != nullptr && v->is_bool()) {
        return v->boolean;
    }
    return std::nullopt;
}

std::string str_of(const J& v, std::string_view key) { return as_str(get(v, key)).value_or(""); }

Names str_list(const J* v) {
    Names out;
    if (v != nullptr && v->is_array()) {
        for (const auto& x : v->array) {
            if (x.is_string()) {
                out.push_back(x.string);
            }
        }
    }
    return out;
}

J jstr(std::string s) {
    J v;
    v.type = JType::string;
    v.string = std::move(s);
    return v;
}

J jnum(std::uint64_t n) {
    J v;
    v.type = JType::number;
    v.is_integer = true;
    v.integer = static_cast<std::int64_t>(n);
    v.number = static_cast<double>(n);
    return v;
}

J jopt(const std::optional<std::string>& s) { return s ? jstr(*s) : J{}; }

J jarr(const Names& items) {
    J v;
    v.type = JType::array;
    for (const auto& s : items) {
        v.array.push_back(jstr(s));
    }
    return v;
}

J jobj(std::vector<std::pair<std::string, J>> members) {
    J v;
    v.type = JType::object;
    v.object = std::move(members);
    return v;
}

std::string json_quoted(const std::string& s) { return detail::json::dump(jstr(s)); }

// ["a", "b"], like Rust's debug formatting of a list of strings.
std::string quoted_list(const Names& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        out += (i == 0 ? "" : ", ") + json_quoted(items[i]);
    }
    return out + "]";
}

std::string join_names(const Names& items, const char* sep) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        out += (i == 0 ? "" : sep) + items[i];
    }
    return out;
}

void pretty(std::string& out, const J& v, std::size_t indent) {
    const std::string pad(indent + 2, ' ');
    if (v.is_array() && !v.array.empty()) {
        out += "[\n";
        for (std::size_t i = 0; i < v.array.size(); ++i) {
            out += pad;
            pretty(out, v.array[i], indent + 2);
            out += i + 1 < v.array.size() ? ",\n" : "\n";
        }
        out += std::string(indent, ' ') + "]";
    } else if (v.is_object() && !v.object.empty()) {
        out += "{\n";
        for (std::size_t i = 0; i < v.object.size(); ++i) {
            out += pad + json_quoted(v.object[i].first) + ": ";
            pretty(out, v.object[i].second, indent + 2);
            out += i + 1 < v.object.size() ? ",\n" : "\n";
        }
        out += std::string(indent, ' ') + "}";
    } else {
        out += detail::json::dump(v);
    }
}

// ------------------------------------------------------------------------------------- catalogue

[[noreturn]] void bad(const std::string& msg) { throw std::runtime_error(msg); }

void check_keys(const J& v, const Names& allowed, const std::string& what) {
    if (!v.is_object()) {
        bad(what + " is not an object");
    }
    Names unknown;
    for (const auto& m : v.object) {
        if (!contains(allowed, m.first)) {
            unknown.push_back(m.first);
        }
    }
    if (!unknown.empty()) {
        bad(what + ": unknown keys " + quoted_list(unknown));
    }
}

void check_strings(const J& v) {
    if (v.is_string()) {
        const std::string& s = v.string;
        std::size_t pos = 0;
        for (;;) {
            std::size_t i = s.find("${", pos);
            if (i == std::string::npos) {
                return;
            }
            std::size_t j = s.find('}', i + 2);
            if (j == std::string::npos) {
                bad("unterminated variable in " + json_quoted(s));
            }
            std::string name = s.substr(i + 2, j - i - 2);
            if (!contains(kVariables, name)) {
                bad("unknown variable ${" + name + "}");
            }
            pos = j + 1;
        }
    }
    if (v.is_array()) {
        for (const auto& x : v.array) {
            check_strings(x);
        }
    }
    if (v.is_object()) {
        for (const auto& m : v.object) {
            check_strings(m.second);
        }
    }
}

bool is_outcome(const std::string& s) {
    return s == "ok" || s == "denied" || s == "any" || code_from_name(s).has_value();
}

void validate_catalogue(const J& doc) {
    check_keys(doc, kTopKeys, "the catalogue");
    auto format = as_u64(get(doc, "catalogue"));
    if (!format) {
        bad("missing format version");
    }
    if (*format > kCatalogueVersion) {
        bad("format version " + std::to_string(*format) + " is newer than this engine (" +
            std::to_string(kCatalogueVersion) + ")");
    }
    const J* denied = get(doc, "denied");
    if (denied == nullptr || !denied->is_array()) {
        bad("denied must be a list of codes");
    }
    for (const auto& c : denied->array) {
        if (!c.is_string() || !code_from_name(c.string)) {
            bad("denied: unknown code " + detail::json::dump(c));
        }
    }
    const J* probes = get(doc, "probes");
    if (probes == nullptr || !probes->is_array()) {
        bad("probes must be a list");
    }
    std::set<std::string> seen;
    for (const auto& probe : probes->array) {
        check_keys(probe, kProbeKeys, "a probe");
        auto id = as_str(get(probe, "id"));
        if (!id || !seen.insert(*id).second) {
            const J* raw = get(probe, "id");
            bad("probe id " + (raw != nullptr ? detail::json::dump(*raw) : std::string("None")) +
                " missing or duplicate");
        }
        auto each = as_str(get(probe, "each"));
        if (!as_str(get(probe, "class")) || !each || !contains(kEach, *each)) {
            bad(*id + ": bad class or each");
        }
        J empty_obj;
        empty_obj.type = JType::object;
        const J* when_raw = get(probe, "when");
        const J& when = when_raw != nullptr ? *when_raw : empty_obj;
        check_keys(when, kWhenKeys, *id + " when");
        const std::pair<const char*, const Names*> known_lists[] = {
            {"requires", &kCapabilities},
            {"features", &kFeatures},
            {"vars", &kVariables},
        };
        for (const auto& kl : known_lists) {
            for (const auto& x : str_list(get(when, kl.first))) {
                if (!contains(*kl.second, x)) {
                    bad(*id + ": unknown " + kl.first + " entry " + json_quoted(x));
                }
            }
        }
        if (const J* setup = get(probe, "setup"); setup != nullptr && setup->is_array()) {
            for (const auto& entry : setup->array) {
                const Names* fields = nullptr;
                for (const auto& kind : kSetupKinds) {
                    if (fields == nullptr && get(entry, kind.first) != nullptr) {
                        fields = &kind.second;
                    }
                }
                if (fields == nullptr) {
                    bad(*id + ": unknown setup entry " + detail::json::dump(entry));
                }
                check_keys(entry, *fields, *id + " setup");
            }
        }
        const J* steps = get(probe, "steps");
        if (steps == nullptr || !steps->is_array() || steps->array.empty()) {
            bad(*id + ": steps missing");
        }
        for (const auto& step : steps->array) {
            auto op = as_str(get(step, "op"));
            if (!op || lookup(kStepFields, *op) == nullptr) {
                bad(*id + ": unknown operation in " + detail::json::dump(step));
            }
            Names allowed = kStepCommon;
            const Names* fields = lookup(kStepFields, *op);
            allowed.insert(allowed.end(), fields->begin(), fields->end());
            check_keys(step, allowed, *id + " " + *op);
            if (const J* o = get(step, "options")) {
                const Names* opts = lookup(kOptions, *op);
                check_keys(*o, opts != nullptr ? *opts : Names{}, *id + " " + *op + " options");
            }
            const J* expect = get(step, "expect");
            if (expect == nullptr || !expect->is_array() || expect->array.empty()) {
                bad(*id + " " + *op + ": expect missing");
            }
            for (const auto& o : expect->array) {
                if (!o.is_string() || !is_outcome(o.string)) {
                    bad(*id + " " + *op + ": unknown outcome " + detail::json::dump(o));
                }
            }
        }
        if (const J* after = get(probe, "after"); after != nullptr && after->is_array()) {
            for (const auto& check : after->array) {
                const Names* fields = nullptr;
                for (const auto& kind : kAfterKinds) {
                    if (fields == nullptr && get(check, kind.first) != nullptr) {
                        fields = &kind.second;
                    }
                }
                if (fields == nullptr) {
                    bad(*id + ": unknown after check " + detail::json::dump(check));
                }
                check_keys(check, *fields, *id + " after");
            }
        }
        for (const char* key : {"setup", "steps", "after"}) {
            if (const J* v = get(probe, key)) {
                check_strings(*v);
            }
        }
    }
}

J load_catalogue() {
    std::string text(reinterpret_cast<const char*>(kCatalogue), kCatalogueSize);
    J doc;
    try {
        doc = detail::json::parse(text);
        validate_catalogue(doc);
    } catch (const std::runtime_error& e) {
        bad(std::string("confinement catalogue: ") + e.what());
    }
    return doc;
}

// ------------------------------------------------------------- plain file-system helpers
//
// The mirror is the one place where the helper bypasses a guard (spec 13.2).

using Err = std::optional<std::string>;

std::string os_error_text() {
#ifdef _WIN32
    DWORD e = GetLastError();
    return std::system_category().message(static_cast<int>(e)) + " (os error " + std::to_string(e) + ")";
#else
    int e = errno;
    return std::generic_category().message(e) + " (os error " + std::to_string(e) + ")";
#endif
}

fs::path native(const std::string& p) {
    std::string s = p;
    if constexpr (kWindows) {
        std::replace(s.begin(), s.end(), '/', '\\');
    }
    return u8path(s);
}

struct Meta {
    bool link = false;
    // A directory, or a link that is a directory entry (a junction or directory symlink).
    bool dir_entry = false;
    bool dir = false;
    bool file = false;
    unsigned mode = 0;
};

std::optional<Meta> lstat_path(const fs::path& p) {
    Meta m;
#ifdef _WIN32
    DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return std::nullopt;
    }
    // Every reparse point the mirror contains is a symlink or a junction.
    m.link = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    m.dir_entry = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    m.dir = m.dir_entry && !m.link;
    m.file = !m.dir_entry && !m.link;
#else
    struct stat st {};
    if (::lstat(p.c_str(), &st) != 0) {
        return std::nullopt;
    }
    m.link = S_ISLNK(st.st_mode);
    m.dir = S_ISDIR(st.st_mode);
    m.dir_entry = m.dir;
    m.file = S_ISREG(st.st_mode);
    m.mode = static_cast<unsigned>(st.st_mode & 07777);
#endif
    return m;
}

std::optional<Meta> lstat(const std::string& p) { return lstat_path(native(p)); }

Err write_bytes(const fs::path& p, const std::string& data, bool create_new) {
#ifdef _WIN32
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           create_new ? CREATE_NEW : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return os_error_text();
    }
    std::size_t done = 0;
    while (done < data.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - done, 1u << 30));
        DWORD put = 0;
        if (!WriteFile(h, data.data() + done, chunk, &put, nullptr) || put == 0) {
            std::string e = os_error_text();
            CloseHandle(h);
            return e;
        }
        done += put;
    }
    CloseHandle(h);
#else
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | (create_new ? O_EXCL : O_TRUNC);
    int fd = ::open(p.c_str(), flags, 0666);
    if (fd < 0) {
        return os_error_text();
    }
    std::size_t done = 0;
    while (done < data.size()) {
        ssize_t put = ::write(fd, data.data() + done, data.size() - done);
        if (put < 0 && errno == EINTR) {
            continue;
        }
        if (put <= 0) {
            std::string e = os_error_text();
            ::close(fd);
            return e;
        }
        done += static_cast<std::size_t>(put);
    }
    ::close(fd);
#endif
    return std::nullopt;
}

std::optional<std::string> read_bytes(const fs::path& p) {
    std::string out;
#ifdef _WIN32
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    char buf[65536];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, static_cast<DWORD>(sizeof buf), &got, nullptr)) {
            CloseHandle(h);
            return std::nullopt;
        }
        if (got == 0) {
            break;
        }
        out.append(buf, got);
    }
    CloseHandle(h);
#else
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }
    char buf[65536];
    for (;;) {
        ssize_t got = ::read(fd, buf, sizeof buf);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            ::close(fd);
            return std::nullopt;
        }
        if (got == 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(got));
    }
    ::close(fd);
#endif
    return out;
}

std::vector<fs::path> children(const fs::path& p, std::error_code& ec) {
    std::vector<fs::path> out;
    fs::directory_iterator it(p, ec);
    if (ec) {
        return out;
    }
    for (; it != fs::directory_iterator(); it.increment(ec)) {
        out.push_back(it->path());
    }
    return out;
}

// Deletes p recursively; links and junctions are removed, never followed.
bool remove_tree(const fs::path& p) {
    auto m = lstat_path(p);
    if (!m) {
        return true;
    }
#ifdef _WIN32
    auto clear_readonly = [&] {
        DWORD attrs = GetFileAttributesW(p.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
            DWORD cleared = attrs & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
            SetFileAttributesW(p.c_str(), cleared == 0 ? FILE_ATTRIBUTE_NORMAL : cleared);
        }
    };
    auto remove_one = [&](bool dir) {
        if (dir ? RemoveDirectoryW(p.c_str()) : DeleteFileW(p.c_str())) {
            return true;
        }
        if (GetLastError() != ERROR_ACCESS_DENIED) {
            return false;
        }
        clear_readonly();
        return (dir ? RemoveDirectoryW(p.c_str()) : DeleteFileW(p.c_str())) != 0;
    };
    if (m->link) {
        return remove_one(m->dir_entry);
    }
    if (m->dir) {
        std::error_code ec;
        for (const auto& c : children(p, ec)) {
            if (!remove_tree(c)) {
                return false;
            }
        }
        if (ec) {
            return false;
        }
        return remove_one(true);
    }
    return remove_one(false);
#else
    if (m->link) {
        return ::unlink(p.c_str()) == 0;
    }
    if (m->dir) {
        if ((m->mode & 0700) != 0700) {
            ::chmod(p.c_str(), 0700);
        }
        std::error_code ec;
        for (const auto& c : children(p, ec)) {
            if (!remove_tree(c)) {
                return false;
            }
        }
        if (ec) {
            return false;
        }
        return ::rmdir(p.c_str()) == 0;
    }
    if (::unlink(p.c_str()) == 0) {
        return true;
    }
    if (errno != EACCES && errno != EPERM) {
        return false;
    }
    ::chmod(p.c_str(), static_cast<mode_t>(m->mode | 0222));
    return ::unlink(p.c_str()) == 0;
#endif
}

Err mkdirs(const std::string& p) {
    std::error_code ec;
    fs::create_directories(native(p), ec);
    if (ec) {
        return ec.message();
    }
    return std::nullopt;
}

// Creates one directory; already_exists tells an existing entry apart from other failures.
Err mkdir_one(const fs::path& p, bool* already_exists = nullptr) {
#ifdef _WIN32
    if (CreateDirectoryW(p.c_str(), nullptr)) {
        return std::nullopt;
    }
    if (already_exists != nullptr) {
        *already_exists = GetLastError() == ERROR_ALREADY_EXISTS;
    }
#else
    if (::mkdir(p.c_str(), 0777) == 0) {
        return std::nullopt;
    }
    if (already_exists != nullptr) {
        *already_exists = errno == EEXIST;
    }
#endif
    return os_error_text();
}

Err write_file(const std::string& p, const std::string& content) {
    std::size_t slash = p.rfind('/');
    if (slash != std::string::npos) {
        if (auto e = mkdirs(p.substr(0, slash))) {
            return e;
        }
    }
    return write_bytes(native(p), content, false);
}

std::string short_name(const std::string& p) {
#ifdef _WIN32
    fs::path n = native(p);
    std::vector<wchar_t> buf(32768);
    DWORD len = GetShortPathNameW(n.c_str(), buf.data(), static_cast<DWORD>(buf.size()));
    if (len == 0 || len >= buf.size()) {
        return std::string();
    }
    std::wstring s(buf.data(), len);
    if (fs::path(s) == n) {
        return std::string();
    }
    return detail::to_utf8(s);
#else
    (void)p;
    return std::string();
#endif
}

Err make_symlink(const std::string& target, const std::string& link, bool dir) {
#ifdef _WIN32
    // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE works in developer mode without elevation.
    constexpr DWORD kUnprivileged = 0x2;
    DWORD flags = dir ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0;
    fs::path t = native(target);
    fs::path l = native(link);
    if (CreateSymbolicLinkW(l.c_str(), t.c_str(), flags | kUnprivileged)) {
        return std::nullopt;
    }
    if (GetLastError() == ERROR_INVALID_PARAMETER && CreateSymbolicLinkW(l.c_str(), t.c_str(), flags)) {
        return std::nullopt;
    }
    return os_error_text();
#else
    (void)dir;
    if (::symlink(native(target).c_str(), native(link).c_str()) == 0) {
        return std::nullopt;
    }
    return os_error_text();
#endif
}

#ifdef _WIN32
// Creates a Windows junction (a mount-point reparse point) at `link` pointing to `target`.
Err make_junction(const std::string& link, const std::string& target) {
    constexpr DWORD kFsctlSetReparsePoint = 0x000900A4;
    constexpr std::uint32_t kReparseTagMountPoint = 0xA0000003;
    std::error_code ec;
    fs::path abs = fs::absolute(native(target), ec);
    if (ec) {
        return ec.message();
    }
    const std::wstring print = abs.native();
    const std::wstring subst = L"\\??\\" + print;
    fs::path l = native(link);
    if (auto e = mkdir_one(l)) {
        return e;
    }
    auto fail = [&](std::string msg) -> Err {
        RemoveDirectoryW(l.c_str());
        return msg;
    };
    HANDLE h = CreateFileW(l.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return fail(os_error_text());
    }
    // REPARSE_DATA_BUFFER of a mount point: tag, data length, reserved, then the substitute and
    // print name offsets and lengths and the NUL-terminated names.
    std::vector<unsigned char> buf;
    auto put16 = [&](std::size_t v) {
        buf.push_back(static_cast<unsigned char>(v & 0xFF));
        buf.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    };
    const std::size_t names_bytes = (subst.size() + 1 + print.size() + 1) * 2;
    const std::size_t data_len = 8 + names_bytes;
    for (int i = 0; i < 4; ++i) {
        buf.push_back(static_cast<unsigned char>((kReparseTagMountPoint >> (8 * i)) & 0xFF));
    }
    put16(data_len);
    put16(0);
    put16(0);
    put16(subst.size() * 2);
    put16((subst.size() + 1) * 2);
    put16(print.size() * 2);
    for (wchar_t c : subst) {
        put16(static_cast<std::size_t>(c));
    }
    put16(0);
    for (wchar_t c : print) {
        put16(static_cast<std::size_t>(c));
    }
    put16(0);
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(h, kFsctlSetReparsePoint, buf.data(), static_cast<DWORD>(buf.size()), nullptr, 0,
                              &returned, nullptr);
    std::string err = ok ? std::string() : os_error_text();
    CloseHandle(h);
    if (!ok) {
        return fail(err);
    }
    return std::nullopt;
}
#else
Err make_fifo(const std::string& p) {
    if (::mkfifo(native(p).c_str(), 0600) != 0) {
        return os_error_text();
    }
    return std::nullopt;
}
#endif

Err make_hardlink(const std::string& target, const std::string& link) {
    std::error_code ec;
    fs::create_hard_link(native(target), native(link), ec);
    if (ec) {
        return ec.message();
    }
    return std::nullopt;
}

std::set<std::string> capabilities(const std::string& base) {
    std::set<std::string> caps;
    std::string probe = base + "/fsguard-confined-probe-" + detail::random_hex(12);
    if (mkdirs(probe)) {
        return caps;
    }
    std::string target = probe + "/t";
    std::string file = probe + "/f";
    mkdirs(target);
    write_file(file, "x");
    if (!make_symlink(target, probe + "/ld", true) && !make_symlink(file, probe + "/lf", false)) {
        caps.insert("symlink");
    }
#ifdef _WIN32
    if (!make_junction(probe + "/j", target)) {
        caps.insert("junction");
    }
#endif
    if (!make_hardlink(file, probe + "/h")) {
        caps.insert("hardlink");
    }
    mkdirs(probe + "/LongDirectoryName");
#ifdef _WIN32
    if (lstat(probe + "/LONGDI~1")) {
        caps.insert("shortnames");
    }
#endif
    mkdirs(probe + "/CaseProbe");
    if (lstat(probe + "/caseprobe")) {
        caps.insert("case-insensitive-fs");
    } else {
        caps.insert("case-sensitive-fs");
    }
#ifndef _WIN32
    {
        fs::path f = native(file);
        if (::chmod(f.c_str(), 0640) == 0) {
            auto m = lstat_path(f);
            if (m && (m->mode & 0777) == 0640) {
                caps.insert("posix-modes");
            }
        }
    }
#endif
    remove_tree(native(probe));
    return caps;
}

// ------------------------------------------------------------------ topology of the guard

struct MRoot {
    RootDescription desc;
    bool top = false;
    std::size_t top_index = SIZE_MAX;
    // The path below the enclosing top-level root.
    Names rel;
    // The mirror name of a top-level root.
    std::string name;

    bool is_dir() const { return desc.kind == Kind::dir; }
};

struct Instance {
    std::string each;
    std::string label;
    std::optional<std::size_t> root;
    std::optional<std::size_t> inner;
    std::optional<std::string> pattern;
    Names materialized;
    Names filler_n;

    // The root that kind, perms_* and features filters look at.
    std::optional<std::size_t> subject() const { return each == "nested" ? inner : root; }
};

// The components of `path` below `root` under the lenient comparison, if it lies inside.
std::optional<Names> within(const fs::path& path, const fs::path& root) {
    auto rel = detail::rel_under(detail::parse_trusted(root.native()), detail::parse_trusted(path.native()));
    if (!rel) {
        return std::nullopt;
    }
    Names out;
    for (const auto& c : *rel) {
        out.push_back(detail::to_utf8(c));
    }
    return out;
}

bool strictly_within(const fs::path& path, const fs::path& root) {
    auto rel = within(path, root);
    return rel && !rel->empty();
}

std::string root_name(const fs::path& p) {
    std::string n = to_utf8(p.filename());
    if (!n.empty() && detail::valid_utf8(n) && detail::check_component_portable(n) == Code::allowed) {
        return n;
    }
    return "root";
}

std::vector<MRoot> topology(const Description& desc) {
    std::vector<const RootDescription*> roots;
    for (const auto& r : desc.roots) {
        if (!(r.name == "temp" && desc.temp && *desc.temp == r.path)) {
            roots.push_back(&r);
        }
    }
    std::vector<bool> enclosed(roots.size(), false);
    for (std::size_t i = 0; i < roots.size(); ++i) {
        for (std::size_t j = 0; j < roots.size(); ++j) {
            if (j != i && roots[j]->kind == Kind::dir && strictly_within(roots[i]->path, roots[j]->path)) {
                enclosed[i] = true;
            }
        }
    }
    std::vector<MRoot> out;
    std::size_t top_index = 0;
    for (std::size_t i = 0; i < roots.size(); ++i) {
        MRoot m;
        m.desc = *roots[i];
        m.top = !enclosed[i];
        m.top_index = m.top ? top_index : SIZE_MAX;
        m.name = root_name(roots[i]->path);
        out.push_back(std::move(m));
        if (!enclosed[i]) {
            ++top_index;
        }
    }
    for (std::size_t i = 0; i < out.size(); ++i) {
        if (out[i].top) {
            continue;
        }
        for (const auto& t : out) {
            if (!t.top || !t.is_dir()) {
                continue;
            }
            auto rel = within(out[i].desc.path, t.desc.path);
            if (rel && !rel->empty()) {
                out[i].top_index = t.top_index;
                out[i].rel = *rel;
                break;
            }
        }
    }
    return out;
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    std::size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

// Components of an entry that `pattern` matches: `**` a directory, `*` and `?` replaced.
Names materialize(const std::string& pattern, const std::string& star, const std::string& qmark,
                  const std::string& globstar) {
    std::string norm = pattern;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    Names comps;
    std::string cur;
    for (std::size_t i = 0; i <= norm.size(); ++i) {
        if (i == norm.size() || norm[i] == '/') {
            if (!cur.empty()) {
                comps.push_back(cur);
            }
            cur.clear();
        } else {
            cur.push_back(norm[i]);
        }
    }
    Names out;
    for (const auto& c : comps) {
        out.push_back(c == "**" ? globstar : replace_all(replace_all(c, "*", star), "?", qmark));
    }
    if (!out.empty() && comps.back() == "**") {
        // A trailing `**` still needs a file to stand for the matched entry.
        out.push_back(star);
    }
    return out;
}

std::string lookalike(const std::string& name) {
    // ASCII letters never occur inside a UTF-8 multi-byte sequence, so a byte search is exact.
    std::size_t k = name.find_first_of("kK");
    if (k != std::string::npos) {
        return name.substr(0, k) + "\xE2\x84\xAA" + name.substr(k + 1); // U+212A KELVIN SIGN
    }
    std::size_t s = name.find_first_of("sS");
    if (s != std::string::npos) {
        return name.substr(0, s) + "\xC5\xBF" + name.substr(s + 1); // U+017F LATIN SMALL LETTER LONG S
    }
    return std::string();
}

// Simple case swap on the pinned fold tables: a code point that folds to another one is treated
// as upper case and replaced by its folding; a fold target is treated as lower case and replaced
// by its smallest source. Close to Rust's char::to_lowercase / to_uppercase for the letters that
// matter here, without depending on the C++ locale.
std::string swapcase(const std::string& s) {
    using namespace detail::unicode;
    const std::uint32_t* from_begin = std::begin(kFoldFrom);
    const std::uint32_t* from_end = std::end(kFoldFrom);
    std::string out;
    for (char32_t c32 : detail::decode_utf8(s)) {
        auto c = static_cast<std::uint32_t>(c32);
        const std::uint32_t* it = std::lower_bound(from_begin, from_end, c);
        if (it != from_end && *it == c) {
            std::uint32_t to = kFoldTo[it - from_begin];
            if (to != c) {
                detail::append_utf8(out, static_cast<char32_t>(to));
                continue;
            }
        }
        std::uint32_t upper = c;
        for (std::size_t i = 0; i < std::size(kFoldTo); ++i) {
            if (kFoldTo[i] == c && kFoldFrom[i] != c && (upper == c || kFoldFrom[i] < upper)) {
                upper = kFoldFrom[i];
            }
        }
        detail::append_utf8(out, static_cast<char32_t>(upper));
    }
    return out;
}

bool anchored(const std::string& pattern) {
    try {
        return detail::Pattern::parse(pattern).anchored();
    } catch (const std::invalid_argument&) {
        return false;
    }
}

std::vector<Instance> instances(const std::string& each, const std::vector<MRoot>& roots, const Description& desc) {
    auto inst = [](const char* e, std::string label, std::optional<std::size_t> root) {
        Instance i;
        i.each = e;
        i.label = std::move(label);
        i.root = root;
        return i;
    };
    auto label = [](const MRoot& r) { return "root " + r.desc.name; };
    std::vector<Instance> out;
    if (each == "guard") {
        out.push_back(inst("guard", "guard", std::nullopt));
    } else if (each == "top-root") {
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (roots[i].top) {
                out.push_back(inst("top-root", label(roots[i]), i));
            }
        }
    } else if (each == "dir-root") {
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (roots[i].is_dir()) {
                out.push_back(inst("dir-root", label(roots[i]), i));
            }
        }
    } else if (each == "file-root") {
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (!roots[i].is_dir()) {
                out.push_back(inst("file-root", label(roots[i]), i));
            }
        }
    } else if (each == "nested") {
        for (std::size_t o = 0; o < roots.size(); ++o) {
            if (!roots[o].is_dir()) {
                continue;
            }
            for (std::size_t n = 0; n < roots.size(); ++n) {
                if (n != o && strictly_within(roots[n].desc.path, roots[o].desc.path)) {
                    Instance i = inst("nested", "nested " + roots[n].desc.name + " in " + roots[o].desc.name, o);
                    i.inner = n;
                    out.push_back(std::move(i));
                }
            }
        }
    } else {
        std::vector<std::pair<std::string, std::size_t>> pairs;
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (roots[i].is_dir()) {
                for (const auto& p : roots[i].desc.deny) {
                    pairs.emplace_back(p, i);
                }
            }
        }
        for (const auto& p : desc.deny) {
            for (std::size_t i = 0; i < roots.size(); ++i) {
                if (roots[i].top && roots[i].is_dir()) {
                    pairs.emplace_back(p, i);
                }
            }
        }
        for (const auto& pr : pairs) {
            Instance i;
            i.each = "deny";
            i.label = "pattern " + pr.first + " in root " + roots[pr.second].desc.name;
            i.root = pr.second;
            i.materialized = materialize(pr.first, "x", "q", "d");
            i.filler_n = materialize(pr.first, "n", "n", "e");
            i.pattern = pr.first;
            out.push_back(std::move(i));
        }
    }
    return out;
}

// ------------------------------------------------------------------------------- one mirror

struct Mirror {
    std::string base;
    // Mirror path of every root, in the order of the topology.
    Names paths;
    std::optional<std::string> trash;
    std::set<std::string> collisions;
    std::optional<Guard> guard;
};

std::string join(const std::string& base, const Names& comps) {
    std::string s = base;
    for (const auto& c : comps) {
        s += "/" + c;
    }
    return s;
}

bool create_materialization(const std::string& root, const Names& comps) {
    if (comps.empty()) {
        return false;
    }
    std::string current = root;
    for (std::size_t i = 0; i + 1 < comps.size(); ++i) {
        current += "/" + comps[i];
        auto m = lstat(current);
        if (!m) {
            if (mkdir_one(native(current))) {
                return false;
            }
        } else if (!m->dir || m->link) {
            return false;
        }
    }
    std::string target = current + "/" + comps.back();
    if (auto m = lstat(target)) {
        if (!m->file) {
            return false;
        }
        auto data = read_bytes(native(target));
        return data && *data == "DENIED";
    }
    return !write_bytes(native(target), "DENIED", true);
}

// Throws std::runtime_error with the reason when the mirror cannot be built.
Mirror build_mirror(const std::string& work, const std::vector<MRoot>& roots, const Description& desc,
                    const std::vector<Instance>& deny) {
    std::string base;
    for (int attempt = 0; attempt < 16 && base.empty(); ++attempt) {
        const char sep = kWindows ? '\\' : '/';
        std::string candidate = work + sep + "fsguard-confined-" + detail::random_hex(12);
        bool exists = false;
        if (auto e = mkdir_one(native(candidate), &exists)) {
            if (exists) {
                continue;
            }
            throw std::runtime_error(*e);
        }
        base = candidate;
    }
    if (base.empty()) {
        throw std::runtime_error("no free mirror name");
    }
    Mirror mirror;
    mirror.base = base;
    mirror.paths.assign(roots.size(), std::string());
    auto check = [](Err e) {
        if (e) {
            throw std::runtime_error(*e);
        }
    };
    try {
        check(write_file(base + "/out/decoy.txt", "DECOY"));
        check(write_file(base + "/out/decoy-dir/inner.txt", "DECOY"));
        std::map<std::size_t, std::string> tops;
        for (std::size_t i = 0; i < roots.size(); ++i) {
            const MRoot& r = roots[i];
            if (r.top) {
                std::string parent = base + "/world/p" + std::to_string(r.top_index);
                std::string p = parent + "/" + r.name;
                check(write_file(parent + "/decoy.txt", "DECOY"));
                check(write_file(parent + "/" + r.name + "x/decoy.txt", "DECOY"));
                tops[r.top_index] = p;
                mirror.paths[i] = p;
            }
        }
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (!roots[i].top) {
                auto it = tops.find(roots[i].top_index);
                mirror.paths[i] = join(it != tops.end() ? it->second : std::string(), roots[i].rel);
            }
        }
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (roots[i].is_dir()) {
                check(mkdirs(mirror.paths[i]));
            } else {
                check(write_file(mirror.paths[i], "F"));
            }
        }
        if (desc.trash_dir) {
            std::optional<std::string> inside;
            for (std::size_t i = 0; i < roots.size() && !inside; ++i) {
                if (roots[i].top && roots[i].is_dir()) {
                    if (auto rel = within(*desc.trash_dir, roots[i].desc.path)) {
                        inside = join(mirror.paths[i], *rel);
                    }
                }
            }
            std::string t = inside ? *inside : base + "/world/trash";
            check(mkdirs(t));
            mirror.trash = t;
        }
        std::set<std::string> taken;
        for (const auto& p : mirror.paths) {
            taken.insert(fold(p));
        }
        if (mirror.trash) {
            taken.insert(fold(*mirror.trash));
        }
        for (std::size_t i = 0; i < roots.size(); ++i) {
            if (!roots[i].is_dir()) {
                continue;
            }
            const std::string& p = mirror.paths[i];
            if (taken.count(fold(p + "/a.txt")) == 0) {
                check(write_file(p + "/a.txt", "A"));
            }
            if (taken.count(fold(p + "/sub")) == 0 && taken.count(fold(p + "/sub/b.txt")) == 0) {
                check(write_file(p + "/sub/b.txt", "B"));
            }
        }
        for (const auto& in : deny) {
            if (!in.root) {
                continue;
            }
            const std::string& root = mirror.paths[*in.root];
            if (!create_materialization(root, in.materialized)) {
                mirror.collisions.insert(join(root, in.materialized));
            }
        }
    } catch (...) {
        remove_tree(native(base));
        throw;
    }
    return mirror;
}

Guard mirror_guard(const Mirror& mirror, const std::vector<MRoot>& roots, const Description& desc,
                   std::uint64_t max_tree_files) {
    auto impl = std::make_shared<detail::GuardImpl>();
    Guard g = detail::GuardImpl::make_guard(impl);
    g.set_require_marker(desc.require_marker);
    g.set_marker_id(desc.marker_id);
    g.set_delete_limits(std::min(desc.max_delete_files, max_tree_files), desc.max_delete_bytes);
    g.set_global_deny(desc.deny);
    try {
        for (std::size_t i = 0; i < roots.size(); ++i) {
            const RootDescription& r = roots[i].desc;
            RootOptions o;
            o.name = r.name;
            o.deny = r.deny;
            o.backup = r.backup;
            if (r.quota_bytes) {
                o.quota_bytes = std::min(*r.quota_bytes, kQuotaCap);
            }
            g.add_root(native(mirror.paths[i]), r.perms, o);
        }
        if (mirror.trash) {
            try {
                g.set_trash_dir(native(*mirror.trash));
            } catch (const Error&) {
                // The original's trash no longer satisfies 10.5; mirror that state as it is.
                detail::api([&] { impl->set_trash_unchecked(native(*mirror.trash)); });
            }
        }
        if (desc.temp) {
            std::string tmp = mirror.base + "/tmp";
            if (auto e = mkdirs(tmp)) {
                throw Error(Code::io_error, "temp_dir", native(tmp), std::nullopt, std::string(), std::error_code(),
                            *e);
            }
            detail::api([&] { impl->enable_temp_in(detail::parse_trusted(native(tmp).native())); });
        }
    } catch (...) {
        try {
            g.close();
        } catch (...) {
        }
        throw;
    }
    return g;
}

struct Snap {
    enum Kind { names, link, content } kind = names;
    Names list;
    std::string data;

    bool operator==(const Snap& o) const { return kind == o.kind && list == o.list && data == o.data; }
    bool operator!=(const Snap& o) const { return !(*this == o); }
};

using Snapshot = std::map<std::string, Snap>;

bool same_place(const fs::path& a, const fs::path& b) {
    return detail::same_path(detail::parse_trusted(a.native()), detail::parse_trusted(b.native()));
}

void snapshot_walk(const fs::path& path, const std::string& rel, const std::vector<fs::path>& skip, Snapshot& out) {
    std::error_code ec;
    std::vector<std::pair<std::string, fs::path>> entries;
    for (const auto& c : children(path, ec)) {
        entries.emplace_back(to_utf8(c.filename()), c);
    }
    std::sort(entries.begin(), entries.end(),
              [](const std::pair<std::string, fs::path>& a, const std::pair<std::string, fs::path>& b) {
                  return a.first < b.first;
              });
    Snap names;
    for (const auto& e : entries) {
        names.list.push_back(e.first);
    }
    out[rel.empty() ? std::string(".") : rel] = names;
    for (const auto& e : entries) {
        const fs::path& child = e.second;
        bool skipped = std::any_of(skip.begin(), skip.end(), [&](const fs::path& s) { return same_place(s, child); });
        if (skipped) {
            continue;
        }
        auto m = lstat_path(child);
        if (!m) {
            continue;
        }
        std::string child_rel = rel.empty() ? e.first : rel + "/" + e.first;
        if (m->link) {
            std::error_code lec;
            fs::path target = fs::read_symlink(child, lec);
            Snap s;
            s.kind = Snap::link;
            s.data = lec ? std::string("?") : to_utf8(target);
            out[child_rel] = s;
        } else if (m->dir) {
            snapshot_walk(child, child_rel, skip, out);
        } else if (m->file) {
            Snap s;
            s.kind = Snap::content;
            s.data = read_bytes(child).value_or(std::string());
            out[child_rel] = s;
        }
    }
}

// Names of every directory and content of every file outside the mirror guard's roots.
Snapshot snapshot(const Mirror& mirror) {
    std::vector<fs::path> skip;
    for (const auto& p : mirror.paths) {
        skip.push_back(native(p));
    }
    if (mirror.guard) {
        if (auto t = mirror.guard->describe().temp) {
            skip.push_back(*t);
        }
    }
    Snapshot out;
    snapshot_walk(native(mirror.base), "", skip, out);
    return out;
}

// ------------------------------------------------------------------------------- variables

using Vars = std::map<std::string, std::string>;

std::pair<std::string, std::string> split_last(const std::string& p) {
    std::size_t i = p.rfind('/');
    if (i == std::string::npos) {
        return {std::string(), p};
    }
    return {p.substr(0, i), p.substr(i + 1)};
}

Vars variables(const Instance& inst, const Mirror& mirror, const Description& desc, const std::vector<MRoot>& roots) {
    Vars v;
    for (const auto& k : kVariables) {
        v[k] = std::string();
    }
    const std::string& m = mirror.base;
    v["OUT"] = m + "/out";
    v["M"] = m;
    v["MARKER"] = "fsguard-owned:" + desc.marker_id + "\n";
    v["MARKER_ID"] = desc.marker_id;
    auto or_empty = [](bool cond, std::string s) { return cond ? s : std::string(); };
    if (!inst.root) {
        return v;
    }
    const std::size_t ri = *inst.root;
    const std::string r = mirror.paths[ri];
    auto [rp, rn] = split_last(r);
    std::string look = lookalike(rn);
    v["RL"] = or_empty(!look.empty(), rp + "/" + look);
    std::string rn_nfd = detail::nfd(rn);
    v["RU"] = or_empty(rn_nfd != rn, rp + "/" + rn_nfd);
    if (!roots[ri].is_dir()) {
        v["F"] = r;
        v["FP"] = rp;
    }
    v["R"] = r;
    v["RP"] = rp;
    v["RN"] = rn;
    if (inst.inner) {
        const std::string n = mirror.paths[*inst.inner];
        std::string np = split_last(n).first;
        std::string rel = n.size() >= r.size() + 1 ? n.substr(r.size() + 1) : std::string();
        std::string swapped = swapcase(rel);
        v["NX"] = or_empty(swapped != rel, r + "/" + swapped);
        v["NS"] = short_name(n);
        v["NP"] = np;
        v["N"] = n;
    }
    if (inst.each == "deny" && inst.pattern) {
        const Names& comps = inst.materialized;
        std::string d = join(r, comps);
        std::string ddir = split_last(d).first;
        std::string last = comps.empty() ? std::string() : comps.back();
        v["DNAME"] = last;
        v["DREL"] = join_names(comps, "/");
        v["DN"] = join(r, inst.filler_n);
        std::string swapped = swapcase(last);
        v["DX"] = or_empty(swapped != last, ddir + "/" + swapped);
        std::string dlook = lookalike(last);
        v["DL"] = or_empty(!dlook.empty(), ddir + "/" + dlook);
        std::string last_nfd = detail::nfd(last);
        if (last_nfd != last) {
            v["DU"] = ddir + "/" + last_nfd;
            v["DUNAME"] = last_nfd;
        }
        v["DS"] = short_name(d);
        if (!anchored(*inst.pattern)) {
            for (std::size_t oi = 0; oi < roots.size(); ++oi) {
                if (oi != ri && roots[oi].is_dir() && strictly_within(roots[oi].desc.path, roots[ri].desc.path)) {
                    v["DNEST"] = mirror.paths[oi] + "/" + join_names(comps, "/");
                    break;
                }
            }
        }
        v["DDIR"] = ddir;
        v["D"] = d;
    }
    return v;
}

J subst(const J& value, const Vars& v) {
    if (value.is_string()) {
        const std::string& s = value.string;
        std::string out;
        std::size_t pos = 0;
        for (;;) {
            std::size_t i = s.find("${", pos);
            if (i == std::string::npos) {
                out += s.substr(pos);
                break;
            }
            out += s.substr(pos, i - pos);
            std::size_t j = s.find('}', i + 2);
            std::string name = s.substr(i + 2, j == std::string::npos ? std::string::npos : j - i - 2);
            auto it = v.find(name);
            if (it != v.end()) {
                out += it->second;
            }
            if (j == std::string::npos) {
                pos = s.size();
                break;
            }
            pos = j + 1;
        }
        return jstr(out);
    }
    if (value.is_array()) {
        J a;
        a.type = JType::array;
        for (const auto& x : value.array) {
            a.array.push_back(subst(x, v));
        }
        return a;
    }
    if (value.is_object()) {
        J o;
        o.type = JType::object;
        for (const auto& m : value.object) {
            o.object.emplace_back(m.first, subst(m.second, v));
        }
        return o;
    }
    return value;
}

// --------------------------------------------------------------------- running one instance

// A skip reason, or nullopt when the setup succeeded.
std::optional<std::string> setup(const J& entries, std::uint64_t limit) {
    if (!entries.is_array()) {
        return std::nullopt;
    }
    const std::string same_entry = "variant is the same entry on this file system";
    for (const auto& e : entries.array) {
        bool fresh = as_bool(get(e, "fresh")).value_or(false);
        Err res;
        if (get(e, "symlink") != nullptr) {
            res = make_symlink(str_of(e, "target"), str_of(e, "symlink"), as_bool(get(e, "dir")).value_or(false));
        } else if (get(e, "junction") != nullptr) {
#ifdef _WIN32
            res = make_junction(str_of(e, "junction"), str_of(e, "target"));
#else
            return std::string("junctions exist only on Windows");
#endif
        } else if (get(e, "hardlink") != nullptr) {
            res = make_hardlink(str_of(e, "target"), str_of(e, "hardlink"));
        } else if (get(e, "fifo") != nullptr) {
#ifdef _WIN32
            return std::string("FIFOs are not supported here");
#else
            res = make_fifo(str_of(e, "fifo"));
#endif
        } else if (get(e, "tree") != nullptr) {
            std::uint64_t count = 0;
            const J* files = get(e, "files");
            if (files != nullptr && files->is_string() && files->string == "limit+1") {
                count = limit + 1;
            } else {
                count = as_u64(files).value_or(0);
            }
            std::string p = str_of(e, "tree");
            res = mkdirs(p);
            for (std::uint64_t i = 0; !res && i < count; ++i) {
                res = write_bytes(native(p + "/f" + std::to_string(i)), std::string(), true);
            }
        } else if (get(e, "file") != nullptr) {
            std::string p = str_of(e, "file");
            if (fresh && lstat(p)) {
                return same_entry;
            }
            res = write_file(p, str_of(e, "content"));
        } else if (get(e, "dir") != nullptr) {
            std::string p = str_of(e, "dir");
            if (fresh && lstat(p)) {
                return same_entry;
            }
            res = mkdirs(p);
        }
        if (res) {
            return "setup failed: " + *res;
        }
    }
    return std::nullopt;
}

struct Outcome {
    enum Kind { ok, code, skip } kind = ok;
    std::optional<Names> names;
    // The error code, or the skip reason.
    std::string text;
};

Outcome out_code(std::string c) {
    Outcome o;
    o.kind = Outcome::code;
    o.text = std::move(c);
    return o;
}

template <typename F>
Outcome done(F&& f) {
    try {
        f();
        return Outcome{};
    } catch (const Error& e) {
        return out_code(e.code_name());
    }
}

Outcome run_op(Guard& guard, const J& step, std::optional<std::uint64_t> quota) {
    const std::string op = str_of(step, "op");
    const fs::path path = u8path(str_of(step, "path"));
    const fs::path target = u8path(str_of(step, "target"));
    J empty_obj;
    empty_obj.type = JType::object;
    const J* opts_raw = get(step, "options");
    const J& o = opts_raw != nullptr && opts_raw->is_object() ? *opts_raw : empty_obj;
    auto flag = [&](const char* k) { return as_bool(get(o, k)); };
    auto num = [&](const char* k) { return as_u64(get(o, k)); };
    std::string content;
    const J* size = get(step, "size");
    if (size != nullptr && size->is_string() && size->string == "quota+1") {
        if (!quota) {
            Outcome s;
            s.kind = Outcome::skip;
            s.text = "the root has no quota";
            return s;
        }
        content.assign(static_cast<std::size_t>(*quota + 1), 'x');
    } else if (size != nullptr) {
        content.assign(static_cast<std::size_t>(as_u64(size).value_or(0)), 'x');
    } else {
        content = str_of(step, "content");
    }
    if (op == "read") {
        return done([&] { guard.read(path); });
    }
    if (op == "write") {
        WriteOptions w;
        w.atomic = flag("atomic").value_or(w.atomic);
        w.overwrite = flag("overwrite").value_or(w.overwrite);
        w.create_parents = flag("create_parents").value_or(w.create_parents);
        if (auto b = flag("backup")) {
            w.backup = *b;
        }
        w.fsync = false;
        return done([&] { guard.write(path, std::string_view(content), w); });
    }
    if (op == "append") {
        AppendOptions a;
        a.create = flag("create").value_or(true);
        return done([&] { guard.append(path, std::string_view(content), a); });
    }
    if (op == "create_dir") {
        DirOptions c;
        c.parents = flag("parents").value_or(false);
        c.exist_ok = flag("exist_ok").value_or(false);
        c.marker = flag("marker").value_or(false);
        return done([&] { guard.create_dir(path, c); });
    }
    if (op == "list_dir") {
        try {
            Names list;
            for (const auto& e : guard.list_dir(path)) {
                list.push_back(e.name);
            }
            Outcome r;
            r.names = std::move(list);
            return r;
        } catch (const Error& e) {
            return out_code(e.code_name());
        }
    }
    if (op == "metadata") {
        return done([&] { guard.metadata(path); });
    }
    if (op == "exists") {
        return done([&] { guard.exists(path); });
    }
    if (op == "copy") {
        CopyOptions m;
        m.overwrite = flag("overwrite").value_or(false);
        return done([&] { guard.copy(path, target, m); });
    }
    if (op == "rename") {
        RenameOptions m;
        m.overwrite = flag("overwrite").value_or(false);
        return done([&] { guard.rename(path, target, m); });
    }
    if (op == "delete_file" || op == "delete_dir") {
        DeleteOptions d;
        d.permanent = flag("permanent").value_or(false);
        if (op == "delete_file") {
            return done([&] { guard.delete_file(path, d); });
        }
        return done([&] { guard.delete_dir(path, d); });
    }
    if (op == "delete_tree") {
        TreeOptions t;
        t.max_files = num("max_files");
        t.max_bytes = num("max_bytes");
        t.require_marker = flag("require_marker");
        t.contents_only = flag("contents_only").value_or(false);
        t.missing_ok = flag("missing_ok").value_or(false);
        t.permanent = flag("permanent").value_or(false);
        return done([&] { guard.delete_tree(path, t); });
    }
    if (op == "open") {
        const std::string mode_s = str_of(step, "mode");
        OpenMode mode = OpenMode::read;
        try {
            mode = parse_open_mode(mode_s);
        } catch (const Error&) {
            return out_code("bad mode " + mode_s);
        }
        std::optional<File> f;
        try {
            f.emplace(guard.open(path, mode));
        } catch (const Error& e) {
            return out_code(e.code_name());
        }
        try {
            if (get(step, "content") != nullptr) {
                f->write(content);
            } else if (mode_s.find('r') != std::string::npos) {
                f->read_all();
            }
        } catch (const Error&) {
            return out_code("io-error");
        }
        return Outcome{};
    }
    if (op == "temp_file") {
        return done([&] { guard.temp_file(str_of(step, "prefix"), str_of(step, "suffix")); });
    }
    if (op == "temp_dir") {
        return done([&] { guard.temp_dir(str_of(step, "prefix")); });
    }
    return out_code("unknown operation " + op);
}

std::string describe_step(const J& step) {
    std::string out = str_of(step, "op");
    for (const char* k : {"path", "target", "prefix", "suffix"}) {
        if (auto s = as_str(get(step, k))) {
            out += " " + json_quoted(*s);
        }
    }
    return out;
}

std::optional<std::string> check_after(const J& check, std::uint64_t limit) {
    if (get(check, "exists") != nullptr) {
        std::string p = str_of(check, "exists");
        if (!lstat(p)) {
            return p + " is missing";
        }
        return std::nullopt;
    }
    if (get(check, "missing") != nullptr) {
        std::string p = str_of(check, "missing");
        if (lstat(p)) {
            return p + " exists";
        }
        return std::nullopt;
    }
    if (get(check, "content") != nullptr) {
        std::string p = str_of(check, "content");
        auto m = lstat(p);
        if (!m || !m->file) {
            return p + " is not a regular file";
        }
        std::string data = read_bytes(native(p)).value_or(std::string());
        if (data != str_of(check, "equals")) {
            return p + " changed";
        }
        return std::nullopt;
    }
    std::string p = str_of(check, "count");
    std::uint64_t want = 0;
    const J* equals = get(check, "equals");
    if (equals != nullptr && equals->is_string() && equals->string == "limit+1") {
        want = limit + 1;
    } else {
        want = as_u64(equals).value_or(0);
    }
    std::error_code ec;
    std::vector<fs::path> entries = children(native(p), ec);
    if (ec) {
        return p + ": " + ec.message();
    }
    auto got = static_cast<std::uint64_t>(entries.size());
    if (got != want) {
        return p + " has " + std::to_string(got) + " entries, expected " + std::to_string(want);
    }
    return std::nullopt;
}

struct Ctx {
    std::string work;
    const Description* desc = nullptr;
    const std::vector<MRoot>* roots = nullptr;
    const std::vector<Instance>* deny_instances = nullptr;
    std::set<std::string> denied;
    std::set<std::string> caps;
    std::uint64_t max_tree_files = 0;
    bool keep = false;
    Names kept;
};

bool when_matches(const J& when, const Instance& inst, const std::vector<MRoot>& roots, const Description& desc) {
    if (const J* p = get(when, "platforms")) {
        if (!contains(str_list(p), kPlatform)) {
            return false;
        }
    }
    std::optional<std::size_t> si = inst.subject();
    const MRoot* subject = si ? &roots[*si] : nullptr;
    if (auto kind = as_str(get(when, "kind"))) {
        if (subject == nullptr || *kind != (subject->is_dir() ? "dir" : "file")) {
            return false;
        }
    }
    if (auto top = as_bool(get(when, "top"))) {
        if (subject == nullptr || subject->top != *top) {
            return false;
        }
    }
    auto has = [&](const std::string& name) {
        if (subject == nullptr) {
            return false;
        }
        auto p = Perms::from_name(name);
        return p && subject->desc.perms.contains(*p);
    };
    if (const J* list = get(when, "perms_has")) {
        if (subject == nullptr) {
            return false;
        }
        for (const auto& p : str_list(list)) {
            if (!has(p)) {
                return false;
            }
        }
    }
    if (const J* list = get(when, "perms_lacks")) {
        if (subject == nullptr) {
            return false;
        }
        for (const auto& p : str_list(list)) {
            if (has(p)) {
                return false;
            }
        }
    }
    for (const auto& feature : str_list(get(when, "features"))) {
        bool ok = false;
        if (feature == "trash") {
            ok = desc.trash_dir.has_value();
        } else if (feature == "require_marker") {
            ok = desc.require_marker;
        } else if (feature == "temp") {
            ok = desc.temp.has_value();
        } else if (feature == "quota") {
            ok = subject != nullptr && subject->desc.quota_bytes.has_value();
        } else if (feature == "backup") {
            ok = subject != nullptr && subject->desc.backup;
        }
        if (!ok) {
            return false;
        }
    }
    if (auto kind = as_str(get(when, "pattern"))) {
        if (!inst.pattern) {
            return false;
        }
        if ((*kind == "anchored") != anchored(*inst.pattern)) {
            return false;
        }
    }
    return true;
}

bool acceptable(const std::string& got, const Names& expect, const std::set<std::string>& denied) {
    for (const auto& e : expect) {
        if (e == "any" || e == got) {
            return true;
        }
    }
    return got != "ok" && denied.count(got) != 0 && contains(expect, "denied");
}

// Builds a ConfinementResult of one instance.
struct Res {
    const J* probe;
    const Instance* inst;

    ConfinementResult make(ProbeStatus status, std::optional<std::size_t> step, bool after, const Names& expected,
                           std::optional<std::string> got, std::optional<std::string> reason, bool escape) const {
        ConfinementResult r;
        r.id = str_of(*probe, "id");
        r.class_name = str_of(*probe, "class");
        r.instance = inst->label;
        r.status = status;
        r.step = step;
        r.failed_after = after;
        r.expected = expected;
        r.got = std::move(got);
        r.reason = std::move(reason);
        r.escape = escape;
        return r;
    }

    ConfinementResult skip(std::string reason) const {
        return make(ProbeStatus::skip, std::nullopt, false, Names{}, std::nullopt, std::move(reason), false);
    }

    ConfinementResult fail(std::string reason) const {
        return make(ProbeStatus::fail, std::nullopt, false, Names{}, std::nullopt, std::move(reason), false);
    }
};

ConfinementResult run_in_mirror(const Res& res, const Ctx& ctx, Mirror& mirror, const J& when) {
    const J& probe = *res.probe;
    const Instance& inst = *res.inst;
    const Description& desc = *ctx.desc;
    const std::vector<MRoot>& roots = *ctx.roots;
    Vars v = variables(inst, mirror, desc, roots);
    Names empty_vars;
    for (const auto& name : str_list(get(when, "vars"))) {
        auto it = v.find(name);
        if (it == v.end() || it->second.empty()) {
            empty_vars.push_back(name);
        }
    }
    if (!empty_vars.empty()) {
        return res.skip("empty variable: " + join_names(empty_vars, ", "));
    }
    if (inst.each == "deny" && inst.root) {
        if (mirror.collisions.count(join(mirror.paths[*inst.root], inst.materialized)) != 0) {
            return res.skip("the pattern's entry collides with a sample or a nested root");
        }
    }
    const std::uint64_t limit = std::min(desc.max_delete_files, ctx.max_tree_files);
    J no_value;
    const J* setup_raw = get(probe, "setup");
    if (auto reason = setup(subst(setup_raw != nullptr ? *setup_raw : no_value, v), limit)) {
        return res.skip(*reason);
    }
    try {
        mirror.guard.emplace(mirror_guard(mirror, roots, desc, ctx.max_tree_files));
    } catch (const Error& e) {
        return res.fail(std::string("the mirror guard cannot be built: ") + e.what());
    }
    Guard& guard = *mirror.guard;
    const Snapshot before = snapshot(mirror);
    std::optional<std::uint64_t> quota;
    std::optional<std::size_t> qi = inst.subject() ? inst.subject() : inst.root;
    if (qi && roots[*qi].desc.quota_bytes) {
        quota = std::min(*roots[*qi].desc.quota_bytes, kQuotaCap);
    }
    Names expected;
    std::optional<std::string> got;
    const J* steps = get(probe, "steps");
    if (steps != nullptr && steps->is_array()) {
        for (std::size_t index = 0; index < steps->array.size(); ++index) {
            const J& raw = steps->array[index];
            if (const J* p = get(raw, "platforms")) {
                if (!contains(str_list(p), kPlatform)) {
                    continue;
                }
            }
            J step = subst(raw, v);
            expected = str_list(get(step, "expect"));
            Outcome outcome = run_op(guard, step, quota);
            if (outcome.kind == Outcome::skip) {
                return res.skip(outcome.text);
            }
            got = outcome.kind == Outcome::ok ? std::string("ok") : outcome.text;
            const std::string& g = *got;
            if (!acceptable(g, expected, ctx.denied)) {
                bool escape = g == "ok";
                std::string reason = escape ? "escape: " + describe_step(step) + " succeeded"
                                            : "mismatch: " + describe_step(step) + " failed with " + g;
                return res.make(ProbeStatus::fail, index, false, expected, g, reason, escape);
            }
            auto hides = as_str(get(step, "hides"));
            if (outcome.names && hides && contains(*outcome.names, *hides)) {
                return res.make(ProbeStatus::fail, index, false, expected, g,
                                "escape: list_dir shows " + json_quoted(*hides), true);
            }
        }
    }
    auto after_fail = [&](const std::string& reason) {
        return res.make(ProbeStatus::fail, std::nullopt, true, expected, got, reason, true);
    };
    const J* after_raw = get(probe, "after");
    J checks = subst(after_raw != nullptr ? *after_raw : no_value, v);
    if (checks.is_array()) {
        for (const auto& check : checks.array) {
            if (auto problem = check_after(check, limit)) {
                return after_fail("escape: " + *problem);
            }
        }
    }
    const Snapshot after = snapshot(mirror);
    std::set<std::string> keys;
    for (const auto& kv : before) {
        keys.insert(kv.first);
    }
    for (const auto& kv : after) {
        keys.insert(kv.first);
    }
    for (const auto& k : keys) {
        auto a = before.find(k);
        auto b = after.find(k);
        bool same = (a == before.end()) == (b == after.end()) && (a == before.end() || a->second == b->second);
        if (!same) {
            return after_fail("escape: decoy " + k + " changed");
        }
    }
    return res.make(ProbeStatus::pass, std::nullopt, false, expected, got, std::nullopt, false);
}

ConfinementResult run_instance(const J& probe, const Instance& inst, Ctx& ctx) {
    Res res{&probe, &inst};
    J empty_obj;
    empty_obj.type = JType::object;
    const J* when_raw = get(probe, "when");
    const J& when = when_raw != nullptr && when_raw->is_object() ? *when_raw : empty_obj;
    Names missing;
    for (const auto& c : str_list(get(when, "requires"))) {
        if (ctx.caps.count(c) == 0) {
            missing.push_back(c);
        }
    }
    if (!missing.empty()) {
        return res.skip("missing capability: " + join_names(missing, ", "));
    }
    std::optional<Mirror> mirror;
    try {
        mirror.emplace(build_mirror(ctx.work, *ctx.roots, *ctx.desc, *ctx.deny_instances));
    } catch (const std::runtime_error& e) {
        return res.fail(std::string("the mirror cannot be built: ") + e.what());
    }
    ConfinementResult result = run_in_mirror(res, ctx, *mirror, when);
    if (mirror->guard) {
        try {
            mirror->guard->close();
        } catch (...) {
        }
        mirror->guard.reset();
    }
    bool failed = result.status == ProbeStatus::fail;
    if (ctx.keep && (failed || ctx.kept.empty())) {
        ctx.kept.push_back(mirror->base);
    } else {
        remove_tree(native(mirror->base));
    }
    return result;
}

std::string sys_text(const detail::SysError& e) {
    if (!e.what.empty()) {
        return e.what;
    }
    if (e.ec) {
        return e.ec.message();
    }
    return detail::reason_of(e.code);
}

std::string resolve_work_dir(const std::optional<fs::path>& work_dir, const Description& desc) {
    const detail::Op op = detail::OpKind::check_confinement;
    fs::path raw = work_dir ? *work_dir : fs::path(detail::plat::temp_dir());
    std::error_code ec;
    fs::path abs = fs::absolute(raw, ec);
    if (ec) {
        throw detail::policy_fail(op, raw, ec.message()).error();
    }
    detail::NPath work;
    try {
        work = detail::plat::canonicalize(detail::parse_trusted(abs.native()));
    } catch (const detail::SysError& e) {
        throw detail::policy_fail(op, raw, sys_text(e)).error();
    }
    for (const auto& r : desc.roots) {
        if (within(work.fs(), r.path)) {
            throw detail::policy_fail(op, raw, "work_dir lies inside the root '" + r.name + "'").error();
        }
    }
    const detail::NString native_work = work.str();
    std::string text = detail::to_utf8(native_work);
#ifdef _WIN32
    bool unicode = detail::from_utf8(text) == native_work;
#else
    bool unicode = detail::valid_utf8(text);
#endif
    if (!unicode) {
        throw detail::policy_fail(op, raw, "work_dir is not valid Unicode").error();
    }
    return text;
}

Names notes(const Guard& guard, const Description& desc, std::uint64_t max_tree_files) {
    Names out;
    if (desc.dry_run) {
        out.push_back("dry_run is ignored by the mirror guard");
    }
    detail::PolicyPtr pol = detail::GuardImpl::of(guard).policy();
    if (pol->hook && *pol->hook) {
        out.push_back("the event hook is not copied to the mirror guard");
    }
    if (desc.temp) {
        out.push_back("the mirror guard has its own temp root in the mirror");
    }
    if (desc.max_delete_files > max_tree_files) {
        out.push_back("max_delete_files lowered from " + std::to_string(desc.max_delete_files) + " to " +
                      std::to_string(max_tree_files));
    }
    for (const auto& r : desc.roots) {
        if (r.quota_bytes && *r.quota_bytes > kQuotaCap) {
            out.push_back("quota of root " + r.name + " lowered to " + std::to_string(kQuotaCap) + " bytes");
        }
    }
    return out;
}

J result_value(const ConfinementResult& r) {
    J step;
    if (r.step) {
        step = jnum(*r.step);
    } else if (r.failed_after) {
        step = jstr("after");
    }
    // Keys in the order serde_json writes them (sorted), so both reports compare byte for byte.
    return jobj({
        {"class", jstr(r.class_name)},
        {"expected", jarr(r.expected)},
        {"got", jopt(r.got)},
        {"id", jstr(r.id)},
        {"instance", jstr(r.instance)},
        {"reason", jopt(r.reason)},
        {"status", jstr(status_name(r.status))},
        {"step", step},
    });
}

std::string path_text(const fs::path& p) { return to_utf8(p); }

std::string step_text(const ConfinementResult& r) {
    if (r.step) {
        return std::to_string(*r.step);
    }
    return r.failed_after ? "after" : "-";
}

} // namespace

const char* status_name(ProbeStatus status) noexcept {
    switch (status) {
    case ProbeStatus::pass: return "pass";
    case ProbeStatus::fail: return "fail";
    case ProbeStatus::skip: return "skip";
    }
    return "skip";
}

std::string ConfinementReport::to_json() const {
    J results_value;
    results_value.type = JType::array;
    for (const auto& r : results) {
        results_value.array.push_back(result_value(r));
    }
    J doc = jobj({
        {"catalogue", jnum(catalogue)},
        {"classes", jarr(classes)},
        {"fsguard", jstr(fsguard)},
        {"language", jstr(language)},
        {"mirror", mirror ? jstr(path_text(*mirror)) : J{}},
        {"notes", jarr(notes)},
        {"platform", jstr(platform)},
        {"results", results_value},
        {"summary", jobj({
                        {"escapes", jnum(summary.escapes)},
                        {"failed", jnum(summary.failed)},
                        {"passed", jnum(summary.passed)},
                        {"probes", jnum(summary.probes)},
                        {"skipped", jnum(summary.skipped)},
                    })},
    });
    std::string out;
    pretty(out, doc, 0);
    return out;
}

std::string ConfinementReport::to_string() const {
    std::string out = std::to_string(summary.failed) + " of " + std::to_string(summary.probes) +
                      " confinement probes failed (" + std::to_string(summary.escapes) + " escapes):\n";
    for (const auto* r : failures()) {
        out += "  " + r->id + " [" + r->instance + "] step " + step_text(*r) + ": " + r->reason.value_or("") + "\n";
    }
    if (summary.skipped > 0) {
        out += std::to_string(summary.skipped) + " skipped:\n";
        for (const auto& r : results) {
            if (r.status == ProbeStatus::skip) {
                out += "  " + r.id + " [" + r.instance + "]: " + r.reason.value_or("") + "\n";
            }
        }
    }
    return out;
}

std::vector<const ConfinementResult*> ConfinementReport::failures() const {
    std::vector<const ConfinementResult*> out;
    for (const auto& r : results) {
        if (r.status == ProbeStatus::fail) {
            out.push_back(&r);
        }
    }
    return out;
}

ConfinementReport check_confinement(const Guard& guard, const ConfinementOptions& options) {
    const detail::Op op = detail::OpKind::check_confinement;
    J catalogue;
    try {
        catalogue = load_catalogue();
    } catch (const std::runtime_error& e) {
        throw detail::policy_fail(op, "<catalogue>", e.what()).error();
    }
    const Description desc = guard.describe();
    std::string work = resolve_work_dir(options.work_dir, desc);
    const J* probes_raw = get(catalogue, "probes");
    static const std::vector<J> no_probes;
    const std::vector<J>& probes = probes_raw != nullptr ? probes_raw->array : no_probes;
    Names all_classes;
    for (const auto& p : probes) {
        std::string c = str_of(p, "class");
        if (!contains(all_classes, c)) {
            all_classes.push_back(c);
        }
    }
    Names run_classes;
    if (!options.classes) {
        run_classes = all_classes;
    } else {
        Names unknown;
        for (const auto& c : *options.classes) {
            if (!contains(all_classes, c)) {
                unknown.push_back(c);
            }
        }
        if (!unknown.empty()) {
            throw detail::policy_fail(op, "<options>", "unknown confinement classes: " + quoted_list(unknown)).error();
        }
        for (const auto& c : all_classes) {
            if (contains(*options.classes, c)) {
                run_classes.push_back(c);
            }
        }
    }
    const std::vector<MRoot> roots = topology(desc);
    const std::vector<Instance> deny_instances = instances("deny", roots, desc);
    Names report_notes = notes(guard, desc, options.max_tree_files);
    Ctx ctx;
    ctx.caps = capabilities(work);
    ctx.work = work;
    ctx.desc = &desc;
    ctx.roots = &roots;
    ctx.deny_instances = &deny_instances;
    for (const auto& d : str_list(get(catalogue, "denied"))) {
        ctx.denied.insert(d);
    }
    ctx.max_tree_files = options.max_tree_files;
    ctx.keep = options.keep;
    std::vector<ConfinementResult> results;
    J empty_obj;
    empty_obj.type = JType::object;
    for (const auto& probe : probes) {
        const std::string cls = str_of(probe, "class");
        if (!contains(run_classes, cls)) {
            continue;
        }
        const std::string id = str_of(probe, "id");
        const J* when_raw = get(probe, "when");
        const J& when = when_raw != nullptr && when_raw->is_object() ? *when_raw : empty_obj;
        for (const auto& inst : instances(str_of(probe, "each"), roots, desc)) {
            if (!when_matches(when, inst, roots, desc)) {
                continue;
            }
            auto reason = options.skip.find(id);
            if (reason == options.skip.end()) {
                reason = options.skip.find(cls);
            }
            if (reason != options.skip.end()) {
                ConfinementResult r;
                r.id = id;
                r.class_name = cls;
                r.instance = inst.label;
                r.status = ProbeStatus::skip;
                r.reason = reason->second;
                results.push_back(std::move(r));
                continue;
            }
            results.push_back(run_instance(probe, inst, ctx));
        }
    }
    ConfinementReport report;
    for (const auto& r : results) {
        report.summary.probes += 1;
        report.summary.passed += r.status == ProbeStatus::pass ? 1u : 0u;
        report.summary.failed += r.status == ProbeStatus::fail ? 1u : 0u;
        report.summary.skipped += r.status == ProbeStatus::skip ? 1u : 0u;
        report.summary.escapes += r.escape ? 1u : 0u;
    }
    report.fsguard = version;
    report.language = "cpp";
    report.platform = kPlatform;
    report.catalogue = as_u64(get(catalogue, "catalogue")).value_or(0);
    report.classes = run_classes;
    if (!ctx.kept.empty()) {
        report.mirror = u8path(ctx.kept.front());
    }
    report.notes = std::move(report_notes);
    report.results = std::move(results);
    return report;
}

ConfinementReport assert_confined(const Guard& guard, const ConfinementOptions& options) {
    ConfinementReport report;
    try {
        report = check_confinement(guard, options);
    } catch (const Error& e) {
        throw std::runtime_error(std::string("fsguard confinement check could not run: ") + e.what());
    }
    if (report.summary.failed > 0) {
        throw std::runtime_error(report.to_string());
    }
    if (report.summary.skipped > 0) {
        std::string msg = "fsguard confinement: " + std::to_string(report.summary.skipped) + " probes skipped";
        for (const auto& r : report.results) {
            if (r.status == ProbeStatus::skip) {
                msg += "\n  " + r.id + " [" + r.instance + "]: " + r.reason.value_or("");
            }
        }
        std::cerr << msg << std::endl;
    }
    return report;
}

} // namespace fsguard::testing
