// Conformance runner: executes conformance/vectors/*.json against this library. Runner rules and
// vector format: conformance/README.md.
//
//   fsguard_conformance [<conformance directory> [<filter regex>]]
//
// FSGUARD_CONFORMANCE_STRICT=1: a capability that conformance/capabilities.json expects on this
// platform but that is unavailable fails instead of skipping (set in CI).
// FSGUARD_CONFORMANCE_FILTER=<regex> (or the second argument): only matching vector ids, without
// the count check.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"
#include "json.hpp"
#include "support.hpp"
#include "vector_format.hpp"

#include <fsguard/fsguard.hpp>
#include <fsguard/testing.hpp>

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <vector>

#ifndef FSGUARD_CONFORMANCE_DIR
#error "FSGUARD_CONFORMANCE_DIR must point to the conformance directory"
#endif

namespace json = fsguard::detail::json;
using Units = fsguard::detail::Units;

namespace {

const char* const kLanguage = "cpp";

#if defined(_WIN32)
const char* const kPlatform = "windows";
#elif defined(__APPLE__)
const char* const kPlatform = "macos";
#else
const char* const kPlatform = "linux";
#endif

// A problem of the runner or the vector; no `expect` accepts it.
struct Failure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Thrown by the recording hook for vetoed operations; reported as the code "vetoed".
struct Vetoed : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// The wildcard match of the after kind "names": '?' is one unit (a Unicode scalar value, an
// unpaired surrogate or an invalid UTF-8 byte), '*' any run of units, anything else itself.
bool like(const Units& name, const Units& pattern) {
    constexpr std::size_t kNone = ~std::size_t{0};
    std::size_t n = 0;
    std::size_t p = 0;
    std::size_t star = kNone;
    std::size_t resume = 0;
    while (n < name.size()) {
        if (p < pattern.size() && pattern[p] == U'*') {
            star = p++;
            resume = n;
        } else if (p < pattern.size() && (pattern[p] == U'?' || pattern[p] == name[n])) {
            ++p;
            ++n;
        } else if (star != kNone) {
            p = star + 1;
            n = ++resume;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == U'*') {
        ++p;
    }
    return p == pattern.size();
}

// ---- JSON helpers

json::Value string_value(std::string s) {
    json::Value v;
    v.type = json::Type::string;
    v.string = std::move(s);
    return v;
}

json::Value int_value(std::uint64_t n) {
    json::Value v;
    v.type = json::Type::number;
    v.is_integer = true;
    v.integer = static_cast<std::int64_t>(n);
    v.number = static_cast<double>(n);
    return v;
}

json::Value bool_value(bool b) {
    json::Value v;
    v.type = json::Type::boolean;
    v.boolean = b;
    return v;
}

const json::Value* get(const json::Value& obj, const char* key) {
    return obj.is_object() ? obj.find(key) : nullptr;
}

std::string str_field(const json::Value& obj, const char* key) {
    const json::Value* v = get(obj, key);
    return v != nullptr && v->is_string() ? v->string : std::string();
}

std::optional<bool> opt_bool(const json::Value* options, const char* key) {
    const json::Value* v = options != nullptr ? get(*options, key) : nullptr;
    if (v == nullptr || !v->is_bool()) {
        return std::nullopt;
    }
    return v->boolean;
}

std::optional<std::uint64_t> opt_u64(const json::Value* options, const char* key) {
    const json::Value* v = options != nullptr ? get(*options, key) : nullptr;
    if (v == nullptr || !vector_format::is_uint(*v)) {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(v->integer);
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    std::size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

// Result paths are compared after '\' -> '/' on Windows (README, "Steps").
std::string slashes(std::string s) {
#ifdef _WIN32
    std::replace(s.begin(), s.end(), '\\', '/');
#endif
    return s;
}

std::string octal(unsigned mode) {
    std::ostringstream out;
    out << std::oct << mode;
    return out.str();
}

fsguard::Perms perms_of(const json::Value* perms) {
    if (perms == nullptr) {
        return fsguard::Perms::read_only();
    }
    if (perms->is_string()) {
        return fsguard::Perms::parse(perms->string);
    }
    fsguard::Perms out = fsguard::Perms::none();
    for (const auto& name : perms->array) {
        out |= fsguard::Perms::parse(name.string);
    }
    return out;
}

// Whether `path`, with backslashes read as '/', ends with '/' + `end`; case-insensitive on Windows.
bool path_ends_with(std::string path, const std::string& end) {
    path = slashes(path);
    std::string want = "/" + end;
#ifdef _WIN32
    auto lower = [](std::string v) {
        for (auto& c : v) {
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }
        return v;
    };
    path = lower(path);
    want = lower(want);
#endif
    return path.size() >= want.size() && path.compare(path.size() - want.size(), want.size(), want) == 0;
}

// ---- variables

std::string json_escape(const std::string& s) {
    return replace_all(replace_all(s, "\\", "\\\\"), "\"", "\\\"");
}

// ${S} and ${S_REAL} of one vector (README, "Variables").
struct Vars {
    std::string s;
    std::string s_real;

    std::string text(const std::string& t) const {
        return replace_all(replace_all(t, "${S}", s), "${S_REAL}", s_real);
    }

    // For policy_text, which is parsed as JSON afterwards.
    std::string json_text(const std::string& t) const {
        return replace_all(replace_all(t, "${S}", json_escape(s)), "${S_REAL}", json_escape(s_real));
    }

    json::Value value(json::Value v) const {
        apply(v);
        return v;
    }

    void apply(json::Value& v) const {
        if (v.is_string()) {
            v.string = text(v.string);
        }
        for (auto& x : v.array) {
            apply(x);
        }
        for (auto& m : v.object) {
            apply(m.second);
        }
    }
};

// std::filesystem::canonical without the verbatim prefix.
std::string real_path(const fs::path& p) {
    std::string s = fsguard::to_utf8(fs::canonical(p));
    if (s.rfind("\\\\?\\UNC\\", 0) == 0) {
        return "\\\\" + s.substr(8);
    }
    if (s.rfind("\\\\?\\", 0) == 0) {
        return s.substr(4);
    }
    return s;
}

// ---- POSIX permission bits

#ifndef _WIN32
unsigned mode_bits(const fs::path& p) {
    struct stat st;
    if (::lstat(p.c_str(), &st) != 0) {
        throw Failure("cannot stat " + fsguard::to_utf8(p));
    }
    return static_cast<unsigned>(st.st_mode & 0777);
}
#endif

void set_mode(const fs::path& p, unsigned mode) {
#ifdef _WIN32
    throw Failure("cannot set mode " + octal(mode) + " on " + fsguard::to_utf8(p) +
                  ": no POSIX permission bits on Windows");
#else
    fs::permissions(p, static_cast<fs::perms>(mode), fs::perm_options::replace);
#endif
}

// ---- capabilities

// Whether FSGUARD_CONFORMANCE_EMPTY is set to the empty string (capability env-empty).
bool env_set_and_empty() {
#ifdef _WIN32
    // The CRT's copy of the environment cannot tell an empty variable from a missing one.
    wchar_t buf[2] = {};
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(L"FSGUARD_CONFORMANCE_EMPTY", buf, 2);
    return n == 0 && GetLastError() == ERROR_SUCCESS;
#else
    const char* value = std::getenv("FSGUARD_CONFORMANCE_EMPTY");
    return value != nullptr && *value == '\0';
#endif
}

std::vector<std::string> detect_capabilities() {
    std::vector<std::string> caps;
    fs::path probe = support::make_sandbox("fsguard-conf-probe-");
    std::error_code ec;
    fs::create_directory(probe / "dir", ec);
    support::write_file(probe / "file.txt", "x");

    fs::create_symlink(probe / "file.txt", probe / "flink", ec);
    bool file_link = !ec;
    ec.clear();
    fs::create_directory_symlink(probe / "dir", probe / "dlink", ec);
    if (file_link && !ec) {
        caps.push_back("symlink");
    }
    ec.clear();
#ifdef _WIN32
    if (support::make_junction(probe / "junction", probe / "dir")) {
        caps.push_back("junction");
    }
#endif
    fs::create_hard_link(probe / "file.txt", probe / "hlink", ec);
    if (!ec) {
        caps.push_back("hardlink");
    }
    ec.clear();
    fs::create_directory(probe / "LongDirectoryName", ec);
    if (!ec && support::entry_exists(probe / "LONGDI~1")) {
        caps.push_back("shortnames");
    }
    ec.clear();
    fs::create_directory(probe / "CaseProbe", ec);
    if (!ec) {
        caps.push_back(support::entry_exists(probe / "caseprobe") ? "case-insensitive-fs" : "case-sensitive-fs");
    }
#ifndef _WIN32
    ec.clear();
    fs::permissions(probe / "file.txt", static_cast<fs::perms>(0640), fs::perm_options::replace, ec);
    if (!ec && mode_bits(probe / "file.txt") == 0640) {
        caps.push_back("posix-modes");
    }
#endif
    if (env_set_and_empty()) {
        caps.push_back("env-empty");
    }
    support::remove_tree(probe);
    return caps;
}

// ---- one vector

// The result of one operation: success fields, or the fsguard error code.
std::string env(const char* name);

struct Outcome {
    bool ok = false;
    json::Value fields;
    std::string code;
    std::string message;
};

class Runner {
public:
    Runner(const json::Value& vector, fs::path sandbox, Vars vars)
        : vector_(vector), sandbox_(std::move(sandbox)), vars_(std::move(vars)),
          guard_(std::make_unique<fsguard::Guard>()) {}

    void run() {
        if (const auto* setup = get(vector_, "setup")) {
            for (const auto& entry : setup->array) {
                apply_setup(entry);
            }
        }
        if (const auto* policy = get(vector_, "policy")) {
            try {
                guard_ = std::make_unique<fsguard::Guard>(fsguard::Guard::from_policy_json(
                    json::dump(vars_.value(*policy)), {{"S", vars_.s}}));
            } catch (const fsguard::Error& e) {
                throw Failure(std::string("policy: ") + e.code_name() + " (" + e.what() + ")");
            }
        }
        if (const auto* hook = get(vector_, "hook")) {
            hooked_ = true;
            if (const auto* veto = get(*hook, "veto")) {
                for (const auto& op : veto->array) {
                    veto_->insert(op.string);
                }
            }
        }
        install_hook();
        const auto* steps = get(vector_, "steps");
        for (std::size_t i = 0; steps != nullptr && i < steps->array.size(); ++i) {
            json::Value step = vars_.value(steps->array[i]);
            if (const auto* text = get(steps->array[i], "policy_text")) {
                for (auto& m : step.object) {
                    if (m.first == "policy_text") {
                        m.second.string = vars_.json_text(text->string);
                    }
                }
            }
            try {
                run_step(step);
            } catch (const Failure& f) {
                throw Failure("step " + std::to_string(i + 1) + " (" + str_field(step, "op") + " " +
                              str_field(step, "path") + "): " + f.what());
            }
        }
        grants_.clear();
        guard_.reset();
        if (const auto* after = get(vector_, "after")) {
            for (const auto& a : after->array) {
                check_after(a);
            }
        }
    }

private:
    const json::Value& vector_;
    fs::path sandbox_;
    Vars vars_;
    std::unique_ptr<fsguard::Guard> guard_;
    std::map<std::string, fsguard::Grant> grants_;
    bool hooked_ = false;
    std::shared_ptr<std::set<std::string>> veto_ = std::make_shared<std::set<std::string>>();
    std::shared_ptr<std::vector<fsguard::Event>> events_ = std::make_shared<std::vector<fsguard::Event>>();

    // Records every event; for vetoed operations records and then throws.
    void install_hook() {
        if (!hooked_) {
            return;
        }
        auto events = events_;
        auto veto = veto_;
        guard_->on_event([events, veto](const fsguard::Event& e) {
            events->push_back(e);
            if (veto->count(e.op) != 0) {
                throw Vetoed("vetoed by the conformance hook");
            }
        });
    }

    fs::path below(const json::Value& e, const char* key) const {
        return support::below(sandbox_, str_field(e, key));
    }

    // Setup entries in order, with plain file APIs (the format check has validated them).
    void apply_setup(const json::Value& e) {
        // "dir" doubles as the link-type flag of symlink entries, so links are matched first.
        if (get(e, "symlink") != nullptr) {
            fs::path link = below(e, "symlink");
            fs::path target = below(e, "target");
            fs::create_directories(link.parent_path());
            if (opt_bool(&e, "dir").value_or(false)) {
                fs::create_directory_symlink(target, link);
            } else {
                fs::create_symlink(target, link);
            }
        } else if (get(e, "junction") != nullptr) {
#ifdef _WIN32
            fs::path link = below(e, "junction");
            fs::create_directories(link.parent_path());
            if (!support::make_junction(link, below(e, "target"))) {
                throw Failure("cannot create junction " + str_field(e, "junction"));
            }
#else
            throw Failure("junctions exist only on Windows: " + str_field(e, "junction"));
#endif
        } else if (get(e, "hardlink") != nullptr) {
            fs::path link = below(e, "hardlink");
            fs::create_directories(support::long_path(link.parent_path()));
            fs::create_hard_link(support::long_path(below(e, "target")), support::long_path(link));
        } else if (get(e, "chmod") != nullptr) {
            unsigned mode = 0;
            vector_format::parse_mode(str_field(e, "mode"), mode);
            set_mode(below(e, "chmod"), mode);
        } else if (get(e, "file") != nullptr) {
            fs::path p = below(e, "file");
            fs::create_directories(support::long_path(p.parent_path()));
            support::write_file(p, str_field(e, "content"));
            if (opt_bool(&e, "readonly").value_or(false)) {
                // Read-only attribute on Windows, mode 0444 on POSIX; remove_tree clears it.
                fs::permissions(p, fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write,
                                fs::perm_options::remove);
            }
        } else {
            fs::create_directories(support::long_path(below(e, "dir")));
        }
    }

    // After checks with plain file APIs, without following links.
    void check_after(const json::Value& a) const {
        if (get(a, "exists") != nullptr) {
            if (!support::entry_exists(below(a, "exists"))) {
                throw Failure("after: " + str_field(a, "exists") + " should exist");
            }
        } else if (get(a, "missing") != nullptr) {
            if (support::entry_exists(below(a, "missing"))) {
                throw Failure("after: " + str_field(a, "missing") + " should be missing");
            }
        } else if (get(a, "content") != nullptr) {
            const std::string rel = str_field(a, "content");
            fs::path p = support::long_path(below(a, "content"));
            std::error_code ec;
            if (!fs::is_regular_file(fs::symlink_status(p, ec))) {
                throw Failure("after: " + rel + " is not a regular file");
            }
            std::string actual;
            try {
                actual = support::read_file(p);
            } catch (const std::exception&) {
                throw Failure("after: cannot read " + rel);
            }
            if (actual != str_field(a, "equals")) {
                throw Failure("after: " + rel + " contains " + json::dump(string_value(actual)) + ", expected " +
                              json::dump(string_value(str_field(a, "equals"))));
            }
        } else if (get(a, "count") != nullptr) {
            const std::string rel = str_field(a, "count");
            fs::path p = support::long_path(below(a, "count"));
            std::error_code ec;
            if (!fs::is_directory(fs::symlink_status(p, ec))) {
                throw Failure("after: " + rel + " is not a directory");
            }
            std::size_t count = 0;
            for (fs::directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec)) {
                ++count;
            }
            if (ec) {
                throw Failure("after: cannot list " + rel);
            }
            auto expected = static_cast<std::size_t>(get(a, "equals")->integer);
            if (count != expected) {
                throw Failure("after: " + rel + " has " + std::to_string(count) + " entries, expected " +
                              std::to_string(expected));
            }
        } else if (get(a, "names") != nullptr) {
            const std::string rel = str_field(a, "names");
            fs::path p = support::long_path(below(a, "names"));
            std::error_code ec;
            if (!fs::is_directory(fs::symlink_status(p, ec))) {
                throw Failure("after: " + rel + " is not a directory");
            }
            const Units pattern = fsguard::detail::units_of_utf8(str_field(a, "like"));
            std::size_t count = 0;
            for (fs::directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec)) {
                ++count;
                const fsguard::detail::NString name = it->path().filename().native();
                if (!like(fsguard::detail::units_of_native(name), pattern)) {
                    throw Failure("after: " + rel + " has the entry " + json::dump(string_value(fsguard::detail::to_utf8(name))) +
                                  ", which does not match " + json::dump(string_value(str_field(a, "like"))));
                }
            }
            if (ec) {
                throw Failure("after: cannot list " + rel);
            }
            if (count == 0) {
                throw Failure("after: " + rel + " is empty");
            }
        } else if (get(a, "mode") != nullptr) {
            unsigned want = 0;
            vector_format::parse_mode(str_field(a, "equals"), want);
#ifdef _WIN32
            throw Failure("after: mode of " + str_field(a, "mode") + " (" + octal(want) +
                          "): no POSIX permission bits on Windows");
#else
            unsigned got = mode_bits(below(a, "mode"));
            if (got != want) {
                throw Failure("after: " + str_field(a, "mode") + " has mode " + octal(got) + ", expected " +
                              octal(want));
            }
#endif
        } else {
            throw Failure("unsupported after entry " + json::dump(a));
        }
    }

    void compare_events(const json::Value* expected) {
        std::vector<fsguard::Event> got = std::move(*events_);
        events_->clear();
        if (expected == nullptr) {
            return;
        }
        auto describe = [&] {
            std::string out;
            for (const auto& e : got) {
                out += std::string(out.empty() ? "" : ", ") + e.op + ":" + fsguard::code_name(e.code);
            }
            return "[" + out + "]";
        };
        if (got.size() != expected->array.size()) {
            throw Failure("expected " + std::to_string(expected->array.size()) + " events, got " +
                          std::to_string(got.size()) + " " + describe());
        }
        for (std::size_t i = 0; i < got.size(); ++i) {
            const fsguard::Event& e = got[i];
            const json::Value& want = expected->array[i];
            auto mismatch = [&](const std::string& key) {
                throw Failure("event " + std::to_string(i + 1) + ": " + key + " differs from " + json::dump(want) +
                              " (got " + e.op + ", " + fsguard::code_name(e.code) + ", root '" + e.root +
                              "', path " + fsguard::to_utf8(e.path) + ") in " + describe());
            };
            for (const auto& field : want.object) {
                const std::string& key = field.first;
                const json::Value& v = field.second;
                if (key == "op") {
                    if (e.op != v.string) mismatch(key);
                } else if (key == "allowed") {
                    if (e.allowed != v.boolean) mismatch(key);
                } else if (key == "code") {
                    if (fsguard::code_name(e.code) != v.string) mismatch(key);
                } else if (key == "root") {
                    if (e.root != v.string) mismatch(key);
                } else if (key == "dry_run") {
                    if (e.dry_run != v.boolean) mismatch(key);
                } else if (key == "path_end") {
                    if (!path_ends_with(fsguard::to_utf8(e.path), v.string)) mismatch(key);
                } else if (key == "target_end") {
                    if (!e.target || !path_ends_with(fsguard::to_utf8(*e.target), v.string)) mismatch(key);
                } else {
                    throw Failure("unknown event key '" + key + "'");
                }
            }
        }
    }

    // canonical(path) (spec 4.3) and check_confinement(guard) (spec section 13).
    void phase2(const std::string& op, const json::Value& step, json::Value& result) {
        result.type = json::Type::object;
        if (op == "canonical") {
            fs::path p = guard_->canonical(fsguard::u8path(str_field(step, "path")));
            result.object.emplace_back("path", string_value(fsguard::to_utf8(p)));
            return;
        }
        fsguard::testing::ConfinementReport report = fsguard::testing::check_confinement(*guard_);
        const auto& s = report.summary;
        std::cerr << "confinement: " << s.probes << " probes, " << s.passed << " passed, " << s.failed
                  << " failed, " << s.skipped << " skipped\n";
        if (s.failed > 0 || !env("FSGUARD_CONFINEMENT_REPORT").empty()) {
            std::cerr << report.to_json() << "\n";
        }
        result.object.emplace_back("failed", int_value(s.failed));
    }

    // add_root builds RootOptions itself (the C++ API has no root-from-JSON entry point), so keys
    // it does not map must not be dropped silently.
    void add_root(const json::Value& root) {
        static const vector_format::Names known = {"path",   "perms",  "name",
                                                   "deny",   "quota_bytes", "create",
                                                   "backup", "allow_filesystem_root"};
        for (const auto& m : root.object) {
            if (!vector_format::has(known, m.first)) {
                throw Failure("add_root: root key '" + m.first + "' is not supported by the C++ runner");
            }
        }
        fsguard::RootOptions o;
        o.name = str_field(root, "name");
        if (const auto* d = get(root, "deny")) {
            for (const auto& pat : d->array) {
                o.deny.push_back(pat.string);
            }
        }
        o.quota_bytes = opt_u64(&root, "quota_bytes");
        o.create = opt_bool(&root, "create").value_or(false);
        o.backup = opt_bool(&root, "backup").value_or(false);
        o.allow_filesystem_root = opt_bool(&root, "allow_filesystem_root").value_or(false);
        guard_->add_root(fsguard::u8path(str_field(root, "path")), perms_of(get(root, "perms")), o);
    }

    // Performs the operation (variables already replaced) and sets the success fields.
    void perform(const json::Value& step, json::Value& result) {
        const std::string op = str_field(step, "op");
        const json::Value* options = get(step, "options");
        const fs::path path = fsguard::u8path(str_field(step, "path"));
        const std::string content = str_field(step, "content");
        auto& g = *guard_;
        result.type = json::Type::object;
        auto set = [&](const char* key, json::Value v) { result.object.emplace_back(key, std::move(v)); };

        if (op == "read") {
            set("content", string_value(g.read_text(path)));
        } else if (op == "write") {
            fsguard::WriteOptions o;
            o.atomic = opt_bool(options, "atomic").value_or(o.atomic);
            o.overwrite = opt_bool(options, "overwrite").value_or(o.overwrite);
            o.create_parents = opt_bool(options, "create_parents").value_or(o.create_parents);
            if (auto backup = opt_bool(options, "backup")) {
                o.backup = backup;
            }
            o.fsync = opt_bool(options, "fsync").value_or(o.fsync);
            g.write(path, content, o);
        } else if (op == "append") {
            fsguard::AppendOptions o;
            o.create = opt_bool(options, "create").value_or(o.create);
            g.append(path, content, o);
        } else if (op == "create_dir") {
            fsguard::DirOptions o;
            o.parents = opt_bool(options, "parents").value_or(o.parents);
            o.exist_ok = opt_bool(options, "exist_ok").value_or(o.exist_ok);
            o.marker = opt_bool(options, "marker").value_or(o.marker);
            g.create_dir(path, o);
        } else if (op == "list_dir") {
            json::Value names;
            names.type = json::Type::array;
            json::Value paths = names;
            for (const auto& e : g.list_dir(path)) {
                names.array.push_back(string_value(e.name));
                paths.array.push_back(string_value(fsguard::to_utf8(e.path)));
            }
            set("entries", names);
            set("paths", paths);
        } else if (op == "metadata") {
            fsguard::Metadata m = g.metadata(path);
            set("kind", string_value(fsguard::kind_name(m.kind)));
            set("size", int_value(m.size));
        } else if (op == "exists") {
            set("value", bool_value(g.exists(path)));
        } else if (op == "copy") {
            fsguard::CopyOptions o;
            o.overwrite = opt_bool(options, "overwrite").value_or(o.overwrite);
            g.copy(path, fsguard::u8path(str_field(step, "target")), o);
        } else if (op == "rename") {
            fsguard::RenameOptions o;
            o.overwrite = opt_bool(options, "overwrite").value_or(o.overwrite);
            g.rename(path, fsguard::u8path(str_field(step, "target")), o);
        } else if (op == "delete_file" || op == "delete_dir") {
            fsguard::DeleteOptions o;
            o.permanent = opt_bool(options, "permanent").value_or(o.permanent);
            if (op == "delete_file") {
                g.delete_file(path, o);
            } else {
                g.delete_dir(path, o);
            }
        } else if (op == "delete_tree") {
            fsguard::TreeOptions o;
            if (auto n = opt_u64(options, "max_files")) {
                o.max_files = n;
            }
            if (auto n = opt_u64(options, "max_bytes")) {
                o.max_bytes = n;
            }
            if (auto b = opt_bool(options, "require_marker")) {
                o.require_marker = b;
            }
            o.contents_only = opt_bool(options, "contents_only").value_or(o.contents_only);
            o.missing_ok = opt_bool(options, "missing_ok").value_or(o.missing_ok);
            o.permanent = opt_bool(options, "permanent").value_or(o.permanent);
            fsguard::DeleteStats st = g.delete_tree(path, o);
            json::Value stats;
            stats.type = json::Type::object;
            stats.object.emplace_back("files", int_value(st.files));
            stats.object.emplace_back("dirs", int_value(st.dirs));
            stats.object.emplace_back("bytes", int_value(st.bytes));
            set("stats", stats);
        } else if (op == "open") {
            fsguard::File f = g.open(path, str_field(step, "mode"));
            if (get(step, "content") != nullptr) {
                f.write(content);
            } else {
                std::vector<std::uint8_t> bytes = f.read_all();
                set("content", string_value(std::string(bytes.begin(), bytes.end())));
            }
            f.close();
        } else if (op == "explain") {
            std::optional<fs::path> target;
            if (get(step, "target") != nullptr) {
                target = fsguard::u8path(str_field(step, "target"));
            }
            fsguard::Decision d = g.explain(str_field(step, "for"), path, target);
            set("allowed", bool_value(d.allowed));
            set("code", string_value(fsguard::code_name(d.code)));
        } else if (op == "safe_join") {
            std::vector<std::string> parts;
            for (const auto& p : get(step, "parts")->array) {
                parts.push_back(p.string);
            }
            set("path", string_value(fsguard::to_utf8(
                            fsguard::safe_join(fsguard::u8path(str_field(step, "base")), parts))));
        } else if (op == "add_root") {
            add_root(*get(step, "root"));
        } else if (op == "remove_root") {
            g.remove_root(str_field(step, "name"));
        } else if (op == "load_policy") {
            std::map<std::string, std::string> vars;
            if (const auto* given = get(step, "vars")) {
                for (const auto& m : given->object) {
                    vars[m.first] = m.second.string;
                }
            }
            vars.emplace("S", vars_.s);
            const auto* text = get(step, "policy_text");
            auto fresh = std::make_unique<fsguard::Guard>(fsguard::Guard::from_policy_json(
                text != nullptr ? text->string : json::dump(*get(step, "policy")), vars));
            guard_ = std::move(fresh);
            install_hook();
        } else if (op == "grant") {
            grants_[str_field(step, "as")] = g.grant(path, perms_of(get(step, "perms")));
        } else if (op == "revoke") {
            auto it = grants_.find(str_field(step, "grant"));
            if (it == grants_.end()) {
                throw Failure("no grant named '" + str_field(step, "grant") + "'");
            }
            it->second.revoke();
        } else if (op == "canonical" || op == "confinement") {
            phase2(op, step, result);
        } else {
            throw Failure("unknown op '" + op + "'");
        }
    }

    Outcome attempt(const json::Value& step) {
        Outcome out;
        try {
            perform(step, out.fields);
            out.ok = true;
        } catch (const fsguard::Error& e) {
            out.code = e.code_name();
            out.message = e.what();
        } catch (const Vetoed& e) {
            out.code = "vetoed";
            out.message = e.what();
        } catch (const Failure&) {
            throw;
        } catch (const std::exception& e) {
            throw Failure(std::string("unexpected exception: ") + e.what());
        } catch (...) {
            throw Failure("unexpected exception of unknown type");
        }
        return out;
    }

    void run_step(const json::Value& step) {
        const json::Value& expect = *get(step, "expect");
        const std::string op = str_field(step, "op");
        if (op == "events") {
            if (!hooked_) {
                throw Failure("the vector installs no hook");
            }
            if (get(expect, "ok") == nullptr) {
                throw Failure("expected an error, but events cannot fail");
            }
            compare_events(get(expect, "events"));
            return;
        }
        Outcome got = attempt(step);
        if (op == "explain") {
            if (!got.ok) {
                throw Failure("explain failed with " + got.code + " (" + got.message + ")");
            }
            for (const auto& field : expect.object) {
                const json::Value* actual = got.fields.find(field.first);
                if (actual == nullptr || json::dump(*actual) != json::dump(field.second)) {
                    throw Failure(field.first + ": expected " + json::dump(field.second) + ", got " +
                                  (actual != nullptr ? json::dump(*actual) : std::string("nothing")));
                }
            }
            return;
        }
        if (const auto* error = get(expect, "error")) {
            std::vector<std::string> codes;
            if (error->is_array()) {
                for (const auto& c : error->array) {
                    codes.push_back(c.string);
                }
            } else {
                codes.push_back(error->string);
            }
            std::string wanted;
            for (const auto& c : codes) {
                wanted += (wanted.empty() ? "" : " or ") + c;
            }
            if (got.ok) {
                throw Failure("expected error " + wanted + ", got success " + json::dump(got.fields));
            }
            if (std::find(codes.begin(), codes.end(), got.code) == codes.end()) {
                throw Failure("expected error " + wanted + ", got " + got.code + " (" + got.message + ")");
            }
            return;
        }
        if (get(expect, "error_any") != nullptr) {
            if (got.ok) {
                throw Failure("expected an error, got success " + json::dump(got.fields));
            }
            return;
        }
        if (!got.ok) {
            throw Failure("expected success, got " + got.code + " (" + got.message + ")");
        }
        for (const auto& field : expect.object) {
            const std::string& key = field.first;
            if (key == "ok") {
                continue;
            }
            const json::Value& want = field.second;
            const json::Value* actual = got.fields.find(key);
            if (actual == nullptr) {
                throw Failure("no result field '" + key + "' for op " + op);
            }
            bool same = true;
            if (key == "path") {
                same = slashes(actual->string) == slashes(want.string);
            } else if (key == "paths") {
                same = actual->array.size() == want.array.size();
                for (std::size_t i = 0; same && i < want.array.size(); ++i) {
                    same = slashes(actual->array[i].string) == slashes(want.array[i].string);
                }
            } else if (key == "stats") {
                // Only the counters the vector names are compared.
                for (const auto& counter : want.object) {
                    const json::Value* have = actual->find(counter.first);
                    same = same && have != nullptr && json::dump(*have) == json::dump(counter.second);
                }
            } else {
                same = json::dump(*actual) == json::dump(want);
            }
            if (!same) {
                throw Failure(key + ": expected " + json::dump(want) + ", got " + json::dump(*actual));
            }
        }
    }
};

// ---- the suite

enum class Status { pass, fail, skip };

struct Capabilities {
    vector_format::Names known;    // defined in capabilities.json
    vector_format::Names expected; // expected on this platform
    vector_format::Names present;  // offered by the sandbox
    bool strict = false;
};

std::string run_vector(const json::Value& vector) {
    fs::path sandbox = support::make_sandbox("fsguard-conf-");
    std::string error;
    try {
        Vars vars{fsguard::to_utf8(sandbox), real_path(sandbox)};
        Runner(vector, sandbox, vars).run();
    } catch (const std::exception& e) {
        error = e.what();
        if (error.empty()) {
            error = "failed";
        }
    } catch (...) {
        error = "unexpected exception of unknown type";
    }
    support::remove_tree(sandbox);
    return error;
}

Status evaluate(const json::Value& vector, const Capabilities& caps, std::string& reason) {
    vector_format::Checker checker(caps.known);
    const auto errs = checker.check(vector);
    if (!errs.empty()) {
        reason = "unsupported vector feature:";
        for (std::size_t i = 0; i < errs.size(); ++i) {
            reason += (i == 0 ? " " : "; ") + errs[i];
        }
        return Status::fail;
    }
    if (const auto* platforms = get(vector, "platforms")) {
        bool match = false;
        std::string names;
        for (const auto& p : platforms->array) {
            match = match || p.string == kPlatform;
            names += (names.empty() ? "" : ", ") + p.string;
        }
        if (!match) {
            reason = "only on " + names;
            return Status::skip;
        }
    }
    std::string missing;
    std::string expected;
    if (const auto* requires_ = get(vector, "requires")) {
        for (const auto& r : requires_->array) {
            if (!vector_format::has(caps.present, r.string)) {
                missing += (missing.empty() ? "" : ", ") + r.string;
                if (vector_format::has(caps.expected, r.string)) {
                    expected += (expected.empty() ? "" : ", ") + r.string;
                }
            }
        }
    }
    if (!missing.empty()) {
        if (caps.strict && !expected.empty()) {
            reason = "capability " + expected + " expected on " + kPlatform +
                     " but unavailable (FSGUARD_CONFORMANCE_STRICT=1)";
            return Status::fail;
        }
        reason = "missing capability " + missing;
        return Status::skip;
    }
    reason = run_vector(vector);
    return reason.empty() ? Status::pass : Status::fail;
}

json::Value load_json(const fs::path& p, std::vector<std::string>& errors) {
    try {
        return json::parse(support::read_file(p));
    } catch (const std::exception& e) {
        errors.push_back(fsguard::to_utf8(p) + ": " + e.what());
        return json::Value();
    }
}

vector_format::Names strings(const json::Value* v) {
    vector_format::Names out;
    if (v != nullptr) {
        for (const auto& x : v->array) {
            if (x.is_string()) {
                out.push_back(x.string);
            }
        }
    }
    return out;
}

// One line, as runner rule 4 requires.
std::string one_line(std::string s) {
    for (auto& c : s) {
        if (c == '\n' || c == '\r') {
            c = ' ';
        }
    }
    const std::size_t max = 2000;
    if (s.size() > max) {
        std::size_t end = max;
        while (end > 0 && (static_cast<unsigned char>(s[end]) & 0xC0) == 0x80) {
            --end; // keep UTF-8 sequences whole
        }
        s = s.substr(0, end) + " ...";
    }
    return s;
}

// Loads vectors/*.json and checks the files and counts against suite.json (rule 1).
std::vector<json::Value> load_vectors(const fs::path& conf, const json::Value& suite,
                                      std::vector<std::string>& errors) {
    std::vector<fs::path> files;
    std::error_code ec;
    for (fs::directory_iterator it(conf / "vectors", ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().extension() == ".json") {
            files.push_back(it->path());
        }
    }
    if (ec) {
        errors.push_back(fsguard::to_utf8(conf / "vectors") + ": " + ec.message());
    }
    std::sort(files.begin(), files.end());
    const json::Value* listed = get(suite, "files");
    std::set<std::string> seen;
    std::vector<json::Value> vectors;
    for (const auto& file : files) {
        const std::string name = fsguard::to_utf8(file.filename());
        seen.insert(name);
        json::Value doc = load_json(file, errors);
        const json::Value* list = get(doc, "vectors");
        if (list == nullptr || !list->is_array()) {
            if (doc.is_object()) {
                errors.push_back(name + ": no \"vectors\" array");
            }
            continue;
        }
        const json::Value* count = listed != nullptr ? get(*listed, name.c_str()) : nullptr;
        if (count == nullptr || !vector_format::is_uint(*count)) {
            errors.push_back(name + " is not listed in suite.json");
        } else if (static_cast<std::size_t>(count->integer) != list->array.size()) {
            errors.push_back(name + " has " + std::to_string(list->array.size()) + " vectors, suite.json says " +
                             std::to_string(count->integer));
        }
        for (const auto& v : list->array) {
            vectors.push_back(v);
        }
    }
    if (listed != nullptr) {
        for (const auto& m : listed->object) {
            if (seen.count(m.first) == 0) {
                errors.push_back(m.first + " is listed in suite.json but missing");
            }
        }
    }
    return vectors;
}

// The ids listed in expected-failures.json for this language and platform (rule 5).
std::set<std::string> expected_failures(const json::Value& doc, const std::set<std::string>& ids,
                                        std::vector<std::string>& errors) {
    std::set<std::string> out;
    const json::Value* entries = get(doc, kLanguage);
    if (entries == nullptr || !entries->is_object()) {
        errors.push_back(std::string("expected-failures.json: no object for ") + kLanguage);
        return out;
    }
    for (const auto& m : entries->object) {
        if (ids.count(m.first) == 0) {
            errors.push_back(std::string("expected-failures.json: ") + kLanguage + ": unknown vector " + m.first);
        }
        bool ok = m.second.is_array();
        bool here = false;
        for (const auto& p : m.second.array) {
            ok = ok && p.is_string();
            here = here || p.string == kPlatform;
        }
        if (!ok) {
            errors.push_back(std::string("expected-failures.json: ") + kLanguage + ": " + m.first +
                             ": platforms must be a list");
        } else if (here) {
            out.insert(m.first);
        }
    }
    return out;
}

std::string env(const char* name) {
#ifdef _WIN32
    // MSVC deprecates getenv in favour of _dupenv_s.
    char* value = nullptr;
    std::size_t size = 0;
    std::string out;
    if (_dupenv_s(&value, &size, name) == 0 && value != nullptr) {
        out = value;
    }
    std::free(value);
    return out;
#else
    const char* value = std::getenv(name);
    return value != nullptr ? value : "";
#endif
}

void print(const char* status, const std::string& id, const std::string& reason) {
    std::cout << "FSGUARD-CONFORMANCE " << status << " " << kLanguage << " " << kPlatform << " " << id;
    if (!reason.empty()) {
        std::cout << " " << one_line(reason);
    }
    // Flushed per line so that a crash still leaves every earlier line in the log.
    std::cout << std::endl;
}

} // namespace

int main(int argc, char** argv) {
    const fs::path conf = fsguard::u8path(argc > 1 ? argv[1] : FSGUARD_CONFORMANCE_DIR);
    const bool strict = env("FSGUARD_CONFORMANCE_STRICT") == "1";
    std::string filter_text = env("FSGUARD_CONFORMANCE_FILTER");
    if (filter_text.empty() && argc > 2) {
        filter_text = argv[2];
    }
    std::optional<std::regex> filter;
    if (!filter_text.empty()) {
        try {
            filter = std::regex(filter_text, std::regex::ECMAScript);
        } catch (const std::regex_error& e) {
            std::cerr << "conformance: invalid filter \"" << filter_text << "\": " << e.what() << "\n";
            return 2;
        }
    }

    // Problems of the suite as a whole; each fails the run.
    std::vector<std::string> errors;
    const json::Value suite = load_json(conf / "suite.json", errors);
    const json::Value caps_doc = load_json(conf / "capabilities.json", errors);
    const json::Value xfail_doc = load_json(conf / "expected-failures.json", errors);

    const std::vector<json::Value> vectors = load_vectors(conf, suite, errors);
    const json::Value* total = get(suite, "total");
    if (total == nullptr || !vector_format::is_uint(*total)) {
        errors.push_back("suite.json: no total");
        total = nullptr;
    }
    std::set<std::string> ids;
    for (const auto& v : vectors) {
        const std::string id = str_field(v, "id");
        if (!id.empty() && !ids.insert(id).second) {
            errors.push_back("duplicate vector id " + id);
        }
    }
    const std::set<std::string> xfail = expected_failures(xfail_doc, ids, errors);

    Capabilities caps;
    if (const auto* defined = get(caps_doc, "capabilities")) {
        for (const auto& m : defined->object) {
            caps.known.push_back(m.first);
        }
    }
    if (const auto* expected = get(caps_doc, "expected")) {
        caps.expected = strings(get(*expected, kPlatform));
    }
    caps.present = detect_capabilities();
    caps.strict = strict;
    std::string present;
    for (const auto& c : caps.present) {
        present += (present.empty() ? "" : ", ") + c;
    }
    std::cout << "conformance: " << kLanguage << " on " << kPlatform << ", capabilities [" << present << "], strict "
              << (strict ? "on" : "off") << std::endl;
    std::string missing;
    for (const auto& c : caps.expected) {
        if (!vector_format::has(caps.present, c)) {
            missing += (missing.empty() ? "" : ", ") + c;
        }
    }
    if (!missing.empty()) {
        const std::string msg = std::string("capabilities expected on ") + kPlatform + " but unavailable: " + missing;
        if (strict) {
            errors.push_back(msg);
        } else {
            std::cout << "conformance: " << msg
                      << "; their vectors are skipped (FSGUARD_CONFORMANCE_STRICT=1 fails instead)" << std::endl;
        }
    }
    if (filter) {
        std::cout << "conformance: filter \"" << filter_text << "\"; the count check is skipped" << std::endl;
    }

    std::uint64_t pass = 0, fail = 0, xfailed = 0, xpassed = 0, skip = 0;
    for (std::size_t index = 0; index < vectors.size(); ++index) {
        const json::Value& v = vectors[index];
        const std::string raw_id = str_field(v, "id");
        if (filter && !std::regex_search(raw_id, *filter)) {
            continue;
        }
        // The id is one field of the status line.
        std::string id = raw_id.empty() ? "<vector-" + std::to_string(index + 1) + ">" : raw_id;
        for (auto& c : id) {
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                c = '_';
            }
        }
        const bool listed = xfail.count(raw_id) != 0;
        std::string reason;
        switch (evaluate(v, caps, reason)) {
        case Status::pass:
            if (listed) {
                ++xpassed;
                print("XPASS", id, "passes but is listed in expected-failures.json");
            } else {
                ++pass;
                print("PASS", id, "");
            }
            break;
        case Status::fail:
            if (listed) {
                ++xfailed;
                print("XFAIL", id, reason);
            } else {
                ++fail;
                print("FAIL", id, reason);
            }
            break;
        case Status::skip:
            ++skip;
            print("SKIP", id, reason);
            break;
        }
    }

    // Rule 6: every vector of suite.json was run or skipped.
    const std::uint64_t counted = pass + fail + xfailed + xpassed + skip;
    if (!filter && total != nullptr && counted != static_cast<std::uint64_t>(total->integer)) {
        errors.push_back(std::to_string(counted) + " vectors run or skipped, suite.json lists " +
                         std::to_string(total->integer));
    }
    for (const auto& e : errors) {
        std::cout << "conformance: ERROR " << e << "\n";
    }
    std::cout << "conformance: " << kLanguage << " " << kPlatform << ": " << pass << " passed, " << fail << " failed, "
              << xfailed << " xfail, " << xpassed << " xpass, " << skip << " skipped (" << counted << " vectors)"
              << std::endl;
    return fail == 0 && xpassed == 0 && errors.empty() ? 0 : 1;
}
