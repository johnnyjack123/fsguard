// Policy documents (spec section 10.7).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"
#include "json.hpp"

#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fsguard {

namespace {

namespace json = detail::json;

[[noreturn]] void invalid(const std::string& reason, const std::filesystem::path& path = {}) {
    throw Error(Code::invalid_policy, "load_policy", path, std::nullopt, reason);
}

std::optional<std::string> get_env(const std::string& name) {
#ifdef _WIN32
    std::wstring wname = detail::from_utf8(name);
    DWORD n = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
    if (n == 0) {
        return std::nullopt;
    }
    std::wstring buf(n, L'\0');
    DWORD m = GetEnvironmentVariableW(wname.c_str(), buf.data(), n);
    buf.resize(m);
    return detail::to_utf8(buf);
#else
    const char* v = std::getenv(name.c_str());
    if (v == nullptr) {
        return std::nullopt;
    }
    return std::string(v);
#endif
}

std::optional<std::string> non_empty_env(const std::string& name) {
    auto v = get_env(name);
    if (v && v->empty()) {
        return std::nullopt;
    }
    return v;
}

std::optional<std::string> home_dir() {
#ifdef _WIN32
    return non_empty_env("USERPROFILE");
#else
    return non_empty_env("HOME");
#endif
}

std::optional<std::string> builtin(const std::string& name) {
    if (name == "HOME") {
        return home_dir();
    }
    if (name == "TEMP") {
        return detail::to_utf8(detail::plat::temp_dir());
    }
    if (name == "CWD") {
        return detail::to_utf8(detail::plat::current_dir());
    }
#ifdef _WIN32
    if (name == "APPDATA" || name == "LOCALAPPDATA" || name == "PROGRAMDATA") {
        return non_empty_env(name);
    }
#else
    struct Xdg {
        const char* name;
        const char* fallback;
    };
    static const Xdg xdg[] = {
        {"XDG_CONFIG_HOME", "/.config"},
        {"XDG_DATA_HOME", "/.local/share"},
        {"XDG_CACHE_HOME", "/.cache"},
        {"XDG_STATE_HOME", "/.local/state"},
    };
    for (const auto& x : xdg) {
        if (name == x.name) {
            auto v = non_empty_env(name);
            // The XDG spec ignores relative values.
            if (v && (*v)[0] == '/') {
                return v;
            }
            auto home = home_dir();
            if (!home) {
                return std::nullopt;
            }
            return *home + x.fallback;
        }
    }
#endif
    return std::nullopt;
}

std::string expand(const std::string& text, const std::map<std::string, std::string>& vars) {
    std::string out;
    std::size_t i = 0;
    while (i < text.size()) {
        if (text[i] == '$' && i + 1 < text.size() && text[i + 1] == '{') {
            std::size_t end = text.find('}', i + 2);
            if (end == std::string::npos) {
                invalid("unterminated variable in '" + text + "'");
            }
            std::string name = text.substr(i + 2, end - i - 2);
            std::optional<std::string> value;
            if (name.rfind("env:", 0) == 0) {
                value = get_env(name.substr(4));
            } else if (auto it = vars.find(name); it != vars.end()) {
                value = it->second;
            } else {
                value = builtin(name);
            }
            if (!value) {
                invalid("unknown or unset variable '${" + name + "}'");
            }
            out += *value;
            i = end + 1;
        } else {
            out.push_back(text[i++]);
        }
    }
    return out;
}

const json::Value& expect_type(const json::Value& v, json::Type type, const std::string& what) {
    if (v.type != type) {
        invalid("'" + what + "' has the wrong type");
    }
    return v;
}

std::uint64_t non_negative(const json::Value& v, const std::string& what) {
    if (!v.is_number() || !v.is_integer || v.integer < 0) {
        invalid("'" + what + "' must be a non-negative integer");
    }
    return static_cast<std::uint64_t>(v.integer);
}

std::vector<std::string> string_list(const json::Value& v, const std::string& what) {
    expect_type(v, json::Type::array, what);
    std::vector<std::string> out;
    for (const auto& item : v.array) {
        if (!item.is_string() || item.string.empty()) {
            invalid("'" + what + "' must contain non-empty strings");
        }
        out.push_back(item.string);
    }
    return out;
}

Perms parse_perms(const json::Value& v) {
    if (v.is_string()) {
        if (v.string == "read-only") {
            return Perms::read_only();
        }
        if (v.string == "read-write") {
            return Perms::read_write();
        }
        invalid("unknown permission preset '" + v.string + "'");
    }
    if (!v.is_array()) {
        invalid("'perms' must be a preset name or a list of permissions");
    }
    Perms perms;
    std::set<std::string> seen;
    for (const auto& item : v.array) {
        if (!item.is_string()) {
            invalid("'perms' must contain permission names");
        }
        if (item.string == "read-only" || item.string == "read-write") {
            invalid("presets cannot appear inside a permission list");
        }
        if (!seen.insert(item.string).second) {
            invalid("permission '" + item.string + "' is listed twice");
        }
        perms |= Perms::parse(item.string);
    }
    return perms;
}

// Joins a relative policy path to base; absolute paths stay as they are.
std::filesystem::path resolve_against(const std::string& utf8, const std::filesystem::path& base) {
    std::filesystem::path p = u8path(utf8);
    if (p.is_absolute()) {
        return p;
    }
#ifdef _WIN32
    // Rooted or drive-relative paths are rejected later as ambiguous; joining would hide them.
    if (p.has_root_name() || p.has_root_directory()) {
        return p;
    }
#endif
    return base / p;
}

Guard build(const json::Value& doc, const std::map<std::string, std::string>& vars,
            const std::filesystem::path& base) {
    if (!doc.is_object()) {
        invalid("the policy must be a JSON object");
    }
    static const std::set<std::string> top_keys = {"$schema",        "version",          "roots",
                                                   "deny",           "max_delete_files", "max_delete_bytes",
                                                   "require_marker", "dry_run",          "trash_dir",
                                                   "temp"};
    std::set<std::string> seen;
    for (const auto& member : doc.object) {
        if (top_keys.count(member.first) == 0) {
            invalid("unknown key '" + member.first + "'");
        }
        if (!seen.insert(member.first).second) {
            invalid("key '" + member.first + "' appears twice");
        }
    }
    const json::Value* ver = doc.find("version");
    if (ver == nullptr || !ver->is_number() || !ver->is_integer || ver->integer != 1) {
        invalid("'version' must be 1");
    }
    const json::Value* roots = doc.find("roots");
    if (roots == nullptr) {
        invalid("'roots' is missing");
    }
    expect_type(*roots, json::Type::array, "roots");
    if (const auto* v = doc.find("$schema"); v != nullptr) {
        expect_type(*v, json::Type::string, "$schema");
    }

    GuardOptions options;
    if (const auto* v = doc.find("deny")) {
        options.deny = string_list(*v, "deny");
    }
    if (const auto* v = doc.find("max_delete_files")) {
        options.max_delete_files = non_negative(*v, "max_delete_files");
    }
    if (const auto* v = doc.find("max_delete_bytes")) {
        options.max_delete_bytes = non_negative(*v, "max_delete_bytes");
    }
    if (const auto* v = doc.find("require_marker")) {
        options.require_marker = expect_type(*v, json::Type::boolean, "require_marker").boolean;
    }
    if (const auto* v = doc.find("dry_run")) {
        options.dry_run = expect_type(*v, json::Type::boolean, "dry_run").boolean;
    }
    std::optional<std::filesystem::path> trash;
    if (const auto* v = doc.find("trash_dir")) {
        expect_type(*v, json::Type::string, "trash_dir");
        if (v->string.empty()) {
            invalid("'trash_dir' must not be empty");
        }
        trash = resolve_against(expand(v->string, vars), base);
    }
    bool temp = false;
    if (const auto* v = doc.find("temp")) {
        temp = expect_type(*v, json::Type::boolean, "temp").boolean;
    }

    struct RootSpec {
        std::filesystem::path path;
        Perms perms;
        RootOptions options;
    };
    std::vector<RootSpec> specs;
    static const std::set<std::string> root_keys = {"path", "name", "perms", "deny", "quota_bytes", "create",
                                                    "backup"};
    for (const auto& r : roots->array) {
        if (!r.is_object()) {
            invalid("every root must be an object");
        }
        std::set<std::string> rseen;
        for (const auto& member : r.object) {
            if (root_keys.count(member.first) == 0) {
                invalid("unknown root key '" + member.first + "'");
            }
            if (!rseen.insert(member.first).second) {
                invalid("root key '" + member.first + "' appears twice");
            }
        }
        RootSpec spec;
        const json::Value* path = r.find("path");
        if (path == nullptr || !path->is_string() || path->string.empty()) {
            invalid("every root needs a non-empty 'path'");
        }
        spec.path = resolve_against(expand(path->string, vars), base);
        spec.perms = Perms::read_only();
        if (const auto* v = r.find("perms")) {
            spec.perms = parse_perms(*v);
        }
        if (const auto* v = r.find("name")) {
            expect_type(*v, json::Type::string, "name");
            if (v->string.empty()) {
                invalid("'name' must not be empty");
            }
            spec.options.name = v->string;
        }
        if (const auto* v = r.find("deny")) {
            spec.options.deny = string_list(*v, "deny");
        }
        if (const auto* v = r.find("quota_bytes")) {
            spec.options.quota_bytes = non_negative(*v, "quota_bytes");
        }
        if (const auto* v = r.find("create")) {
            spec.options.create = expect_type(*v, json::Type::boolean, "create").boolean;
        }
        if (const auto* v = r.find("backup")) {
            spec.options.backup = expect_type(*v, json::Type::boolean, "backup").boolean;
        }
        specs.push_back(std::move(spec));
    }

    std::vector<std::string> global_deny = options.deny;
    Guard guard(options);
    for (const auto& spec : specs) {
        try {
            guard.add_root(spec.path, spec.perms, spec.options);
        } catch (const Error& e) {
            std::string what = e.what();
            std::string prefix = "fsguard: " + e.op() + " " + to_utf8(e.path()) + ": ";
            std::string reason = what.rfind(prefix, 0) == 0 ? what.substr(prefix.size()) : what;
            throw Error(Code::invalid_policy, "load_policy", e.path(), std::nullopt, reason, e.os_error());
        }
    }
    if (trash) {
        guard.set_trash_dir(trash);
    }
    if (temp) {
        guard.enable_temp();
    }
    return guard;
}

json::Value parse_document(std::string_view text, const std::filesystem::path& file) {
    try {
        return json::parse(text);
    } catch (const json::ParseError& e) {
        invalid(std::string("malformed JSON: ") + e.what(), file);
    }
}

} // namespace

Guard Guard::from_policy_json(std::string_view text, const std::map<std::string, std::string>& vars) {
    json::Value doc = parse_document(text, {});
    return build(doc, vars, std::filesystem::path(detail::plat::current_dir()));
}

Guard Guard::from_policy_file(const std::filesystem::path& file, const std::map<std::string, std::string>& vars) {
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        invalid("cannot read the policy file", file);
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    json::Value doc = parse_document(text, file);
    std::filesystem::path absolute = file.is_absolute() ? file : std::filesystem::path(detail::plat::current_dir()) / file;
    return build(doc, vars, absolute.parent_path());
}

} // namespace fsguard
